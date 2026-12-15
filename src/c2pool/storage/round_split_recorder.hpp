// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
//
// round_split_recorder.hpp -- a lane's round segments (#1830): the walk of
// sharechain/round_split_walk.hpp over a share tracker's chain, kept in the
// keys of RoundSplitStore. Coin-generic and display only: nothing here
// reaches a share target, a PPLNS weight, a payout or a block.
//
// A lane holds one RoundSplitRecorder per chain label and calls
//   * prepare()     for EVERY found block it records, with the finding share,
//                   under the tracker's lock; then commit() without it. A
//                   block whose start share is not held, or whose finder is
//                   recorded already, gets an empty segment: a row without a
//                   segment leaves the next round unattributed;
//   * on_removed()  from the chain's removed signal (the share is still held);
//   * flush()       on a timer and at shutdown, under no lock.
//
// Keys: "rwrk:<chain>:<block hash>" and "rwacc:<chain>" (RoundSplitStore), and
// "rwmrk:<chain>" (the walker's mark). One batch per write. A stored segment
// is replaced only by one with a larger total (a repeated record of a block
// walks nothing new and must not empty its row's segment). A write that
// fails is kept and written again by the next commit() or flush().
//
// THREADS AND LOCKS. Two mutexes, neither held while the other's work waits
// on a disk:
//   * the walker's own (memory only): on_removed(), prepare() and the
//     checkpoint a write starts from take it. on_removed() runs inside the
//     chain's removed signal, under the tracker's exclusive lock, and takes
//     nothing else, so the tracker's owner never waits on LevelDB;
//   * the store mutex: commit() and flush() hold it across their LevelDB
//     batch. Neither needs the tracker's lock, and on_removed() never takes
//     the store mutex. prepare() holds it across its walk and queues the
//     segment with it, so a save in between writes the walker's new mark
//     together with that segment.
// Lock order: tracker, then store mutex, then the walker's. A write carries
// the walker's current accumulator and mark with their version; an older
// version never replaces a newer stored one.
//
// The chain is any sharechain::ShareChain: contains(hash), get(hash).share
// .invoke(fn), get_tails(). `script_of(share*)` gives a share's payout
// script bytes (the lane's own rule, e.g. get_share_script).

#include <c2pool/storage/found_block_store.hpp>
#include <btclibs/util/strencodings.h>
#include <core/leveldb_store.hpp>
#include <core/round_split.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <sharechain/round_split_walk.hpp>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace c2pool {
namespace storage {

/// The work of a share with these bits: target_to_average_attempts.
inline double round_split_share_work(uint32_t bits)
{
    return chain::target_to_average_attempts(chain::bits_to_target(bits)).getdouble();
}

/// What the walk reads of the share `hash` of `chain`; nullopt: not held.
/// `work_memo` keeps the work per bits across one walk.
template <class Chain, class ScriptOf>
std::optional<sharechain::round_walk::Node<uint256>>
round_split_node(Chain& chain, const uint256& hash, ScriptOf& script_of,
                 std::unordered_map<uint32_t, double>* work_memo = nullptr)
{
    if (hash.IsNull() || !chain.contains(hash)) return std::nullopt;
    sharechain::round_walk::Node<uint256> n;
    chain.get(hash).share.invoke([&](auto* obj) {
        const std::vector<unsigned char> script = script_of(obj);
        n.script = HexStr(script);
        const uint32_t bits = obj->m_bits;
        if (work_memo) {
            auto it = work_memo->find(bits);
            if (it == work_memo->end())
                it = work_memo->emplace(bits, round_split_share_work(bits)).first;
            n.work = it->second;
        } else {
            n.work = round_split_share_work(bits);
        }
        n.absheight = static_cast<uint64_t>(obj->m_absheight);
        n.prev = obj->m_prev_hash;
        n.has_prev = !n.prev.IsNull();
    });
    return n;
}

/// Inside the chain's removed signal: `hash` was dropped from the tail side
/// and shares above it stay held (the chain made it the tail of their heads).
/// A head taken off a fork is not one. Not a proof of ancestry of the best
/// share: two forks, each deeper than the held window, can share one tail.
template <class Chain>
bool round_split_tail_side_removal(const Chain& chain, const uint256& hash)
{
    const auto& tails = chain.get_tails();
    const auto it = tails.find(hash);
    return it != tails.end() && !it->second.empty();
}

class RoundSplitRecorder
{
public:
    /// A walked segment, not yet stored.
    struct Pending {
        std::string block_hash;
        core::luck::RoundSegment segment;
        bool walked{false};   ///< false: start share not held, or finder recorded already
        bool queued{false};   ///< prepare() queued it for the next write
    };

    /// At most this many segments of failed writes are kept (the oldest goes).
    static constexpr size_t kMaxUnwritten = 64;

    /// Loads the chain's accumulator and mark from `db` (open; shared with
    /// the recorder for its lifetime). `held_window`: the most shares the
    /// tracker holds below its head (0: unknown), see
    /// RoundWalker::set_held_window. A stored accumulator that is missing or
    /// does not parse next to a stored mark starts empty, with no shares.
    RoundSplitRecorder(std::shared_ptr<core::LevelDBStore> db, std::string chain_label,
                       uint64_t held_window = 0)
        : m_db(std::move(db)), m_chain(std::move(chain_label))
    {
        m_walker.set_held_window(held_window);
        std::vector<uint8_t> state;
        if (m_db->get(mark_key(m_chain), state)) {
            std::optional<core::luck::RoundAccumulator> acc;
            std::vector<uint8_t> bytes;
            if (m_db->get(RoundSplitStore::accumulator_key(m_chain), bytes))
                acc = core::luck::RoundAccumulator::parse(bytes);
            m_walker.restore(acc, state);
        }
    }

    /// Walk the segment of the found block `block_hash` (hex, as the
    /// found-block row names it). The caller holds the tracker's lock;
    /// nothing is written. `start` is the finding share when
    /// `start_is_finder`, else the share the block was built on (the block
    /// has no share: its finder is unknown). The segment's finder_script is
    /// the finding share's own script.
    ///
    /// A start share that is not held, or that is the last recorded finder,
    /// gives an empty segment without a finder (`walked` false) and changes
    /// nothing in the walker.
    template <class Chain, class ScriptOf>
    Pending
    prepare(Chain& chain, const uint256& start, bool start_is_finder,
            const std::string& block_hash, ScriptOf&& script_of, double needed_hint = 0.0)
    {
        std::unordered_map<uint32_t, double> memo;
        auto lookup = [&](const uint256& h) { return round_split_node(chain, h, script_of, &memo); };
        const std::function<bool(const std::string&)> mark_held = [&](const std::string& id) {
            return chain.contains(uint256S(id));
        };
        std::lock_guard<std::mutex> lk(m_store_mutex);
        auto seg = m_walker.snapshot(start, start.GetHex(), start_is_finder, lookup, needed_hint,
                                     nullptr, sharechain::round_walk::kMaxWalkShares, mark_held);
        Pending p;
        p.block_hash = block_hash;
        p.walked = seg.has_value();
        p.segment = seg ? std::move(*seg) : core::luck::RoundSegment::make(std::string(), {}, 0.0);
        p.queued = true;
        if (m_unwritten.size() >= kMaxUnwritten) m_unwritten.erase(m_unwritten.begin());
        m_unwritten.push_back(p);
        return p;
    }

    /// Store the queued segments (prepare() queued `p`; a `p` it did not make
    /// is queued here), and with them the walker's current accumulator and
    /// mark unless that version of them is stored already. A segment stored
    /// for the block already stays unless this one's total is larger. Call
    /// it without the tracker's lock. false: the write failed; it is kept
    /// and written again by the next commit() or flush().
    bool commit(const Pending& p)
    {
        std::lock_guard<std::mutex> lk(m_store_mutex);
        if (!p.queued) {
            if (m_unwritten.size() >= kMaxUnwritten) m_unwritten.erase(m_unwritten.begin());
            m_unwritten.push_back(p);
        }
        return write_unwritten();
    }

    /// Test seam: called at the start of every write, with the store mutex
    /// held. Unset in the node.
    std::function<void()> before_write_for_test;

    /// The body of the chain's removed signal for `hash` (still held).
    /// Memory only; flush() saves what it gathers. Never throws.
    template <class Chain, class ScriptOf>
    void on_removed(Chain& chain, const uint256& hash, ScriptOf&& script_of) noexcept
    {
        try {
            if (!round_split_tail_side_removal(chain, hash)) return;
            const auto n = round_split_node(chain, hash, script_of);
            const std::function<bool(const std::string&)> mark_held = [&](const std::string& id) {
                return chain.contains(uint256S(id));
            };
            if (n) m_walker.on_removed(n->script, n->work, n->absheight, true, mark_held);
        } catch (...) {
        }
    }

    /// Write what an earlier commit() could not, and save the accumulator
    /// and the mark when they changed since the last save. Call it without
    /// the tracker's lock. false: the write failed.
    bool flush()
    {
        std::lock_guard<std::mutex> lk(m_store_mutex);
        if (m_unwritten.empty() && !m_walker.dirty()) return true;
        return write_unwritten();
    }

    /// Segments whose write failed and waits for the next one.
    size_t unwritten() const
    {
        std::lock_guard<std::mutex> lk(m_store_mutex);
        return m_unwritten.size();
    }

    sharechain::round_walk::RoundWalker& walker() { return m_walker; }
    const std::string& chain_label() const { return m_chain; }

    static std::string mark_key(const std::string& chain) { return "rwmrk:" + chain; }

private:
    /// One batch: every kept segment that may be stored, and the walker's
    /// current accumulator and mark when newer than the stored ones.
    /// m_store_mutex is held.
    bool write_unwritten()
    {
        if (before_write_for_test) before_write_for_test();
        core::LevelDBStore::BatchWriter batch(m_db.get());
        std::map<std::string, double> batched;   // key -> total put in this batch
        for (const Pending& p : m_unwritten) {
            const std::string key = RoundSplitStore::segment_key(m_chain, p.block_hash);
            bool have = false;
            double total = 0.0;
            if (const auto it = batched.find(key); it != batched.end()) {
                have = true;
                total = it->second;
            } else {
                std::vector<uint8_t> bytes;
                if (m_db->get(key, bytes)) {
                    if (const auto old = core::luck::RoundSegment::parse(bytes)) {
                        have = true;
                        total = old->total;
                    }
                }
            }
            if (have && !(p.segment.total > total)) continue;
            batch.put(key, p.segment.serialize());
            batched[key] = p.segment.total;
        }
        const auto cp = m_walker.checkpoint();
        const bool newer = !m_stored || cp.version > m_stored_version;
        if (newer) {
            batch.put(RoundSplitStore::accumulator_key(m_chain), cp.accumulator.serialize());
            batch.put(mark_key(m_chain), cp.state);
        }
        if (!batch.commit()) return false;
        m_unwritten.clear();
        if (newer) {
            m_stored = true;
            m_stored_version = cp.version;
            m_walker.saved(cp.version);
        }
        return true;
    }

    std::shared_ptr<core::LevelDBStore> m_db;
    std::string m_chain;
    sharechain::round_walk::RoundWalker m_walker;
    mutable std::mutex m_store_mutex; ///< commit() and flush(): one LevelDB batch at a time
    std::vector<Pending> m_unwritten; ///< segments of failed writes
    bool m_stored{false};             ///< a checkpoint was written by this recorder
    uint64_t m_stored_version{0};     ///< the walker version of the newest one
};

} // namespace storage
} // namespace c2pool
