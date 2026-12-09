// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
//
// round_split_recorder.hpp -- a lane's round segments (#1830): the walk of
// sharechain/round_split_walk.hpp over a share tracker's chain, kept in the
// keys of RoundSplitStore. Coin-generic and display only: nothing here
// reaches a share target, a PPLNS weight, a payout or a block.
//
// A lane holds one RoundSplitRecorder per chain label and calls
//   * prepare()     when it records a found block, with the finding share,
//                   under the tracker's lock; then commit() without it;
//   * on_removed()  from the chain's removed signal (the share is still held);
//   * flush()       on a timer and at shutdown, under no lock.
//
// Keys: "rwrk:<chain>:<block hash>" and "rwacc:<chain>" (RoundSplitStore), and
// "rwmrk:<chain>" (the walker's mark). One batch per write.
//
// THREADS AND LOCKS. Two mutexes, neither held while the other's work waits
// on a disk:
//   * the walker's own (memory only): on_removed(), prepare() and the
//     checkpoint a write starts from take it. on_removed() runs inside the
//     chain's removed signal, under the tracker's exclusive lock, and takes
//     nothing else, so the tracker's owner never waits on LevelDB;
//   * the store mutex: commit() and flush() hold it across their LevelDB
//     batch. Neither needs the tracker's lock, and on_removed() never takes
//     the store mutex.
// Lock order: tracker, then store mutex, then the walker's. A write carries
// the walker version it was read at; the accumulator and the mark of an
// older version never replace a newer stored one.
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
/// A head taken off a fork is not one.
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
    /// A walked segment and the walker state after it, not yet stored.
    struct Pending {
        std::string block_hash;
        core::luck::RoundSegment segment;
        sharechain::round_walk::RoundWalker::Checkpoint checkpoint;
    };

    /// Loads the chain's accumulator and mark from `db`. `db` must be open
    /// and outlive the recorder.
    RoundSplitRecorder(core::LevelDBStore& db, std::string chain_label)
        : m_db(db), m_chain(std::move(chain_label))
    {
        RoundSplitStore store(m_db);
        std::vector<uint8_t> state;
        if (m_db.get(mark_key(m_chain), state))
            m_walker.restore(store.load_accumulator(m_chain), state);
    }

    /// Walk the segment of the found block `block_hash` (hex, as the
    /// found-block row names it). The caller holds the tracker's lock;
    /// nothing is written. `start` is the finding share when
    /// `start_is_finder`, else the share the block was built on (the block
    /// has no share: its finder is unknown). The segment's finder_script is
    /// the finding share's own script.
    ///
    /// nullopt, and nothing changes: the start share is not held, or it is
    /// the last recorded finder.
    template <class Chain, class ScriptOf>
    std::optional<Pending>
    prepare(Chain& chain, const uint256& start, bool start_is_finder,
            const std::string& block_hash, ScriptOf&& script_of, double needed_hint = 0.0)
    {
        std::unordered_map<uint32_t, double> memo;
        auto lookup = [&](const uint256& h) { return round_split_node(chain, h, script_of, &memo); };
        auto seg = m_walker.snapshot(start, start.GetHex(), start_is_finder, lookup, needed_hint);
        if (!seg) return std::nullopt;
        return Pending{block_hash, std::move(*seg), m_walker.checkpoint()};
    }

    /// Store a prepared segment, and with it the accumulator and the mark
    /// unless a newer version of them is stored already. Call it without the
    /// tracker's lock. false: the write failed.
    bool commit(const Pending& p)
    {
        std::lock_guard<std::mutex> lk(m_store_mutex);
        core::LevelDBStore::BatchWriter batch(&m_db);
        batch.put(RoundSplitStore::segment_key(m_chain, p.block_hash), p.segment.serialize());
        const bool newer = !m_stored || p.checkpoint.version > m_stored_version;
        if (newer) put_checkpoint(batch, p.checkpoint);
        if (!batch.commit()) return false;
        if (newer) stored(p.checkpoint.version);
        return true;
    }

    /// The body of the chain's removed signal for `hash` (still held).
    /// Memory only; flush() saves what it gathers. Never throws.
    template <class Chain, class ScriptOf>
    void on_removed(Chain& chain, const uint256& hash, ScriptOf&& script_of) noexcept
    {
        try {
            if (!round_split_tail_side_removal(chain, hash)) return;
            const auto n = round_split_node(chain, hash, script_of);
            if (n) m_walker.on_removed(n->script, n->work, n->absheight, true);
        } catch (...) {
        }
    }

    /// Save the accumulator and the mark when they changed since the last
    /// save. Call it without the tracker's lock. false: the write failed.
    bool flush()
    {
        std::lock_guard<std::mutex> lk(m_store_mutex);
        if (!m_walker.dirty()) return true;
        const auto cp = m_walker.checkpoint();
        if (m_stored && cp.version <= m_stored_version) return true;
        core::LevelDBStore::BatchWriter batch(&m_db);
        put_checkpoint(batch, cp);
        if (!batch.commit()) return false;
        stored(cp.version);
        return true;
    }

    sharechain::round_walk::RoundWalker& walker() { return m_walker; }
    const std::string& chain_label() const { return m_chain; }

    static std::string mark_key(const std::string& chain) { return "rwmrk:" + chain; }

private:
    void put_checkpoint(core::LevelDBStore::BatchWriter& batch,
                        const sharechain::round_walk::RoundWalker::Checkpoint& cp)
    {
        batch.put(RoundSplitStore::accumulator_key(m_chain), cp.accumulator.serialize());
        batch.put(mark_key(m_chain), cp.state);
    }
    void stored(uint64_t version)
    {
        m_stored = true;
        m_stored_version = version;
        m_walker.saved(version);
    }

    core::LevelDBStore& m_db;
    std::string m_chain;
    sharechain::round_walk::RoundWalker m_walker;
    std::mutex m_store_mutex;         ///< commit() and flush(): one LevelDB batch at a time
    bool m_stored{false};             ///< a checkpoint was written by this recorder
    uint64_t m_stored_version{0};     ///< the walker version of the newest one
};

} // namespace storage
} // namespace c2pool
