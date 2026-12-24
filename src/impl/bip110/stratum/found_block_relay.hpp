// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// A share of the pool that solves a BIP110 block: the block is rebuilt from the
// share, checked, relayed to the coin network and recorded. The pattern is
// c2pool-btc's (src/impl/btc/coin/won_block_dispatch.hpp and
// won_block_relay_check.hpp, src/impl/btc/found_block_oracle.hpp).
//
//   submit_won_block        a block this node's own miner solved (the stratum
//                           submit path): relay, then record
//   bind_found_block_relay  installs the tracker's found-block hook, which
//                           fires for a block-solving share of any pool node:
//                           rebuild and check, then post_won_block
//   post_won_block          the one place the hook hands a block over: one task
//                           on the io context, the relay first, then the record
//   unbind_found_block_relay  takes the hook off
//
// The own miner's share fires the hook too. A block the submit path relayed is
// not relayed again and one it recorded is not recorded again
// (WonBlockMarks). A submit that reached no peer leaves the block unmarked, so
// the hook relays it, when its generation transaction is its only one (THE
// BLOCK, below). The marks hold for one run of the program: they are not
// stored.
//
// THE BLOCK. A share holds its block's header without the merkle root. The
// generation transaction is rebuilt from the share and the share chain
// (pool::generate_share_transaction); its txid and the share's merkle link give
// the root, and the header with that root must hash to the share. A share names
// none of its block's other transactions. A header that commits some cannot be
// rebuilt here: that block is recorded, not relayed, and one WARNING names the
// share.
//
// THE CHECKS before a relay: the header carries the bits our header chain
// computes for its parent (a parent at most FOUND_BLOCK_MAX_PARENT_DEPTH below
// the tip, or on a side branch that leaves the best chain at such a block),
// hashes to the share, meets the target of those bits, is a v2 header from the
// fork height on and commits the height after its parent's, has a time after
// its parent's median time past and at most MAX_FUTURE_BLOCK_TIME after this
// node's clock; and the body keeps the lane's block rules
// (coin/block_body_check.hpp). A block that fails one is neither relayed nor
// recorded, and one ERROR names the share and the rule. The median time past is
// known only when the parent's 11 headers are all held; when it is not, the
// other checks decide and one WARNING names the block. Not checked: the
// generation transaction's value and the height in its script.
//
// THREADS. The hook runs where a share is verified: on the compute thread in
// think(), or on the io thread for a share minted here. The tracker's exclusive
// lock is held both times, so the hook reads the tracker directly and takes no
// lock of it. Sockets and the dashboard are reached from the posted task only.

#include "../coin/block.hpp"
#include "../coin/block_body_check.hpp"     // block_body_rule
#include "../coin/gentx_unpack.hpp"         // unpack_gentx_coinbase
#include "../coin/header_chain.hpp"
#include "../pool/node.hpp"                 // tracker, generate_share_transaction, P2POOL_WITNESS_NONCE

#include <core/coin/won_block_drain.hpp>   // WonBlockPosts: the stop waits for a posted relay
#include <core/log.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <exception>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace bip110::stratum {

/// The blocks this node relayed to at least one peer and, apart from that, the
/// blocks it recorded, by identity hash. The io thread sets the marks, the io
/// and the compute thread read them. The mutex covers one lookup or insert,
/// never a relay or a record.
///
/// A mark is kept as long as the hook can still fire for its block. The hook
/// takes a parent at most FOUND_BLOCK_MAX_PARENT_DEPTH below the tip. A block
/// marked at height H had its parent in our header chain, so the tip is at
/// H - 1 or above, and the parent of a block more than that depth below H is
/// too deep: its marks are dropped. Each mark is a block at the network's bits,
/// of the last FOUND_BLOCK_MAX_PARENT_DEPTH + 1 heights.
class WonBlockMarks
{
public:
    bool relayed(const uint256& hash) const  { return has(m_relayed, hash); }
    bool recorded(const uint256& hash) const { return has(m_recorded, hash); }
    void mark_relayed(const uint256& hash, uint32_t height)  { add(m_relayed, hash, height); }
    void mark_recorded(const uint256& hash, uint32_t height) { add(m_recorded, hash, height); }

private:
    using Marks = std::map<uint256, uint32_t>;   // block -> height

    bool has(const Marks& marks, const uint256& hash) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return marks.count(hash) != 0;
    }
    void add(Marks& marks, const uint256& hash, uint32_t height)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        marks[hash] = height;
        m_highest = std::max(m_highest, height);
        const auto too_deep = [this](const auto& mark) {
            return m_highest - mark.second > pool::FOUND_BLOCK_MAX_PARENT_DEPTH;
        };
        std::erase_if(m_relayed, too_deep);
        std::erase_if(m_recorded, too_deep);
    }

    mutable std::mutex m_mutex;
    Marks              m_relayed;
    Marks              m_recorded;
    uint32_t           m_highest{0};   // of the blocks marked so far
};

/// Where a won block goes. Both functions run on the io thread and are set
/// before it starts.
struct WonBlockSinks
{
    /// Relays the serialized block; true when it reached at least one peer.
    std::function<bool(const std::vector<unsigned char>& block)> relay;
    /// Records the block, read off the header `block` starts with. found_here:
    /// the submit path records it, this node's own miner solved it. Every record
    /// of the hook has it false, whichever node's share it was. Unset without a
    /// dashboard.
    std::function<void(const std::vector<unsigned char>& block, uint32_t height, bool found_here)> record;
    WonBlockMarks marks;
    /// One hold per posted task still queued: the stop's drain waits for them.
    core::coin::WonBlockPosts posts;
};

/// The identity hash of a serialized block, off its header; null when no
/// header can be read.
inline uint256 won_block_hash(const std::vector<unsigned char>& block)
{
    try {
        coin::BlockHeaderType header;
        PackStream ps(block);
        ps >> header;
        return coin::block_hash(header);
    } catch (const std::exception&) {
        return uint256();
    }
}

/// A block this node's own miner solved: relayed, then recorded. Returns
/// whether it reached a peer. Io thread.
inline bool submit_won_block(WonBlockSinks& sinks, const std::vector<unsigned char>& block, uint32_t height)
{
    const bool reached = sinks.relay(block);
    const uint256 hash = won_block_hash(block);
    if (reached)
        sinks.marks.mark_relayed(hash, height);
    if (sinks.record) {
        sinks.record(block, height, /*found_here=*/true);
        sinks.marks.mark_recorded(hash, height);
    }
    return reached;
}

/// A block of a share, checked.
struct WonBlock
{
    uint256                    hash;             // the share's hash: the block's identity
    uint32_t                   height{0};
    std::vector<unsigned char> bytes;            // the block; its header alone when !complete
    bool                       complete{false};  // false: a record only
};

/// The one place the found-block hook hands a block to the io context. The task
/// relays the block unless it was relayed, then records it unless it was
/// recorded. Any thread; no lock is held while the task runs. Every task takes
/// a hold first: the stop's drain runs it even when it was posted just before
/// the compute thread was joined, and a task dropped unrun names its block in
/// the log. Only a relay that ran is judged by the peers it reached.
inline void post_won_block(boost::asio::io_context& ioc, std::shared_ptr<WonBlockSinks> sinks, WonBlock won)
{
    auto held = sinks->posts.hold(won.hash.GetHex());
    boost::asio::post(ioc, [sinks = std::move(sinks), won = std::move(won), held = std::move(held)] {
        held->ran();
        if (won.complete && !sinks->marks.relayed(won.hash)) {
            bool reached = false;
            try {
                reached = sinks->relay(won.bytes);
            } catch (const std::exception& e) {
                LOG_ERROR << "[BIP110-WON-BLOCK] relay of block " << won.hash.GetHex() << " threw: " << e.what();
            }
            held->reached(reached ? 1 : 0);
            if (reached) {
                sinks->marks.mark_relayed(won.hash, won.height);
                LOG_INFO << "[BIP110-WON-BLOCK] relayed block " << won.hash.GetHex()
                         << " height=" << won.height << " bytes=" << won.bytes.size();
            } else {
                LOG_ERROR << "[BIP110-WON-BLOCK] block " << won.hash.GetHex() << " height=" << won.height
                          << " reached NO peer";
            }
        }
        if (sinks->record && !sinks->marks.recorded(won.hash)) {
            try {
                sinks->record(won.bytes, won.height, /*found_here=*/false);
                sinks->marks.mark_recorded(won.hash, won.height);
            } catch (const std::exception& e) {
                LOG_WARNING << "[BIP110-WON-BLOCK] record of block " << won.hash.GetHex() << " threw: " << e.what();
            }
        }
    });
}

/// A share's block, rebuilt from the share and the share chain.
struct RebuiltBlock
{
    coin::BlockType block;              // the header and the generation transaction
    bool            other_txs{false};   // the header commits further transactions; the share names none
};

/// Throws when the share is not in the chain or its generation transaction
/// cannot be rebuilt. The caller holds the tracker's lock.
inline RebuiltBlock rebuild_won_block(pool::ShareTracker& tracker, const uint256& share_hash)
{
    if (!tracker.chain.contains(share_hash))
        throw std::runtime_error("the share is not in the share chain");
    RebuiltBlock out;
    tracker.chain.get_share(share_hash).invoke([&](auto* s) {
        std::vector<unsigned char> gentx;
        (void)pool::generate_share_transaction(*s, tracker, /*dump_diag=*/false, /*v36_active=*/true, &gentx);
        coin::UnpackedGentx coinbase = coin::unpack_gentx_coinbase(gentx);
        // The merkle link share_init_verify walks.
        const pool::MerkleLink& link =
            s->m_segwit_data ? s->m_segwit_data->m_txid_merkle_link : s->m_merkle_link;
        static_cast<coin::BlockHeaderType&>(out.block) =
            s->m_min_header.to_full(pool::check_merkle_link(coinbase.txid, link));
        out.other_txs = !link.m_branch.empty();
        // BIP 141: a coinbase with a witness commitment carries the reserved
        // value the commitment was made with.
        if (btc::coin::basic_witness_commitment_index(coinbase.tx) >= 0)
            coinbase.tx.vin.at(0).scriptWitness.stack = {
                std::vector<unsigned char>(std::begin(pool::P2POOL_WITNESS_NONCE),
                                           std::end(pool::P2POOL_WITNESS_NONCE))};
        out.block.m_txs.push_back(std::move(coinbase.tx));
    });
    return out;
}

/// What our header chain says of a won block's header.
struct WonHeaderVerdict
{
    std::string            refusal;            // empty: the header keeps every rule
    uint32_t               height{0};
    std::optional<int64_t> parent_median_time; // nullopt: not known here
};

/// The header rules a won block keeps before it is relayed (see the top of the
/// file). `now`: this node's clock. A median time past that is not known here
/// (its 11 headers are not all held) refuses nothing; the caller logs it.
inline WonHeaderVerdict check_won_header(const coin::BlockHeaderType& header, const uint256& share_hash,
                                         const coin::HeaderChain& chain, int64_t now)
{
    WonHeaderVerdict v;
    const uint256& prev = header.m_previous_block;
    const int64_t  time = static_cast<int64_t>(coin::block_time(header));
    const auto parent = chain.get_header(prev);
    const auto bits   = chain.expected_bits_after(prev, time, pool::FOUND_BLOCK_MAX_PARENT_DEPTH);
    if (!parent || !bits) {
        v.refusal = "the network's bits for its parent are unknown";
        return v;
    }
    v.height = parent->height + 1;
    v.parent_median_time = chain.median_time_past_of(prev, pool::FOUND_BLOCK_MAX_PARENT_DEPTH);
    const uint256 hash = coin::block_hash(header);
    const auto hex32 = pool::ShareTracker::found_block_hex32;
    if (header.m_bits != *bits)
        v.refusal = "header bits " + hex32(header.m_bits) + " are not the network's " + hex32(*bits);
    else if (hash != share_hash)
        v.refusal = "header hash " + hash.GetHex() + " is not the share hash";
    else if (!coin::check_pow(hash, *bits, chain.params().pow_limit))
        v.refusal = "header hash does not meet the target of " + hex32(*bits);
    else if (header.is_v2() != (v.height >= chain.params().blake2b_height))
        v.refusal = "header version is not the one height " + std::to_string(v.height) + " requires";
    else if (header.is_v2() && static_cast<uint32_t>(header.m_height) != v.height)
        v.refusal = "header height " + std::to_string(header.m_height) + " is not " + std::to_string(v.height);
    else if (v.parent_median_time && time <= *v.parent_median_time)
        v.refusal = "header time " + std::to_string(time) + " is not after the median time past "
                  + std::to_string(*v.parent_median_time) + " of its parent";
    else if (time > now + coin::HeaderChain::MAX_FUTURE_BLOCK_TIME)
        v.refusal = "header time " + std::to_string(time) + " is too far after this node's clock "
                  + std::to_string(now);
    return v;
}

/// The found-block hook: `share_hash` solves a block at the network's bits
/// (ShareTracker::fire_block_found_checked). Never throws. The caller holds the
/// tracker's exclusive lock.
inline void on_share_solved_block(pool::ShareTracker& tracker, const coin::HeaderChain& chain,
                                  boost::asio::io_context& ioc, const std::shared_ptr<WonBlockSinks>& sinks,
                                  const uint256& share_hash)
{
    try {
        if (sinks->marks.relayed(share_hash) && sinks->marks.recorded(share_hash))
            return;   // this node's own miner: done at the submit
        const RebuiltBlock rebuilt = rebuild_won_block(tracker, share_hash);
        const WonHeaderVerdict v =
            check_won_header(rebuilt.block, share_hash, chain, static_cast<int64_t>(std::time(nullptr)));
        std::string refusal = v.refusal;
        if (refusal.empty() && !rebuilt.other_txs) {
            std::optional<uint32_t> mtp;
            if (v.parent_median_time)
                mtp = static_cast<uint32_t>(*v.parent_median_time);
            const auto rule = coin::block_body_rule(rebuilt.block, coin::rdts_weight_cap_applies(rebuilt.block, mtp));
            if (rule != coin::BodyRule::Ok)
                refusal = std::string("the rebuilt body breaks the rule: ") + coin::body_rule_name(rule);
        }
        if (!refusal.empty()) {
            LOG_ERROR << "[BIP110-WON-BLOCK] share " << share_hash.GetHex() << " solved a block, but " << refusal
                      << " -- NOT relayed, NOT recorded";
            return;
        }
        WonBlock won;
        won.hash     = share_hash;
        won.height   = v.height;
        won.complete = !rebuilt.other_txs;
        PackStream packed = won.complete
            ? pack(rebuilt.block) : pack(static_cast<const coin::BlockHeaderType&>(rebuilt.block));
        const auto* p = reinterpret_cast<const unsigned char*>(packed.data());
        won.bytes.assign(p, p + packed.size());
        if (!v.parent_median_time)
            LOG_WARNING << "[BIP110-WON-BLOCK] block " << share_hash.GetHex() << " height=" << won.height
                        << ": its time was not checked against its parent's median time past, which is not known"
                           " here (the 11 headers it is taken over are not all held)";
        if (won.complete)
            LOG_INFO << "[BIP110-WON-BLOCK] share " << share_hash.GetHex() << " solved the block at height "
                     << won.height;
        else
            LOG_WARNING << "[BIP110-WON-BLOCK] share " << share_hash.GetHex() << " solved the block at height "
                        << won.height << ", but its header commits transactions the share does not name: the block"
                           " cannot be rebuilt here -- NOT relayed, recorded only";
        post_won_block(ioc, sinks, std::move(won));
    } catch (const std::exception& e) {
        LOG_ERROR << "[BIP110-WON-BLOCK] share " << share_hash.GetHex() << " solved a block that could not be"
                     " rebuilt (" << e.what() << ") -- NOT relayed, NOT recorded";
    }
}

/// Installs the found-block hook on `node`'s tracker. `chain` and `ioc` are
/// held by reference: they outlive the node (or the hook is taken off first).
/// Call it before the first share is verified.
inline void bind_found_block_relay(pool::NodeImpl& node, const coin::HeaderChain& chain,
                                   boost::asio::io_context& ioc, std::shared_ptr<WonBlockSinks> sinks)
{
    std::unique_lock lock(node.tracker_mutex());
    pool::ShareTracker& tracker = node.tracker();
    tracker.m_expected_block_bits =
        [&chain](const uint256& prev_block, int64_t block_time) -> std::optional<uint32_t> {
            return chain.expected_bits_after(prev_block, block_time, pool::FOUND_BLOCK_MAX_PARENT_DEPTH);
        };
    tracker.set_on_block_found([&tracker, &chain, &ioc, sinks = std::move(sinks)](const uint256& share_hash) {
        on_share_solved_block(tracker, chain, ioc, sinks, share_hash);
    });
}

/// Takes the hook off again. Waits for a running think() (the tracker's lock):
/// call it when the io context has stopped.
inline void unbind_found_block_relay(pool::NodeImpl& node)
{
    std::unique_lock lock(node.tracker_mutex());
    node.tracker().set_on_block_found({});
    node.tracker().m_expected_block_bits = {};
}

} // namespace bip110::stratum
