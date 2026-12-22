// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// #968: BIP 152 v1 announcement of blocks WE found (the send half; the
// receive half is compact_block_receive.hpp).
//
// dashcore v24.0.2 src/net_processing.cpp:
//   * VERACK branch (4224-4231): sendcmpct(0, 1) to every relay peer. It says
//     we provide version 1 compact blocks; it does not ask the peer to push
//     cmpctblock to us.
//   * SENDCMPCT branch (4291-4306): a peer's sendcmpct(1, 1) sets
//     m_requested_hb_cmpctblocks for it (it picked us as one of its three
//     high-bandwidth announcers, MaybeSetPeerAsAnnouncingHeaderAndIDs
//     1360-1416); a later sendcmpct(0, 1) clears it. Kept per peer in
//     CompactPeerNegotiation (compact_negotiation.hpp).
//   * PeerManagerImpl::NewPoWValidBlock (2233-2272), raised from
//     validation.cpp:4845-4846 only for a block on top of the active tip and
//     outside IBD: at most one fast announce per height
//     (m_highest_fast_announce); the block becomes m_most_recent_block; every
//     peer with m_requested_hb_cmpctblocks gets the cmpctblock (one encoding,
//     one random nonce, for all of them).
//   * GETBLOCKTXN branch (4722-4737) + SendBlockTransactions (3118-3129): a
//     getblocktxn for m_most_recent_block is answered from it with a
//     blocktxn holding the asked txs in the asked order; an index past the
//     block is Misbehaving(100) and nothing is sent.
//
// Where c2pool differs:
//   * The full block still goes to EVERY handshaked peer
//     (p2p_client.hpp submit_block_p2p_raw). A high-bandwidth peer gets the
//     cmpctblock first and the full block right behind it on the same
//     connection. Each fallback a dashd peer can take on a cmpctblock
//     (getblocktxn; getdata MSG_BLOCK on READ_STATUS_FAILED, 5197-5206;
//     getheaders when the parent is unknown, 5087-5094) is then already
//     answered by the block that follows. dashd drops the second copy
//     (ProcessBlock 3722-3734: not a new block) and a blocktxn it no longer
//     waits for (ProcessCompactBlockTxns 3763-3766) without penalty.
//   * We keep no block store. getblocktxn is answered only for the most
//     recent block we announced (dashcore's m_most_recent_block branch), only
//     to a peer that block was pushed to as cmpctblock, and at most once per
//     peer and block. Anything else gets nothing (dashcore would also answer
//     other peers, repeats, and older blocks from disk).
//   * PeerHasHeader is not tracked per peer, so every high-bandwidth peer
//     gets the cmpctblock. A peer that lacks the parent asks getheaders; one
//     that already has the block returns at BLOCK_HAVE_DATA (5140).
//   * Before anything is sent, the encoding is decoded and rebuilt the way a
//     peer with every tx in its mempool rebuilds it (InitData + FillBlock,
//     compact_rebuilds_block below). If that fails, no cmpctblock goes out
//     and every peer gets the full block only.
//
// Pure logic, no sockets, so the KAT drives it directly.

#include <impl/dash/coin/vendor/blockencodings.hpp>
#include <impl/dash/coin/block.hpp>
#include <impl/dash/coin/block_producer.hpp>        // block_body_binds_to_header
#include <impl/dash/coin/compact_block_receive.hpp> // DASH_MAX_BLOCK_SIZE
#include <impl/dash/coin/dash_txid.hpp>

#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace dash {
namespace coin {

// --embedded-compact-announce[=false] (default ON): send sendcmpct(0, 1) at
// verack, push cmpctblock for a block we found to the peers that asked for
// high-bandwidth announcements, and answer their getblocktxn. Also needs
// --embedded-compact-blocks (embedded_compact_blocks_enabled): =false there
// turns compact blocks off in both directions. Function-local static, same
// shape as that flag, so a KAT can flip it.
inline bool& embedded_compact_announce_flag_ref() { static bool f = true; return f; }
inline bool  embedded_compact_announce_enabled() { return embedded_compact_announce_flag_ref(); }
inline void  set_embedded_compact_announce_enabled(bool v) { embedded_compact_announce_flag_ref() = v; }

// Decodes `cmpct` from its own wire bytes and rebuilds the block the way a
// peer holding every non-coinbase tx of `block` in its mempool would
// (vendored dashcore InitData + FillBlock). True when every tx is rebuilt
// (each matched by instance hash, the hash of its full serialization, so the
// rebuilt txs are the block's own) and the result binds to the header merkle
// root.
inline bool compact_rebuilds_block(const BlockType& block,
                                   const vendor::CBlockHeaderAndShortTxIDs& cmpct,
                                   std::string& why)
{
    vendor::CBlockHeaderAndShortTxIDs wire;
    try {
        PackStream ps = pack(cmpct);
        ps >> wire;
    } catch (const std::exception& e) {
        why = std::string("cmpctblock does not decode: ") + e.what();
        return false;
    }
    if (wire.BlockTxCount() != block.m_txs.size()) {
        why = "cmpctblock tx count " + std::to_string(wire.BlockTxCount())
              + " != block tx count " + std::to_string(block.m_txs.size());
        return false;
    }
    std::vector<uint256> keys;
    keys.reserve(block.m_txs.size());
    for (size_t i = 1; i < block.m_txs.size(); ++i)
        keys.push_back(dash_instance_hash(block.m_txs[i]));
    vendor::MempoolShortIdProvider pool =
        [&block, &keys](const vendor::MempoolTxVisitor& visit) {
            for (size_t i = 1; i < block.m_txs.size(); ++i)
                if (!visit(keys[i - 1], block.m_txs[i])) return;
        };
    vendor::PartiallyDownloadedBlock pdb(std::move(pool), DASH_MAX_BLOCK_SIZE);
    const auto st = pdb.InitData(wire, {});
    if (st != vendor::READ_STATUS_OK) {
        why = st == vendor::READ_STATUS_INVALID ? "InitData INVALID"
                                                : "InitData FAILED (short-id collision)";
        return false;
    }
    for (size_t i = 0; i < wire.BlockTxCount(); ++i)
        if (!pdb.IsTxAvailable(i)) {
            why = "tx " + std::to_string(i) + " not rebuilt (short-id collision)";
            return false;
        }
    BlockType out;
    if (pdb.FillBlock(out, {}) != vendor::READ_STATUS_OK) {
        why = "FillBlock failed";
        return false;
    }
    if (!block_body_binds_to_header(out)) {
        why = "body does not bind to the header merkle root";
        return false;
    }
    return true;
}

class CompactAnnouncer
{
public:
    using NonceFn = std::function<uint64_t()>;

    // dashcore NewPoWValidBlock for a block we found. `builds_on_tip`: its
    // parent is our best block (validation.cpp 4845). `height`: its height.
    // The height is latched before the cmpctblock is built (dashcore
    // 2239-2241), so a failed build also uses up the height. Returns the
    // cmpctblock to push to every high-bandwidth peer, or null with `why`
    // set. A non-null return also makes the block the one getblocktxn is
    // answered from and empties the pushed / served peer sets.
    std::shared_ptr<const vendor::CBlockHeaderAndShortTxIDs>
    announce(const BlockType& block, const uint256& hash, bool builds_on_tip,
             uint32_t height, std::string& why)
    {
        if (!builds_on_tip) {
            why = "does not build on our best block";
            return nullptr;
        }
        if (block.m_txs.empty()) {
            why = "block has no coinbase";
            return nullptr;
        }
        // dashcore: if (pindex->nHeight <= m_highest_fast_announce) return;
        if (static_cast<int64_t>(height) <= m_highest_fast_announce) {
            why = "height " + std::to_string(height) + " already fast-announced (highest "
                  + std::to_string(m_highest_fast_announce) + ")";
            return nullptr;
        }
        m_highest_fast_announce = height;

        auto cmpct = std::make_shared<const vendor::CBlockHeaderAndShortTxIDs>(
            m_nonce ? vendor::CBlockHeaderAndShortTxIDs(block, m_nonce())
                    : vendor::CBlockHeaderAndShortTxIDs(block));
        if (!compact_rebuilds_block(block, *cmpct, why))
            return nullptr;

        m_recent_hash = hash;
        m_recent_block = std::make_shared<const BlockType>(block);
        m_pushed.clear();
        m_served.clear();
        return cmpct;
    }

    // The cmpctblock of the last announced block was written to `peer`.
    void note_pushed(const std::string& peer)
    {
        if (m_recent_block) m_pushed.insert(peer);
    }
    void on_disconnect(const std::string& peer)
    {
        m_pushed.erase(peer);
        m_served.erase(peer);
    }
    void clear_peers()
    {
        m_pushed.clear();
        m_served.clear();
    }
    bool pushed_to(const std::string& peer) const { return m_pushed.count(peer) != 0; }

    //   Answer      blocktxn with the asked txs, in the asked order
    //   NotOurs     not the last announced block: nothing
    //   NotPushed   that block was not pushed to this peer: nothing
    //   Repeat      this peer already had its request for that block: nothing
    //   OutOfBounds an index past the block: Misbehaving(100), nothing
    enum class TxnKind { Answer, NotOurs, NotPushed, Repeat, OutOfBounds };
    struct TxnAnswer
    {
        TxnKind kind{TxnKind::NotOurs};
        vendor::BlockTransactions resp;
    };

    // dashcore GETBLOCKTXN (m_most_recent_block branch) + SendBlockTransactions,
    // limited to the peers the cmpctblock went to, one request each.
    TxnAnswer on_getblocktxn(const std::string& peer, const vendor::BlockTransactionsRequest& req)
    {
        TxnAnswer a;
        if (!m_recent_block || req.blockhash != m_recent_hash)
            return a;
        if (!m_pushed.count(peer)) {
            a.kind = TxnKind::NotPushed;
            return a;
        }
        if (!m_served.insert(peer).second) {
            a.kind = TxnKind::Repeat;
            return a;
        }
        a.resp = vendor::BlockTransactions(req);
        for (size_t i = 0; i < req.indexes.size(); ++i) {
            if (req.indexes[i] >= m_recent_block->m_txs.size()) {
                a.kind = TxnKind::OutOfBounds;
                a.resp = vendor::BlockTransactions();
                return a;
            }
            a.resp.txn[i] = vendor::MakeTransactionRef(m_recent_block->m_txs[req.indexes[i]]);
        }
        a.kind = TxnKind::Answer;
        return a;
    }

    const uint256& recent_hash() const { return m_recent_hash; }
    int64_t highest_fast_announce() const { return m_highest_fast_announce; }

    // TEST-ONLY: the nonce source (unset = random, as dashcore).
    void set_nonce_fn_for_test(NonceFn f) { m_nonce = std::move(f); }

private:
    int64_t m_highest_fast_announce{0};   // dashcore m_highest_fast_announce
    uint256 m_recent_hash;                 // dashcore m_most_recent_block_hash
    std::shared_ptr<const BlockType> m_recent_block;   // dashcore m_most_recent_block
    std::set<std::string> m_pushed;   // peers the last announced block was pushed to
    std::set<std::string> m_served;   // of those, the ones whose getblocktxn was handled
    NonceFn m_nonce;
};

} // namespace coin
} // namespace dash
