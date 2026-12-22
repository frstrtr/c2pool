// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: a new tip block's body is requested from up to K peers at once; the
// first complete body that binds is used (tip_body_fanout.hpp, p2p_client.hpp).
//
// Drives the real CoinClient<dash::Config> the way test_dash_cmpct_client.cpp
// does: raw messages in through handle(), every write out through the test
// write tap, the header chain as a fake CompactChainView fed only by the
// client's headers handler, a real Mempool behind the compact short ids. It
// pins:
//   * a new tip header with N >= K+1 peers sends getdata(MSG_BLOCK) for that
//     hash to exactly K peers other than the announcer, at once, while the
//     announcer's compact fetch runs on;
//   * peers that announced the block go first;
//   * the first body folds once; later copies (full or compact) fold nothing,
//     cost the peer nothing and are not counted as unsolicited;
//   * a first copy that does not bind is dropped and only its sender pays;
//     the next copy folds;
//   * no fan-out for bodies below the tip (catch-up, bulk, the fold cursor);
//   * the per-hash cap K and the global cap on outstanding requests;
//   * the 2 s stall fallback still fires when every asked peer stays silent;
//   * K = 0 is the path without fan-out, K defaults to 3;
//   * the latency line: header -> body -> template, the first path, copies.
//
// The lane's own seams (K, counters, the latency report) go through the
// helpers below, so this TU also builds against a tree without the lane, where
// the KATs that need the lane fail.

#include <gtest/gtest.h>

#include <impl/dash/coin/p2p_client.hpp>
#include <impl/dash/coin/compact_mempool_provider.hpp>
#include <impl/dash/coin/mempool.hpp>
#include <impl/dash/coin/block_producer.hpp>
#include <impl/dash/config.hpp>
#include <impl/dash/crypto/hash_x11.hpp>

#include <core/netaddress.hpp>
#include <core/uint256.hpp>
#include <btclibs/util/strencodings.h>   // ParseHexBytes (wire-magic bytes)

#include <boost/asio.hpp>

#include <algorithm>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

#if __has_include(<impl/dash/coin/tip_body_fanout.hpp>)
#  define TIP_FANOUT_LANE 1
#else
#  define TIP_FANOUT_LANE 0
#endif

using dash::coin::p2p::CoinClient;
namespace p2p = dash::coin::p2p;
namespace v = dash::coin::vendor;
using dash::coin::BlockType;
using dash::coin::BlockHeaderType;
using dash::coin::MutableTransaction;

namespace {

constexpr uint32_t kEasyBits = 0x207fffff;
constexpr uint32_t kMsgBlock = 2;
constexpr uint32_t kMsgCmpctBlock = 20;

// ── the lane's seams (absent on a tree without the lane) ────────────────────

int lane_k()
{
#if TIP_FANOUT_LANE
    return dash::coin::tip_body_fanout_k();
#else
    return 0;
#endif
}

void set_lane_k(int k)
{
#if TIP_FANOUT_LANE
    dash::coin::set_tip_body_fanout_k(k);
#else
    (void)k;
#endif
}

// Restores the process-wide K and the compact switch.
struct LaneGuard
{
    int  saved_k{lane_k()};
    bool saved_cmpct{dash::coin::embedded_compact_blocks_enabled()};
    ~LaneGuard()
    {
        set_lane_k(saved_k);
        dash::coin::set_embedded_compact_blocks_enabled(saved_cmpct);
    }
};

uint256 x11_of(const BlockHeaderType& h)
{
    auto ps = pack(h);
    return dash::crypto::hash_x11(ps.get_span());
}

bool pow_meets_bits(const uint256& h, uint32_t bits)
{
    bool neg = false, ovf = false;
    uint256 target;
    target.SetCompact(bits, &neg, &ovf);
    return !neg && !ovf && !target.IsNull() && h <= target;
}

MutableTransaction mk_tx(uint32_t tag)
{
    MutableTransaction tx;
    tx.version = 1;
    tx.type = 0;
    tx.locktime = tag;
    return tx;
}

MutableTransaction mk_coinbase(uint32_t tag)
{
    MutableTransaction tx = mk_tx(tag);
    bitcoin_family::coin::TxIn in;
    in.prevout.hash.SetNull();
    in.prevout.index = 0xffffffff;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    bitcoin_family::coin::TxOut out;
    out.value = 500000000;
    tx.vout.push_back(out);
    return tx;
}

BlockType mk_block(const uint256& prev, uint32_t tag, size_t ntx)
{
    BlockType b;
    b.m_version = 0x20000000;
    b.m_previous_block = prev;
    b.m_timestamp = 1'700'000'000u + tag;
    b.m_bits = kEasyBits;
    b.m_txs.push_back(mk_coinbase(tag));
    for (size_t i = 1; i < ntx; ++i)
        b.m_txs.push_back(mk_tx(tag * 1000 + static_cast<uint32_t>(i)));
    std::vector<uint256> ids;
    for (const auto& t : b.m_txs) ids.push_back(dash::coin::dash_txid(t));
    b.m_merkle_root = dash::coin::compute_merkle_root(ids);
    for (uint32_t n = 0;; ++n) {
        b.m_nonce = n;
        if (pow_meets_bits(x11_of(b), b.m_bits)) break;
    }
    return b;
}

uint256 hash_of(const BlockType& b) { return x11_of(b); }

// b's header, other txs: a body that does not bind to its header.
BlockType mutated(const BlockType& b, uint32_t tag)
{
    BlockType f = b;
    f.m_txs.back() = mk_tx(90000 + tag);
    return f;
}

struct FakeChain
{
    std::map<uint256, dash::coin::CompactChainEntry> idx;
    uint256 tip;
    size_t headers_fed{0};

    void add_base(const BlockType& b, uint32_t height)
    {
        const uint256 h = hash_of(b);
        idx[h] = dash::coin::CompactChainEntry{height, uint256::ONE, b.m_previous_block};
        tip = h;
    }

    void on_headers(const std::vector<BlockHeaderType>& hs)
    {
        for (const auto& hdr : hs) {
            ++headers_fed;
            const uint256 h = x11_of(hdr);
            if (idx.count(h)) continue;
            auto prev = idx.find(hdr.m_previous_block);
            if (prev == idx.end()) continue;
            if (!pow_meets_bits(h, hdr.m_bits)) continue;
            dash::coin::CompactChainEntry e{prev->second.height + 1,
                                            prev->second.chain_work + uint256::ONE,
                                            hdr.m_previous_block};
            idx[h] = e;
            if (e.chain_work > idx[tip].chain_work) tip = h;
        }
    }

    dash::coin::CompactChainView view()
    {
        dash::coin::CompactChainView vw;
        vw.lookup = [this](const uint256& h) -> std::optional<dash::coin::CompactChainEntry> {
            auto it = idx.find(h);
            if (it == idx.end()) return std::nullopt;
            return it->second;
        };
        vw.tip_hash = [this] { return tip; };
        return vw;
    }
};

struct Sent
{
    std::string key;
    std::string cmd;
    std::vector<unsigned char> payload;
};

std::vector<unsigned char> bytes_of(PackStream ps)
{
    auto sp = ps.get_span();
    const auto* p = reinterpret_cast<const unsigned char*>(sp.data());
    return std::vector<unsigned char>(p, p + sp.size());
}

std::vector<std::pair<uint32_t, uint256>> getdata_invs(const Sent& s)
{
    PackStream ps(s.payload);
    const uint64_t n = ReadCompactSize(ps);
    std::vector<std::pair<uint32_t, uint256>> out;
    for (uint64_t i = 0; i < n; ++i) {
        uint32_t type = 0;
        uint256 h;
        ps >> type >> h;
        out.emplace_back(type, h);
    }
    return out;
}

struct Rig
{
    boost::asio::io_context ioc;
    dash::interfaces::Node coin_state;
    dash::Config config;
    CoinClient<dash::Config> client;
    dash::coin::Mempool mempool;
    FakeChain chain;
    std::vector<Sent> sent;
    std::vector<uint256> delivered;   // every full_block event: one per fold
    int64_t fake_now{1'000'000};
    int64_t fake_ms{5'000'000};
    BlockType b0;
    std::vector<std::shared_ptr<EventDisposable>> subs;

    Rig()
        : config("dash-tip-fanout-kat")
        , client(&ioc, &coin_state, &config, "COIN-P2P-FANOUT-KAT")
    {
        config.coin()->m_p2p.prefix = ParseHexBytes("cee2caff");
        client.set_now_fn([this] { return fake_now; });
#if TIP_FANOUT_LANE
        client.set_now_ms_fn_for_test([this] { return fake_ms; });
#endif
        client.set_max_peers(12);
        client.set_write_tap_for_test([this](const std::string& k, const RawMessage& m) {
            sent.push_back(Sent{k, m.m_command, bytes_of(m.m_data)});
        });
        subs.push_back(coin_state.new_headers.subscribe(
            [this](const std::vector<BlockHeaderType>& hs) { chain.on_headers(hs); }));
        subs.push_back(coin_state.full_block.subscribe(
            [this](const BlockType& b) { delivered.push_back(hash_of(b)); }));
        // main_dash's new_block subscriber: the TRACKED tip-body pull.
        subs.push_back(coin_state.new_block.subscribe(
            [this](const uint256& h) { client.request_block_tracked(h); }));
        client.set_compact_mempool_provider(dash::coin::make_mempool_short_id_provider(&mempool));
        client.set_compact_chain_view(chain.view());
    }

    static NetService peer_addr(int n) { return NetService{"192.0.2." + std::to_string(n), 19999}; }
    static std::string key(int n) { return peer_addr(n).to_string(); }
    static int peer_no(const std::string& k)
    {
        for (int n = 1; n <= 16; ++n) if (key(n) == k) return n;
        return 0;
    }

    void deliver(int n, std::unique_ptr<RawMessage> m) { client.handle(std::move(m), peer_addr(n)); }

    void handshake(int n)
    {
        client.attach_peer_for_test(peer_addr(n));
        deliver(n, p2p::message_version::make_raw(
            70230, /*services=*/1, 1234567890ull,
            addr_t{1, NetService{"127.0.0.1", 19999}},
            addr_t{1, NetService{"127.0.0.1", 19999}},
            0x1122334455667788ull, "/Dash Core:24.0.0/", 1000));
        deliver(n, p2p::message_verack::make_raw());
        deliver(n, p2p::message_sendcmpct::make_raw(false, 1));
    }

    void inv_block(int n, const uint256& h)
    {
        deliver(n, p2p::message_inv::make_raw(
            {p2p::inventory_type(p2p::inventory_type::block, h)}));
    }
    void headers_from(int n, const std::vector<BlockType>& bs)
    {
        std::vector<BlockType> hs;
        for (auto b : bs) { b.m_txs.clear(); hs.push_back(b); }
        deliver(n, p2p::message_headers::make_raw(hs));
    }
    void headers_from(int n, const BlockType& b) { headers_from(n, std::vector<BlockType>{b}); }
    // inv, then the getheaders reply (same stream, so it lands first).
    void announce(int n, const BlockType& b)
    {
        inv_block(n, hash_of(b));
        headers_from(n, b);
    }
    void block_from(int n, const BlockType& b) { deliver(n, p2p::message_block::make_raw(b)); }
    void cmpct_from(int n, const BlockType& b)
    {
        deliver(n, p2p::message_cmpctblock::make_raw(v::CBlockHeaderAndShortTxIDs(b)));
    }

    // Cold start: the first body arrives whole from peer `n` (body tip h=1000).
    void warm(int n)
    {
        b0 = mk_block(uint256(), 0, 2);
        chain.add_base(b0, 1000);
        inv_block(n, hash_of(b0));
        block_from(n, b0);
    }

    void add_to_pool(const BlockType& b)
    {
        for (size_t i = 1; i < b.m_txs.size(); ++i) ASSERT_TRUE(mempool.add_tx(b.m_txs[i]));
    }

    // Peers that were sent getdata(type) for `h`, in send order (repeats kept).
    std::vector<int> asked(const uint256& h, uint32_t type, size_t from = 0) const
    {
        std::vector<int> out;
        for (size_t i = from; i < sent.size(); ++i) {
            if (sent[i].cmd != "getdata") continue;
            for (const auto& [t, ih] : getdata_invs(sent[i]))
                if (ih == h && t == type) out.push_back(peer_no(sent[i].key));
        }
        return out;
    }
    size_t getdata_count(const uint256& h, size_t from = 0) const
    {
        return asked(h, kMsgBlock, from).size() + asked(h, kMsgCmpctBlock, from).size();
    }
    size_t folds_of(const uint256& h) const
    {
        return static_cast<size_t>(std::count(delivered.begin(), delivered.end(), h));
    }

    void run_seconds(int64_t s)
    {
        for (int64_t i = 0; i < s; ++i) { ++fake_now; fake_ms += 1000; client.tick_for_test(); }
    }
};

std::set<int> as_set(const std::vector<int>& v) { return std::set<int>(v.begin(), v.end()); }

}  // namespace

// ── the request ─────────────────────────────────────────────────────────────

TEST(DashTipBodyFanout, DefaultKIsThree)
{
    EXPECT_EQ(lane_k(), 3) << "--coin-p2p-tip-body-fanout defaults to 3";
}

TEST(DashTipBodyFanout, NewTipHeaderAsksKOtherPeersAtOnce)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 6; ++n) rig.handshake(n);   // N = 6 >= K + 1
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 4);
    const uint256 h1 = hash_of(b1);
    ASSERT_TRUE(rig.mempool.add_tx(b1.m_txs[1]));     // two txs missing: the compact path needs getblocktxn

    rig.inv_block(2, h1);
    ASSERT_EQ(rig.asked(h1, kMsgCmpctBlock), (std::vector<int>{2}))
        << "the announcer is asked for the compact block, as before";
    EXPECT_TRUE(rig.asked(h1, kMsgBlock).empty()) << "nothing more before the header is known";

    rig.headers_from(2, b1);                          // the header: no timer advance after this
    const auto fan = rig.asked(h1, kMsgBlock);
    EXPECT_EQ(fan.size(), 3u) << "exactly K full-block requests, at once";
    EXPECT_EQ(as_set(fan).size(), 3u) << "to K distinct peers";
    EXPECT_EQ(as_set(fan).count(2), 0u) << "none to the announcer";
    EXPECT_TRUE(rig.client.cmpct_requested_from_for_test(h1, Rig::key(2)))
        << "the announcer's compact fetch is still open";

    // The compact path runs on in parallel: cmpctblock -> getblocktxn.
    rig.cmpct_from(2, b1);
    EXPECT_TRUE(rig.client.cmpct_parked_for_test(Rig::key(2), h1));
    size_t gbt = 0;
    for (const auto& s : rig.sent) if (s.cmd == "getblocktxn" && s.key == Rig::key(2)) ++gbt;
    EXPECT_EQ(gbt, 1u);
    EXPECT_EQ(rig.client.body_rerequests_total(), 0u) << "no stall window was waited for";
}

TEST(DashTipBodyFanout, PeersThatAnnouncedTheBlockGoFirst)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 7; ++n) rig.handshake(n);
    rig.warm(1);                                       // peer 1: the best measured deliverer
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.inv_block(2, h1);                              // the announcer
    rig.inv_block(6, h1);                              // two more holders, collapsed by the
    rig.inv_block(7, h1);                              // inv fan-in dedup
    rig.headers_from(2, b1);
    EXPECT_EQ(as_set(rig.asked(h1, kMsgBlock)), (std::set<int>{6, 7, 1}))
        << "holders first, then the fastest measured deliverer";
}

// ── first body wins ─────────────────────────────────────────────────────────

TEST(DashTipBodyFanout, FirstFullCopyFoldsOnceLaterCopiesAreDropped)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.add_to_pool(b1);                               // the compact copy would complete
    rig.announce(2, b1);
    const auto fan = rig.asked(h1, kMsgBlock);
    ASSERT_EQ(fan.size(), 3u);
    const uint64_t cred_b = rig.client.peer_delivered_for_test(Rig::key(fan[1]));

    rig.block_from(fan[0], b1);                        // copy 1: folds
    ASSERT_EQ(rig.folds_of(h1), 1u);
    rig.cmpct_from(2, b1);                             // copy 2: the announcer's compact answer
    rig.block_from(fan[1], b1);                        // copy 3: another full copy
    EXPECT_EQ(rig.folds_of(h1), 1u) << "one fold, one block_connected, one template";
    EXPECT_EQ(rig.delivered.size(), 2u);
    EXPECT_EQ(rig.client.cmpct_unsolicited(), 0u) << "our own compact request was answered";
    EXPECT_EQ(rig.client.cmpct_reconstructed(), 0u) << "the late compact copy is not rebuilt";
    for (int n = 1; n <= 5; ++n) {
        EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(n)), 0) << n;
        EXPECT_FALSE(rig.client.flagged_for_disconnect_for_test(Rig::key(n))) << n;
    }
    EXPECT_EQ(rig.client.peer_delivered_for_test(Rig::key(fan[1])), cred_b + 1)
        << "a copy we asked for is credited to the peer that sent it";
    EXPECT_EQ(rig.client.pending_body_count(), 0u);
#if TIP_FANOUT_LANE
    EXPECT_EQ(rig.client.tip_fanout_duplicates(), 2u);
    EXPECT_EQ(rig.client.tip_fanout_wins(), 1u);
#endif
}

TEST(DashTipBodyFanout, CompactCopyFirstThenFullCopiesFoldNothing)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.add_to_pool(b1);
    rig.announce(2, b1);
    const auto fan = rig.asked(h1, kMsgBlock);
    ASSERT_EQ(fan.size(), 3u);
    rig.cmpct_from(2, b1);                             // the compact path wins
    ASSERT_EQ(rig.folds_of(h1), 1u);
    EXPECT_EQ(rig.client.cmpct_reconstructed(), 1u);
    for (int n : fan) rig.block_from(n, b1);           // three full copies after it
    EXPECT_EQ(rig.folds_of(h1), 1u);
    for (int n = 1; n <= 5; ++n) EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(n)), 0) << n;
#if TIP_FANOUT_LANE
    EXPECT_EQ(rig.client.tip_fanout_duplicates(), 3u);
#endif
}

TEST(DashTipBodyFanout, MutatedFirstCopyIsDroppedAndTheNextCopyFolds)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    const BlockType bad = mutated(b1, 1);
    ASSERT_EQ(hash_of(bad), h1);
    rig.announce(2, b1);
    const auto fan = rig.asked(h1, kMsgBlock);
    ASSERT_EQ(fan.size(), 3u);
    const size_t before = rig.sent.size();

    rig.block_from(fan[0], bad);                       // copy 1 does not bind
    EXPECT_EQ(rig.client.bodies_unbound(), 1u);
    EXPECT_EQ(rig.folds_of(h1), 0u);
    EXPECT_FALSE(rig.client.have_body_for_test(h1)) << "the hash is not marked held or failed";
    EXPECT_EQ(rig.client.pending_body_count(), 1u) << "still wanted";
    EXPECT_EQ(rig.getdata_count(h1, before), 0u) << "the other copies are already on their way";

    rig.block_from(fan[1], b1);                        // copy 2 binds: folds
    EXPECT_EQ(rig.folds_of(h1), 1u);
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(fan[0])), 100)
        << "dashcore BLOCK_MUTATED: the sender of the non-binding copy, alone";
    for (int n = 1; n <= 5; ++n)
        if (n != fan[0]) EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(n)), 0) << n;
    rig.block_from(fan[2], b1);                        // copy 3: a duplicate
    EXPECT_EQ(rig.folds_of(h1), 1u);
}

TEST(DashTipBodyFanout, MutatedCopyAfterTheFoldCostsOnlyThatPeer)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    const auto fan = rig.asked(h1, kMsgBlock);
    ASSERT_EQ(fan.size(), 3u);
    rig.block_from(fan[0], b1);
    ASSERT_EQ(rig.folds_of(h1), 1u);
    rig.block_from(fan[1], mutated(b1, 2));            // a non-binding copy after the fold
    EXPECT_EQ(rig.folds_of(h1), 1u);
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(fan[1])), 100);
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(fan[0])), 0);
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(fan[2])), 0);
    // A peer we never asked: its non-binding body is only dropped, as before.
    int unasked = 0;
    for (int n = 1; n <= 5; ++n)
        if (n != 2 && std::find(fan.begin(), fan.end(), n) == fan.end()) unasked = n;
    ASSERT_NE(unasked, 0);
    rig.block_from(unasked, mutated(b1, 4));
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(unasked)), 0);
}

// ── a body that does not bind: N1 with the fan-out ──────────────────────────

TEST(DashTipBodyFanout, LatchedSlotThenLateNonBindingCopyAfterTheFold)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    ASSERT_EQ(rig.asked(h1, kMsgCmpctBlock), (std::vector<int>{2}));
    const auto fan = rig.asked(h1, kMsgBlock);
    ASSERT_EQ(fan.size(), 3u);
    rig.block_from(fan[0], mutated(b1, 1));
    rig.block_from(fan[1], mutated(b1, 2));
    EXPECT_TRUE(rig.client.self_bind_fault_for_test(h1)) << "two answerers latch";
    rig.add_to_pool(b1);
    rig.cmpct_from(2, b1);                             // the compact path binds
    ASSERT_EQ(rig.folds_of(h1), 1u);
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(fan[0])), 0);
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(fan[1])), 0);
    rig.block_from(fan[2], mutated(b1, 3));            // the same kind of answer, after the fold
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(fan[2])), 0)
        << "the slot latched (our codec in doubt): nobody pays for this body";
    EXPECT_FALSE(rig.client.flagged_for_disconnect_for_test(Rig::key(fan[2])));
    EXPECT_EQ(rig.client.unbound_blamed(), 0u);
    EXPECT_EQ(rig.folds_of(h1), 1u);
}

TEST(DashTipBodyFanout, LateNonBindingCopiesLatchAfterTheFoldToo)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    const auto fan = rig.asked(h1, kMsgBlock);
    ASSERT_EQ(fan.size(), 3u);
    rig.block_from(fan[0], b1);                        // folds; nothing unbound before
    ASSERT_EQ(rig.folds_of(h1), 1u);
    rig.block_from(fan[1], mutated(b1, 1));            // one late answerer: its own fault
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(fan[1])), 100);
    const uint64_t faults = rig.client.self_bind_faults();
    rig.block_from(fan[2], mutated(b1, 2));            // a second distinct one: latches
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(fan[2])), 0);
    EXPECT_EQ(rig.client.self_bind_faults(), faults + 1);
    EXPECT_EQ(rig.client.unbound_blamed(), 1u);
}

// The carrier's body does not bind while the fan-out peers, asked at header
// time before they were known to hold the block, stay silent (dashd drops a
// getdata for a block it does not hold yet). Returns the new getdata for h1
// right after the answer, at +1 s and at +2 s, and the first peer asked.
static void carrier_unbound_case(int k, size_t& immediate, size_t& at1, size_t& at2, int& first_to)
{
    LaneGuard guard;
    set_lane_k(k);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    dash::coin::set_embedded_compact_blocks_enabled(false);   // the announcer is asked for MSG_BLOCK
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    const size_t before = rig.sent.size();
    rig.block_from(2, mutated(b1, 1));
    immediate = rig.getdata_count(h1, before);
    rig.run_seconds(1);
    at1 = rig.getdata_count(h1, before);
    rig.run_seconds(1);
    at2 = rig.getdata_count(h1, before);
    const auto re = rig.asked(h1, kMsgBlock, before);
    first_to = re.empty() ? 0 : re[0];
}

TEST(DashTipBodyFanout, CarrierNonBindingWithNonHolderFanoutReasksAtOnce)
{
    size_t i0 = 0, a0 = 0, b0 = 0, i3 = 0, a3 = 0, b3 = 0;
    int t0 = 0, t3 = 0;
    carrier_unbound_case(0, i0, a0, b0, t0);
    carrier_unbound_case(3, i3, a3, b3, t3);
    EXPECT_EQ(i0, 1u) << "K = 0: another peer is asked at once";
    EXPECT_EQ(i3, i0) << "K = 3: the same, no stall window waited for";
    EXPECT_NE(t3, 0);
    EXPECT_NE(t3, 2);
}

// Holders 3, 4, 5 announced before the header, so the fan-out asks them as
// known holders. The carrier answers with a body that does not bind
// `answer_after_ms` later.
static void carrier_unbound_holders(Rig& rig, const BlockType& b1, int64_t answer_after_ms,
                                    size_t& before)
{
    const uint256 h1 = hash_of(b1);
    rig.inv_block(2, h1);                              // the announcer
    for (int n = 3; n <= 5; ++n) rig.inv_block(n, h1); // holders
    rig.headers_from(2, b1);
    ASSERT_EQ(as_set(rig.asked(h1, kMsgBlock)), (std::set<int>{2, 3, 4, 5}))
        << "the announcer + the three holders";
    rig.fake_ms += answer_after_ms;
    before = rig.sent.size();
    rig.block_from(2, mutated(b1, 1));
}

TEST(DashTipBodyFanout, CarrierNonBindingWaitsForAHolderAskedJustNow)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 6; ++n) rig.handshake(n);
    rig.warm(1);
    dash::coin::set_embedded_compact_blocks_enabled(false);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    size_t before = 0;
    carrier_unbound_holders(rig, b1, 100, before);
    EXPECT_EQ(rig.getdata_count(h1, before), 0u) << "a holder asked 100 ms ago is waited for";
    rig.block_from(4, b1);                             // and it delivers
    EXPECT_EQ(rig.folds_of(h1), 1u);
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(2)), 100);
    EXPECT_EQ(rig.client.body_stall_evictions(), 0u);
}

TEST(DashTipBodyFanout, CarrierNonBindingDoesNotWaitForAHolderAskedLongAgo)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 6; ++n) rig.handshake(n);
    rig.warm(1);
    dash::coin::set_embedded_compact_blocks_enabled(false);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    size_t before = 0;
    carrier_unbound_holders(rig, b1, 600, before);
    EXPECT_EQ(rig.getdata_count(h1, before), 1u)
        << "asked 600 ms ago and silent: another peer is asked at once";
}

// ── an explicit request after the fold delivers the body again ─────────────

static void refetch_case(int how)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    const auto fan = rig.asked(h1, kMsgBlock);
    ASSERT_EQ(fan.size(), 3u);
    rig.block_from(fan[0], b1);
    ASSERT_EQ(rig.folds_of(h1), 1u);
    const size_t before = rig.sent.size();
    int to = 0;
    if (how == 0) {
        int other = 0;
        for (int n = 1; n <= 5; ++n)
            if (n != 2 && std::find(fan.begin(), fan.end(), n) == fan.end()) other = n;
        ASSERT_NE(other, 0);
        ASSERT_TRUE(rig.client.request_blocks_from(Rig::key(other), {h1}));
        to = other;
    } else if (how == 1) {
        rig.client.request_block_tracked(h1);
    } else {
        rig.client.request_block(h1);
    }
    const auto re = rig.asked(h1, kMsgBlock, before);
    const auto rec = rig.asked(h1, kMsgCmpctBlock, before);
    ASSERT_EQ(re.size() + rec.size(), 1u) << "one re-request";
    if (!to) to = re.empty() ? rec[0] : re[0];
    rig.block_from(to, b1);
    EXPECT_EQ(rig.folds_of(h1), 2u) << "the re-requested body is delivered again";
}
TEST(DashTipBodyFanout, RefetchAfterFoldViaRequestBlocksFrom) { refetch_case(0); }
TEST(DashTipBodyFanout, RefetchAfterFoldViaRequestBlockTracked) { refetch_case(1); }
TEST(DashTipBodyFanout, RefetchAfterFoldViaRequestBlock) { refetch_case(2); }

// ── a peer asked before it held the block ───────────────────────────────────

TEST(DashTipBodyFanout, PeerAskedBeforeItHeldTheBlockIsAskedOnceMore)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 6; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    const auto fan = rig.asked(h1, kMsgBlock);
    ASSERT_EQ(fan.size(), 3u);
    const size_t before = rig.sent.size();
    for (int n : fan) rig.inv_block(n, h1);            // they hold it now
    EXPECT_EQ(as_set(rig.asked(h1, kMsgBlock, before)), as_set(fan));
    EXPECT_EQ(rig.asked(h1, kMsgBlock, before).size(), 3u) << "one more request to each";
    for (int n : fan) rig.inv_block(n, h1);            // again: nothing more
    rig.headers_from(fan[0], b1);
    int spare = 0;
    for (int n = 1; n <= 6; ++n)
        if (n != 2 && std::find(fan.begin(), fan.end(), n) == fan.end()) spare = n;
    rig.inv_block(spare, h1);                          // K places are taken
    EXPECT_EQ(rig.getdata_count(h1, before), 3u);
    rig.block_from(fan[1], b1);
    rig.block_from(fan[1], b1);                        // both of its requests answered
    EXPECT_EQ(rig.folds_of(h1), 1u);
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(fan[1])), 0);
#if TIP_FANOUT_LANE
    EXPECT_EQ(rig.client.tip_fanout_reasks(), 3u);
    EXPECT_EQ(rig.client.tip_fanout_peers_for_test(h1).size(), 3u);
#endif
}

TEST(DashTipBodyFanout, CapsHoldWithManyLateAnnouncers)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
#if TIP_FANOUT_LANE
    rig.client.set_tip_fanout_global_cap_for_test(4);
#endif
    for (int n = 1; n <= 11; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType ba = mk_block(hash_of(rig.b0), 1, 3);
    const BlockType bb = mk_block(hash_of(rig.b0), 2, 3);
    const uint256 ha = hash_of(ba), hb = hash_of(bb);
    rig.fake_ms = 1'000'000;
    rig.announce(2, ba);
    rig.announce(3, bb);
    const auto afan = rig.asked(ha, kMsgBlock);
    ASSERT_EQ(afan.size(), 3u);
    ASSERT_EQ(rig.asked(hb, kMsgBlock).size(), 2u) << "B: its announcer + 1 (3 + 1 = the cap)";
    // Every peer announces A: its three peers asked before they held it are
    // asked once more (no new place among the K, no new outstanding request).
    const size_t before_a = rig.sent.size();
    for (int n = 1; n <= 11; ++n) rig.inv_block(n, ha);
    EXPECT_EQ(rig.asked(ha, kMsgBlock, before_a).size(), 3u);
    EXPECT_EQ(as_set(rig.asked(ha, kMsgBlock, before_a)), as_set(afan));
    // B: a late announcer is held back by the global cap.
    const size_t before_b = rig.sent.size();
    rig.inv_block(10, hb);
    EXPECT_EQ(rig.getdata_count(hb, before_b), 0u) << "4 outstanding: the cap";
#if TIP_FANOUT_LANE
    EXPECT_EQ(rig.client.tip_fanout_outstanding_for_test(), 4);
#endif
    // 10 s after they were sent, the requests stop counting: B can ask again.
    rig.fake_ms += 10'000;
    rig.inv_block(11, hb);
    EXPECT_EQ(rig.asked(hb, kMsgBlock, before_b), (std::vector<int>{11}));
    for (int n = 1; n <= 11; ++n) rig.inv_block(n, hb);
#if TIP_FANOUT_LANE
    EXPECT_LE(rig.client.tip_fanout_peers_for_test(hb).size(), 3u) << "never more than K per hash";
#endif
}

// Every peer answers every request at once with a body our codec does not
// bind (a header whose merkle root our txids do not reproduce). Answers right
// after the announcement, at 120 s and at 600 s, and the most any one peer gave.
struct UnbindableCounts
{
    size_t at_once{0}, at120{0}, at600{0};
    int    max_per_peer{0};
    bool   latched{false};
    uint64_t evictions{0};
};

static UnbindableCounts unbindable_counts(int k, int peers)
{
    UnbindableCounts c;
    LaneGuard guard;
    set_lane_k(k);
    Rig rig;
    rig.client.set_max_peers(16);
    for (int n = 1; n <= peers; ++n) rig.handshake(n);
    rig.warm(1);
    BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    b1.m_merkle_root.data()[0] ^= 0x01;
    for (uint32_t n = 0;; ++n) {
        b1.m_nonce = n;
        if (pow_meets_bits(x11_of(b1), b1.m_bits)) break;
    }
    const uint256 h1 = hash_of(b1);
    size_t seen = rig.sent.size();
    std::map<int, int> per;
    size_t answers = 0;
    auto answer_all = [&] {
        while (seen < rig.sent.size()) {
            const Sent s = rig.sent[seen++];
            if (s.cmd != "getdata") continue;
            for (const auto& [type, ih] : getdata_invs(s)) {
                if (ih != h1 || (type != kMsgBlock && type != kMsgCmpctBlock)) continue;
                const int n = Rig::peer_no(s.key);
                if (n == 0) continue;
                rig.block_from(n, b1);
                ++answers;
                ++per[n];
            }
        }
    };
    rig.announce(2, b1);
    answer_all();
    c.at_once = answers;
    for (int s = 0; s < 600; ++s) {
        rig.run_seconds(1);
        answer_all();
        if (s == 119) c.at120 = answers;
    }
    c.at600 = answers;
    for (const auto& [n, cnt] : per) c.max_per_peer = std::max(c.max_per_peer, cnt);
    c.latched = rig.client.self_bind_fault_for_test(h1);
    c.evictions = rig.client.body_stall_evictions();
    return c;
}

TEST(DashTipBodyFanout, UnbindableBodyAnswerCountsK0VsK3)
{
    for (int peers : {4, 12}) {
        const UnbindableCounts k0 = unbindable_counts(0, peers);
        const UnbindableCounts k3 = unbindable_counts(3, peers);
        EXPECT_LE(k3.at_once, k0.at_once + 3u) << peers << " peers: at most one more answer per fan-out place";
        EXPECT_LE(k3.at600 - k3.at120, k0.at600 - k0.at120 + 1u)
            << peers << " peers: the same back-off after the first window";
        EXPECT_LE(k3.max_per_peer, k0.max_per_peer + 1) << peers << " peers: per peer";
        EXPECT_TRUE(k3.latched);
        EXPECT_EQ(k3.evictions, 0u);
    }
    EXPECT_EQ(unbindable_counts(3, 12).at_once, unbindable_counts(0, 12).at_once)
        << "12 peers: peers not asked yet are asked first, so the first burst asks each peer once";
}

TEST(DashTipBodyFanout, CarrierNonBindingReasksAPeerNotAskedYet)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 6; ++n) rig.handshake(n);
    rig.warm(1);
    dash::coin::set_embedded_compact_blocks_enabled(false);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    const auto fan = rig.asked(h1, kMsgBlock);
    ASSERT_EQ(fan.size(), 4u) << "announcer + K";
    const size_t before = rig.sent.size();
    rig.block_from(2, mutated(b1, 1));
    const auto re = rig.asked(h1, kMsgBlock, before);
    ASSERT_EQ(re.size(), 1u) << "asked at once";
    EXPECT_EQ(std::count(fan.begin(), fan.end(), re[0]), 0)
        << "a peer not asked yet, not a repeat of a fan-out request";
}

// A fan-out peer answers with a body that does not bind, then announces the
// block: it answered already, so it is not asked again.
TEST(DashTipBodyFanout, PeerThatAnsweredIsNotAskedAgainWhenItAnnounces)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    const auto fan = rig.asked(h1, kMsgBlock);
    ASSERT_EQ(fan.size(), 3u);
    const int x = fan[0];
    rig.block_from(x, mutated(b1, 1));                 // X answers: does not bind
    const size_t before = rig.sent.size();
    rig.inv_block(x, h1);                              // X announces it
    rig.headers_from(x, b1);
    EXPECT_EQ(rig.getdata_count(h1, before), 0u) << "no second request to a peer that answered";
    const uint64_t faults = rig.client.self_bind_faults();
    rig.block_from(fan[1], b1);                        // folds
    ASSERT_EQ(rig.folds_of(h1), 1u);
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(x)), 100) << "N1 blame at the fold";
    // A second distinct peer answering so after the fold: with X, two distinct
    // non-binding answerers for this body, so N1 latches and this one is spared.
    rig.block_from(fan[2], mutated(b1, 2));
    EXPECT_EQ(rig.client.self_bind_faults(), faults + 1);
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(fan[2])), 0);
}

// One peer that is never disconnected (operator-pinned) answers with a body
// that does not bind before the fold and again after it: one distinct peer,
// so no latch from it alone.
TEST(DashTipBodyFanout, OnePeerAnsweringBeforeAndAfterTheFoldDoesNotLatch)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    const auto fan = rig.asked(h1, kMsgBlock);
    ASSERT_EQ(fan.size(), 3u);
    const int x = fan[0];
    rig.client.set_protected_peer_keys({Rig::key(x)});
    const uint64_t faults = rig.client.self_bind_faults();
    const uint64_t spared = rig.client.misbehavior_spared();
    rig.block_from(x, mutated(b1, 1));                 // before the fold
    rig.block_from(fan[1], b1);                        // folds; X blamed but protected
    ASSERT_EQ(rig.folds_of(h1), 1u);
    ASSERT_FALSE(rig.client.flagged_for_disconnect_for_test(Rig::key(x)));
    rig.block_from(x, mutated(b1, 2));                 // the same peer, after the fold
    EXPECT_EQ(rig.client.self_bind_faults(), faults) << "one distinct peer: no latch";
    EXPECT_EQ(rig.client.misbehavior_spared(), spared + 2) << "blamed twice, spared twice";
    rig.block_from(fan[2], mutated(b1, 3));            // a second distinct peer: latches
    EXPECT_EQ(rig.client.self_bind_faults(), faults + 1);
    EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(fan[2])), 0);
}

// The awaited holder's stall window runs from when it was asked: it was asked
// in second N, the carrier answers 400 ms later in second N+1, and the next
// peer is asked at N+2, not N+3.
TEST(DashTipBodyFanout, AwaitedHolderWindowEndsTwoSecondsAfterItWasAsked)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 6; ++n) rig.handshake(n);
    rig.warm(1);
    dash::coin::set_embedded_compact_blocks_enabled(false);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.inv_block(2, h1);
    for (int n = 3; n <= 5; ++n) rig.inv_block(n, h1);
    rig.headers_from(2, b1);                           // holders 3, 4, 5 asked in second N
    ASSERT_EQ(as_set(rig.asked(h1, kMsgBlock)), (std::set<int>{2, 3, 4, 5}));
    rig.fake_now += 1;                                 // second N+1, 400 ms later
    rig.fake_ms += 400;
    const size_t before = rig.sent.size();
    rig.block_from(2, mutated(b1, 1));
    ASSERT_EQ(rig.getdata_count(h1, before), 0u) << "awaited";
    rig.run_seconds(1);                                // second N+2
    EXPECT_EQ(rig.getdata_count(h1, before), 1u) << "re-asked by sent + 2 s";
}

// A peer asked twice (by the fan-out, then by the stall re-request) answers
// twice: one fold, no penalty.
TEST(DashTipBodyFanout, PeerAskedTwiceAnswersTwice)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 4; ++n) rig.handshake(n);   // announcer + 3: every peer asked
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    rig.cmpct_from(2, b1);                              // parks (nothing in the pool)
    const size_t before = rig.sent.size();
    rig.run_seconds(2);
    const auto again = rig.asked(h1, kMsgBlock, before);
    ASSERT_EQ(again.size(), 1u);
    rig.block_from(again[0], b1);
    rig.block_from(again[0], b1);
    for (int n = 1; n <= 4; ++n) if (n != again[0] && n != 2) rig.block_from(n, b1);
    EXPECT_EQ(rig.folds_of(h1), 1u);
    for (int n = 1; n <= 4; ++n) EXPECT_EQ(rig.client.misbehavior_for_test(Rig::key(n)), 0) << n;
    EXPECT_EQ(rig.client.cmpct_unsolicited(), 0u);
}

// ── no fan-out below the tip ────────────────────────────────────────────────

TEST(DashTipBodyFanout, NoFanoutDuringCatchUpBulkOrForTheFoldCursor)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 6; ++n) rig.handshake(n);
    rig.warm(1);                                       // best body h=1000
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 2);
    const BlockType b2 = mk_block(hash_of(b1), 2, 2);
    const BlockType b3 = mk_block(hash_of(b2), 3, 2);
    const uint256 h1 = hash_of(b1), h2 = hash_of(b2), h3 = hash_of(b3);
    rig.headers_from(2, std::vector<BlockType>{b1, b2, b3});   // headers 3 ahead of bodies
    ASSERT_EQ(rig.chain.tip, h3);
    rig.inv_block(2, h3);                              // the best header, 3 above the best body
    EXPECT_EQ(rig.getdata_count(h3), 1u) << "catch-up: only the tracked request";
    rig.client.request_block_tracked(h1);              // ordered by-height fetches (payee feeder)
    rig.client.request_block_tracked(h2);
    EXPECT_EQ(rig.getdata_count(h1), 1u) << "below the best header: no fan-out";
    EXPECT_EQ(rig.getdata_count(h2), 1u);

    // Bulk / backfill bodies: untracked batches to one named peer.
    const BlockType c1 = mk_block(hash_of(rig.b0), 41, 2);
    ASSERT_TRUE(rig.client.request_blocks_from(Rig::key(3), {hash_of(c1)}));
    EXPECT_EQ(rig.getdata_count(hash_of(c1)), 1u);

    // Bodies catch up; the next tip b4 is fetched as the ordered fold cursor
    // (head-of-line), which has its own re-home path: no fan-out for it.
    rig.block_from(2, b1);
    rig.block_from(2, b2);
    rig.block_from(2, b3);
    ASSERT_EQ(rig.folds_of(h3), 1u);
    const BlockType b4 = mk_block(h3, 4, 2);
    const uint256 h4 = hash_of(b4);
    rig.headers_from(2, b4);                           // best header = best body + 1
    ASSERT_EQ(rig.chain.tip, h4);
    ASSERT_TRUE(rig.client.request_head_of_line_for_test(h4));
    EXPECT_EQ(rig.getdata_count(h4), 1u) << "the head-of-line request alone";
#if TIP_FANOUT_LANE
    EXPECT_EQ(rig.client.tip_fanout_started(), 0u);
#endif
}

// ── caps ────────────────────────────────────────────────────────────────────

TEST(DashTipBodyFanout, PerHashCapIsKEvenWithLateAnnouncers)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 3; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    EXPECT_EQ(as_set(rig.asked(h1, kMsgBlock)), (std::set<int>{1, 3})) << "only two other peers yet";
    rig.handshake(4);
    rig.inv_block(4, h1);                              // a late announcer: asked, within K
    ASSERT_EQ(rig.asked(h1, kMsgBlock).size(), 3u);
    EXPECT_EQ(rig.asked(h1, kMsgBlock).back(), 4);
    for (int n = 5; n <= 8; ++n) { rig.handshake(n); rig.inv_block(n, h1); }
    EXPECT_EQ(rig.asked(h1, kMsgBlock).size(), 3u) << "never more than K per hash";
    EXPECT_EQ(rig.asked(h1, kMsgCmpctBlock), (std::vector<int>{2}));
}

TEST(DashTipBodyFanout, GlobalCapBoundsOutstandingRequestsAcrossTips)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
#if TIP_FANOUT_LANE
    rig.client.set_tip_fanout_global_cap_for_test(4);
#endif
    for (int n = 1; n <= 9; ++n) rig.handshake(n);
    rig.warm(1);
    // Two sibling tips at the same height (a competing block).
    const BlockType ba = mk_block(hash_of(rig.b0), 1, 3);
    const BlockType bb = mk_block(hash_of(rig.b0), 2, 3);
    const uint256 ha = hash_of(ba), hb = hash_of(bb);
    rig.announce(2, ba);
    rig.announce(3, bb);
    ASSERT_EQ(rig.asked(ha, kMsgBlock).size(), 3u);
    EXPECT_EQ(rig.asked(hb, kMsgBlock).size(), 2u)
        << "the announcer's own full request + 1 fan-out request: 3 + 1 = the global cap";
#if TIP_FANOUT_LANE
    EXPECT_EQ(rig.client.tip_fanout_outstanding_for_test(), 4);
    EXPECT_GE(rig.client.tip_fanout_capped(), 1u);
#endif
    // A's body lands: its requests stop counting, and a late announcer of B
    // can be asked.
    rig.block_from(rig.asked(ha, kMsgBlock)[0], ba);
    rig.inv_block(9, hb);
    const auto bfan = rig.asked(hb, kMsgBlock);
    ASSERT_EQ(bfan.size(), 3u);
    EXPECT_EQ(bfan.back(), 9);
}

// ── the stall fallback ──────────────────────────────────────────────────────

TEST(DashTipBodyFanout, StallFallbackStillFiresWhenEveryAskedPeerIsSilent)
{
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    rig.cmpct_from(2, b1);                             // parks: the mempool holds nothing
    std::set<int> asked_before = as_set(rig.asked(h1, kMsgBlock));
    asked_before.insert(2);
    const size_t before = rig.sent.size();
    rig.run_seconds(1);
    EXPECT_EQ(rig.getdata_count(h1, before), 0u) << "inside the 2 s window";
    rig.run_seconds(1);                                // BODY_STALL_TIMEOUT_INIT
    EXPECT_GE(rig.client.cmpct_fallbacks(), 1u) << "the compact fetch timed out";
    EXPECT_EQ(rig.client.body_rerequests_total(), 1u);
    const auto again = rig.asked(h1, kMsgBlock, before);
    ASSERT_EQ(again.size(), 1u) << "one stall re-request";
    EXPECT_EQ(asked_before.count(again[0]), 0u) << "to a peer nobody had asked yet";
    rig.block_from(again[0], b1);
    EXPECT_EQ(rig.folds_of(h1), 1u);
    EXPECT_EQ(rig.client.pending_body_count(), 0u);
}

// ── K = 0 ───────────────────────────────────────────────────────────────────

TEST(DashTipBodyFanout, KZeroIsTheCompactPathPlusTheStallFallback)
{
    LaneGuard guard;
    set_lane_k(0);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.announce(2, b1);
    EXPECT_EQ(rig.asked(h1, kMsgCmpctBlock), (std::vector<int>{2}));
    EXPECT_TRUE(rig.asked(h1, kMsgBlock).empty()) << "K = 0: no fan-out";
    rig.cmpct_from(2, b1);
    rig.run_seconds(2);
    EXPECT_EQ(rig.client.body_rerequests_total(), 1u) << "the stall fallback as before";
    EXPECT_EQ(rig.asked(h1, kMsgBlock).size(), 1u);
#if TIP_FANOUT_LANE
    EXPECT_FALSE(rig.client.tip_fanout_tracks_for_test(h1));
    EXPECT_EQ(rig.client.tip_fanout_requests(), 0u);
#endif
}

TEST(DashTipBodyFanout, KIsClampedToZeroToEight)
{
#if TIP_FANOUT_LANE
    LaneGuard guard;
    dash::coin::set_tip_body_fanout_k(-1);
    EXPECT_EQ(dash::coin::tip_body_fanout_k(), 0);
    dash::coin::set_tip_body_fanout_k(100);
    EXPECT_EQ(dash::coin::tip_body_fanout_k(), dash::coin::kTipBodyFanoutMaxK);
    dash::coin::set_tip_body_fanout_k(3);
    EXPECT_EQ(dash::coin::tip_body_fanout_k(), 3);
#else
    FAIL() << "no tip-body fan-out on this tree";
#endif
}

// ── the latency line ────────────────────────────────────────────────────────

TEST(DashTipBodyFanout, LatencyLineHeaderBodyTemplatePathAndCopies)
{
#if TIP_FANOUT_LANE
    LaneGuard guard;
    set_lane_k(3);
    Rig rig;
    for (int n = 1; n <= 5; ++n) rig.handshake(n);
    rig.warm(1);
    const BlockType b1 = mk_block(hash_of(rig.b0), 1, 3);
    const uint256 h1 = hash_of(b1);
    rig.fake_ms = 10'000;
    rig.announce(2, b1);                               // header at t = 10000
    const auto fan = rig.asked(h1, kMsgBlock);
    ASSERT_EQ(fan.size(), 3u);
    rig.fake_ms = 10'250;
    rig.block_from(fan[1], b1);                        // first body at t = 10250
    rig.fake_ms = 10'300;
    rig.block_from(fan[0], b1);                        // one copy
    rig.client.note_tip_template_served(h1, 10'600);   // first template at t = 10600
    rig.client.tick_for_test();
    EXPECT_EQ(rig.client.tip_fanout_reports(), 0u) << "copies still in flight: the line waits";
    rig.block_from(fan[2], b1);                        // the last fan-out copy
    rig.cmpct_from(2, b1);                             // and the announcer's
    rig.client.tick_for_test();
    ASSERT_EQ(rig.client.tip_fanout_reports(), 1u) << "every copy is in: one line";
    const auto& r = rig.client.last_tip_body_report();
    EXPECT_EQ(r.hash, h1);
    EXPECT_EQ(r.height, 1001u);
    EXPECT_EQ(r.header_to_body_ms, 250);
    EXPECT_EQ(r.body_to_template_ms, 350);
    EXPECT_EQ(r.header_to_template_ms, 600);
    EXPECT_TRUE(r.won);
    EXPECT_FALSE(r.won_compact);
    EXPECT_EQ(r.won_peer, Rig::key(fan[1]));
    EXPECT_TRUE(r.won_by_fanout);
    EXPECT_EQ(r.fanout_sent, 3);
    EXPECT_EQ(r.duplicates, 3u);
    rig.client.tick_for_test();
    EXPECT_EQ(rig.client.tip_fanout_reports(), 1u) << "one line per tip block";

    // No template on a tip: the line still comes, after the report window.
    const BlockType b2 = mk_block(h1, 2, 2);
    rig.fake_ms = 20'000;
    rig.announce(3, b2);
    rig.cmpct_from(3, b2);
    rig.add_to_pool(b2);
    const auto fan2 = rig.asked(hash_of(b2), kMsgBlock);
    ASSERT_FALSE(fan2.empty());
    rig.block_from(fan2[0], b2);
    rig.fake_ms = 20'000 + dash::coin::kTipBodyFanoutReportAfterMs;
    rig.client.tick_for_test();
    ASSERT_EQ(rig.client.tip_fanout_reports(), 2u);
    EXPECT_EQ(rig.client.last_tip_body_report().body_to_template_ms, -1);
#else
    FAIL() << "no tip-body latency line on this tree";
#endif
}

// ── the pure policy ─────────────────────────────────────────────────────────

TEST(DashTipBodyFanout, EligibilityAndPeerOrder)
{
#if TIP_FANOUT_LANE
    using namespace dash::coin;
    TipFanoutFacts f;
    f.header_known = true; f.height = 101; f.best_header_height = 101;
    f.have_body_tip = true; f.body_tip_height = 100; f.tracked = true;
    EXPECT_EQ(tip_fanout_eligible(f, 3), TipFanoutSkip::None);
    EXPECT_EQ(tip_fanout_eligible(f, 0), TipFanoutSkip::Off);
    auto g = f; g.body_tip_height = 99;
    EXPECT_EQ(tip_fanout_eligible(g, 3), TipFanoutSkip::CatchUp);
    g = f; g.best_header_height = 102;
    EXPECT_EQ(tip_fanout_eligible(g, 3), TipFanoutSkip::NotBestHeight);
    g = f; g.have_body_tip = false;
    EXPECT_EQ(tip_fanout_eligible(g, 3), TipFanoutSkip::NoBodyTip);
    g = f; g.have_body = true;
    EXPECT_EQ(tip_fanout_eligible(g, 3), TipFanoutSkip::HaveBody);
    g = f; g.tracked = false;
    EXPECT_EQ(tip_fanout_eligible(g, 3), TipFanoutSkip::Untracked);
    g = f; g.head_of_line = true;
    EXPECT_EQ(tip_fanout_eligible(g, 3), TipFanoutSkip::HeadOfLine);
    g = f; g.header_known = false;
    EXPECT_EQ(tip_fanout_eligible(g, 3), TipFanoutSkip::NoHeader);

    auto cand = [](std::string k, bool holds, bool lat, int64_t ms, uint64_t del) {
        TipFanoutCandidate c;
        c.key = std::move(k); c.usable = true; c.holds = holds;
        c.has_latency = lat; c.latency_ms = ms; c.delivered = del;
        return c;
    };
    std::vector<TipFanoutCandidate> cs{
        cand("a", false, false, 0, 9), cand("b", false, true, 300, 0),
        cand("c", true, false, 0, 0),  cand("d", false, true, 100, 0),
        cand("e", false, false, 0, 1)};
    cs.push_back(cand("x", true, true, 1, 1)); cs.back().asked = true;
    cs.push_back(cand("y", true, true, 1, 1)); cs.back().usable = false;
    EXPECT_EQ(select_tip_fanout_peers(cs, 4), (std::vector<std::string>{"c", "d", "b", "a"}));
    EXPECT_EQ(select_tip_fanout_peers(cs, 0).size(), 0u);
    EXPECT_EQ(tip_fanout_budget(3, 0, 0, 16), 3);
    EXPECT_EQ(tip_fanout_budget(3, 2, 0, 16), 1);
    EXPECT_EQ(tip_fanout_budget(3, 0, 15, 16), 1);
    EXPECT_EQ(tip_fanout_budget(3, 3, 0, 16), 0);
    EXPECT_EQ(tip_fanout_budget(3, 0, 17, 16), 0);
#else
    FAIL() << "no tip-body fan-out on this tree";
#endif
}
