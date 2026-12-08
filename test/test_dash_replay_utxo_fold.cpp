// SPDX-License-Identifier: AGPL-3.0-or-later
//
// DASH FULL-HISTORY REPLAY — W3 unit KATs: the standalone UTXO fold
// (src/impl/dash/coin/replay_utxo_fold.hpp).
//
// What is proven HERE, on small synthetic chains:
//   * dashd serialize.h primitive parity: WriteVarInt (MSB-base-128 with the
//     -1 offset) pinned byte vectors + decode round-trip; WriteCompactSize
//     pinned vectors.
//   * the hash_serialized_2 stream layout: an independently hand-assembled
//     preimage (own mini-encoders in this TU, deliberately NOT the module's)
//     double-SHA256'd and compared against the module's set hash — covering
//     txid-group ordering (byte-lexicographic), ascending-vout grouping,
//     script/amount encoding, per-group 0x00 terminator and the hashBlock
//     prefix.
//   * the v23.1.x ApplyHash TERNARY QUIRK: the per-group "code" varint is the
//     literal 0x01 — (nHeight*2+fCoinBase) ? 1u : 0u — never the height code.
//     A future "fix" of the transcription breaks this KAT on purpose.
//   * fold rules: zero-value spendable outputs INCLUDED, OP_RETURN excluded,
//     coinbase-maturity metadata carried, missing-input REFUSED with state
//     rolled back, gap/cold-start REFUSED, BIP30 duplicate REFUSED, genesis
//     folds nothing, idempotent redelivery acknowledged.
//   * persistence: resumable cursor across close/reopen (byte-identical set
//     hash), format-version fail-loud, undo window (default 100) retention +
//     prune, disconnect_tip/reconnect returning to the identical set hash.
//
// What is NOT proven here and gates the module (see the module header):
// byte-equality against live dashd at the full-chain anchor
//   hash_serialized_2 = 3d14913768a9d492bfa7a42fe9b111cff625b80e35bb4133e1d60cf3991c2319
//   @ h=2,516,758
// via `c2pool-dash --replay-utxo-db ... --replay-utxo-hash --replay-utxo-expect ...`.

#include <gtest/gtest.h>

#include <impl/dash/coin/replay_bulk_fetch.hpp>  // W2 (merged): IReplayBlockConsumer
#include <impl/dash/coin/replay_utxo_fold.hpp>
#include <impl/dash/coin/fold_live_controller.hpp>  // PR-C1 LIVE tip-tracking controller

#include <core/hash.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <span>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

using dash::coin::BlockType;
using dash::coin::MutableTransaction;
using dash::coin::TxIn;
using dash::coin::TxOut;
using dash::coin::dash_txid;
using dash::coin::replay::ReplayUtxoFold;
using dash::coin::replay::ReplayUtxoFoldOptions;
using dash::coin::replay::REPLAY_UTXO_UNDO_WINDOW;
using dash::coin::replay::write_compact_size;
using dash::coin::replay::write_dashd_varint;

namespace {

// ── Fixture plumbing ───────────────────────────────────────────────────────

struct TmpDir {
    std::filesystem::path root;
    TmpDir()
    {
        root = std::filesystem::temp_directory_path() /
               ("c2pool_replay_utxo_" + std::to_string(::getpid()) + "_" +
                std::to_string(reinterpret_cast<uintptr_t>(this)));
        std::filesystem::create_directories(root);
    }
    ~TmpDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(root, ec);
    }
    std::string sub(const char* name) const { return (root / name).string(); }
};

uint256 fake_block_hash(uint32_t height)
{
    // Any deterministic 32-byte value works: the fold treats the hash as an
    // opaque PoW-pinned identity supplied by the transport.
    std::vector<uint8_t> seed = {'b', 'l', 'k'};
    write_dashd_varint(seed, height);
    return ::Hash(seed);
}

std::vector<uint8_t> p2pkh(uint8_t tag)
{
    // 25-byte P2PKH shape with a distinguishing byte.
    std::vector<uint8_t> s = {0x76, 0xa9, 0x14};
    for (int i = 0; i < 20; ++i) s.push_back(tag);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

MutableTransaction make_coinbase(uint32_t height,
                                 const std::vector<std::pair<int64_t, std::vector<uint8_t>>>& outs)
{
    MutableTransaction tx;
    TxIn cin;
    cin.prevout.hash = uint256();
    cin.prevout.index = 0xFFFFFFFF;
    // BIP34-style uniqueness: the height in scriptSig keeps synthetic
    // coinbase txids distinct per block.
    write_dashd_varint(cin.scriptSig.m_data, height);
    cin.sequence = 0xFFFFFFFF;
    tx.vin.push_back(cin);
    for (const auto& [value, script] : outs) {
        TxOut o;
        o.value = value;
        o.scriptPubKey.m_data = script;
        tx.vout.push_back(o);
    }
    return tx;
}

MutableTransaction make_spend(const std::vector<std::pair<uint256, uint32_t>>& ins,
                              const std::vector<std::pair<int64_t, std::vector<uint8_t>>>& outs)
{
    MutableTransaction tx;
    for (const auto& [txid, n] : ins) {
        TxIn in;
        in.prevout.hash = txid;
        in.prevout.index = n;
        in.sequence = 0xFFFFFFFF;
        tx.vin.push_back(in);
    }
    for (const auto& [value, script] : outs) {
        TxOut o;
        o.value = value;
        o.scriptPubKey.m_data = script;
        tx.vout.push_back(o);
    }
    return tx;
}

BlockType make_block(std::vector<MutableTransaction> txs)
{
    BlockType b;
    b.m_txs = std::move(txs);
    return b;
}

std::string hex(const std::vector<uint8_t>& v)
{
    static const char* d = "0123456789abcdef";
    std::string s;
    for (uint8_t b : v) {
        s.push_back(d[b >> 4]);
        s.push_back(d[b & 0xF]);
    }
    return s;
}

// ── Independent mini-encoders (deliberately re-implemented; see header) ────

void ref_varint(std::vector<uint8_t>& out, uint64_t n)
{
    // Build the MSB-base-128/-1-offset encoding backwards, then reverse.
    std::vector<uint8_t> rev;
    rev.push_back(n & 0x7F);
    while (n > 0x7F) {
        n = (n >> 7) - 1;
        rev.push_back(0x80 | (n & 0x7F));
    }
    for (auto it = rev.rbegin(); it != rev.rend(); ++it) out.push_back(*it);
}

uint64_t ref_varint_decode(const std::vector<uint8_t>& in, size_t& pos)
{
    // Bitcoin serialize.h ReadVarInt.
    uint64_t n = 0;
    while (true) {
        uint8_t chData = in.at(pos++);
        n = (n << 7) | (chData & 0x7F);
        if (chData & 0x80)
            n++;
        else
            return n;
    }
}

// The expected hash_serialized_2 for a coin map, assembled from scratch:
// dashd kernel/coinstats.cpp ComputeUTXOStats over a cursor ordered by the
// raw txid bytes, PrepareHash (hashBlock), ApplyHash per txid group (WITH the
// ternary quirk), FinalizeHash (double SHA256).
struct RefCoin {
    uint32_t vout;
    int64_t value;
    std::vector<uint8_t> script;
    uint32_t height;
    bool coinbase;
};

uint256 ref_hash_serialized_2(const uint256& best_block,
                              const std::map<std::string, std::pair<uint256, std::vector<RefCoin>>>& groups)
{
    std::vector<uint8_t> pre(best_block.data(), best_block.data() + 32);
    for (const auto& [key_bytes, group] : groups) {
        const auto& [txid, coins] = group;
        std::map<uint32_t, const RefCoin*> ordered;
        for (const auto& c : coins) ordered[c.vout] = &c;
        bool first = true;
        for (auto it = ordered.begin(); it != ordered.end(); ++it) {
            const RefCoin& c = *it->second;
            if (first) {
                first = false;
                pre.insert(pre.end(), txid.data(), txid.data() + 32);
                const uint64_t code = uint64_t(c.height) * 2 + (c.coinbase ? 1 : 0);
                ref_varint(pre, code ? 1u : 0u);  // the v23.1.x ternary quirk
            }
            ref_varint(pre, uint64_t(c.vout) + 1);
            // CScript: CompactSize length + raw bytes.
            if (c.script.size() < 253) {
                pre.push_back(uint8_t(c.script.size()));
            } else {
                pre.push_back(253);
                pre.push_back(c.script.size() & 0xFF);
                pre.push_back((c.script.size() >> 8) & 0xFF);
            }
            pre.insert(pre.end(), c.script.begin(), c.script.end());
            ref_varint(pre, uint64_t(c.value));
            if (std::next(it) == ordered.end()) ref_varint(pre, 0);
        }
    }
    return ::Hash(pre);  // core double-SHA256
}

std::string txid_key_bytes(const uint256& txid)
{
    return std::string(reinterpret_cast<const char*>(txid.data()), 32);
}

// ── dashd serialize.h primitive KATs ───────────────────────────────────────

TEST(ReplayUtxoVarint, PinnedVectors)
{
    // Safe pinned vectors of Bitcoin/dashd WriteVarInt (NOT LEB128): the
    // 1-byte range is identity; 0x80 starts the 2-byte range at "8000".
    struct V { uint64_t n; const char* expect; };
    const V vectors[] = {
        {0x00, "00"}, {0x01, "01"}, {0x7f, "7f"},
        {0x80, "8000"}, {0xff, "807f"}, {0x100, "8100"},
    };
    for (const auto& v : vectors) {
        std::vector<uint8_t> out;
        write_dashd_varint(out, v.n);
        EXPECT_EQ(hex(out), v.expect) << "n=" << v.n;
    }
}

TEST(ReplayUtxoVarint, RoundTripAndIndependentEncoderAgree)
{
    const uint64_t samples[] = {
        0, 1, 2, 0x7e, 0x7f, 0x80, 0x81, 0xff, 0x100, 0x3fff, 0x4000,
        0x407e, 0x407f, 0x4080, 0xffff, 0x10000, 12345678, 0xffffffffULL,
        2516758ULL * 2 + 1,     // a real (height*2+coinbase) code magnitude
        500000000, 2100000000000000ULL,  // duff amounts incl. MAX_MONEY scale
    };
    for (uint64_t n : samples) {
        std::vector<uint8_t> a, b;
        write_dashd_varint(a, n);
        ref_varint(b, n);
        EXPECT_EQ(hex(a), hex(b)) << "encoders disagree at n=" << n;
        size_t pos = 0;
        EXPECT_EQ(ref_varint_decode(a, pos), n) << "round-trip failed at n=" << n;
        EXPECT_EQ(pos, a.size());
    }
}

TEST(ReplayUtxoVarint, CompactSizePinnedVectors)
{
    struct V { uint64_t n; const char* expect; };
    const V vectors[] = {
        {0, "00"}, {252, "fc"}, {253, "fdfd00"}, {0x1234, "fd3412"},
        {0xffff, "fdffff"}, {0x10000, "fe00000100"},
    };
    for (const auto& v : vectors) {
        std::vector<uint8_t> out;
        write_compact_size(out, v.n);
        EXPECT_EQ(hex(out), v.expect) << "n=" << v.n;
    }
}

// ── The ternary quirk, pinned on its own ───────────────────────────────────

TEST(ReplayUtxoHash, GroupCodeIsTernaryQuirkLiteralOne)
{
    // dashd v23.1.0 kernel/coinstats.cpp:61 —
    //   ss << VARINT(it->second.nHeight * 2 + it->second.fCoinBase ? 1u : 0u);
    // binds as (nHeight*2 + fCoinBase) ? 1u : 0u. A high non-coinbase coin
    // must contribute the single byte 0x01, never VARINT(2*height).
    ::core::coin::Coin coin(77, OPScript{}, /*height=*/123456,
                            /*cb=*/false);
    coin.scriptPubKey.m_data = p2pkh(0xaa);
    std::map<uint32_t, ::core::coin::Coin> outputs{{0, coin}};
    uint256 txid = fake_block_hash(1);

    CHash256 quirk_hasher;
    dash::coin::replay::apply_hash_group(quirk_hasher, txid, outputs);
    uint256 got;
    quirk_hasher.Finalize(std::span<unsigned char>(got.data(), 32));

    // Reference stream with the literal 0x01 code byte.
    std::vector<uint8_t> pre(txid.data(), txid.data() + 32);
    pre.push_back(0x01);                       // the quirk byte
    pre.push_back(0x01);                       // VARINT(vout 0 + 1)
    pre.push_back(uint8_t(coin.scriptPubKey.m_data.size()));
    pre.insert(pre.end(), coin.scriptPubKey.m_data.begin(),
               coin.scriptPubKey.m_data.end());
    pre.push_back(77);                         // VARINT(value 77)
    pre.push_back(0x00);                       // group terminator
    EXPECT_EQ(got.GetHex(), ::Hash(pre).GetHex());

    // And the un-quirked encoding (what hash_serialized_3 would fold) must
    // NOT match — proving the quirk is load-bearing, not incidental.
    std::vector<uint8_t> fixed(txid.data(), txid.data() + 32);
    ref_varint(fixed, uint64_t(123456) * 2);
    fixed.push_back(0x01);
    fixed.push_back(uint8_t(coin.scriptPubKey.m_data.size()));
    fixed.insert(fixed.end(), coin.scriptPubKey.m_data.begin(),
                 coin.scriptPubKey.m_data.end());
    fixed.push_back(77);
    fixed.push_back(0x00);
    EXPECT_NE(got.GetHex(), ::Hash(fixed).GetHex());
}

// ── Fold rule + set-hash KATs on a synthetic chain ─────────────────────────

TEST(ReplayUtxoFoldTest, SyntheticChainMatchesHandAssembledHash)
{
    TmpDir tmp;
    ReplayUtxoFoldOptions opts;
    opts.flush_interval = 1;
    ReplayUtxoFold fold(opts);
    ASSERT_TRUE(fold.open(tmp.sub("db")));

    // h=1: coinbase with a P2PKH output, an OP_RETURN output (must be
    // EXCLUDED), and a ZERO-VALUE spendable output (must be INCLUDED).
    auto cb1 = make_coinbase(
        1, {{50'000'000'000LL, p2pkh(0x11)},
            {0, {0x6a, 0x01, 0x42}},          // OP_RETURN — excluded
            {0, p2pkh(0x22)}});               // 0-duff spendable — included
    const uint256 cb1_id = dash_txid(cb1);
    ASSERT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb1})))
        << fold.refusal();

    // h=2: coinbase + a tx spending cb1:0 into two outputs.
    auto cb2 = make_coinbase(2, {{50'000'000'000LL, p2pkh(0x33)}});
    auto spend = make_spend({{cb1_id, 0}},
                            {{30'000'000'000LL, p2pkh(0x44)},
                             {19'000'000'000LL, p2pkh(0x55)}});
    const uint256 cb2_id = dash_txid(cb2);
    const uint256 spend_id = dash_txid(spend);
    const uint256 tip_hash = fake_block_hash(2);
    ASSERT_TRUE(fold.on_replay_block(2, tip_hash, make_block({cb2, spend})))
        << fold.refusal();

    // Expected set: cb1:2 (zero-value, coinbase h=1), cb2:0 (coinbase h=2),
    // spend:0 + spend:1 (non-coinbase h=2). cb1:0 spent, cb1:1 never entered.
    EXPECT_TRUE(fold.have_coin({cb1_id, 2}));
    EXPECT_FALSE(fold.have_coin({cb1_id, 0}));
    EXPECT_FALSE(fold.have_coin({cb1_id, 1}));

    std::map<std::string, std::pair<uint256, std::vector<RefCoin>>> groups;
    groups[txid_key_bytes(cb1_id)] = {
        cb1_id, {{2, 0, p2pkh(0x22), 1, true}}};
    groups[txid_key_bytes(cb2_id)] = {
        cb2_id, {{0, 50'000'000'000LL, p2pkh(0x33), 2, true}}};
    groups[txid_key_bytes(spend_id)] = {
        spend_id,
        {{0, 30'000'000'000LL, p2pkh(0x44), 2, false},
         {1, 19'000'000'000LL, p2pkh(0x55), 2, false}}};

    auto res = fold.hash_serialized_2();
    ASSERT_TRUE(res.has_value()) << fold.refusal();
    EXPECT_EQ(res->coins, 4u);
    EXPECT_EQ(res->tx_groups, 3u);
    EXPECT_EQ(res->best_height, 2u);
    EXPECT_EQ(res->best_block.GetHex(), tip_hash.GetHex());
    EXPECT_EQ(res->hash.GetHex(),
              ref_hash_serialized_2(tip_hash, groups).GetHex());
}

TEST(ReplayUtxoFoldTest, CoinbaseMaturityMetadataCarried)
{
    TmpDir tmp;
    ReplayUtxoFold fold;
    ASSERT_TRUE(fold.open(tmp.sub("db")));
    auto cb = make_coinbase(1, {{100, p2pkh(0x01)}});
    ASSERT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb})));

    ::core::coin::Coin c;
    ASSERT_TRUE(fold.get_coin({dash_txid(cb), 0}, c));
    EXPECT_TRUE(c.coinbase);
    EXPECT_EQ(c.height, 1u);
    // dashd COINBASE_MATURITY = 100: spendable at h=101, not at h=100.
    EXPECT_FALSE(ReplayUtxoFold::is_mature(c, 100));
    EXPECT_TRUE(ReplayUtxoFold::is_mature(c, 101));
}

TEST(ReplayUtxoFoldTest, StrictOrderingAndFailClosedRefusals)
{
    TmpDir tmp;
    ReplayUtxoFold fold;
    ASSERT_TRUE(fold.open(tmp.sub("db")));

    // Cold start above height 1: refused, named.
    auto cb = make_coinbase(5, {{100, p2pkh(0x05)}});
    EXPECT_FALSE(fold.on_replay_block(5, fake_block_hash(5), make_block({cb})));
    EXPECT_NE(fold.refusal().find("cold-start"), std::string::npos);

    auto cb1 = make_coinbase(1, {{100, p2pkh(0x01)}});
    ASSERT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb1})));

    // Gap: h=3 after h=1 is refused; h=2 still accepted afterwards.
    auto cb3 = make_coinbase(3, {{100, p2pkh(0x03)}});
    EXPECT_FALSE(fold.on_replay_block(3, fake_block_hash(3), make_block({cb3})));
    EXPECT_NE(fold.refusal().find("gap"), std::string::npos);

    // Missing input: refused, and the block's partial changes rolled back.
    auto cb2 = make_coinbase(2, {{100, p2pkh(0x02)}});
    auto bad = make_spend({{fake_block_hash(99), 0}}, {{50, p2pkh(0x06)}});
    const uint256 cb2_id = dash_txid(cb2);
    EXPECT_FALSE(
        fold.on_replay_block(2, fake_block_hash(2), make_block({cb2, bad})));
    EXPECT_NE(fold.refusal().find("missing-input"), std::string::npos);
    EXPECT_EQ(fold.best_height(), 1u);
    EXPECT_FALSE(fold.have_coin({cb2_id, 0}))
        << "refused block must contribute nothing (rollback)";

    // The valid h=2 (coinbase only) then folds cleanly.
    ASSERT_TRUE(fold.on_replay_block(2, fake_block_hash(2), make_block({cb2})))
        << fold.refusal();
    EXPECT_TRUE(fold.have_coin({cb2_id, 0}));

    // Idempotent redelivery of an already-folded height is acknowledged.
    EXPECT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb1})));
    EXPECT_EQ(fold.best_height(), 2u);
}

TEST(ReplayUtxoFoldTest, Bip30DuplicateRefused)
{
    TmpDir tmp;
    ReplayUtxoFold fold;
    ASSERT_TRUE(fold.open(tmp.sub("db")));

    // Two blocks carrying the byte-identical coinbase (same txid — the BIP30
    // shape). The second add must be refused, not overwritten.
    auto cb = make_coinbase(7, {{100, p2pkh(0x07)}});
    ASSERT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb})));
    EXPECT_FALSE(fold.on_replay_block(2, fake_block_hash(2), make_block({cb})));
    EXPECT_NE(fold.refusal().find("bip30"), std::string::npos);
    EXPECT_EQ(fold.best_height(), 1u);
}

TEST(ReplayUtxoFoldTest, GenesisFoldsNothing)
{
    TmpDir tmp;
    ReplayUtxoFold fold;
    ASSERT_TRUE(fold.open(tmp.sub("db")));

    auto gcb = make_coinbase(0, {{50'000'000'000LL, p2pkh(0xa0)}});
    const uint256 ghash = fake_block_hash(0);
    ASSERT_TRUE(fold.on_replay_block(0, ghash, make_block({gcb})));
    EXPECT_FALSE(fold.have_coin({dash_txid(gcb), 0}))
        << "genesis coinbase must never enter the set (dashd short-circuit)";
    EXPECT_EQ(fold.best_height(), 0u);
    EXPECT_EQ(fold.resume_height(), 1u);
    EXPECT_EQ(fold.best_hash().GetHex(), ghash.GetHex());
}

TEST(ReplayUtxoFoldTest, ResumableAcrossReopen)
{
    TmpDir tmp;
    const std::string db = tmp.sub("db");
    std::string hash_before;
    {
        ReplayUtxoFoldOptions opts;
        opts.flush_interval = 1;  // persist every block
        ReplayUtxoFold fold(opts);
        ASSERT_TRUE(fold.open(db));
        for (uint32_t h = 1; h <= 5; ++h) {
            auto cb = make_coinbase(h, {{int64_t(h) * 1000, p2pkh(uint8_t(h))}});
            ASSERT_TRUE(
                fold.on_replay_block(h, fake_block_hash(h), make_block({cb})))
                << fold.refusal();
        }
        auto res = fold.hash_serialized_2();
        ASSERT_TRUE(res.has_value());
        hash_before = res->hash.GetHex();
        fold.close();
    }
    {
        ReplayUtxoFold fold;
        ASSERT_TRUE(fold.open(db));
        EXPECT_TRUE(fold.have_cursor());
        EXPECT_EQ(fold.best_height(), 5u);
        EXPECT_EQ(fold.resume_height(), 6u);
        EXPECT_EQ(fold.best_hash().GetHex(), fake_block_hash(5).GetHex());
        auto res = fold.hash_serialized_2();
        ASSERT_TRUE(res.has_value());
        EXPECT_EQ(res->hash.GetHex(), hash_before)
            << "reopen must resume the byte-identical set";
        // Redelivery of an already-folded height after reopen: idempotent.
        auto cb3 = make_coinbase(3, {{3000, p2pkh(3)}});
        EXPECT_TRUE(fold.on_replay_block(3, fake_block_hash(3), make_block({cb3})));
        EXPECT_EQ(fold.best_height(), 5u);
    }
}

TEST(ReplayUtxoFoldTest, FormatVersionFailsLoud)
{
    TmpDir tmp;
    const std::string db = tmp.sub("db");
    {
        ReplayUtxoFold fold;
        ASSERT_TRUE(fold.open(db));
        auto cb = make_coinbase(1, {{100, p2pkh(1)}});
        ASSERT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb})));
        fold.close();
    }
    {
        // Corrupt the version key the way a future format bump would look.
        ::core::LevelDBStore raw(db, ::core::LevelDBOptions{});
        ASSERT_TRUE(raw.open());
        ASSERT_TRUE(raw.put("V", std::vector<uint8_t>{99, 0, 0, 0}));
        raw.close();
    }
    ReplayUtxoFold fold;
    EXPECT_FALSE(fold.open(db)) << "version mismatch must refuse to open";
}

TEST(ReplayUtxoFoldTest, UndoWindowDefaultAndRetention)
{
    // The shipped window is exactly the Tier-B sizing's 100 blocks.
    EXPECT_EQ(REPLAY_UTXO_UNDO_WINDOW, 100u);
    EXPECT_EQ(ReplayUtxoFoldOptions{}.undo_window, 100u);

    TmpDir tmp;
    ReplayUtxoFoldOptions opts;
    opts.undo_window = 10;  // small window to exercise the prune cheaply
    opts.flush_interval = 1;
    ReplayUtxoFold fold(opts);
    ASSERT_TRUE(fold.open(tmp.sub("db")));
    for (uint32_t h = 1; h <= 25; ++h) {
        auto cb = make_coinbase(h, {{int64_t(h), p2pkh(uint8_t(h))}});
        ASSERT_TRUE(fold.on_replay_block(h, fake_block_hash(h), make_block({cb})))
            << fold.refusal();
    }
    // Window [16..25] retained, everything below pruned.
    for (uint32_t h = 16; h <= 25; ++h)
        EXPECT_TRUE(fold.undo_available(h)) << "h=" << h;
    for (uint32_t h = 1; h <= 15; ++h)
        EXPECT_FALSE(fold.undo_available(h)) << "h=" << h;
}

TEST(ReplayUtxoFoldTest, DisconnectTipRestoresIdenticalSet)
{
    TmpDir tmp;
    ReplayUtxoFoldOptions opts;
    opts.flush_interval = 1;
    ReplayUtxoFold fold(opts);
    ASSERT_TRUE(fold.open(tmp.sub("db")));

    auto cb1 = make_coinbase(1, {{5000, p2pkh(0x11)}});
    const uint256 cb1_id = dash_txid(cb1);
    ASSERT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb1})));
    auto cb2 = make_coinbase(2, {{5000, p2pkh(0x22)}});
    ASSERT_TRUE(fold.on_replay_block(2, fake_block_hash(2), make_block({cb2})));

    auto before = fold.hash_serialized_2();
    ASSERT_TRUE(before.has_value());

    // h=3 spends cb1:0; then a reorg disconnects it.
    auto cb3 = make_coinbase(3, {{5000, p2pkh(0x33)}});
    auto sp = make_spend({{cb1_id, 0}}, {{4000, p2pkh(0x44)}});
    auto blk3 = make_block({cb3, sp});
    ASSERT_TRUE(fold.on_replay_block(3, fake_block_hash(3), blk3))
        << fold.refusal();
    EXPECT_FALSE(fold.have_coin({cb1_id, 0}));

    ASSERT_TRUE(fold.disconnect_tip(blk3, fake_block_hash(3))) << fold.refusal();
    EXPECT_EQ(fold.best_height(), 2u);
    EXPECT_EQ(fold.best_hash().GetHex(), fake_block_hash(2).GetHex());
    EXPECT_TRUE(fold.have_coin({cb1_id, 0}))
        << "disconnect must restore the spent coin";

    auto after = fold.hash_serialized_2();
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(after->hash.GetHex(), before->hash.GetHex())
        << "connect+disconnect must be byte-identical to never-connected";

    // Reconnect: same block folds again, resume contract intact.
    ASSERT_TRUE(fold.on_replay_block(3, fake_block_hash(3), blk3))
        << fold.refusal();
    EXPECT_FALSE(fold.have_coin({cb1_id, 0}));
}

// #2069: undo of a block whose txs spend each other. Block h=3 carries
// {cb3, A: x -> a0, B: a0 -> b0}, where x is a coin from h=1 and a0 is created
// AND spent inside h=3. dashd's DisconnectBlock walks the txs in reverse and,
// per tx, removes its outputs before restoring its inputs, so an output the
// block itself created never survives the undo. After disconnect_tip the set
// must be exactly the h=2 set: x present, a0 / b0 / cb3:0 absent, and the
// set hash byte-identical to the never-connected one. The same block must
// then fold again (the reorg-back case).
TEST(ReplayUtxoFoldTest, DisconnectTipDropsIntraBlockSpentOutput)
{
    TmpDir tmp;
    ReplayUtxoFoldOptions opts;
    opts.flush_interval = 1;
    ReplayUtxoFold fold(opts);
    ASSERT_TRUE(fold.open(tmp.sub("db")));

    auto cb1 = make_coinbase(1, {{5000, p2pkh(0x11)}});
    const uint256 x_id = dash_txid(cb1);
    ASSERT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb1})));
    auto cb2 = make_coinbase(2, {{5000, p2pkh(0x22)}});
    ASSERT_TRUE(fold.on_replay_block(2, fake_block_hash(2), make_block({cb2})));

    auto before = fold.hash_serialized_2();
    ASSERT_TRUE(before.has_value());

    auto cb3 = make_coinbase(3, {{5000, p2pkh(0x33)}});
    const uint256 cb3_id = dash_txid(cb3);
    auto tx_a = make_spend({{x_id, 0}}, {{4500, p2pkh(0xA0)}});
    const uint256 a_id = dash_txid(tx_a);
    auto tx_b = make_spend({{a_id, 0}}, {{4000, p2pkh(0xB0)}});
    const uint256 b_id = dash_txid(tx_b);
    auto blk3 = make_block({cb3, tx_a, tx_b});
    ASSERT_TRUE(fold.on_replay_block(3, fake_block_hash(3), blk3))
        << fold.refusal();
    EXPECT_FALSE(fold.have_coin({x_id, 0}));
    EXPECT_FALSE(fold.have_coin({a_id, 0})) << "a0 is spent inside h=3";
    EXPECT_TRUE(fold.have_coin({b_id, 0}));

    ASSERT_TRUE(fold.disconnect_tip(blk3, fake_block_hash(3))) << fold.refusal();
    EXPECT_EQ(fold.best_height(), 2u);
    EXPECT_TRUE(fold.have_coin({x_id, 0}))
        << "the coin h=3 spent from an earlier block is restored";
    EXPECT_FALSE(fold.have_coin({a_id, 0}))
        << "a0 was created by h=3 itself; undoing h=3 must not bring it back";
    EXPECT_FALSE(fold.have_coin({b_id, 0}));
    EXPECT_FALSE(fold.have_coin({cb3_id, 0}));

    auto after = fold.hash_serialized_2();
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(after->hash.GetHex(), before->hash.GetHex())
        << "connect+disconnect must be byte-identical to never-connected";

    // Reorg back onto the same block: it must fold again (an a0 left over
    // from the undo would be refused as an existing unspent output).
    ASSERT_TRUE(fold.on_replay_block(3, fake_block_hash(3), blk3))
        << fold.refusal();
    EXPECT_FALSE(fold.have_coin({a_id, 0}));
    EXPECT_TRUE(fold.have_coin({b_id, 0}));
}

// #2069, wider shapes: one tx spending two outputs created earlier in the same
// block, inside a three-deep chain. h=3 = {cb3, A: x -> a0,a1, B: a0 -> b0,
// C: a1,b0 -> c0}. Undo leaves exactly the h=2 set.
TEST(ReplayUtxoFoldTest, DisconnectTipDropsDeepAndFanInIntraBlockOutputs)
{
    TmpDir tmp;
    ReplayUtxoFoldOptions opts;
    opts.flush_interval = 1;
    ReplayUtxoFold fold(opts);
    ASSERT_TRUE(fold.open(tmp.sub("db")));

    auto cb1 = make_coinbase(1, {{9000, p2pkh(0x11)}});
    const uint256 x_id = dash_txid(cb1);
    ASSERT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb1})));
    auto cb2 = make_coinbase(2, {{5000, p2pkh(0x22)}});
    ASSERT_TRUE(fold.on_replay_block(2, fake_block_hash(2), make_block({cb2})));
    auto before = fold.hash_serialized_2();
    ASSERT_TRUE(before.has_value());

    auto cb3  = make_coinbase(3, {{5000, p2pkh(0x33)}});
    auto tx_a = make_spend({{x_id, 0}}, {{4000, p2pkh(0xA0)}, {4000, p2pkh(0xA1)}});
    const uint256 a_id = dash_txid(tx_a);
    auto tx_b = make_spend({{a_id, 0}}, {{3500, p2pkh(0xB0)}});
    const uint256 b_id = dash_txid(tx_b);
    auto tx_c = make_spend({{a_id, 1}, {b_id, 0}}, {{7000, p2pkh(0xC0)}});
    const uint256 c_id = dash_txid(tx_c);
    auto blk3 = make_block({cb3, tx_a, tx_b, tx_c});
    ASSERT_TRUE(fold.on_replay_block(3, fake_block_hash(3), blk3)) << fold.refusal();
    EXPECT_TRUE(fold.have_coin({c_id, 0}));

    ASSERT_TRUE(fold.disconnect_tip(blk3, fake_block_hash(3))) << fold.refusal();
    EXPECT_TRUE(fold.have_coin({x_id, 0}));
    for (const auto& op : std::vector<::core::coin::Outpoint>{
             {a_id, 0}, {a_id, 1}, {b_id, 0}, {c_id, 0}, {dash_txid(cb3), 0}})
        EXPECT_FALSE(fold.have_coin(op)) << op.txid.GetHex().substr(0, 16) << ":" << op.index;
    auto after = fold.hash_serialized_2();
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(after->hash.GetHex(), before->hash.GetHex());
    ASSERT_TRUE(fold.on_replay_block(3, fake_block_hash(3), blk3)) << fold.refusal();
}

// #2069, refusals: disconnect_tip given a body that does not match the stored
// undo record must refuse BEFORE touching the set, so the fold stays exactly
// at the tip (same coins, same set hash) and the right body still undoes it.
// Two wrong bodies: one with a tx missing, and one with the same shape (same
// tx count, same input counts) whose last tx spends a different coin.
TEST(ReplayUtxoFoldTest, DisconnectTipRefusesMismatchedBodyWithoutWriting)
{
    TmpDir tmp;
    ReplayUtxoFoldOptions opts;
    opts.flush_interval = 1;
    ReplayUtxoFold fold(opts);
    ASSERT_TRUE(fold.open(tmp.sub("db")));

    auto cb1 = make_coinbase(1, {{5000, p2pkh(0x11)}});
    const uint256 x_id = dash_txid(cb1);
    ASSERT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb1})));
    auto cb2 = make_coinbase(2, {{5000, p2pkh(0x22)}});
    const uint256 y_id = dash_txid(cb2);
    ASSERT_TRUE(fold.on_replay_block(2, fake_block_hash(2), make_block({cb2})));
    auto at_h2 = fold.hash_serialized_2();
    ASSERT_TRUE(at_h2.has_value());

    auto cb3  = make_coinbase(3, {{5000, p2pkh(0x33)}});
    auto tx_a = make_spend({{x_id, 0}}, {{4500, p2pkh(0xA0)}});
    const uint256 a_id = dash_txid(tx_a);
    auto tx_b = make_spend({{a_id, 0}}, {{4000, p2pkh(0xB0)}});
    const uint256 b_id = dash_txid(tx_b);
    auto blk3 = make_block({cb3, tx_a, tx_b});
    ASSERT_TRUE(fold.on_replay_block(3, fake_block_hash(3), blk3)) << fold.refusal();
    auto at_h3 = fold.hash_serialized_2();
    ASSERT_TRUE(at_h3.has_value());

    auto expect_untouched = [&](const char* what) {
        EXPECT_EQ(fold.best_height(), 3u) << what;
        EXPECT_TRUE(fold.have_coin({b_id, 0})) << what;
        EXPECT_TRUE(fold.have_coin({y_id, 0})) << what;
        EXPECT_FALSE(fold.have_coin({x_id, 0})) << what;
        EXPECT_FALSE(fold.have_coin({a_id, 0})) << what;
        auto now = fold.hash_serialized_2();
        ASSERT_TRUE(now.has_value()) << what;
        EXPECT_EQ(now->hash.GetHex(), at_h3->hash.GetHex()) << what;
    };

    // A tx missing from the body.
    EXPECT_FALSE(fold.disconnect_tip(make_block({cb3, tx_a}), fake_block_hash(3)));
    EXPECT_NE(fold.refusal().find("replay-utxo-disconnect-undo-tx-count-mismatch"),
              std::string::npos) << fold.refusal();
    expect_untouched("short body");

    // Same shape, different last tx: spends y (cb2:0) instead of a0.
    auto tx_b_other = make_spend({{y_id, 0}}, {{4000, p2pkh(0xB0)}});
    EXPECT_FALSE(fold.disconnect_tip(make_block({cb3, tx_a, tx_b_other}),
                                     fake_block_hash(3)));
    EXPECT_NE(fold.refusal().find("replay-utxo-disconnect-added-mismatch"),
              std::string::npos) << fold.refusal();
    expect_untouched("same-shape body");

    // The right body under a hash that is not the tip's.
    EXPECT_FALSE(fold.disconnect_tip(blk3, fake_block_hash(99)));
    EXPECT_NE(fold.refusal().find("replay-utxo-disconnect-not-tip"),
              std::string::npos) << fold.refusal();
    expect_untouched("wrong tip hash");

    // Same tx count, but the last tx has two inputs where the undo
    // record holds one.
    auto tx_b_two_in = make_spend({{a_id, 0}, {y_id, 0}}, {{4000, p2pkh(0xB0)}});
    EXPECT_FALSE(fold.disconnect_tip(make_block({cb3, tx_a, tx_b_two_in}),
                                     fake_block_hash(3)));
    EXPECT_NE(fold.refusal().find("replay-utxo-disconnect-vin-count-mismatch"),
              std::string::npos) << fold.refusal();
    expect_untouched("vin-count body");

    // Same tx count and vin counts, but the last tx's only output is
    // unspendable: the body adds fewer spendable outputs than the undo
    // record removes.
    auto tx_b_burn = make_spend({{a_id, 0}}, {{0, {0x6a}}});
    EXPECT_FALSE(fold.disconnect_tip(make_block({cb3, tx_a, tx_b_burn}),
                                     fake_block_hash(3)));
    EXPECT_NE(fold.refusal().find("replay-utxo-disconnect-added-count-mismatch"),
              std::string::npos) << fold.refusal();
    expect_untouched("burn-output body");

    // The right body still undoes h=3 exactly.
    ASSERT_TRUE(fold.disconnect_tip(blk3, fake_block_hash(3))) << fold.refusal();
    auto after = fold.hash_serialized_2();
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(after->hash.GetHex(), at_h2->hash.GetHex());
}

// Disconnect walks the same output-skip rule as connect. h=3 mixes OP_RETURN
// outputs between spendable ones, a zero-value spendable output, an output
// whose script is over 10000 bytes, an empty-vin special tx with outputs
// (type 9), an empty-vin special tx with no outputs (type 6), and a tx whose
// only output is OP_RETURN. The undo must leave exactly the h=2 set, and the
// block must fold again.
TEST(ReplayUtxoFoldTest, DisconnectTipSkipsUnspendableOutputsLikeConnect)
{
    TmpDir tmp;
    ReplayUtxoFoldOptions opts;
    opts.flush_interval = 1;
    ReplayUtxoFold fold(opts);
    ASSERT_TRUE(fold.open(tmp.sub("db")));
    const std::vector<uint8_t> op_return = {0x6a, 0x01, 0x00};

    auto cb1 = make_coinbase(1, {{5000, p2pkh(0x11)}});
    const uint256 x_id = dash_txid(cb1);
    ASSERT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb1})));
    auto cb2 = make_coinbase(2, {{5000, p2pkh(0x22)}});
    const uint256 y_id = dash_txid(cb2);
    ASSERT_TRUE(fold.on_replay_block(2, fake_block_hash(2), make_block({cb2})));
    auto before = fold.hash_serialized_2();
    ASSERT_TRUE(before.has_value());

    auto cb3 = make_coinbase(3, {{5000, p2pkh(0x33)}, {0, op_return}, {0, p2pkh(0x34)}});
    MutableTransaction unlock = make_spend({}, {{0, op_return}, {700, p2pkh(0x99)}});
    unlock.type = 9;
    unlock.extra_payload = {0x01, 0x02, 0x03};
    MutableTransaction qc = make_spend({}, {});
    qc.type = 6;
    qc.extra_payload = {0x06, 0x06};
    auto burn = make_spend({{x_id, 0}}, {{0, op_return}});
    const std::vector<uint8_t> oversize(10001, 0x51);  // IsUnspendable: size > 10000
    auto mixed = make_spend({{y_id, 0}},
                            {{0, op_return}, {100, p2pkh(0x41)}, {0, op_return}, {200, p2pkh(0x42)},
                             {300, oversize}});
    auto blk3 = make_block({cb3, unlock, qc, burn, mixed});
    ASSERT_TRUE(fold.on_replay_block(3, fake_block_hash(3), blk3)) << fold.refusal();
    EXPECT_TRUE(fold.have_coin({dash_txid(cb3), 2})) << "zero-value spendable output folds";
    EXPECT_FALSE(fold.have_coin({dash_txid(cb3), 1})) << "OP_RETURN never folds";
    EXPECT_TRUE(fold.have_coin({dash_txid(unlock), 1}));
    EXPECT_TRUE(fold.have_coin({dash_txid(mixed), 3}));
    EXPECT_FALSE(fold.have_coin({dash_txid(mixed), 4})) << "a script over 10000 bytes never folds";

    ASSERT_TRUE(fold.disconnect_tip(blk3, fake_block_hash(3))) << fold.refusal();
    EXPECT_TRUE(fold.have_coin({x_id, 0}));
    EXPECT_TRUE(fold.have_coin({y_id, 0}));
    for (const auto& op : std::vector<::core::coin::Outpoint>{
             {dash_txid(cb3), 0}, {dash_txid(cb3), 2}, {dash_txid(unlock), 1},
             {dash_txid(mixed), 1}, {dash_txid(mixed), 3}})
        EXPECT_FALSE(fold.have_coin(op)) << op.txid.GetHex().substr(0, 16) << ":" << op.index;
    auto after = fold.hash_serialized_2();
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(after->hash.GetHex(), before->hash.GetHex());
    ASSERT_TRUE(fold.on_replay_block(3, fake_block_hash(3), blk3)) << fold.refusal();
}

TEST(ReplayUtxoFoldTest, EmptyVinSpecialTxShapeFoldsOutputsOnly)
{
    // Asset-unlock (type 9) shape: NO inputs, plain vouts — must fold its
    // outputs without any coinbase or spend semantics.
    TmpDir tmp;
    ReplayUtxoFold fold;
    ASSERT_TRUE(fold.open(tmp.sub("db")));
    auto cb1 = make_coinbase(1, {{100, p2pkh(0x01)}});
    ASSERT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb1})));

    auto cb2 = make_coinbase(2, {{100, p2pkh(0x02)}});
    MutableTransaction unlock = make_spend({}, {{777, p2pkh(0x99)}});
    unlock.type = 9;
    unlock.extra_payload = {0x01, 0x02, 0x03};
    ASSERT_TRUE(
        fold.on_replay_block(2, fake_block_hash(2), make_block({cb2, unlock})))
        << fold.refusal();

    ::core::coin::Coin c;
    ASSERT_TRUE(fold.get_coin({dash_txid(unlock), 0}, c));
    EXPECT_EQ(c.value, 777);
    EXPECT_FALSE(c.coinbase) << "asset-unlock vouts are NOT coinbase coins";
}

TEST(ReplayUtxoFoldTest, ConsumerCallbackMirrorsSeamShape)
{
    // The plain-callback form W5 will hand the transport: same contract,
    // no interface type shared with the sibling PRs.
    TmpDir tmp;
    ReplayUtxoFold fold;
    ASSERT_TRUE(fold.open(tmp.sub("db")));
    auto consume = fold.consumer();
    auto cb = make_coinbase(1, {{100, p2pkh(0x01)}});
    EXPECT_TRUE(consume(1, fake_block_hash(1), make_block({cb})));
    EXPECT_EQ(fold.best_height(), 1u);
}

// The W2 bulk lane's REAL consumer interface (replay_bulk_fetch.hpp, merged):
// this adapter is the entire W5 wiring for the UTXO fold. It exists in the
// test rather than the module so replay_utxo_fold.hpp stays standalone — but
// it is compiled against the real header, so any drift in
// IReplayBlockConsumer::on_replay_block breaks THIS build, loudly, instead of
// surfacing at integration time.
class UtxoFoldConsumer final
    : public dash::coin::replay::IReplayBlockConsumer {
    ReplayUtxoFold* m_fold;

public:
    explicit UtxoFoldConsumer(ReplayUtxoFold* f) : m_fold(f) {}
    bool on_replay_block(uint32_t height, const uint256& hash,
                         const BlockType& block) override
    {
        return m_fold->on_replay_block(height, hash, block);
    }
};

TEST(ReplayUtxoFoldTest, DrivesW2BulkLaneConsumerInterface)
{
    TmpDir tmp;
    ReplayUtxoFold fold;
    ASSERT_TRUE(fold.open(tmp.sub("db")));

    UtxoFoldConsumer adapter(&fold);
    dash::coin::replay::IReplayBlockConsumer* sink = &adapter;

    auto cb1 = make_coinbase(1, {{100, p2pkh(0x01)}});
    const uint256 cb1_id = dash_txid(cb1);
    ASSERT_TRUE(sink->on_replay_block(1, fake_block_hash(1), make_block({cb1})))
        << fold.refusal();
    auto cb2 = make_coinbase(2, {{100, p2pkh(0x02)}});
    auto sp = make_spend({{cb1_id, 0}}, {{90, p2pkh(0x03)}});
    ASSERT_TRUE(
        sink->on_replay_block(2, fake_block_hash(2), make_block({cb2, sp})))
        << fold.refusal();
    EXPECT_EQ(fold.best_height(), 2u);
    EXPECT_FALSE(fold.have_coin({cb1_id, 0}));

    // The lane's fail-closed contract: a refusal must return false THROUGH
    // the interface (the lane stops fetching on it), not throw or swallow.
    auto cb4 = make_coinbase(4, {{100, p2pkh(0x04)}});
    EXPECT_FALSE(sink->on_replay_block(4, fake_block_hash(4), make_block({cb4})));
    EXPECT_NE(fold.refusal().find("gap"), std::string::npos);
}

TEST(ReplayUtxoFoldTest, EmptySetHashIsHashBlockOnly)
{
    // Degenerate but pinned: an empty set hashes to SHA256d(hashBlock) —
    // for a store with only the genesis pin, that is SHA256d(genesis hash).
    TmpDir tmp;
    ReplayUtxoFold fold;
    ASSERT_TRUE(fold.open(tmp.sub("db")));
    auto gcb = make_coinbase(0, {{1, p2pkh(0x01)}});
    const uint256 ghash = fake_block_hash(0);
    ASSERT_TRUE(fold.on_replay_block(0, ghash, make_block({gcb})));
    auto res = fold.hash_serialized_2();
    ASSERT_TRUE(res.has_value());
    EXPECT_EQ(res->coins, 0u);
    std::vector<uint8_t> pre(ghash.data(), ghash.data() + 32);
    EXPECT_EQ(res->hash.GetHex(), ::Hash(pre).GetHex());
}


// ─── PR-C1: embedded-fold-live — LIVE tip-tracking controller ────────────────
//
// FoldLiveController ports dashd's ConnectBlock (advance-on-connect) and
// DisconnectBlock (undo-on-reorg) onto the replay UTXO fold, plus the at-tip
// serving guard. These KATs prove the mechanism the --embedded-fold-live serve
// wiring depends on, on small synthetic chains.

using dash::coin::FoldLiveController;

// (a) ADVANCE: a pre-window coin unspent at the resume cursor R reads SPENT
// once the fold has advanced over the block that spent it in (R, tip] — the
// frozen-snapshot hole, closed. On master (no advance) the same read stays
// UNSPENT forever.
TEST(FoldLiveController, AdvanceSpendsPreWindowCoinReadsSpent)
{
    TmpDir dir;
    auto fold = std::make_shared<ReplayUtxoFold>();
    ASSERT_TRUE(fold->open(dir.sub("db")));

    // h1: a coinbase mints coin A — the "pre-window" coin (present at R=1).
    auto cb1 = make_coinbase(1, {{100000, p2pkh(0xAA)}});
    const uint256 A = dash_txid(cb1);
    ASSERT_TRUE(fold->on_replay_block(1, fake_block_hash(1), make_block({cb1})));

    FoldLiveController ctl(fold);
    {   // At R, coin A is UNSPENT.
        ::core::coin::Coin c;
        EXPECT_TRUE(fold->get_coin(::core::coin::Outpoint(A, 0), c));
    }

    // h2 arrives on the LIVE feed and spends A. The controller advances the fold.
    auto cb2   = make_coinbase(2, {{5000, p2pkh(0xBB)}});
    auto spend = make_spend({{A, 0}}, {{90000, p2pkh(0xCC)}});
    ASSERT_TRUE(ctl.on_block_connected(make_block({cb2, spend}), 2));
    EXPECT_EQ(fold->best_height(), 2u);

    {   // After the advance, A reads SPENT (was UNSPENT at R).
        ::core::coin::Coin c;
        EXPECT_FALSE(fold->get_coin(::core::coin::Outpoint(A, 0), c))
            << "advance-on-connect spent the pre-window coin (frozen-snapshot "
               "hole closed)";
    }
}

// at_tip guard: false while behind the serve tip or when the fold's tip block
// is not the served chain's block at that height; true only when caught up AND
// chain-identical.
TEST(FoldLiveController, AtTipGuardTracksCursorAndChainIdentity)
{
    TmpDir dir;
    auto fold = std::make_shared<ReplayUtxoFold>();
    ASSERT_TRUE(fold->open(dir.sub("db")));
    auto cb1 = make_coinbase(1, {{100000, p2pkh(0x11)}});
    ASSERT_TRUE(fold->on_replay_block(1, fake_block_hash(1), make_block({cb1})));

    FoldLiveController ctl(fold);
    auto hash_at_ok = [&](uint32_t h) -> std::optional<uint256> {
        if (h == 1) return fold->best_hash();
        return std::nullopt;
    };
    EXPECT_FALSE(ctl.at_tip(2, hash_at_ok)) << "behind tip (serve_tip=2 > fold h=1)";
    EXPECT_TRUE(ctl.at_tip(1, hash_at_ok))  << "caught up + chain-identical";

    auto hash_at_fork = [&](uint32_t h) -> std::optional<uint256> {
        if (h == 1) return fake_block_hash(999);   // reorged away from the fold's block
        return std::nullopt;
    };
    EXPECT_FALSE(ctl.at_tip(1, hash_at_fork)) << "chain hash mismatch at fold tip";
}

// UNDO: a reorg that abandons the branch on which coin A was spent must restore
// A (dashd DisconnectBlock), walking the fold cursor down to the fork point.
TEST(FoldLiveController, ReorgUndoRestoresCoinSpentOnlyOnOrphanedBranch)
{
    TmpDir dir;
    auto fold = std::make_shared<ReplayUtxoFold>();
    ASSERT_TRUE(fold->open(dir.sub("db")));

    auto cb1 = make_coinbase(1, {{100000, p2pkh(0xAA)}});
    const uint256 A = dash_txid(cb1);
    ASSERT_TRUE(fold->on_replay_block(1, fake_block_hash(1), make_block({cb1})));

    FoldLiveController ctl(fold);
    // h2 on the (soon-orphaned) branch spends A. Controller retains the body.
    auto cb2   = make_coinbase(2, {{1, p2pkh(0xBB)}});
    auto spend = make_spend({{A, 0}}, {{90000, p2pkh(0xCC)}});
    ASSERT_TRUE(ctl.on_block_connected(make_block({cb2, spend}), 2));
    {
        ::core::coin::Coin c;
        EXPECT_FALSE(fold->get_coin(::core::coin::Outpoint(A, 0), c));  // spent on orphan
    }

    // Switched chain: h1 hash matches (fork point), h2 differs (new branch).
    auto canonical = [&](uint32_t h) -> std::optional<uint256> {
        if (h == 1) return fake_block_hash(1);
        if (h == 2) return fake_block_hash(0xBEEF);   // != orphan h2 identity
        return std::nullopt;
    };
    EXPECT_TRUE(ctl.handle_reorg(canonical));
    EXPECT_EQ(fold->best_height(), 1u) << "cursor rolled back to the fork point";
    {
        ::core::coin::Coin c;
        EXPECT_TRUE(fold->get_coin(::core::coin::Outpoint(A, 0), c))
            << "coin spent only on the orphaned branch is restored";
    }
    EXPECT_FALSE(ctl.reorg_stranded());
}

// #2069 through the live path: a reorg that orphans a block with an
// intra-block spend chain (x -> a0 -> b0) leaves a0 unspendable. The fee
// lookup reads this same fold, so an a0 left behind would price a tx whose
// parent is not on the chain.
TEST(FoldLiveController, ReorgUndoLeavesNoIntraBlockOutput)
{
    TmpDir dir;
    auto fold = std::make_shared<ReplayUtxoFold>();
    ASSERT_TRUE(fold->open(dir.sub("db")));

    auto cb1 = make_coinbase(1, {{100000, p2pkh(0xAA)}});
    const uint256 X = dash_txid(cb1);
    ASSERT_TRUE(fold->on_replay_block(1, fake_block_hash(1), make_block({cb1})));

    FoldLiveController ctl(fold);
    auto cb2  = make_coinbase(2, {{1, p2pkh(0xBB)}});
    auto tx_a = make_spend({{X, 0}}, {{90000, p2pkh(0xA0)}});
    const uint256 A = dash_txid(tx_a);
    auto tx_b = make_spend({{A, 0}}, {{80000, p2pkh(0xB0)}});
    const uint256 B = dash_txid(tx_b);
    ASSERT_TRUE(ctl.on_block_connected(make_block({cb2, tx_a, tx_b}), 2));

    auto canonical = [&](uint32_t h) -> std::optional<uint256> {
        if (h == 1) return fake_block_hash(1);
        if (h == 2) return fake_block_hash(0xBEEF);   // != orphan h2 identity
        return std::nullopt;
    };
    EXPECT_TRUE(ctl.handle_reorg(canonical));
    EXPECT_EQ(fold->best_height(), 1u);
    ::core::coin::Coin c;
    EXPECT_TRUE(fold->get_coin(::core::coin::Outpoint(X, 0), c))
        << "x was spent only on the orphaned branch";
    EXPECT_FALSE(fold->get_coin(::core::coin::Outpoint(A, 0), c))
        << "a0 existed only inside the orphaned block";
    EXPECT_FALSE(fold->get_coin(::core::coin::Outpoint(B, 0), c));
    EXPECT_FALSE(ctl.reorg_stranded());
}

// Live-controller blocks need distinct header identities: the controller keys
// a body by the X11 hash of its header, and make_block leaves the header
// default (every such block would share one identity).
uint256 header_identity(const BlockType& b)
{
    auto packed = ::pack(static_cast<const dash::coin::BlockHeaderType&>(b));
    return ::dash::crypto::hash_x11(packed.get_span());
}

BlockType make_linked_block(std::vector<MutableTransaction> txs, const uint256& prev,
                            uint32_t nonce)
{
    BlockType b = make_block(std::move(txs));
    b.m_previous_block = prev;
    b.m_nonce = nonce;
    return b;
}

// A different block redelivered at the fold-tip height is acked by the fold
// and does not replace the retained body: a later reorg undoes the block the
// fold connected.
TEST(FoldLiveController, RedeliveredDifferentTipBodyKeepsRetainedBody)
{
    TmpDir dir;
    auto fold = std::make_shared<ReplayUtxoFold>();
    ASSERT_TRUE(fold->open(dir.sub("db")));
    auto cb1 = make_coinbase(1, {{100000, p2pkh(0xAA)}});
    const uint256 A = dash_txid(cb1);
    ASSERT_TRUE(fold->on_replay_block(1, fake_block_hash(1), make_block({cb1})));

    FoldLiveController ctl(fold);
    auto x = make_linked_block({make_coinbase(2, {{1, p2pkh(0xB1)}}),
                                make_spend({{A, 0}}, {{90000, p2pkh(0xC1)}})},
                               fake_block_hash(1), 1);
    auto y = make_linked_block({make_coinbase(2, {{1, p2pkh(0xB2)}})},
                               fake_block_hash(1), 2);
    ASSERT_TRUE(ctl.on_block_connected(x, 2));
    EXPECT_EQ(fold->best_hash().GetHex(), header_identity(x).GetHex());
    EXPECT_TRUE(ctl.on_block_connected(y, 2)) << "same height: acked as redelivery";
    EXPECT_EQ(fold->best_hash().GetHex(), header_identity(x).GetHex());

    auto canonical = [&](uint32_t h) -> std::optional<uint256> {
        if (h == 1) return fake_block_hash(1);
        if (h == 2) return header_identity(y);
        return std::nullopt;
    };
    EXPECT_TRUE(ctl.handle_reorg(canonical));
    EXPECT_FALSE(ctl.reorg_stranded());
    // x is undone with x's own body; y, cached when it was redelivered, is
    // now the served block at h2 and rolls forward.
    EXPECT_EQ(fold->best_height(), 2u);
    EXPECT_EQ(fold->best_hash().GetHex(), header_identity(y).GetHex());
    ::core::coin::Coin c;
    EXPECT_TRUE(fold->get_coin(::core::coin::Outpoint(A, 0), c))
        << "x's spend of A is undone; y does not spend A";
}

// A side-branch sibling of the next block arrives before the main block. The
// fold folds only the served chain's block at each height: the sibling is not
// folded, the main block folds, and the next main block links onto it.
TEST(FoldLiveController, SideBranchSiblingIsNotFolded)
{
    TmpDir dir;
    ReplayUtxoFoldOptions opts;
    opts.check_prev_linkage = true;   // as main_dash constructs the live fold
    auto fold = std::make_shared<ReplayUtxoFold>(opts);
    ASSERT_TRUE(fold->open(dir.sub("db")));
    auto cb1 = make_coinbase(1, {{100000, p2pkh(0xAA)}});
    const uint256 A = dash_txid(cb1);
    ASSERT_TRUE(fold->on_replay_block(1, fake_block_hash(1), make_block({cb1})));

    auto main2 = make_linked_block({make_coinbase(2, {{1, p2pkh(0xB1)}}),
                                    make_spend({{A, 0}}, {{90000, p2pkh(0xC1)}})},
                                   fake_block_hash(1), 1);
    auto side2 = make_linked_block({make_coinbase(2, {{1, p2pkh(0xB2)}})},
                                   fake_block_hash(1), 2);
    auto main3 = make_linked_block({make_coinbase(3, {{1, p2pkh(0xB3)}})},
                                   header_identity(main2), 3);
    const uint256 main2_spend = dash_txid(main2.m_txs[1]);

    FoldLiveController ctl(fold);
    ctl.set_canonical_hash_fn([&](uint32_t h) -> std::optional<uint256> {
        if (h == 1) return fake_block_hash(1);
        if (h == 2) return header_identity(main2);
        if (h == 3) return header_identity(main3);
        return std::nullopt;
    });

    EXPECT_FALSE(ctl.on_block_connected(side2, 2)) << "side-branch body is not folded";
    EXPECT_EQ(fold->best_height(), 1u);
    EXPECT_EQ(ctl.gate_drops(), 1u);
    ASSERT_TRUE(ctl.on_block_connected(main2, 2)) << fold->refusal();
    ASSERT_TRUE(ctl.on_block_connected(main3, 3)) << fold->refusal();
    EXPECT_EQ(fold->best_height(), 3u);
    EXPECT_EQ(fold->best_hash().GetHex(), header_identity(main3).GetHex());
    ::core::coin::Coin c;
    EXPECT_FALSE(fold->get_coin(::core::coin::Outpoint(A, 0), c)) << "main2 spent A";
    EXPECT_TRUE(fold->get_coin(::core::coin::Outpoint(main2_spend, 0), c));
    EXPECT_FALSE(fold->get_coin(::core::coin::Outpoint(dash_txid(side2.m_txs[0]), 0), c))
        << "nothing from the side branch";
}

// The gate also declines a body at a height the header chain does not index
// (hash lookup returns nullopt), and with the gate off the live fold's
// prev-hash linkage still refuses a block that does not extend the fold tip.
TEST(FoldLiveController, GateDeclinesUnindexedHeightAndLinkageRefusesOffTipBlock)
{
    TmpDir dir;
    ReplayUtxoFoldOptions opts;
    opts.check_prev_linkage = true;
    auto fold = std::make_shared<ReplayUtxoFold>(opts);
    ASSERT_TRUE(fold->open(dir.sub("db")));
    auto cb1 = make_coinbase(1, {{100000, p2pkh(0xAA)}});
    ASSERT_TRUE(fold->on_replay_block(1, fake_block_hash(1), make_block({cb1})));
    auto main2 = make_linked_block({make_coinbase(2, {{1, p2pkh(0xB1)}})},
                                   fake_block_hash(1), 1);
    auto side2 = make_linked_block({make_coinbase(2, {{1, p2pkh(0xB2)}})},
                                   fake_block_hash(1), 2);
    auto main3 = make_linked_block({make_coinbase(3, {{1, p2pkh(0xB3)}})},
                                   header_identity(main2), 3);

    {   // Gate on, nothing indexed at h=2 yet.
        FoldLiveController ctl(fold);
        ctl.set_canonical_hash_fn([](uint32_t h) -> std::optional<uint256> {
            if (h == 1) return fake_block_hash(1);
            return std::nullopt;
        });
        EXPECT_FALSE(ctl.on_block_connected(main2, 2));
        EXPECT_EQ(ctl.gate_drops(), 1u);
        EXPECT_EQ(fold->best_height(), 1u);
        const auto st = ctl.stats();
        EXPECT_EQ(st.gate_drops, 1u);
        EXPECT_EQ(st.last_drop_height, 2u);
        EXPECT_EQ(st.refusals, 0u) << "a gate drop is not a fold refusal";
        EXPECT_EQ(st.best_height, 1u);
    }
    {   // Gate off: the sibling folds, and linkage then refuses main3.
        FoldLiveController ctl(fold);
        ASSERT_TRUE(ctl.on_block_connected(side2, 2)) << fold->refusal();
        EXPECT_FALSE(ctl.on_block_connected(main3, 3));
        EXPECT_NE(fold->refusal().find("replay-utxo-prev-mismatch"), std::string::npos)
            << fold->refusal();
        EXPECT_EQ(fold->best_height(), 2u) << "never folded onto the other branch";
        const auto st = ctl.stats();
        EXPECT_EQ(st.refusals, 1u) << "the refused body is counted";
        EXPECT_NE(st.last_refusal.find("replay-utxo-prev-mismatch"), std::string::npos)
            << "stats name the fold's refusal: " << st.last_refusal;
        EXPECT_EQ(st.gate_drops, 0u);
        EXPECT_EQ(st.best_height, 2u);
    }
}

// The roll-forward cache. Shared fixture: h1 = coin A; on the served chain a2
// spends A and a3 extends a2; b2 is a competing sibling of a2.
struct RollForwardRig {
    TmpDir dir;
    ReplayUtxoFoldOptions opts;
    std::shared_ptr<ReplayUtxoFold> fold;
    BlockType blk1, a2, b2, a3;
    uint256 A;
    std::map<uint32_t, uint256> chain;
    FoldLiveController::HashAtFn canon;

    explicit RollForwardRig(uint32_t undo_window = REPLAY_UTXO_UNDO_WINDOW,
                            bool linkage = true) {
        opts.check_prev_linkage = linkage;
        opts.undo_window = undo_window;
        fold = std::make_shared<ReplayUtxoFold>(opts);
        EXPECT_TRUE(fold->open(dir.sub("db")));
        auto cb1 = make_coinbase(1, {{100000, p2pkh(0xAA)}});
        A = dash_txid(cb1);
        blk1 = make_block({cb1});
        EXPECT_TRUE(fold->on_replay_block(1, fake_block_hash(1), blk1));
        a2 = make_linked_block({make_coinbase(2, {{1, p2pkh(0xA2)}}),
                                make_spend({{A, 0}}, {{90000, p2pkh(0xC2)}})},
                               fake_block_hash(1), 1);
        b2 = make_linked_block({make_coinbase(2, {{1, p2pkh(0xB2)}})}, fake_block_hash(1), 2);
        a3 = make_linked_block({make_coinbase(3, {{1, p2pkh(0xA3)}})}, header_identity(a2), 3);
        chain[1] = fake_block_hash(1);
        chain[2] = header_identity(a2);
        canon = [this](uint32_t h) -> std::optional<uint256> {
            auto it = chain.find(h);
            if (it == chain.end()) return std::nullopt;
            return it->second;
        };
    }
};

// A reorg to a sibling and back: reorg to b2, then back to the a2 chain.
// a2 was delivered before the first reorg and is never delivered again; the
// cache folds it after the second reorg, and a3 then links on. The final coin
// set equals a straight a-chain fold. Without the cache the fold stops at h1
// and refuses a3 as a gap until a restart.
TEST(FoldLiveController, FlipAndBackRollsForwardWithoutRestart)
{
    RollForwardRig r;
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);
    ASSERT_TRUE(ctl.on_block_connected(r.a2, 2));

    r.chain[2] = header_identity(r.b2);                  // reorg #1
    EXPECT_TRUE(ctl.handle_reorg(r.canon));
    EXPECT_EQ(r.fold->best_height(), 1u);
    ASSERT_TRUE(ctl.on_block_connected(r.b2, 2));
    EXPECT_EQ(r.fold->best_hash().GetHex(), header_identity(r.b2).GetHex());

    r.chain[2] = header_identity(r.a2);                  // reorg #2, back
    r.chain[3] = header_identity(r.a3);
    EXPECT_TRUE(ctl.handle_reorg(r.canon));
    EXPECT_EQ(r.fold->best_height(), 2u) << "a2 rolled forward from the cache";
    ASSERT_TRUE(ctl.on_block_connected(r.a3, 3)) << r.fold->refusal();
    EXPECT_EQ(r.fold->best_height(), 3u);
    EXPECT_FALSE(ctl.reorg_stranded());

    TmpDir ref_dir;
    ReplayUtxoFold ref(r.opts);
    ASSERT_TRUE(ref.open(ref_dir.sub("db")));
    ASSERT_TRUE(ref.on_replay_block(1, fake_block_hash(1), r.blk1));
    ASSERT_TRUE(ref.on_replay_block(2, header_identity(r.a2), r.a2));
    ASSERT_TRUE(ref.on_replay_block(3, header_identity(r.a3), r.a3));
    auto got = r.fold->hash_serialized_2();
    auto want = ref.hash_serialized_2();
    ASSERT_TRUE(got.has_value());
    ASSERT_TRUE(want.has_value());
    EXPECT_EQ(got->hash.GetHex(), want->hash.GetHex())
        << "flip-and-back must end on exactly the straight a-chain set";
}

// a3 arrives before a2: refused as a gap and cached; a2 folds and a3 drains.
TEST(FoldLiveController, OutOfOrderBodiesDrainInOrder)
{
    RollForwardRig r;
    r.chain[3] = header_identity(r.a3);
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);
    EXPECT_FALSE(ctl.on_block_connected(r.a3, 3)) << "gap: parent not folded yet";
    EXPECT_EQ(r.fold->best_height(), 1u);
    ASSERT_TRUE(ctl.on_block_connected(r.a2, 2)) << r.fold->refusal();
    EXPECT_EQ(r.fold->best_height(), 3u) << "a3 drained from the cache after a2";
    EXPECT_EQ(r.fold->best_hash().GetHex(), header_identity(r.a3).GetHex());
}

// A cached side-branch body is never folded unless the served chain names it.
TEST(FoldLiveController, DrainNeverFoldsAnUnservedCachedBody)
{
    RollForwardRig r;
    r.chain[3] = header_identity(r.a3);
    auto s3 = make_linked_block({make_coinbase(3, {{1, p2pkh(0x53)}})},
                                header_identity(r.a2), 33);
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);
    EXPECT_FALSE(ctl.on_block_connected(s3, 3)) << "not the served block at h3";
    ASSERT_TRUE(ctl.on_block_connected(r.a2, 2));
    EXPECT_EQ(r.fold->best_height(), 2u) << "s3 is cached but not served";
    ASSERT_TRUE(ctl.on_block_connected(r.a3, 3));
    EXPECT_EQ(r.fold->best_hash().GetHex(), header_identity(r.a3).GetHex());
    ::core::coin::Coin c;
    EXPECT_FALSE(r.fold->get_coin(::core::coin::Outpoint(dash_txid(s3.m_txs[0]), 0), c));
}

// The cache is bounded by the undo window. Above the fold tip the heights
// farthest away go first, so the bodies right after the tip stay.
TEST(FoldLiveController, RollForwardCacheIsBounded)
{
    RollForwardRig r(/*undo_window=*/4);
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);   // nothing indexed above h2
    for (uint32_t h = 3; h <= 12; ++h) {
        auto side = make_linked_block({make_coinbase(h, {{1, p2pkh(0x50)}})},
                                      fake_block_hash(900 + h), h);
        EXPECT_FALSE(ctl.on_block_connected(side, h));
    }
    EXPECT_EQ(ctl.pending_bodies(), 4u);
    for (uint32_t h = 3; h <= 6; ++h)
        EXPECT_TRUE(ctl.pending_at(h)) << "near the fold tip, kept: h=" << h;
    for (uint32_t h = 7; h <= 12; ++h)
        EXPECT_FALSE(ctl.pending_at(h)) << "far above the tip, evicted: h=" << h;
}

// a2 arrives while h2 is not yet served (declined, cached). The served chain
// then names a2 and a3, but no handle_reorg reaches the controller (a reorg
// can arrive inside one header batch). a3 is refused as a gap; the drain that
// runs after the refusal folds the cached a2, then a3.
TEST(FoldLiveController, DrainAfterARefusedBodyFoldsANowServedParent)
{
    RollForwardRig r;
    r.chain.erase(2);
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);
    EXPECT_FALSE(ctl.on_block_connected(r.a2, 2)) << "h2 not served yet";
    EXPECT_EQ(r.fold->best_height(), 1u);
    r.chain[2] = header_identity(r.a2);
    r.chain[3] = header_identity(r.a3);
    EXPECT_FALSE(ctl.on_block_connected(r.a3, 3)) << "gap at the moment it arrives";
    EXPECT_EQ(r.fold->best_height(), 3u) << "a2 then a3 drained from the cache";
}

// The same, triggered by a body the gate declines rather than one the fold
// refuses: the drain after the decline folds the now-served cached a2.
TEST(FoldLiveController, DrainAfterADeclinedBodyFoldsANowServedParent)
{
    RollForwardRig r;
    r.chain.erase(2);
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);
    EXPECT_FALSE(ctl.on_block_connected(r.a2, 2));
    r.chain[2] = header_identity(r.a2);
    auto s2 = make_linked_block({make_coinbase(2, {{1, p2pkh(0x52)}})}, fake_block_hash(1), 52);
    EXPECT_FALSE(ctl.on_block_connected(s2, 2)) << "a side body: declined";
    EXPECT_EQ(r.fold->best_height(), 2u) << "the drain after the decline folded a2";
    EXPECT_EQ(r.fold->best_hash().GetHex(), header_identity(r.a2).GetHex());
}

// Two blocks deep: a2 a3 -> b2 b3 -> back to a2 a3 a4. Both a-bodies go back
// to the cache on the first reorg and both drain on the second.
TEST(FoldLiveController, DeepFlipAndBackRollsForwardWithoutRestart)
{
    RollForwardRig r;
    auto b3 = make_linked_block({make_coinbase(3, {{1, p2pkh(0xB3)}})}, header_identity(r.b2), 3);
    auto a4 = make_linked_block({make_coinbase(4, {{1, p2pkh(0xA4)}})}, header_identity(r.a3), 4);
    r.chain[3] = header_identity(r.a3);
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);
    ASSERT_TRUE(ctl.on_block_connected(r.a2, 2));
    ASSERT_TRUE(ctl.on_block_connected(r.a3, 3));

    r.chain[2] = header_identity(r.b2);
    r.chain[3] = header_identity(b3);
    EXPECT_TRUE(ctl.handle_reorg(r.canon));
    ASSERT_TRUE(ctl.on_block_connected(r.b2, 2));
    ASSERT_TRUE(ctl.on_block_connected(b3, 3));
    EXPECT_EQ(r.fold->best_hash().GetHex(), header_identity(b3).GetHex());

    r.chain[2] = header_identity(r.a2);
    r.chain[3] = header_identity(r.a3);
    r.chain[4] = header_identity(a4);
    EXPECT_TRUE(ctl.handle_reorg(r.canon));
    EXPECT_EQ(r.fold->best_height(), 3u) << "a2 and a3 drained from the cache";
    ASSERT_TRUE(ctl.on_block_connected(a4, 4)) << r.fold->refusal();
    EXPECT_EQ(r.fold->best_height(), 4u);

    TmpDir ref_dir;
    ReplayUtxoFold ref(r.opts);
    ASSERT_TRUE(ref.open(ref_dir.sub("db")));
    ASSERT_TRUE(ref.on_replay_block(1, fake_block_hash(1), r.blk1));
    ASSERT_TRUE(ref.on_replay_block(2, header_identity(r.a2), r.a2));
    ASSERT_TRUE(ref.on_replay_block(3, header_identity(r.a3), r.a3));
    ASSERT_TRUE(ref.on_replay_block(4, header_identity(a4), a4));
    auto got = r.fold->hash_serialized_2();
    auto want = ref.hash_serialized_2();
    ASSERT_TRUE(got.has_value());
    ASSERT_TRUE(want.has_value());
    EXPECT_EQ(got->hash.GetHex(), want->hash.GetHex());
}

// A body already folded and delivered again (full_block fires on every body
// that binds) is not cached a second time.
TEST(FoldLiveController, RedeliveredFoldedBodyIsNotCachedAgain)
{
    RollForwardRig r;
    r.chain[3] = header_identity(r.a3);
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);
    ASSERT_TRUE(ctl.on_block_connected(r.a2, 2));
    ASSERT_TRUE(ctl.on_block_connected(r.a3, 3));
    EXPECT_EQ(ctl.pending_bodies(), 0u);
    EXPECT_TRUE(ctl.on_block_connected(r.a2, 2)) << "idempotent ack";
    EXPECT_EQ(ctl.pending_bodies(), 0u) << "already in the undo ring";
}

// With the fold tip past the window, a cached body at a height no reorg can
// reach any more is dropped before the far-above-tip ones.
TEST(FoldLiveController, RollForwardCacheDropsUnreachableHeightsFirst)
{
    RollForwardRig r(/*undo_window=*/4);
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);
    auto s2 = make_linked_block({make_coinbase(2, {{1, p2pkh(0x52)}})}, fake_block_hash(1), 52);
    EXPECT_FALSE(ctl.on_block_connected(s2, 2));
    r.chain[3] = header_identity(r.a3);
    ASSERT_TRUE(ctl.on_block_connected(r.a2, 2));
    ASSERT_TRUE(ctl.on_block_connected(r.a3, 3));
    uint256 prev = header_identity(r.a3);
    for (uint32_t h = 4; h <= 7; ++h) {
        auto b = make_linked_block({make_coinbase(h, {{1, p2pkh(0xD0 + h)}})}, prev, 100 + h);
        prev = header_identity(b);
        r.chain[h] = prev;
        ASSERT_TRUE(ctl.on_block_connected(b, h)) << r.fold->refusal();
    }
    EXPECT_EQ(r.fold->best_height(), 7u);
    EXPECT_TRUE(ctl.pending_at(2)) << "no eviction forced yet";
    for (uint32_t h = 9; h <= 12; ++h) {
        auto side = make_linked_block({make_coinbase(h, {{1, p2pkh(0x50)}})},
                                      fake_block_hash(900 + h), h);
        EXPECT_FALSE(ctl.on_block_connected(side, h));
    }
    EXPECT_EQ(ctl.pending_bodies(), 4u);
    EXPECT_FALSE(ctl.pending_at(2)) << "h2 <= tip - window: unreachable, dropped first";
    EXPECT_TRUE(ctl.pending_at(12)) << "kept: the unreachable body went instead";
}

// The tip body is evicted from a full cache on arrival, is folded anyway, and
// is still kept as the undo body, so a later reorg undoes it.
TEST(FoldLiveController, TipBodyEvictedOnArrivalIsStillRetainedForUndo)
{
    RollForwardRig r(/*undo_window=*/2);
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);
    r.chain.erase(2);                                         // h2 not served yet
    for (uint32_t nonce : {71u, 72u}) {                      // two unserved h2 siblings
        auto side2 = make_linked_block({make_coinbase(2, {{1, p2pkh(0x71)}})},
                                       fake_block_hash(1), nonce);
        EXPECT_FALSE(ctl.on_block_connected(side2, 2));
    }
    EXPECT_EQ(ctl.pending_bodies(), 2u);
    r.chain[2] = header_identity(r.a2);
    // a2 joins the full h2 level, the only level above the tip: the whole level
    // is evicted on arrival, a2 included, and a2 is folded anyway.
    ASSERT_TRUE(ctl.on_block_connected(r.a2, 2)) << r.fold->refusal();
    EXPECT_FALSE(ctl.pending_at(2)) << "a2's level was evicted on arrival";
    EXPECT_EQ(r.fold->best_height(), 2u);
    r.chain[2] = fake_block_hash(0xBEEF);
    EXPECT_TRUE(ctl.handle_reorg(r.canon));
    EXPECT_FALSE(ctl.reorg_stranded()) << "a2 was still retained for undo";
    EXPECT_EQ(r.fold->best_height(), 1u);
    ::core::coin::Coin c;
    EXPECT_TRUE(r.fold->get_coin(::core::coin::Outpoint(r.A, 0), c));
}

// Without a served-chain function nothing drains: a parent link alone cannot
// tell the served chain from a body a reorg just moved back. a2 is folded,
// a reorg to b2 moves it back into the cache, and b3 then arrives: the
// orphaned a2 still links onto h1 but must not be folded.
TEST(FoldLiveController, NoDrainWithoutAServedChainFunction)
{
    RollForwardRig r;
    auto b3 = make_linked_block({make_coinbase(3, {{1, p2pkh(0xB3)}})}, header_identity(r.b2), 3);
    FoldLiveController ctl(r.fold);                        // no served-chain fn
    ASSERT_TRUE(ctl.on_block_connected(r.a2, 2));
    r.chain[2] = header_identity(r.b2);
    EXPECT_TRUE(ctl.handle_reorg(r.canon));
    EXPECT_EQ(r.fold->best_height(), 1u);
    EXPECT_FALSE(ctl.on_block_connected(b3, 3)) << "gap: b2 not here yet";
    EXPECT_EQ(r.fold->best_height(), 1u) << "the moved-back a2 must not fold";
    ::core::coin::Coin c;
    EXPECT_TRUE(r.fold->get_coin(::core::coin::Outpoint(r.A, 0), c)) << "A unspent";
}

// Every drain step is gated, not only the first: a2 (served) and s3 (not
// served, but linking onto a2) are both cached; the drain folds a2 and stops.
TEST(FoldLiveController, EveryDrainStepIsGatedByTheServedChain)
{
    RollForwardRig r;
    r.chain.erase(2);
    auto s3 = make_linked_block({make_coinbase(3, {{1, p2pkh(0x53)}})},
                                header_identity(r.a2), 33);
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);
    EXPECT_FALSE(ctl.on_block_connected(r.a2, 2)) << "h2 not served yet";
    EXPECT_FALSE(ctl.on_block_connected(s3, 3)) << "h3 not served yet";
    r.chain[2] = header_identity(r.a2);
    r.chain[3] = header_identity(r.a3);
    auto x9 = make_linked_block({make_coinbase(9, {{1, p2pkh(0x99)}})}, fake_block_hash(909), 9);
    EXPECT_FALSE(ctl.on_block_connected(x9, 9)) << "any body triggers the drain";
    EXPECT_EQ(r.fold->best_height(), 2u) << "a2 drained; s3 is not the served h3";
    ::core::coin::Coin c;
    EXPECT_FALSE(r.fold->get_coin(::core::coin::Outpoint(dash_txid(s3.m_txs[0]), 0), c));
}

// The drain checks the parent link itself: with the fold's own linkage check
// off, a served-chain body whose parent is not the fold tip is still not
// folded.
TEST(FoldLiveController, DrainChecksTheParentLinkEvenWithFoldLinkageOff)
{
    RollForwardRig r(REPLAY_UTXO_UNDO_WINDOW, /*linkage=*/false);
    auto z2 = make_linked_block({make_coinbase(2, {{1, p2pkh(0x22)}})}, fake_block_hash(77), 22);
    r.chain.erase(2);
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);
    EXPECT_FALSE(ctl.on_block_connected(z2, 2)) << "h2 not served yet";
    r.chain[2] = header_identity(z2);
    auto x9 = make_linked_block({make_coinbase(9, {{1, p2pkh(0x99)}})}, fake_block_hash(909), 9);
    EXPECT_FALSE(ctl.on_block_connected(x9, 9));
    EXPECT_EQ(r.fold->best_height(), 1u) << "z2 does not link onto the fold tip";
}

// Forward progress first: a full cache of unserved bodies at the fold tip's
// height must not push out the body right after the tip.
TEST(FoldLiveController, EvictionKeepsTheBodiesAfterTheTip)
{
    RollForwardRig r(/*undo_window=*/4);
    r.chain[3] = header_identity(r.a3);
    FoldLiveController ctl(r.fold);
    ctl.set_canonical_hash_fn(r.canon);
    for (uint32_t nonce = 1; nonce <= 4; ++nonce) {        // four unserved h1 bodies
        auto side1 = make_linked_block({make_coinbase(1, {{1, p2pkh(0x61)}})},
                                       fake_block_hash(0), 60 + nonce);
        EXPECT_FALSE(ctl.on_block_connected(side1, 1));
    }
    EXPECT_EQ(ctl.pending_bodies(), 4u);
    EXPECT_FALSE(ctl.on_block_connected(r.a3, 3)) << "gap: a2 not here yet";
    EXPECT_TRUE(ctl.pending_at(3)) << "a3 kept; the at-tip level went instead";
    EXPECT_FALSE(ctl.pending_at(1));
    ASSERT_TRUE(ctl.on_block_connected(r.a2, 2)) << r.fold->refusal();
    EXPECT_EQ(r.fold->best_height(), 3u) << "a3 drained after a2";
}

// main_dash builds the live fold with prev-hash linkage on and hands its
// controller the served-chain hash function.
TEST(FoldLiveController, MainWiresLinkageAndServedChainGate)
{
    std::ifstream in(DASH_MAIN_SRC);
    ASSERT_TRUE(in.good()) << "cannot open " << DASH_MAIN_SRC;
    std::stringstream buf;
    buf << in.rdbuf();
    // Strip /* */ blocks, then // line comments, so commented-out wiring
    // never satisfies the pin.
    std::string src = buf.str(), nob;
    for (std::size_t i = 0; i < src.size();) {
        if (src.compare(i, 2, "/*") == 0) {
            const auto e = src.find("*/", i + 2);
            i = (e == std::string::npos) ? src.size() : e + 2;
            continue;
        }
        nob += src[i++];
    }
    std::string code;
    std::istringstream lines(nob);
    for (std::string line; std::getline(lines, line);) {
        const auto c = line.find("//");
        code += (c == std::string::npos ? line : line.substr(0, c)) + "\n";
    }
    const auto ctor = code.find("fold_live = std::make_shared<dash::coin::replay::ReplayUtxoFold>(");
    ASSERT_NE(ctor, std::string::npos);
    const auto opts_set = code.rfind("live_opts.check_prev_linkage = true;", ctor);
    ASSERT_NE(opts_set, std::string::npos) << "live fold built without prev linkage";
    EXPECT_LT(ctor - opts_set, 400u);
    EXPECT_EQ(code.substr(opts_set, ctor - opts_set).find("check_prev_linkage = false"),
              std::string::npos) << "prev linkage switched off again before the constructor";
    const std::string want_ctor =
        "fold_live = std::make_shared<dash::coin::replay::ReplayUtxoFold>(live_opts)";
    EXPECT_EQ(code.compare(ctor, want_ctor.size(), want_ctor), 0)
        << code.substr(ctor, want_ctor.size() + 8);
    // The gate is set inside the live-feed wiring block, before the
    // block_connected subscription that feeds the controller.
    const auto wire = code.find("if (fold_live_ctl) {");
    ASSERT_NE(wire, std::string::npos);
    const auto ctl_bind = code.find("auto ctl = fold_live_ctl;", wire);
    ASSERT_NE(ctl_bind, std::string::npos);
    EXPECT_LT(ctl_bind - wire, 80u) << "the wiring block binds the controller first";
    const auto gate = code.find("ctl->set_canonical_hash_fn(hash_at);", wire);
    const auto sub = code.find("coin_state.block_connected.subscribe(", wire);
    ASSERT_NE(gate, std::string::npos) << "live controller not given the served-chain hash function";
    ASSERT_NE(sub, std::string::npos);
    EXPECT_LT(gate, sub) << "gate must be set before the feed subscription";
}

// UNDO fail-closed: a reorg deeper than the retained body window cannot roll
// back exactly, so the controller latches "stranded" and at_tip withholds —
// the over-withholding (never phantom-unspent) direction.
TEST(FoldLiveController, ReorgDeeperThanRetainedBodiesFailsClosed)
{
    TmpDir dir;
    auto fold = std::make_shared<ReplayUtxoFold>();
    ASSERT_TRUE(fold->open(dir.sub("db")));
    auto cb1 = make_coinbase(1, {{100000, p2pkh(0x11)}});
    ASSERT_TRUE(fold->on_replay_block(1, fake_block_hash(1), make_block({cb1})));
    auto cb2 = make_coinbase(2, {{100000, p2pkh(0x22)}});
    ASSERT_TRUE(fold->on_replay_block(2, fake_block_hash(2), make_block({cb2})));

    // Controller built AFTER h2 folded => it retains NO body for h2 (the undo
    // half needs the disconnected block body). A reorg at/below h2 fails closed.
    FoldLiveController ctl(fold);
    auto canonical = [&](uint32_t h) -> std::optional<uint256> {
        if (h == 1) return fake_block_hash(1);
        if (h == 2) return fake_block_hash(0xBEEF);   // orphaned
        return std::nullopt;
    };
    EXPECT_FALSE(ctl.handle_reorg(canonical)) << "no retained body => cannot undo";
    EXPECT_TRUE(ctl.reorg_stranded());
    // Stranded => at_tip withholds even though the cursor height still >= tip.
    auto hash_at = [&](uint32_t h) -> std::optional<uint256> {
        if (h == 2) return fold->best_hash();
        return std::nullopt;
    };
    EXPECT_FALSE(ctl.at_tip(2, hash_at)) << "stranded fold is not consulted";
}

// (d) STORE VERIFY: the set hash is cursor-specific, so the arm gate (equality
// vs the expected hash_serialized_2) refuses a store at the wrong height or a
// corrupt/foreign expect — the mechanism run_node uses to refuse to arm.
TEST(ReplayUtxoStoreVerify, HashIsCursorSpecificSoWrongCursorRefusesArm)
{
    TmpDir dir;
    ReplayUtxoFold fold;
    ASSERT_TRUE(fold.open(dir.sub("db")));
    auto cb1 = make_coinbase(1, {{100000, p2pkh(0x01)}});
    ASSERT_TRUE(fold.on_replay_block(1, fake_block_hash(1), make_block({cb1})));
    auto hA = fold.hash_serialized_2();
    ASSERT_TRUE(hA.has_value());

    auto cb2 = make_coinbase(2, {{50000, p2pkh(0x02)}});
    ASSERT_TRUE(fold.on_replay_block(2, fake_block_hash(2), make_block({cb2})));
    auto hB = fold.hash_serialized_2();
    ASSERT_TRUE(hB.has_value());

    EXPECT_NE(hA->hash.GetHex(), hB->hash.GetHex())
        << "hash_serialized_2 is cursor-specific: an expect for the earlier "
           "cursor no longer verifies once the store advanced => refuse to arm";
    EXPECT_NE(hB->hash.GetHex(), std::string(64, '0'))
        << "a corrupt/absent (all-zero) expect never matches a real store hash";
}

}  // namespace
