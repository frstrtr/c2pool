// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// NMC embedded AuxPoW header-feed golden KAT (issue #980).
//
// Locks the three compounding layers + the two consensus-gate defects that made
// the embedded NMC lane emit no work (AuxChainEmbedded::get_work_template()
// empty forever because the header chain never synced):
//
//   * parse_nmc_headers_message (headers_wire.hpp) — the AuxPoW-carrying parser
//     that recovers the merge-mining proof the shared 80-byte seam drops;
//   * D1 — optional-auxpow post-activation admission + own-PoW for plain headers
//     (check_activation_gate / connect_locked, header_chain.hpp);
//   * D2 — the legacy no-magic commitment branch in scan_mm_commitment;
//   * D3 — anchor-relative activation height (the fixture seeds h19150 as index 0,
//     so the real activation 19200 becomes index 50).
//
// Golden SSOT: nmc_headers_golden_h19150_h19460.hpp — real Namecoin MAINNET P2P
// 'headers' wire, captured 2026-08-28 from public peer 23.106.38.114:8334. 311
// entries / 252 with AuxPoW, spanning the activation crossing (19200), plain
// post-activation blocks (first 19204), marker auxpow, and legacy no-magic
// auxpow (first 19414). Hermetic — no network at test time.
//
// RED on unpatched master: parse_nmc_headers_message does not exist (compile
// red); and even stubbed, h19204 hits REJECT_MISSING_AUXPOW and h19414 hits the
// ABSENT-commitment reject. GREEN with the fix.
//
// Per-coin isolation: src/impl/nmc/ only. MUST appear in BOTH test/CMakeLists.txt
// AND the build.yml --target allowlist or it becomes a NOT_BUILT sentinel.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <optional>
#include <vector>

#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>
#include <core/opscript.hpp>
#include <core/target_utils.hpp>

#include "../coin/header_chain.hpp"
#include "../coin/headers_wire.hpp"
#include "../coin/header_sync.hpp"
#include "nmc_headers_golden_h19150_h19460.hpp"

#include <chrono>
#include <filesystem>
#include <map>
#include <string>
#include <unistd.h>

#include <core/leveldb_store.hpp>

namespace {

using nmc::coin::AuxPow;
using nmc::coin::BlockHeaderType;
using nmc::coin::HeaderChain;
using nmc::coin::MutableTransaction;
using nmc::coin::NMCChainParams;
using nmc::coin::WireHeader;
using nmc::coin::block_hash;
using nmc::coin::parse_nmc_headers_message;
using nmc::coin::pow_hash;

static uint256 hex256(const char* h) { uint256 u; u.SetHex(h); return u; }

// Pinned display-order block hashes at fixture landmarks (golden_pins.json /
// fixture_pins.json). SetHex(display) == block_hash(header) is proven by the
// sibling auxpow_wire_test genesis KAT, so the comparison is order-safe.
static const char* PIN_H19150 = "00000000000049abf4fc0e93296bacec92677e901440c47a6fa16f5ef6859012";
static const char* PIN_H19200 = "d8a7c3e01e1e95bcee015e6fcc7583a2ca60b79e5a3aa0a171eddd344ada903d";
static const char* PIN_H19204 = "000000000000122ff239e71146bf57aee28ad913931d672cd124255e91351660";
static const char* PIN_H19414 = "5fb89c3b18c27bc38d351d516177cbd3504c95ca0494cbbbbd52f2fb5f2ff1ec";
static const char* PIN_H19460 = "50a6a09a5567eab58a1c2fdd4965cfd271ddb420c467980bac8fef742954ec8a";

// Fixture-relative indices (fixture index 0 == real height 19150).
static constexpr size_t IDX_H19200 = 50;   // activation crossing (auxpow)
static constexpr size_t IDX_H19204 = 54;   // plain post-activation  (D1)
static constexpr size_t IDX_H19414 = 264;  // legacy no-magic auxpow (D2)

static std::vector<WireHeader> parse_golden() {
    return parse_nmc_headers_message(
        nmc::test::NMC_HEADERS_GOLDEN_H19150_H19460,
        nmc::test::NMC_HEADERS_GOLDEN_H19150_H19460_LEN);
}

// ── KAT-1: parser byte-faithfulness ───────────────────────────────────────
// 311 entries, 252 with AuxPoW; pinned landmark hashes; and a FULL-batch
// re-serialization round-trip (count + each header + optional AuxPoW + tx_count)
// that reproduces the captured payload byte-for-byte — proving the AuxPoW proof
// survives the parse intact, not merely the 80-byte base header.
TEST(NmcHeaderSyncGolden, ParserByteFaithful) {
    auto parsed = parse_golden();
    ASSERT_EQ(parsed.size(), 311u);

    size_t auxpow_count = 0;
    for (auto& wh : parsed) if (wh.auxpow) ++auxpow_count;
    EXPECT_EQ(auxpow_count, 252u);

    EXPECT_EQ(block_hash(parsed.front().header), hex256(PIN_H19150));
    EXPECT_EQ(block_hash(parsed[IDX_H19200].header), hex256(PIN_H19200));
    EXPECT_EQ(block_hash(parsed[IDX_H19204].header), hex256(PIN_H19204));
    EXPECT_EQ(block_hash(parsed[IDX_H19414].header), hex256(PIN_H19414));
    EXPECT_EQ(block_hash(parsed.back().header),  hex256(PIN_H19460));

    // Landmark version bits: plain vs auxpow.
    EXPECT_EQ(parsed[IDX_H19200].auxpow.has_value(), true);   // 0x10101
    EXPECT_EQ(parsed[IDX_H19204].auxpow.has_value(), false);  // 0x10001 plain
    EXPECT_EQ(parsed[IDX_H19414].auxpow.has_value(), true);   // 0x10101

    // Full-batch re-serialization == captured payload (byte-faithful round-trip).
    PackStream out;
    WriteCompactSize(out, parsed.size());
    for (auto& wh : parsed) {
        ::Serialize(out, wh.header);
        if (wh.auxpow)
            ::Serialize(out, *wh.auxpow);
        WriteCompactSize(out, 0);  // tx_count — always 0 in a 'headers' message
    }
    ASSERT_EQ(out.size(), nmc::test::NMC_HEADERS_GOLDEN_H19150_H19460_LEN);
    EXPECT_EQ(0, std::memcmp(out.data(),
                             nmc::test::NMC_HEADERS_GOLDEN_H19150_H19460,
                             out.size()));
}

// Params: mainnet() copy but activation ANCHOR-RELATIVE to the fixture (D3).
// fixture index 0 = real h19150, so real 19200 = index 50.
static NMCChainParams golden_params() {
    NMCChainParams p = NMCChainParams::mainnet();
    p.auxpow_activation_height = static_cast<int32_t>(IDX_H19200);  // = 50
    p.legacy_blocks_before     = static_cast<int32_t>(IDX_H19200);  // mainnet 19200 -> 50
    return p;
}

// ── KAT-2: admission crosses activation (locks L3 + D1 + D2 + D3) ──────────
// Feed all 311 real entries in order (auxpow via add_auxpow_header, plain via
// add_header). ALL must admit: the tip advances past the activation index, the
// plain post-activation block h19204 ADMITs (D1), the legacy no-magic auxpow
// block h19414 ADMITs (D2), and the tip lands on the pinned h19460.
TEST(NmcHeaderSyncGolden, AdmissionCrossesActivation) {
    HeaderChain chain(golden_params());
    auto parsed = parse_golden();

    int accepted = 0;
    for (auto& wh : parsed) {
        bool ok = wh.auxpow ? chain.add_auxpow_header(wh.header, *wh.auxpow)
                            : chain.add_header(wh.header);
        if (ok) ++accepted;
    }

    EXPECT_EQ(accepted, 311);
    EXPECT_EQ(chain.size(), 311u);
    EXPECT_EQ(chain.height(), 310u);          // index 310 == real h19460

    // D1: the plain post-activation header is in the chain (own-PoW admitted).
    EXPECT_TRUE(chain.has_header(hex256(PIN_H19204)));
    // D2: the legacy no-magic auxpow header is in the chain (commitment matched).
    EXPECT_TRUE(chain.has_header(hex256(PIN_H19414)));
    // activation crossing + tip.
    EXPECT_TRUE(chain.has_header(hex256(PIN_H19200)));
    auto tip = chain.tip();
    ASSERT_TRUE(tip.has_value());
    EXPECT_EQ(tip->block_hash, hex256(PIN_H19460));
}

// Contrast leg (D1 corrected optional-auxpow semantics): a plain-header COPY of a
// real auxpow block, re-fed after stripping the proof, is REJECTED — its plain
// header does NOT clear its own target (auxpow blocks demonstrate PoW on the
// parent, so the aux header hash exceeds its own bits). Proves the own-PoW gate
// is real, not a rubber stamp.
TEST(NmcHeaderSyncGolden, StrippedAuxpowPlainCopyFailsOwnPoW) {
    HeaderChain chain(golden_params());
    auto parsed = parse_golden();

    // Seed the chain up to just before the activation-crossing auxpow block.
    for (size_t i = 0; i < IDX_H19200; ++i)
        ASSERT_TRUE(chain.add_header(parsed[i].header));

    // Feed h19200's BASE header alone (auxpow dropped) via add_header: at/after
    // activation the gate ADMITs, but connect_locked's own-PoW check rejects it
    // because a merge-mined block's own hash does not clear its own target.
    ASSERT_TRUE(parsed[IDX_H19200].auxpow.has_value());
    EXPECT_FALSE(chain.add_header(parsed[IDX_H19200].header));
    EXPECT_FALSE(chain.has_header(hex256(PIN_H19200)));

    // And the real path (with the proof) admits it — same header, real AuxPoW.
    EXPECT_TRUE(chain.add_auxpow_header(parsed[IDX_H19200].header,
                                        *parsed[IDX_H19200].auxpow));
    EXPECT_TRUE(chain.has_header(hex256(PIN_H19200)));
}

// ── KAT-3: is_synced() flips (locks the 24h wall-clock gate, no time bomb) ──
// A capture from 2011 can never assert is_synced()==true off static fixtures
// (DEFAULT_MAX_TIP_AGE = 24h). Instead: after KAT-2 the tip is stale (2011
// timestamp) so is_synced()==false; append ONE synthetic auxpow header with
// timestamp = now and a test-built valid four-leg proof at easy bits, and
// is_synced() must flip to true.
// ---------------------------------------------------------------------------
// Minimal self-contained proof builder (mirrors the auxpow_merkle_test helpers,
// replicated here to keep this KAT independent).
using nmc::coin::TxIn;
using nmc::coin::TxOut;
using nmc::coin::parent_coinbase_txid;
using nmc::coin::aux_merkle_root;

static uint256 leaf_of(unsigned char b) { uint256 u; u.SetNull(); *(u.begin()) = b; return u; }
static uint256 combine(const uint256& l, const uint256& r) {
    PackStream ps; ps << l; ps << r;
    return Hash(std::span<const unsigned char>(
        reinterpret_cast<const unsigned char*>(ps.data()), ps.size()));
}
static void put_le32(std::vector<unsigned char>& v, uint32_t x) {
    v.push_back(uint8_t(x & 0xff));       v.push_back(uint8_t((x >> 8) & 0xff));
    v.push_back(uint8_t((x >> 16) & 0xff)); v.push_back(uint8_t((x >> 24) & 0xff));
}
static std::vector<unsigned char> root_reversed(uint256 r) {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(r.begin());
    std::vector<unsigned char> v(p, p + uint256::BYTES);
    std::reverse(v.begin(), v.end());
    return v;
}
static const unsigned char MM_MAGIC[4] = {0xfa, 0xbe, 'm', 'm'};
static std::vector<unsigned char> mm_script(const std::vector<unsigned char>& rr,
                                            uint32_t size, uint32_t nonce) {
    std::vector<unsigned char> s = {0x03, 0x11, 0x22, 0x33};
    s.insert(s.end(), MM_MAGIC, MM_MAGIC + 4);
    s.insert(s.end(), rr.begin(), rr.end());
    put_le32(s, size); put_le32(s, nonce);
    return s;
}
static MutableTransaction coinbase_with_script(const std::vector<unsigned char>& script) {
    MutableTransaction tx; tx.version = 1; tx.locktime = 0;
    TxIn in; in.prevout.hash.SetNull(); in.prevout.index = 0xffffffffu;
    in.scriptSig = OPScript(script.data(), script.data() + script.size());
    in.sequence = 0xffffffffu; tx.vin.push_back(in);
    TxOut out; out.value = 5000000000LL; tx.vout.push_back(out);
    tx.vin[0].scriptWitness.stack.assign(1, std::vector<unsigned char>(32, 0x00));
    return tx;
}
static AuxPow complete_proof(uint256 aux, uint32_t parent_own_bits) {
    uint256 sib  = leaf_of(0x55);
    uint256 root = combine(aux, sib);
    auto    script = mm_script(root_reversed(root), 2, 1);
    AuxPow ap;
    ap.parent_coinbase     = coinbase_with_script(script);
    ap.chain_merkle_branch = {sib};
    ap.chain_merkle_index  = 0;
    uint256 cbid = parent_coinbase_txid(ap.parent_coinbase);
    uint256 sib2 = leaf_of(0x77);
    ap.parent_coinbase_branch = {sib2};
    ap.parent_coinbase_index  = 0;
    ap.parent_header.m_merkle_root = combine(cbid, sib2);
    ap.parent_header.m_bits        = parent_own_bits;
    return ap;
}
static bool mine_parent(AuxPow& ap, const uint256& target) {
    for (uint32_t n = 0; n < 200000u; ++n) {
        ap.parent_header.m_nonce = n;
        if (!(pow_hash(ap.parent_header) > target)) return true;
    }
    return false;
}

TEST(NmcHeaderSyncGolden, IsSyncedFlipsOnFreshAuxpowTip) {
    HeaderChain chain(golden_params());
    auto parsed = parse_golden();
    for (auto& wh : parsed) {
        if (wh.auxpow) chain.add_auxpow_header(wh.header, *wh.auxpow);
        else           chain.add_header(wh.header);
    }
    ASSERT_EQ(chain.height(), 310u);

    // Off the 2011 fixtures the tip is far older than 24h -> NOT synced.
    EXPECT_FALSE(chain.is_synced());

    // A FRESH auxpow tip, on a regtest chain (minimum difficulty, so the
    // test can mine it): from its 2011 genesis (not synced) to a header
    // timed now (synced).
    HeaderChain rt(NMCChainParams::regtest());
    ASSERT_TRUE(rt.add_header(NMCChainParams::regtest_genesis_header()));
    EXPECT_FALSE(rt.is_synced());
    const uint32_t aux_bits = 0x207fffffu;   // the regtest pow limit
    BlockHeaderType h{};
    h.m_version        = 0x10100;            // auxpow flag set, chain_id 1
    h.m_previous_block = rt.tip()->block_hash;
    h.m_timestamp      = static_cast<uint32_t>(std::time(nullptr));
    h.m_bits           = aux_bits;
    h.m_nonce          = 0;
    uint256 aux = block_hash(h);
    AuxPow ap = complete_proof(aux, /*parent_own_bits=*/0x1d00ffffu);
    ASSERT_TRUE(mine_parent(ap, chain::bits_to_target(aux_bits)));

    ASSERT_TRUE(rt.add_auxpow_header(h, ap));
    EXPECT_EQ(rt.height(), 1u);
    EXPECT_EQ(rt.tip()->block_hash, aux);

    // Fresh tip timestamp -> synced flips true. (Locks the 24h wall-clock gate
    // WITHOUT a static-fixture time bomb.)
    EXPECT_TRUE(rt.is_synced());
}

// ── A header's own chain id: namecoin-core CheckAuxPowProofOfWork ──────────
// With fStrictChainId (main, regtest), a header that is not legacy (full
// version 1) carries chain id 0x0001 in its version bits 16 and up, with or
// without an AuxPoW; without fStrictChainId (testnet) any id is taken.
static bool mined_child_admitted(const NMCChainParams& params, uint32_t version, bool with_auxpow) {
    HeaderChain rt(params);
    if (!rt.add_header(NMCChainParams::regtest_genesis_header())) return false;
    const uint32_t bits = 0x207fffffu;   // the regtest pow limit
    const uint256 target = chain::bits_to_target(bits);
    BlockHeaderType h{};
    h.m_version        = version;
    h.m_previous_block = rt.tip()->block_hash;
    h.m_timestamp      = static_cast<uint32_t>(std::time(nullptr));
    h.m_bits           = bits;
    h.m_nonce          = 0;
    bool admitted;
    if (with_auxpow) {
        AuxPow ap = complete_proof(block_hash(h), /*parent_own_bits=*/0x1d00ffffu);
        if (!mine_parent(ap, target)) return false;
        admitted = rt.add_auxpow_header(h, ap);
    } else {
        while (pow_hash(h) > target) ++h.m_nonce;
        admitted = rt.add_header(h);
    }
    EXPECT_EQ(rt.height(), admitted ? 1u : 0u);
    return admitted;
}

TEST(NmcHeaderSyncGolden, AHeaderCarriesThisChainsId) {
    struct Case { uint32_t version; bool auxpow; bool strict_admits; };
    const Case cases[] = {
        {0x00010101u, true,  true},    // chain id 1, AuxPoW
        {0x00020101u, true,  false},   // chain id 2, AuxPoW
        {0x00000101u, true,  false},   // chain id 0, AuxPoW
        {0x00010001u, false, true},    // chain id 1, own proof of work
        {0x00620001u, false, false},   // chain id 0x62
        {0x00000004u, false, false},   // chain id 0, version 4
        {0x00000002u, false, false},   // chain id 0, version 2
        {0x00000001u, false, true},    // legacy: full version 1
    };
    for (const auto& c : cases) {
        NMCChainParams strict = NMCChainParams::regtest();
        // The chain-id rule alone: regtest's late-legacy rule (no legacy
        // header from height 0) would refuse the legacy row's child.
        strict.legacy_blocks_before = -1;
        ASSERT_TRUE(strict.strict_chain_id);
        ASSERT_EQ(strict.aux_chain_id, 1);
        NMCChainParams any = strict;
        any.strict_chain_id = false;
        EXPECT_EQ(mined_child_admitted(strict, c.version, c.auxpow), c.strict_admits)
            << "strict, version 0x" << std::hex << c.version;
        EXPECT_TRUE(mined_child_admitted(any, c.version, c.auxpow))
            << "not strict, version 0x" << std::hex << c.version;
    }
    EXPECT_TRUE(NMCChainParams::mainnet().strict_chain_id);
    EXPECT_FALSE(NMCChainParams::testnet().strict_chain_id);

    // The id is nVersion / VERSION_CHAIN_START, as namecoin-core's GetChainId
    // (division, truncating toward zero), also for a negative version.
    const auto id_of = [](uint32_t version) {
        BlockHeaderType h{};
        h.m_version = version;
        return nmc::coin::version_chain_id(h);
    };
    EXPECT_EQ(id_of(0x00010104u), 1);
    EXPECT_EQ(id_of(0x0001ffffu), 1);
    EXPECT_EQ(id_of(0x00020000u), 2);
    EXPECT_EQ(id_of(0x20000000u), 0x2000);
    EXPECT_EQ(id_of(0xffff0001u), 0);        // -65535 / 65536
    EXPECT_EQ(id_of(0xfffe0000u), -2);       // -131072 / 65536
    EXPECT_EQ(id_of(0x80010000u), -32767);
}

// ── The tip-age rule: the tip-age part of Namecoin Core's IsInitialBlockDownload
// Synced unless the tip's timestamp is more than 86400 s before the clock
// (the age is signed). A tip dated more than 7200 s after the clock (a header
// Core refuses as "time-too-new") is not synced; a tip up to 7200 s ahead is.
TEST(NmcHeaderSyncGolden, TipAgeRuleIsCoresIbdRule) {
    constexpr int64_t CLOCK = 1'800'000'000;
    constexpr int64_t DAY = 86'400;
    EXPECT_TRUE(HeaderChain::synced_at(CLOCK, static_cast<uint32_t>(CLOCK + 15)));
    EXPECT_TRUE(HeaderChain::synced_at(CLOCK, static_cast<uint32_t>(CLOCK + 7'200)));
    EXPECT_FALSE(HeaderChain::synced_at(CLOCK, static_cast<uint32_t>(CLOCK + 7'201)));
    EXPECT_TRUE(HeaderChain::synced_at(CLOCK, static_cast<uint32_t>(CLOCK)));
    EXPECT_TRUE(HeaderChain::synced_at(CLOCK, static_cast<uint32_t>(CLOCK - DAY)));
    EXPECT_FALSE(HeaderChain::synced_at(CLOCK, static_cast<uint32_t>(CLOCK - DAY - 1)));
    EXPECT_FALSE(HeaderChain::synced_at(CLOCK, 0xffffffffu));
    EXPECT_FALSE(HeaderChain::synced_at(CLOCK, 0u));
}

// A regtest chain whose tip is one AuxPoW header timed `time`.
static void auxpow_tip_at(HeaderChain& rt, uint32_t time) {
    ASSERT_TRUE(rt.add_header(NMCChainParams::regtest_genesis_header()));
    const uint32_t aux_bits = 0x207fffffu;   // the regtest pow limit
    BlockHeaderType h{};
    h.m_version        = 0x10100;            // auxpow flag set, chain_id 1
    h.m_previous_block = rt.tip()->block_hash;
    h.m_timestamp      = time;
    h.m_bits           = aux_bits;
    h.m_nonce          = 0;
    AuxPow ap = complete_proof(block_hash(h), /*parent_own_bits=*/0x1d00ffffu);
    ASSERT_TRUE(mine_parent(ap, chain::bits_to_target(aux_bits)));
    ASSERT_TRUE(rt.add_auxpow_header(h, ap));
    ASSERT_EQ(rt.height(), 1u);
}

TEST(NmcHeaderSyncGolden, IsSyncedOnATipAheadOfTheClock) {
    const int64_t wall_clock = static_cast<int64_t>(std::time(nullptr));
    HeaderChain ahead(NMCChainParams::regtest());
    ASSERT_NO_FATAL_FAILURE(auxpow_tip_at(ahead, static_cast<uint32_t>(wall_clock + 15)));
    EXPECT_TRUE(ahead.is_synced()) << "a tip 15 s ahead of the clock";

    HeaderChain two_hours(NMCChainParams::regtest());
    ASSERT_NO_FATAL_FAILURE(auxpow_tip_at(two_hours, static_cast<uint32_t>(wall_clock + 7'200 - 15)));
    EXPECT_TRUE(two_hours.is_synced()) << "a tip 7185 s ahead of the clock";

    HeaderChain three_hours(NMCChainParams::regtest());
    ASSERT_NO_FATAL_FAILURE(auxpow_tip_at(three_hours, static_cast<uint32_t>(wall_clock + 3 * 60 * 60)));
    EXPECT_FALSE(three_hours.is_synced()) << "a tip 3 h ahead of the clock";

    HeaderChain behind(NMCChainParams::regtest());
    ASSERT_NO_FATAL_FAILURE(auxpow_tip_at(behind, static_cast<uint32_t>(wall_clock - 86'400 - 60)));
    EXPECT_FALSE(behind.is_synced()) << "a tip 86460 s behind";
}


// ── Header sync over the merged-mining broadcaster (btc.voidbind canary,
// 2026-11-30: ~5 getheaders a second to 10 peers, ~20 MB/s) ────────────────

// Feeds one parsed 'headers' batch as main_btc's sink does; the new headers.
static int take_batch(HeaderChain& chain, const std::vector<WireHeader>& batch) {
    return chain.add_headers(batch);
}

// A header already stored is answered before its proof is checked: a batch a
// second peer re-sends verifies nothing.
TEST(NmcHeaderSyncGolden, DuplicateBatchDoesNoAuxpowVerify) {
    HeaderChain chain(golden_params());
    const auto batch = parse_golden();
    EXPECT_EQ(take_batch(chain, batch), 311);
    EXPECT_EQ(chain.auxpow_checks(), 252u) << "one verify per AuxPoW header";
    EXPECT_EQ(take_batch(chain, batch), 0);
    EXPECT_EQ(chain.auxpow_checks(), 252u) << "the duplicate batch verified nothing";
}

// The locator as the full walk of the tip's ancestry builds it (BIP 31-style).
static std::vector<uint256> walked_locator(const HeaderChain& chain) {
    std::vector<uint256> ancestry;
    auto e = chain.tip();
    while (e) {
        ancestry.push_back(e->block_hash);
        if (e->height == 0) break;
        e = chain.get_header(e->header.m_previous_block);
    }
    std::vector<uint256> loc;
    int64_t step = 1;
    for (size_t i = 0; i < ancestry.size(); i += static_cast<size_t>(step)) {
        loc.push_back(ancestry[i]);
        if (loc.size() > 10) step *= 2;
    }
    if (!ancestry.empty() && loc.back() != ancestry.back()) loc.push_back(ancestry.back());
    return loc;
}

// A synthetic AuxPoW header on `prev` (easy aux bits), `salt` keeping siblings apart.
static std::pair<BlockHeaderType, AuxPow> aux_child(const uint256& prev, uint32_t salt) {
    const uint32_t aux_bits = 0x207fffffu;
    BlockHeaderType h{};
    h.m_version        = 0x10100;
    h.m_previous_block = prev;
    h.m_timestamp      = 1700000000u + salt;
    h.m_bits           = aux_bits;
    h.m_nonce          = salt;
    AuxPow ap = complete_proof(block_hash(h), 0x1d00ffffu);
    EXPECT_TRUE(mine_parent(ap, chain::bits_to_target(aux_bits)));
    return {h, ap};
}

// get_locator keeps the best chain by height between calls: after more
// headers, and across a reorg onto a heavier branch, it equals the full walk.
TEST(NmcHeaderSyncGolden, LocatorMatchesFullWalkAcrossBatchesAndReorg) {
    HeaderChain chain(golden_params());
    const auto batch = parse_golden();
    const std::vector<WireHeader> first(batch.begin(), batch.begin() + 100);
    ASSERT_EQ(take_batch(chain, first), 100);
    EXPECT_EQ(chain.get_locator(), walked_locator(chain));
    const uint64_t steps_first = chain.locator_walk_steps();
    EXPECT_EQ(steps_first, 100u) << "the first call walks the chain once";
    EXPECT_EQ(chain.get_locator(), walked_locator(chain));
    EXPECT_EQ(chain.locator_walk_steps(), steps_first) << "an unchanged tip is a cache hit: no walk";
    ASSERT_EQ(take_batch(chain, batch), 211);
    const auto loc = chain.get_locator();
    EXPECT_EQ(chain.locator_walk_steps() - steps_first, 212u)
        << "only the 211 new headers and the one where they meet the cache";
    EXPECT_EQ(loc, walked_locator(chain));
    EXPECT_EQ(loc.front(), hex256(PIN_H19460));
    EXPECT_EQ(loc.back(), hex256(PIN_H19150)) << "the chain root anchors it";
    const uint64_t steps_now = chain.locator_walk_steps();
    EXPECT_EQ(chain.get_locator(), loc) << "an unchanged tip answers the same";
    EXPECT_EQ(chain.locator_walk_steps(), steps_now);

    // A reorg, on a regtest chain (minimum difficulty: the test mines it):
    // 40 headers, then branch A (3 headers) and a heavier branch B (5) from
    // its tip.
    HeaderChain rt(NMCChainParams::regtest());
    ASSERT_TRUE(rt.add_header(NMCChainParams::regtest_genesis_header()));
    uint256 prev = rt.tip()->block_hash;
    for (uint32_t i = 1; i <= 40; ++i) {
        auto [h, ap] = aux_child(prev, i);
        ASSERT_TRUE(rt.add_auxpow_header(h, ap));
        prev = block_hash(h);
    }
    EXPECT_EQ(rt.get_locator(), walked_locator(rt));
    const uint256 fork = rt.tip()->block_hash;
    for (uint32_t i = 1; i <= 3; ++i) {
        auto [h, ap] = aux_child(prev, 100 + i);
        ASSERT_TRUE(rt.add_auxpow_header(h, ap));
        prev = block_hash(h);
    }
    const uint256 tip_a = prev;
    EXPECT_EQ(rt.tip()->block_hash, tip_a);
    EXPECT_EQ(rt.get_locator(), walked_locator(rt));
    prev = fork;
    for (uint32_t i = 1; i <= 5; ++i) {
        auto [h, ap] = aux_child(prev, 200 + i);
        ASSERT_TRUE(rt.add_auxpow_header(h, ap));
        prev = block_hash(h);
    }
    ASSERT_EQ(rt.tip()->block_hash, prev) << "the heavier branch is the tip";
    const auto after = rt.get_locator();
    EXPECT_EQ(after, walked_locator(rt));
    EXPECT_EQ(std::count(after.begin(), after.end(), tip_a), 0) << "no hash of the old branch";
}

// The merged-mining broadcaster, as HeaderSync calls it: 10 connected peers.
struct FakeBroadcaster {
    std::vector<std::string> peers{"p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9"};
    int all_peer_asks{0};
    std::vector<std::string> targeted;   // the peer of each targeted ask
    void request_headers(const std::vector<uint256>&, const uint256&) { ++all_peer_asks; }
    std::string request_headers_targeted(const std::vector<uint256>&, const uint256&, size_t idx,
                                         const std::string& key = std::string()) {
        if (peers.empty()) return {};
        std::string pick = peers[idx % peers.size()];
        for (const auto& p : peers)
            if (!key.empty() && p == key) pick = p;
        targeted.push_back(pick);
        return pick;
    }
    std::vector<std::string> ready_peers(uint64_t) const { return peers; }
    size_t asks() const { return targeted.size() + static_cast<size_t>(all_peer_asks) * peers.size(); }
};

using Sync = nmc::coin::HeaderSync<FakeBroadcaster>;

// The getheaders a headers batch causes: exactly one after a full batch with
// new headers (to its sender), none after a short batch, none after an
// all-duplicate batch; the tick asks one peer while catching up, none while an
// ask is unanswered and the chain grows, another at once when the peer asked
// is gone, and every peer once synced.
TEST(NmcHeaderSyncGolden, GetheadersPerBatch) {
    using namespace std::chrono_literals;
    HeaderChain chain(golden_params());
    FakeBroadcaster b;
    Sync sync(&b);
    const auto locator = [&chain] { return chain.get_locator(); };
    auto t = Sync::Clock::time_point{} + 1h;

    // Catching up: one peer per tick, none while its ask is unanswered.
    EXPECT_EQ(sync.tick(locator, /*synced=*/false, chain.height(), t), "p0");
    EXPECT_EQ(b.asks(), 1u);
    EXPECT_EQ(sync.tick(locator, false, chain.height(), t + 5s), "");
    EXPECT_EQ(b.asks(), 1u) << "no second peer while p0's ask is out";

    // p0 answers with new headers. A full batch (MAX_HEADERS; the fixture's
    // 311 headers stand in for it) asks p0 again, once.
    const auto batch = parse_golden();
    const int acc = take_batch(chain, batch);
    ASSERT_EQ(acc, 311);
    EXPECT_EQ(sync.taken("p0", acc, Sync::MAX_HEADERS, locator, chain.height(), t + 6s), "p0");
    EXPECT_EQ(b.asks(), 2u) << "exactly one getheaders after a full batch with new headers";

    // The same batch from the other nine peers: all duplicates, no asks.
    for (int i = 1; i < 10; ++i) {
        const std::string peer = "p" + std::to_string(i);
        const int dup = take_batch(chain, batch);
        EXPECT_EQ(dup, 0);
        EXPECT_EQ(sync.taken(peer, dup, Sync::MAX_HEADERS, locator, chain.height(), t + 7s), "");
    }
    EXPECT_EQ(b.asks(), 2u) << "no getheaders after an all-duplicate batch";
    EXPECT_EQ(b.all_peer_asks, 0) << "nothing went to every peer while catching up";

    // p0's answer is short (it has no more): no ask, though it was new.
    EXPECT_EQ(sync.taken("p0", 5, 5, locator, chain.height(), t + 8s), "");
    EXPECT_EQ(b.asks(), 2u) << "a short batch asks nothing (Core: the peer has no more)";
    EXPECT_EQ(sync.outstanding(t + 8s), 0u);
    EXPECT_EQ(sync.tick(locator, false, chain.height(), t + 10s), "p1") << "round robin";
    EXPECT_EQ(b.asks(), 3u);

    // p1 disconnects with its ask out: the next tick asks another peer.
    b.peers.erase(b.peers.begin() + 1);
    const std::string next = sync.tick(locator, false, chain.height(), t + 15s);
    EXPECT_FALSE(next.empty()) << "the ask to a peer that is gone frees the tick at once";
    EXPECT_NE(next, "p1");

    // Synced: the tick asks every peer, once.
    EXPECT_EQ(sync.tick(locator, /*synced=*/true, chain.height(), t + 5min), "*");
    EXPECT_EQ(b.all_peer_asks, 1);
}

// The stall rule: a peer that keeps answering full batches with something
// new in them but never grows the best chain (headers off the best chain)
// holds the sync only until STALL_TIME; then another peer is asked and the
// first gets no follow-up. A peer that grows the chain, however slowly
// (one batch a STALL_TIME), is never set aside.
TEST(NmcHeaderSyncGolden, StalledSenderIsReplaced) {
    using namespace std::chrono_literals;
    FakeBroadcaster b;
    Sync sync(&b);
    const auto locator = [] { return std::vector<uint256>{}; };
    const uint32_t h = 1000;
    auto t0 = Sync::Clock::time_point{} + 1h;
    ASSERT_EQ(sync.tick(locator, false, h, t0), "p0");

    std::string other;
    auto t = t0;
    for (int i = 1; i <= 8 && other.empty(); ++i) {
        t = t0 + std::chrono::seconds(5 * i);
        // p0 answers every 5 s with new headers, the height unchanged.
        const std::string again = sync.taken("p0", 7, Sync::MAX_HEADERS, locator, h, t);
        const std::string ticked = sync.tick(locator, false, h, t);
        if (!ticked.empty()) other = ticked;
        else EXPECT_EQ(again, "p0") << "before the stall p0 keeps the sync";
    }
    EXPECT_EQ(other, "p1") << "another peer is asked";
    EXPECT_LE(t - t0, Sync::STALL_TIME + 5s) << "within one tick of STALL_TIME";
    EXPECT_EQ(sync.stalls(), 1u);
    EXPECT_EQ(sync.taken("p0", 7, Sync::MAX_HEADERS, locator, h, t + 1s), "")
        << "the stalled peer gets no follow-up";
    EXPECT_EQ(sync.tick(locator, false, h, t + Sync::STALL_TIME + 2s), "p2")
        << "p1 did not grow the chain either: set aside in turn";

    // A slow peer that grows the chain is kept.
    FakeBroadcaster b2;
    Sync slow(&b2);
    auto s = Sync::Clock::time_point{} + 2h;
    uint32_t height = 1000;
    ASSERT_EQ(slow.tick(locator, false, height, s), "p0");
    for (int i = 1; i <= 10; ++i) {
        const auto at = s + std::chrono::seconds(25 * i);
        height += 2000;
        EXPECT_EQ(slow.taken("p0", 2000, Sync::MAX_HEADERS, locator, height, at), "p0");
        EXPECT_EQ(slow.tick(locator, false, height, at + 1s), "");
    }
    EXPECT_EQ(slow.stalls(), 0u);
}


// ── Header rules (namecoin-core pow.cpp / validation.cpp): every header's
// nBits is a target in range, a plain header's own proof of work meets it at
// every height, and nBits is what GetNextWorkRequired asks on the header's
// own branch. ──────────────────────────────────────────────────────────────

// A plain header's nonce searched until its own proof of work meets its bits.
static void mine_plain(BlockHeaderType& h) {
    const uint256 target = chain::bits_to_target(h.m_bits);
    for (uint32_t n = 0; n < 50000000u; ++n) {
        h.m_nonce = n;
        if (!(pow_hash(h) > target)) return;
    }
    ADD_FAILURE() << "no nonce";
}

static BlockHeaderType plain_on(const uint256& prev, uint32_t time, uint32_t bits, uint32_t salt = 0) {
    BlockHeaderType h{};
    h.m_version        = 1;
    h.m_previous_block = prev;
    h.m_merkle_root    = leaf_of(static_cast<unsigned char>(salt));
    h.m_timestamp      = time;
    h.m_bits           = bits;
    mine_plain(h);
    return h;
}

TEST(NmcHeaderRules, EveryPlainHeaderIsProofChecked) {
    HeaderChain chain(golden_params());
    const auto batch = parse_golden();
    ASSERT_FALSE(batch[1].auxpow.has_value()) << "h19151 is a plain header";
    ASSERT_TRUE(chain.add_header(batch[0].header));
    const uint256 root = chain.tip()->block_hash;

    // h19151's fields with another nonce: its nBits are the required ones,
    // its hash does not meet them.
    BlockHeaderType no_work = batch[1].header;
    no_work.m_nonce ^= 0x5a5a5a5au;
    ASSERT_TRUE(pow_hash(no_work) > chain::bits_to_target(no_work.m_bits));
    EXPECT_FALSE(chain.add_header(no_work));

    // nBits claiming a target of 1.
    BlockHeaderType tiny_target = batch[1].header;
    tiny_target.m_bits = 0x01010000u;
    EXPECT_FALSE(chain.add_header(tiny_target));
    EXPECT_EQ(chain.tip()->block_hash, root) << "the tip is unchanged";
    EXPECT_EQ(chain.height(), 0u);

    EXPECT_TRUE(chain.add_header(batch[1].header)) << "the real h19151";
}

// Params whose chains the test mines: interval 4, an easy pow limit, the
// auxpow start at `auxpow_start`.
static NMCChainParams small_interval_params(int32_t auxpow_start) {
    NMCChainParams p = NMCChainParams::mainnet();
    p.target_timespan = 4 * 600;
    p.pow_limit.SetHex("7fffff0000000000000000000000000000000000000000000000000000000000");
    p.auxpow_activation_height = auxpow_start;
    return p;
}

TEST(NmcHeaderRules, ClaimedTargetIsInRange) {
    using nmc::coin::derive_target;
    const auto p = golden_params();
    EXPECT_TRUE(derive_target(0x1d00ffffu, p.pow_limit).has_value()) << "the pow limit itself";
    EXPECT_FALSE(derive_target(0x1e00ffffu, p.pow_limit).has_value()) << "above the pow limit";
    EXPECT_FALSE(derive_target(0x04923456u, p.pow_limit).has_value()) << "negative";
    EXPECT_FALSE(derive_target(0xff123456u, p.pow_limit).has_value()) << "overflow";
    EXPECT_FALSE(derive_target(0u, p.pow_limit).has_value()) << "zero";

    const auto batch = parse_golden();
    // As a chain's root (no parent, so no nBits rule): only the range check.
    for (uint32_t bits : {0x1e00ffffu, 0x04923456u, 0xff123456u, 0u}) {
        HeaderChain empty(p);
        BlockHeaderType root = batch[0].header;
        root.m_bits = bits;
        EXPECT_FALSE(empty.add_header(root)) << "root " << std::hex << bits;
        EXPECT_EQ(empty.size(), 0u);
    }
    // A root whose hash meets the target its nBits claim, above an easy pow
    // limit: refused by the range check alone.
    {
        HeaderChain empty(small_interval_params(0));
        const BlockHeaderType over = plain_on(uint256(), 1600000000u, 0x2100ffffu);
        ASSERT_FALSE(pow_hash(over) > chain::bits_to_target(over.m_bits));
        EXPECT_FALSE(empty.add_header(over)) << "a mined root above the pow limit";
        EXPECT_EQ(empty.size(), 0u);
    }

    HeaderChain chain(p);
    for (size_t i = 0; i < 50; ++i)   // up to the auxpow start (fixture index 50)
        ASSERT_TRUE(chain.add_header(batch[i].header));
    ASSERT_TRUE(batch[50].auxpow.has_value());
    for (uint32_t bits : {0x1e00ffffu, 0x04923456u, 0xff123456u, 0u}) {
        BlockHeaderType plain = batch[50].header;
        plain.m_bits = bits;
        EXPECT_FALSE(chain.add_header(plain)) << std::hex << bits;
        BlockHeaderType aux = batch[50].header;
        aux.m_bits = bits;
        const uint64_t checks = chain.auxpow_checks();
        EXPECT_FALSE(chain.add_auxpow_header(aux, *batch[50].auxpow)) << std::hex << bits;
        EXPECT_EQ(chain.auxpow_checks(), checks) << "refused before its proof is checked";
    }
    EXPECT_EQ(chain.height(), 49u);
}

TEST(NmcHeaderRules, NbitsCheckedBeforeTheProof) {
    HeaderChain chain(golden_params());
    const auto batch = parse_golden();
    for (size_t i = 0; i < 50; ++i)
        ASSERT_TRUE(chain.add_header(batch[i].header));
    // h19200 (AuxPoW) with in-range nBits that are not the required ones.
    BlockHeaderType other = batch[50].header;
    other.m_bits = 0x1b00ffffu;
    ASSERT_NE(other.m_bits, batch[49].header.m_bits);
    EXPECT_FALSE(chain.add_auxpow_header(other, *batch[50].auxpow));
    EXPECT_EQ(chain.auxpow_checks(), 0u) << "no proof checked";
    EXPECT_TRUE(chain.add_auxpow_header(batch[50].header, *batch[50].auxpow));
    EXPECT_EQ(chain.auxpow_checks(), 1u);
}

// The retarget window's first block is `interval - 1` blocks back below the
// auxpow start and `interval` blocks back from it (namecoin-core
// GetNextWorkRequired), judged on the chain's own blocks.
TEST(NmcHeaderRules, RetargetWindowFollowsTheAuxpowStart) {
    const auto p = small_interval_params(/*auxpow_start=*/8);
    auto back3 = p; back3.auxpow_activation_height = -1;   // always interval - 1
    auto back4 = p; back4.auxpow_activation_height = 0;    // interval once past the first
    HeaderChain chain(p);
    std::vector<nmc::coin::IndexEntry> entries;   // by height
    const uint32_t t0 = 1600000000u;
    auto add_entry = [&](const BlockHeaderType& h) {
        nmc::coin::IndexEntry e;
        e.header = h;
        e.block_hash = block_hash(h);
        e.height = static_cast<uint32_t>(entries.size());
        entries.push_back(e);
    };
    auto expected = [&](const NMCChainParams& q, uint32_t time) {
        const auto& tip = entries.back();
        return nmc::coin::get_next_work_required(
            [&](uint32_t h) -> std::optional<nmc::coin::IndexEntry> {
                if (h >= entries.size()) return std::nullopt;
                return entries[h];
            },
            tip.height, tip.header.m_bits, tip.header.m_timestamp, time, q);
    };
    const BlockHeaderType root = plain_on(uint256(), t0, 0x2000ffffu);
    ASSERT_TRUE(chain.add_header(root));
    add_entry(root);
    const uint32_t gaps[] = {600, 300, 900, 1200, 200, 700, 1500, 400, 1000, 800, 650, 350};
    uint32_t t = t0;
    for (uint32_t height = 1; height <= 12; ++height) {
        t += gaps[height - 1];
        const uint32_t want = expected(p, t);
        if (height == 8 || height == 12) {
            const uint32_t b3 = expected(back3, t), b4 = expected(back4, t);
            ASSERT_NE(b3, b4) << "height " << height << ": the two windows differ";
            EXPECT_EQ(want, height == 8 ? b3 : b4)
                << "height " << height << ": interval - 1 below the auxpow start, interval from it";
            const uint32_t wrong = height == 8 ? b4 : b3;
            EXPECT_FALSE(chain.add_header(plain_on(entries.back().block_hash, t, wrong, 99)))
                << "height " << height;
        }
        const BlockHeaderType h = plain_on(entries.back().block_hash, t, want);
        ASSERT_TRUE(chain.add_header(h)) << "height " << height;
        add_entry(h);
        if (height % 4 != 0) {
            EXPECT_FALSE(chain.add_header(plain_on(entries[height - 1].block_hash, t, 0x2000fffeu, 7)))
                << "height " << height << ": between retargets nBits repeat the parent's";
        }
    }
    EXPECT_EQ(chain.height(), 12u);
}

// The first retarget keeps the short window (interval - 1) even at or after
// the auxpow start: namecoin-core takes the full window only once the tip is
// past the first interval (tip + 1 > interval).
TEST(NmcHeaderRules, FirstRetargetKeepsTheShortWindow) {
    const auto p = small_interval_params(/*auxpow_start=*/0);
    HeaderChain chain(p);
    const uint32_t t0 = 1600000000u;
    std::vector<BlockHeaderType> hs;
    hs.push_back(plain_on(uint256(), t0, 0x2000ffffu));
    ASSERT_TRUE(chain.add_header(hs.back()));
    const uint32_t times[] = {t0 + 300, t0 + 500, t0 + 700};   // heights 1..3: a short period
    for (uint32_t t : times) {
        hs.push_back(plain_on(block_hash(hs.back()), t, 0x2000ffffu));
        ASSERT_TRUE(chain.add_header(hs.back()));
    }
    // Height 4: the window is heights 0..3 (3 blocks back from the tip).
    const uint32_t t4 = t0 + 900;
    const uint32_t want = nmc::coin::calculate_next_work_required(0x2000ffffu, t0 + 700, t0, p);
    ASSERT_NE(want, 0x2000ffffu) << "a short period retargets";
    EXPECT_FALSE(chain.add_header(plain_on(block_hash(hs.back()), t4, 0x2000ffffu, 9)))
        << "the tip's nBits are not the retarget";
    EXPECT_TRUE(chain.add_header(plain_on(block_hash(hs.back()), t4, want)));
}

// The minimum-difficulty rule (testnet): from min_difficulty_since, a block
// more than 2x the target spacing after its parent, or timed before it, is at
// the pow limit; any other repeats the last block not at the pow limit.
TEST(NmcHeaderRules, MinimumDifficultyRules) {
    NMCChainParams p = NMCChainParams::testnet();
    p.pow_limit.SetHex("7fffff0000000000000000000000000000000000000000000000000000000000");
    const uint32_t kLimit = 0x207fffffu, kH = 0x2000ffffu;
    const uint32_t t0 = 1600000000u;
    p.min_difficulty_since = t0 + 5000;
    HeaderChain chain(p);
    BlockHeaderType prev = plain_on(uint256(), t0, kH);
    ASSERT_TRUE(chain.add_header(prev));
    auto step = [&](uint32_t time, uint32_t refused, uint32_t admitted, const char* what) {
        EXPECT_FALSE(chain.add_header(plain_on(block_hash(prev), time, refused, 1))) << what;
        const BlockHeaderType h = plain_on(block_hash(prev), time, admitted, 2);
        EXPECT_TRUE(chain.add_header(h)) << what;
        prev = h;
    };
    step(t0 + 600, kLimit, kH, "close to its parent: the parent's nBits");
    step(t0 + 600 + 1300, kLimit, kH, "a late block before min_difficulty_since: not at the limit");
    step(t0 + 7000, kH, kLimit, "a late block after min_difficulty_since: at the limit");
    step(t0 + 6900, kH, kLimit, "timed before its parent: at the limit");
    step(t0 + 7500, kLimit, kH, "close to a block at the limit: the last nBits not at the limit");
    EXPECT_EQ(chain.height(), 5u);
}

// calculate_next_work_required on Bitcoin Core's pow_tests vectors (Namecoin
// keeps Bitcoin's retarget arithmetic).
TEST(NmcHeaderRules, CorePowVectors) {
    const auto p = NMCChainParams::mainnet();
    using nmc::coin::calculate_next_work_required;
    EXPECT_EQ(calculate_next_work_required(0x1d00ffffu, 1262152739, 1261130161, p), 0x1d00d86au);
    EXPECT_EQ(calculate_next_work_required(0x1d00ffffu, 1233061996, 1231006505, p), 0x1d00ffffu);
    EXPECT_EQ(calculate_next_work_required(0x1c05a3f4u, 1279297671, 1279008237, p), 0x1c0168fdu);
    EXPECT_EQ(calculate_next_work_required(0x1c387f6fu, 1269211443, 1263163443, p), 0x1d00e1fdu);
}

// Namecoin mainnet retargets, from the headers a node of ours stored (LAN
// copy): per boundary height, the times of the blocks 2017 and 2016 back, the
// last block's time and nBits, and the boundary block's nBits. Below the auxpow
// start (19200) the window starts 2015 blocks back from the last block, from
// it 2016: get_next_work_required gives the real nBits at every boundary, and
// the other look-back gives other nBits at 4032 and from 24192 on.
TEST(NmcHeaderRules, RealChainRetargets) {
    struct Boundary { uint32_t height, time_2017_back, time_2016_back, last_time, last_bits, bits; };
    const Boundary boundaries[] = {
        {4032, 1305128385, 1305129666, 1305726593, 0x1c00e138u, 0x1b6f24bbu},
        {18144, 1311186700, 1311186958, 1311451984, 0x1b02c9a5u, 0x1b00b269u},
        {20160, 1311451984, 1311452055, 1318552092, 0x1b00b269u, 0x1b02c9a4u},
        {22176, 1318552092, 1318552145, 1318761208, 0x1b02c9a4u, 0x1b00b269u},
        {24192, 1318761208, 1318761282, 1319487998, 0x1b00b269u, 0x1a6b32b1u},
        {40320, 1326696482, 1326697567, 1327900613, 0x1a208087u, 0x1a205ae8u},
        {60480, 1338594338, 1338594703, 1339678197, 0x1a1b4735u, 0x1a187148u},
        {62496, 1339678197, 1339678569, 1340798637, 0x1a187148u, 0x1a16a40eu},
        {64512, 1340798637, 1340800234, 1341953679, 0x1a16a40eu, 0x1a159ea0u},
    };
    const auto p = NMCChainParams::mainnet();
    auto at = [](uint32_t height, uint32_t time) {
        nmc::coin::IndexEntry e;
        e.height = height;
        e.header.m_timestamp = time;
        return e;
    };
    int other_look_back_differs = 0;
    for (const auto& b : boundaries) {
        auto ancestor = [&](uint32_t h) -> std::optional<nmc::coin::IndexEntry> {
            if (h == b.height - 2017) return at(h, b.time_2017_back);
            if (h == b.height - 2016) return at(h, b.time_2016_back);
            return std::nullopt;
        };
        EXPECT_EQ(nmc::coin::get_next_work_required(ancestor, b.height - 1, b.last_bits, b.last_time,
                                                    b.last_time + 600, p),
                  b.bits)
            << "boundary " << b.height;
        const bool after_start = b.height - 1 >= 19200u;
        const uint32_t other = nmc::coin::calculate_next_work_required(
            b.last_bits, b.last_time, after_start ? b.time_2016_back : b.time_2017_back, p);
        if (other != b.bits) ++other_look_back_differs;
    }
    EXPECT_EQ(other_look_back_differs, 6) << "the look-back choice is visible on the real chain";
}

// namecoin-core ContextualCheckBlockHeader "late-legacy-block": a legacy
// header (full version 1) at or above nLegacyBlocksBefore is refused (mainnet
// 19200, regtest 0; testnet -1: always allowed). The chain root is not checked.
static bool add_plain_child(HeaderChain& rt, uint32_t version, uint32_t salt) {
    BlockHeaderType h = plain_on(rt.tip()->block_hash, 1700000000u + salt, 0x207fffffu, salt);
    h.m_version = version;
    mine_plain(h);
    return rt.add_header(h);
}

TEST(NmcHeaderRules, NoLegacyHeaderFromLegacyBlocksBefore) {
    EXPECT_EQ(NMCChainParams::mainnet().legacy_blocks_before, 19200);
    EXPECT_EQ(NMCChainParams::testnet().legacy_blocks_before, -1);
    EXPECT_EQ(NMCChainParams::regtest().legacy_blocks_before, 0);

    // Regtest: the version-1 genesis is the root; version 1 at height 1 is
    // refused, chain id 1 is admitted.
    {
        HeaderChain rt(NMCChainParams::regtest());
        ASSERT_TRUE(rt.add_header(NMCChainParams::regtest_genesis_header()));
        EXPECT_FALSE(add_plain_child(rt, 0x00000001u, 1)) << "late legacy at height 1";
        EXPECT_EQ(rt.height(), 0u);
        EXPECT_TRUE(add_plain_child(rt, 0x00010001u, 2));
        EXPECT_EQ(rt.height(), 1u);
    }
    // The boundary: below legacy_blocks_before admitted, at it refused.
    {
        NMCChainParams p = NMCChainParams::regtest();
        p.legacy_blocks_before = 2;
        HeaderChain rt(p);
        ASSERT_TRUE(rt.add_header(NMCChainParams::regtest_genesis_header()));
        EXPECT_TRUE(add_plain_child(rt, 0x00000001u, 1)) << "height 1 < 2";
        EXPECT_FALSE(add_plain_child(rt, 0x00000001u, 2)) << "height 2 == 2";
        EXPECT_TRUE(add_plain_child(rt, 0x00010001u, 3));
        EXPECT_EQ(rt.height(), 2u);
    }
    // -1 (testnet): always allowed.
    {
        NMCChainParams p = NMCChainParams::regtest();
        p.legacy_blocks_before = -1;
        HeaderChain rt(p);
        ASSERT_TRUE(rt.add_header(NMCChainParams::regtest_genesis_header()));
        EXPECT_TRUE(add_plain_child(rt, 0x00000001u, 1));
        EXPECT_TRUE(add_plain_child(rt, 0x00000001u, 2));
        EXPECT_EQ(rt.height(), 2u);
    }
}

// The AuxPoW version flag (0x100) and the proof go together (namecoin-core
// CheckProofOfWork): a flagged header without a proof and a proof on an
// unflagged header are refused, even with the work they claim.
TEST(NmcHeaderRules, AuxpowFlagMatchesTheProof) {
    HeaderChain rt(NMCChainParams::regtest());
    ASSERT_TRUE(rt.add_header(NMCChainParams::regtest_genesis_header()));
    const uint256 tip = rt.tip()->block_hash;
    const uint32_t bits = 0x207fffffu;   // the regtest pow limit
    const uint32_t time = 1700000000u;

    // Flagged, no proof, its own proof of work met.
    BlockHeaderType flagged = plain_on(tip, time, bits, 1);
    flagged.m_version = 0x00010101;
    mine_plain(flagged);
    EXPECT_FALSE(rt.add_header(flagged)) << "a flagged header needs its proof";

    // Unflagged, with a valid proof.
    BlockHeaderType unflagged{};
    unflagged.m_version = 0x00010001;
    unflagged.m_previous_block = tip;
    unflagged.m_timestamp = time;
    unflagged.m_bits = bits;
    AuxPow ap = complete_proof(block_hash(unflagged), 0x1d00ffffu);
    ASSERT_TRUE(mine_parent(ap, chain::bits_to_target(bits)));
    ASSERT_EQ(rt.verify_auxpow_header(unflagged, ap), AuxPow::CheckResult::VALID);
    const uint64_t checks = rt.auxpow_checks();
    EXPECT_FALSE(rt.add_auxpow_header(unflagged, ap)) << "a proof needs the flag";
    EXPECT_EQ(rt.auxpow_checks(), checks) << "refused before its proof is checked";
    EXPECT_EQ(rt.height(), 0u);

    // The same pairs, matched: admitted (chain id 1, not legacy: regtest
    // refuses a version-1 header above its root).
    BlockHeaderType plain = plain_on(tip, time, bits, 2);
    plain.m_version = 0x00010001;
    mine_plain(plain);
    EXPECT_TRUE(rt.add_header(plain));
    BlockHeaderType with_flag{};
    with_flag.m_version = 0x00010101;
    with_flag.m_previous_block = tip;
    with_flag.m_timestamp = time + 1;
    with_flag.m_bits = bits;
    AuxPow ap2 = complete_proof(block_hash(with_flag), 0x1d00ffffu);
    ASSERT_TRUE(mine_parent(ap2, chain::bits_to_target(bits)));
    EXPECT_TRUE(rt.add_auxpow_header(with_flag, ap2));
}

// A stored chain with a gap between its tip and its root (a header that did
// not persist, an entry that does not load) is cleared on open and synced
// again: its retargets would otherwise read a missing ancestor.
TEST(NmcHeaderRules, StoredChainWithAGapIsCleared) {
    const auto dir = (std::filesystem::temp_directory_path() /
                      ("nmc_gap_store_" + std::to_string(::getpid()))).string();
    std::filesystem::remove_all(dir);
    const auto batch = parse_golden();
    {
        HeaderChain chain(golden_params(), dir);
        ASSERT_TRUE(chain.init());
        for (size_t i = 0; i < 20; ++i)
            ASSERT_TRUE(chain.add_header(batch[i].header));
    }
    {
        HeaderChain chain(golden_params(), dir);
        ASSERT_TRUE(chain.init());
        EXPECT_EQ(chain.size(), 20u) << "a whole chain loads";
    }
    {
        core::LevelDBOptions o;
        core::LevelDBStore st(dir, o);
        ASSERT_TRUE(st.open());
        const uint256 gap = block_hash(batch[7].header);
        std::string k = "h";
        k.append(reinterpret_cast<const char*>(gap.data()), 32);
        ASSERT_TRUE(st.remove(k));
    }
    {
        HeaderChain chain(golden_params(), dir);
        ASSERT_TRUE(chain.init());
        EXPECT_EQ(chain.size(), 0u) << "a chain with a gap is cleared";
        ASSERT_TRUE(chain.add_header(batch[0].header));
    }
    {
        HeaderChain chain(golden_params(), dir);
        ASSERT_TRUE(chain.init());
        EXPECT_EQ(chain.size(), 1u) << "and syncs again";
    }
    std::filesystem::remove_all(dir);
}

// A store written under older header rules is cleared and synced again; one
// written under these rules keeps its headers.
TEST(NmcHeaderRules, StoreFromOlderRulesIsCleared) {
    const auto dir = (std::filesystem::temp_directory_path() /
                      ("nmc_rules_store_" + std::to_string(::getpid()))).string();
    std::filesystem::remove_all(dir);
    const auto batch = parse_golden();
    {
        core::LevelDBOptions o;
        core::LevelDBStore st(dir, o);
        ASSERT_TRUE(st.open());
        std::string k = "h";
        k.append(32, '\x01');
        st.put(k, std::vector<uint8_t>{1, 2, 3});
        st.put("tip", std::vector<uint8_t>(32, 1));
    }
    {
        HeaderChain chain(golden_params(), dir);
        ASSERT_TRUE(chain.init());
        EXPECT_EQ(chain.size(), 0u) << "the old store is cleared";
        ASSERT_TRUE(chain.add_header(batch[0].header));
    }
    {
        HeaderChain chain(golden_params(), dir);
        ASSERT_TRUE(chain.init());
        EXPECT_EQ(chain.size(), 1u) << "a store under these rules keeps its headers";
    }
    std::filesystem::remove_all(dir);
}

// ── The work a chain of headers needs (core/coin/header_work_floor.hpp) ────

constexpr uint32_t kWorkBits = 0x207fffffu;
constexpr uint32_t kWorkT0   = 1600000000u;

// Every header carries kWorkBits; AuxPoW may appear from height 0.
static NMCChainParams work_params() {
    NMCChainParams p = NMCChainParams::mainnet();
    p.pow_limit.SetHex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    p.no_retargeting = true;
    p.auxpow_activation_height = 0;
    p.minimum_chain_work = uint256::ZERO;
    return p;
}

// `n` headers on `prev`, the first at height `height`; AuxPoW ones when `aux`.
static std::vector<WireHeader> headers_on(uint256 prev, uint32_t height, uint32_t n, uint32_t salt, bool aux = false) {
    std::vector<WireHeader> out;
    for (uint32_t i = 0; i < n; ++i) {
        WireHeader wh;
        const uint32_t time = kWorkT0 + 600 * (height + i);
        if (aux) {
            wh.header.m_version        = 0x10101;
            wh.header.m_previous_block = prev;
            wh.header.m_merkle_root    = leaf_of(static_cast<unsigned char>(salt));
            wh.header.m_timestamp      = time;
            wh.header.m_bits           = kWorkBits;
            wh.auxpow = complete_proof(block_hash(wh.header), 0x1d00ffffu);
            EXPECT_TRUE(mine_parent(*wh.auxpow, chain::bits_to_target(kWorkBits)));
        } else {
            wh.header = plain_on(prev, time, kWorkBits, salt);
        }
        prev = block_hash(wh.header);
        out.push_back(std::move(wh));
    }
    return out;
}

static BlockHeaderType work_root() { return plain_on(uint256(), kWorkT0, kWorkBits); }

// The root and `n` headers on it; their hashes by height.
static std::vector<uint256> work_chain(HeaderChain& chain, const BlockHeaderType& root, uint32_t n = 200) {
    std::vector<uint256> hashes{block_hash(root)};
    EXPECT_TRUE(chain.add_header(root));
    const auto main = headers_on(hashes[0], 1, n, 1);
    EXPECT_EQ(chain.add_headers(main), static_cast<int>(n));
    for (const auto& wh : main)
        hashes.push_back(block_hash(wh.header));
    EXPECT_EQ(chain.height(), n);
    return hashes;
}

TEST(NmcHeaderWork, AChainWithTooLittleWorkIsNotStored) {
    HeaderChain chain(work_params());
    const auto hashes = work_chain(chain, work_root());
    const auto low = headers_on(hashes[10], 11, 20, 2);
    EXPECT_EQ(chain.add_headers(low), 0) << "a message of them";
    EXPECT_FALSE(chain.add_header(low[0].header)) << "a single one";
    for (const auto& wh : low)
        EXPECT_FALSE(chain.has_header(block_hash(wh.header)));
    EXPECT_EQ(chain.tip()->block_hash, hashes[200]);
    EXPECT_EQ(chain.size(), 201u);
}

TEST(NmcHeaderWork, AChainSwitchOf144BlocksIsTakenHeaderByHeader) {
    HeaderChain chain(work_params());
    const auto hashes = work_chain(chain, work_root());
    // A header 145 blocks below the tip.
    EXPECT_FALSE(chain.add_header(headers_on(hashes[54], 55, 1, 4)[0].header));
    const auto side = headers_on(hashes[56], 57, 145, 3);
    for (const auto& wh : side)
        ASSERT_TRUE(chain.add_header(wh.header));
    EXPECT_EQ(chain.tip()->block_hash, block_hash(side.back().header));
    EXPECT_EQ(chain.height(), 201u);
}

TEST(NmcHeaderWork, ADeeperChainSwitchIsTakenInOneMessage) {
    HeaderChain chain(work_params());
    const auto hashes = work_chain(chain, work_root());
    const auto side = headers_on(hashes[10], 11, 191, 3);
    EXPECT_EQ(chain.add_headers(side), 191);
    EXPECT_EQ(chain.tip()->block_hash, block_hash(side.back().header));
}

// An AuxPoW header's work is proven by its parent block.
TEST(NmcHeaderWork, AnAuxpowChainIsProvenByItsParentBlocks) {
    HeaderChain chain(work_params());
    const auto hashes = work_chain(chain, work_root());
    const auto side = headers_on(hashes[10], 11, 191, 5, /*aux=*/true);

    // The fifth header's parent block without the work its nBits ask.
    auto unproven = side;
    auto& parent = unproven[4].auxpow->parent_header;
    while (!(pow_hash(parent) > chain::bits_to_target(kWorkBits)))
        ++parent.m_nonce;
    EXPECT_EQ(chain.add_headers(unproven), 0);
    EXPECT_FALSE(chain.has_header(block_hash(side[0].header)));

    EXPECT_FALSE(chain.add_auxpow_header(side[0].header, *side[0].auxpow)) << "a single one";

    // Known headers first, then a plain header on the AuxPoW ones.
    std::vector<WireHeader> message = headers_on(hashes[0], 1, 10, 1);
    message.insert(message.end(), side.begin(), side.end());
    message.push_back(headers_on(block_hash(side.back().header), 202, 1, 5)[0]);
    EXPECT_EQ(chain.add_headers(message), 192);
    EXPECT_EQ(chain.tip()->block_hash, block_hash(message.back().header));
}

TEST(NmcHeaderWork, TheMinimumChainWorkCountsFromGenesis) {
    // The mainnet value is pinned (namecoin-core ba124bac7 chainparams.cpp:176).
    EXPECT_EQ(NMCChainParams::mainnet().minimum_chain_work.GetHex(),
              "0000000000000000000000000000000000000000c4359afc65ff5ca49a7fd1d9");

    const BlockHeaderType root = work_root();
    for (const bool from_genesis : {true, false}) {
        auto p = work_params();
        for (int i = 0; i < 150; ++i)
            p.minimum_chain_work = p.minimum_chain_work + nmc::coin::get_block_proof(kWorkBits);
        if (from_genesis) p.genesis_hash = block_hash(root);
        HeaderChain chain(p);
        const auto hashes = work_chain(chain, root, 100);
        // The tip has less than 144 blocks' work: no floor yet.
        EXPECT_EQ(chain.add_headers(headers_on(hashes[10], 11, 1, 6)), 1);
        ASSERT_EQ(chain.add_headers(headers_on(hashes[100], 101, 100, 1)), 100);
        // Within 144 blocks of the tip, below the minimum.
        EXPECT_EQ(chain.add_headers(headers_on(hashes[100], 101, 1, 7)), from_genesis ? 0 : 1);
    }
}

TEST(NmcHeaderWork, AMinimumDifficultyNetworkHasNoFloor) {
    auto p = work_params();
    p.allow_min_difficulty = true;
    p.min_difficulty_since = 0xffffffffll;
    HeaderChain chain(p);
    const auto hashes = work_chain(chain, work_root());
    EXPECT_EQ(chain.add_headers(headers_on(hashes[10], 11, 1, 8)), 1);
}

}  // namespace
