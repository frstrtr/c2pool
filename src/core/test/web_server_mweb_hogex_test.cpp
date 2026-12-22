// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <optional>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include <core/web_server.hpp>
#include <core/uint256.hpp>
#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/target_utils.hpp>
#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>
#include <core/coin/mweb_shape.hpp>
#include <impl/ltc/coin/block.hpp>
#include <impl/ltc/test/ltc_mweb_ext_fixtures.hpp>
#include <impl/ltc/test/ltc_mweb_tx_fixtures.hpp>
#include <btclibs/util/strencodings.h>
#include <crypto/scrypt.h>

// ---------------------------------------------------------------------------
// KATs for the LTC MWEB block shape on the shared-core submit path
// (core::MiningInterface). Release gate: a python p2pool node lost LTC
// mainnet blocks because the HogEx was dropped and litecoind rejected them
// with "mweb-missing".
//
// Positive: a share that meets the block target, mined on a job whose tx set
// ends with the HogEx and which carries mweb data M, reaches the daemon as
// header | coinbase | tx1 | HogEx | "01" M — the block parses with the HogEx
// last and M as the extension block, and the P2P relay gets the same bytes.
//
// Negatives (choke 1, block assembly): mweb without a trailing HogEx (N1) and
// a HogEx without mweb (N2) never reach the daemon. Both shares still reach
// the merged-mining check (DOGE aux validity needs only the header).
//
// Template ingress (choke 2): with a valid template cached, a template failing
// the shape check is refused with HOLD semantics — the previous template
// stays, m_work_valid is not touched, the refusal is counted, a block found
// meanwhile is telemetry-stale, and the dashboard says HOLD. With no valid
// template (cold/warm start before the first MWEB state) it is served
// DEGRADED: work is valid for shares and merged mining, and block assembly
// refuses every LTC block from it.
//
// N4 (#2137 S3): a job frozen from a template that carried litecoind's MWEB
// extension -- a peg-in, a HogEx with the peg-in's output as its second
// input, the mw::Block -- assembles its block from that frozen data after
// the template moved on to another (REAL mainnet 3200601 bytes).
//
// The template-tx check (core::coin::check_template_txs) rides the same HOLD
// at ingress and refuses at assembly: a tx without inputs (the old MWEB
// stub) holds the previous template, is counted by code, and never reaches
// the daemon in a block; warn mode only counts. A template the coin node
// marked refused is held and counted under its code.
// ---------------------------------------------------------------------------

namespace {

using core::MiningInterface;

struct MockCoinNode : public core::coin::ICoinNode {
    nlohmann::json work_data;
    bool           accept          = true;
    bool           throw_on_submit = false;
    bool           throw_failure   = false;  // a template failure (not MWEB)
    int            submit_calls    = 0;
    std::string    last_submitted_hex;

    core::coin::WorkView get_work_view() override {
        if (throw_failure)
            throw std::runtime_error("mock: chain not synced");
        core::coin::WorkView v;
        v.m_data = work_data;
        return v;
    }
    bool submit_block_hex(const std::string& block_hex, bool /*ignore_failure*/) override {
        ++submit_calls;
        last_submitted_hex = block_hex;
        if (throw_on_submit) throw std::runtime_error("coin RPC unreachable");
        return accept;
    }
    bool is_embedded() const override { return false; }
    bool has_rpc()     const override { return true; }
};

std::string rep(const std::string& unit, int n)
{
    std::string s;
    for (int i = 0; i < n; ++i) s += unit;
    return s;
}

// M: the serialized MWEB block (opaque to the assembler; any even-length hex).
const std::string kMweb = rep("ab", 64);

// tx1: 1-in/1-out legacy transaction.
const std::string kTx1 =
    "01000000" "01" + rep("11", 32) + "00000000" "00" "ffffffff"
    "01" "00e1f50500000000" "00" "00000000";

// Minimal HogEx, byte-identical to MWEBBuilder::serialize_hogex_hex:
// version 2 | dummy 00 | flags 08 | vin | vout (HogAddr OP_8 PUSH32) |
// null mweb tx 00 | locktime.
const std::string kHogexPrevout = rep("22", 32) + "00000000";
const std::string kHogexVout =
    "01" "0010a5d4e8000000" "22" "5820" + rep("33", 32);
const std::string kHogex =
    "02000000" "00" "08" "01" + kHogexPrevout + "00" "ffffffff" + kHogexVout + "00" "00000000";
// txid serialization: no dummy/flags, no mweb tx (TX_NO_WITNESS).
const std::string kHogexStripped =
    "02000000" "01" + kHogexPrevout + "00" "ffffffff" + kHogexVout + "00000000";

const std::string kCoinb1 = "01000000" "01" + rep("00", 32) + "ffffffff" "08";
const std::string kCoinb2 = "ffffffff" "01" "00f2052a01000000" "00" "00000000";
const std::string kEn1    = "aabbccdd";
const std::string kEn2    = "00000001";
const std::string kNtime  = "5f5e1000";
const std::string kBits   = "207fffff";
const std::string kPrev   = rep("0", 62) + "ab";
constexpr uint32_t kVersion = 0x20000000u;

std::string txid_hex(const std::string& stripped_hex)
{
    auto bytes = ParseHex(stripped_hex);
    return Hash(std::span<const unsigned char>(bytes.data(), bytes.size())).GetHex();
}

std::string to_hex(const std::vector<unsigned char>& b)
{
    return HexStr(std::span<const unsigned char>(b.data(), b.size()));
}

bool ends_with(const std::string& s, const std::string& tail)
{
    return s.size() >= tail.size() && s.compare(s.size() - tail.size(), tail.size(), tail) == 0;
}

// The 10-byte stub the old parser made of an MWEB-only tx: version | no vin |
// no vout | locktime (its own stripped serialization).
const std::string kStub = "02000000" "00" "00" "8c848df9";

// The 80-byte header built field by field, independently of production code.
std::vector<unsigned char> test_header(uint32_t version, const std::string& prev_hex,
                                       const uint256& merkle_root, const std::string& ntime,
                                       const std::string& bits, const std::string& nonce)
{
    std::vector<unsigned char> h;
    for (int i = 0; i < 4; ++i) h.push_back(static_cast<unsigned char>(version >> (8 * i)));
    uint256 prev;
    prev.SetHex(prev_hex);
    h.insert(h.end(), prev.data(), prev.data() + 32);
    h.insert(h.end(), merkle_root.data(), merkle_root.data() + 32);
    for (const std::string* f : {&ntime, &bits, &nonce}) {
        auto b = ParseHex(*f);
        h.insert(h.end(), b.rbegin(), b.rend());
    }
    return h;
}

uint256 scrypt_hash(const std::vector<unsigned char>& header)
{
    char out[32];
    scrypt_1024_1_1_256(reinterpret_cast<const char*>(header.data()), out);
    uint256 r;
    std::memcpy(r.begin(), out, 32);
    return r;
}

std::string nonce_hex(uint32_t n)
{
    char buf[9];
    std::snprintf(buf, sizeof(buf), "%08x", n);
    return buf;
}

// Find a nonce whose header meets the block target encoded in `bits`
// (207fffff: about one try in two). Also pins build_header_bytes against the
// independently built header.
std::string find_block_nonce(uint32_t version, const std::string& prev_hex,
                             const uint256& merkle_root, const std::string& bits,
                             std::vector<unsigned char>* header_out = nullptr)
{
    const uint256 target = chain::bits_to_target(
        static_cast<uint32_t>(std::stoul(bits, nullptr, 16)));
    for (uint32_t n = 0; n < 10000; ++n) {
        const std::string nh = nonce_hex(n);
        auto h = MiningInterface::build_header_bytes(version, prev_hex, merkle_root, kNtime, bits, nh);
        EXPECT_EQ(to_hex(h), to_hex(test_header(version, prev_hex, merkle_root, kNtime, bits, nh)));
        if (h.size() == 80 && scrypt_hash(h) <= target) {
            if (header_out) *header_out = h;
            return nh;
        }
    }
    ADD_FAILURE() << "no nonce met the block target in 10000 tries";
    return "00000000";
}

ltc::coin::BlockType parse_block(const std::string& hex)
{
    auto bytes = ParseHex(hex);
    PackStream ps(bytes);
    ltc::coin::BlockType b;
    ps >> b;
    return b;
}

// A MiningInterface wired to the mock RPC node, capturing every found-block
// fire and the P2P relay payload.
struct Fixture {
    MiningInterface   mi{/*testnet=*/true};  // Blockchain::LITECOIN
    MockCoinNode      node;
    std::vector<int>  fires;
    std::string       relay_hex;
    int               relay_calls = 0;

    Fixture() {
        mi.set_coin_node(&node);
        mi.set_on_block_submitted(
            [this](const std::string&, int stale_info) { fires.push_back(stale_info); });
        mi.set_on_block_relay(
            [this](const std::string& hex) { ++relay_calls; relay_hex = hex; });
    }
};

// A job frozen over `txs` / `mweb`, plus the nonce that solves it.
struct Job {
    MiningInterface::JobSnapshot snap;
    std::string nonce;
    std::vector<unsigned char> header;
};

Job make_job(const std::vector<std::string>& txs, const std::vector<std::string>& txids,
             const std::string& mweb, bool mweb_active)
{
    Job j;
    j.snap.coinb1 = kCoinb1;
    j.snap.coinb2 = kCoinb2;
    j.snap.gbt_prevhash = kPrev;
    j.snap.nbits = kBits;
    j.snap.block_nbits = kBits;
    j.snap.version = kVersion;
    j.snap.merkle_branches = MiningInterface::compute_merkle_branches(txids);
    j.snap.tx_data = std::make_shared<std::vector<std::string>>(txs);
    j.snap.mweb = mweb;
    j.snap.mweb_active = mweb_active;
    j.snap.segwit_active = true;
    const uint256 root = MiningInterface::reconstruct_merkle_root(
        kCoinb1 + kEn1 + kEn2 + kCoinb2, j.snap.merkle_branches);
    j.nonce = find_block_nonce(kVersion, kPrev, root, kBits, &j.header);
    return j;
}

nlohmann::json submit(Fixture& f, const Job& j)
{
    return f.mi.mining_submit("mweb-kat-miner", "j1", kEn1, kEn2, kNtime, j.nonce, "1", {}, &j.snap);
}

nlohmann::json mweb_template(const std::vector<std::pair<std::string, std::string>>& txs,
                             const std::string& mweb, const std::string& prev = kPrev)
{
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& [data, txid] : txs)
        arr.push_back({{"data", data}, {"txid", txid}, {"hash", txid}});
    return {
        {"previousblockhash", prev},
        {"version", kVersion},
        {"height", 100},
        {"bits", kBits},
        {"curtime", 1600000000},
        {"coinbasevalue", 5000000000LL},
        {"transactions", arr},
        {"rules", nlohmann::json::array({"csv", "!segwit", "taproot", "mweb"})},
        {"mweb", mweb},
    };
}

void stub_ref_hash(MiningInterface& mi)
{
    mi.set_ref_hash_fn([](const uint256&, const std::vector<unsigned char>&,
                          const std::vector<unsigned char>&, const core::stratum::PayoutKey&,
                          uint64_t, uint32_t, uint32_t,
                          bool, const std::string&, const uint256&,
                          const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>&,
                          const std::vector<uint256>&,
                          const std::optional<uint16_t>&,
                          const std::optional<double>&) {
        MiningInterface::RefHashResult r;
        r.ref_hash.SetHex(rep("5", 64));
        r.bits = 0x207fffff;
        return r;
    });
}

// A job frozen from the cached template the way the stratum server freezes
// it (build_connection_coinbase -> WorkSnapshot -> JobSnapshot), plus the
// nonce that meets the block target.
struct FrozenJob {
    MiningInterface::JobSnapshot snap;
    std::string nonce;
};

FrozenJob freeze_cached_job(MiningInterface& mi, const std::string& prev)
{
    const std::vector<unsigned char> payout{0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
                                            11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x88, 0xac};
    auto cbr = mi.build_connection_coinbase(uint256(), kEn1, payout, {});
    EXPECT_FALSE(cbr.coinb1.empty());
    FrozenJob j;
    j.snap.coinb1 = cbr.coinb1;
    j.snap.coinb2 = cbr.coinb2;
    j.snap.gbt_prevhash = prev;
    j.snap.nbits = kBits;
    j.snap.block_nbits = kBits;
    j.snap.version = kVersion;
    j.snap.merkle_branches = cbr.snapshot.merkle_branches;
    j.snap.tx_data = cbr.snapshot.tx_data;
    j.snap.mweb = cbr.snapshot.mweb;
    j.snap.mweb_active = cbr.snapshot.mweb_active;
    j.snap.degraded = cbr.snapshot.degraded;
    j.snap.segwit_active = cbr.snapshot.segwit_active;
    const uint256 root = MiningInterface::reconstruct_merkle_root(
        j.snap.coinb1 + kEn1 + kEn2 + j.snap.coinb2, j.snap.merkle_branches);
    j.nonce = find_block_nonce(kVersion, prev, root, kBits);
    return j;
}

bool has_warning_prefix(const nlohmann::json& stats, const std::string& prefix)
{
    if (!stats.contains("warnings") || !stats["warnings"].is_array()) return false;
    for (const auto& w : stats["warnings"])
        if (w.is_string() && w.get<std::string>().rfind(prefix, 0) == 0) return true;
    return false;
}

} // namespace

// ------------------------------ fixtures are sound -------------------------

TEST(LtcMwebHogex, FixtureHogexParsesAsHogex)
{
    auto bytes = ParseHex(kHogex);
    PackStream ps(bytes);
    ltc::coin::MutableTransaction tx;
    ps >> ltc::coin::TX_WITH_WITNESS(tx);
    EXPECT_TRUE(tx.m_hogEx);
    ASSERT_EQ(tx.vout.size(), 1u);
    EXPECT_EQ(tx.vout[0].scriptPubKey.m_data.size(), 34u);
    auto stripped = pack(ltc::coin::TX_NO_WITNESS(tx));
    EXPECT_EQ(HexStr(stripped.get_span()), kHogexStripped)
        << "txid serialization drops the dummy, the flags and the null mweb tx";
}

TEST(LtcMwebHogex, ShapePredicate)
{
    using core::coin::check_block_shape;
    using core::coin::tx_hex_is_hogex;
    EXPECT_TRUE(tx_hex_is_hogex(kHogex));
    EXPECT_FALSE(tx_hex_is_hogex(kTx1));
    EXPECT_FALSE(tx_hex_is_hogex("02000000" "0001" "01"));  // segwit marker/flag
    EXPECT_FALSE(tx_hex_is_hogex("0200"));

    const std::vector<std::string> good{kTx1, kHogex};
    const std::vector<std::string> no_hogex{kTx1};
    EXPECT_FALSE(check_block_shape(good, kMweb, true));
    EXPECT_FALSE(check_block_shape(good, kMweb, false));
    EXPECT_FALSE(check_block_shape(no_hogex, "", false))   << "pre-MWEB block";
    EXPECT_TRUE(check_block_shape(no_hogex, kMweb, true))  << "mweb without HogEx";
    EXPECT_TRUE(check_block_shape(std::vector<std::string>{}, kMweb, true)) << "mweb, no txs";
    EXPECT_TRUE(check_block_shape(good, "", true))         << "HogEx without mweb";
    EXPECT_TRUE(check_block_shape(good, "", false))        << "HogEx without mweb";
    EXPECT_TRUE(check_block_shape(no_hogex, "", true))     << "MWEB active, nothing";

    auto t = mweb_template({{kTx1, txid_hex(kTx1)}, {kHogex, txid_hex(kHogexStripped)}}, kMweb);
    EXPECT_FALSE(core::coin::check_template_shape(t));
    t["rules"] = nlohmann::json::array({"segwit", "!mweb"});
    EXPECT_TRUE(core::coin::template_rules_have_mweb(t));
    t["mweb"] = "";
    EXPECT_TRUE(core::coin::check_template_shape(t));
}

TEST(LtcMwebHogex, BuildHeaderBytesRejectsMalformedFields)
{
    uint256 root;
    EXPECT_EQ(MiningInterface::build_header_bytes(kVersion, kPrev, root, kNtime, kBits, "00000001").size(), 80u);
    EXPECT_TRUE(MiningInterface::build_header_bytes(kVersion, kPrev, root, "5f5e10", kBits, "00000001").empty());
    EXPECT_TRUE(MiningInterface::build_header_bytes(kVersion, kPrev, root, kNtime, kBits, "0001").empty());
}

// ------------------------------ positive KAT -------------------------------

TEST(LtcMwebHogex, FoundBlockCarriesHogexAndMweb)
{
    Fixture f;
    const std::string t1 = txid_hex(kTx1), th = txid_hex(kHogexStripped);
    Job j = make_job({kTx1, kHogex}, {t1, th}, kMweb, /*mweb_active=*/true);

    submit(f, j);

    ASSERT_EQ(f.node.submit_calls, 1) << "a block-target share must reach the daemon";
    const std::string& hex = f.node.last_submitted_hex;
    EXPECT_TRUE(ends_with(hex, "01" + kMweb)) << "block must end with 01 + mweb";
    EXPECT_EQ(hex.substr(0, 160), to_hex(j.header))
        << "submitted header == the header build_header_bytes produced for the PoW check";
    EXPECT_EQ(f.fires, std::vector<int>{0});

    auto b = parse_block(hex);
    ASSERT_EQ(b.m_txs.size(), 3u) << "coinbase + tx1 + HogEx";
    EXPECT_TRUE(b.m_txs.back().m_hogEx) << "HogEx must be the last tx";
    EXPECT_FALSE(b.m_txs[1].m_hogEx);
    EXPECT_EQ(HexStr(std::span<const unsigned char>(b.m_mweb_raw.data(), b.m_mweb_raw.size())), kMweb);

    EXPECT_EQ(f.relay_calls, 1);
    EXPECT_EQ(f.relay_hex, hex) << "P2P relay must carry the same bytes as submitblock";
    auto rb = parse_block(f.relay_hex);
    EXPECT_TRUE(rb.m_txs.back().m_hogEx);
    EXPECT_EQ(rb.m_mweb_raw, b.m_mweb_raw);

    EXPECT_EQ(f.mi.get_aux_checks(), 1u);
    EXPECT_EQ(f.mi.get_mweb_refusals(), 0u);
}

// Production-faithful variant: the job comes out of refresh_work() and
// build_connection_coinbase() the way the stratum server freezes it.
TEST(LtcMwebHogex, FoundBlockFromRefreshedTemplate)
{
    Fixture f;
    const std::string t1 = txid_hex(kTx1), th = txid_hex(kHogexStripped);
    f.node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb);
    stub_ref_hash(f.mi);
    f.mi.refresh_work();
    ASSERT_FALSE(f.mi.get_current_work_template().is_null());
    EXPECT_EQ(f.mi.get_cached_mweb(), kMweb);
    EXPECT_TRUE(f.mi.get_cached_mweb_active());
    EXPECT_FALSE(f.mi.is_work_degraded());

    FrozenJob j = freeze_cached_job(f.mi, kPrev);
    EXPECT_EQ(j.snap.mweb, kMweb);
    EXPECT_TRUE(j.snap.mweb_active);
    ASSERT_TRUE(j.snap.tx_data);
    ASSERT_EQ(j.snap.tx_data->size(), 2u);

    f.mi.mining_submit("mweb-kat-miner", "j1", kEn1, kEn2, kNtime, j.nonce, "1", {}, &j.snap);

    ASSERT_EQ(f.node.submit_calls, 1);
    EXPECT_TRUE(ends_with(f.node.last_submitted_hex, "01" + kMweb));
    auto b = parse_block(f.node.last_submitted_hex);
    ASSERT_EQ(b.m_txs.size(), 3u);
    EXPECT_TRUE(b.m_txs.back().m_hogEx);
    EXPECT_EQ(f.relay_hex, f.node.last_submitted_hex);
}

// ------------------------------ negatives (choke 1) ------------------------

// N1: mweb present, no HogEx. Master appended "01"+mweb after tx1 and
// submitted a block litecoind cannot accept.
TEST(LtcMwebHogex, N1_MwebWithoutHogexNeverSubmitted)
{
    Fixture f;
    Job j = make_job({kTx1}, {txid_hex(kTx1)}, kMweb, /*mweb_active=*/true);

    submit(f, j);

    EXPECT_EQ(f.node.submit_calls, 0) << "mweb without a trailing HogEx must not be submitted";
    EXPECT_TRUE(f.fires.empty());
    EXPECT_EQ(f.relay_calls, 0);
    EXPECT_EQ(f.mi.get_mweb_refusals(), 1u);
    EXPECT_EQ(f.mi.get_aux_checks(), 1u)
        << "the merged-mining check must still see the share (DOGE needs only the header)";
}

// N2: HogEx present, mweb empty.
TEST(LtcMwebHogex, N2_HogexWithoutMwebNeverSubmitted)
{
    Fixture f;
    Job j = make_job({kTx1, kHogex}, {txid_hex(kTx1), txid_hex(kHogexStripped)}, "",
                     /*mweb_active=*/true);

    submit(f, j);

    EXPECT_EQ(f.node.submit_calls, 0);
    EXPECT_TRUE(f.fires.empty());
    EXPECT_EQ(f.mi.get_mweb_refusals(), 1u);
    EXPECT_EQ(f.mi.get_aux_checks(), 1u);
}

// Non-MWEB chain (e.g. NMC): segwit without mweb is a valid block. Master
// refused it because the refusal was keyed on segwit.
TEST(LtcMwebHogex, SegwitWithoutMwebIsNotRefused)
{
    Fixture f;
    Job j = make_job({kTx1}, {txid_hex(kTx1)}, "", /*mweb_active=*/false);

    submit(f, j);

    EXPECT_EQ(f.node.submit_calls, 1);
    EXPECT_EQ(f.mi.get_mweb_refusals(), 0u);
}

// ------------------------------ ingress HOLD (choke 2) ---------------------

TEST(LtcMwebHogex, N3_IngressRefusalHoldsPreviousTemplate)
{
    Fixture f;
    const std::string t1 = txid_hex(kTx1), th = txid_hex(kHogexStripped);
    f.node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb);
    f.mi.refresh_work();
    const auto good = f.mi.get_current_work_template();
    ASSERT_FALSE(good.is_null());
    EXPECT_EQ(f.mi.get_cached_mweb(), kMweb);
    EXPECT_TRUE(f.mi.get_cached_mweb_active());
    EXPECT_TRUE(f.mi.get_work_snapshot().mweb_active);
    EXPECT_EQ(f.mi.get_mweb_template_refusals(), 0u);

    const std::string new_prev = rep("0", 62) + "cd";

    // rules [segwit, mweb], mweb present, no HogEx
    f.node.work_data = mweb_template({{kTx1, t1}}, kMweb, new_prev);
    f.mi.refresh_work();
    EXPECT_EQ(f.mi.get_current_work_template(), good) << "previous template must stay (HOLD)";
    EXPECT_EQ(f.mi.get_cached_mweb(), kMweb);
    EXPECT_EQ(f.mi.get_mweb_template_refusals(), 1u);

    // rules [segwit, mweb], HogEx present, mweb empty
    f.node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, "", new_prev);
    f.mi.refresh_work();
    EXPECT_EQ(f.mi.get_current_work_template(), good);
    EXPECT_EQ(f.mi.get_mweb_template_refusals(), 2u);

    // rules [segwit, mweb], neither
    f.node.work_data = mweb_template({{kTx1, t1}}, "", new_prev);
    f.mi.refresh_work();
    EXPECT_EQ(f.mi.get_current_work_template(), good);
    EXPECT_EQ(f.mi.get_mweb_template_refusals(), 3u);
    EXPECT_FALSE(f.mi.is_work_degraded()) << "a valid template was cached: HOLD, not degraded";

    // HOLD time accrues while the window is open...
    ASSERT_TRUE(f.mi.is_mweb_holding());
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    EXPECT_GE(f.mi.get_mweb_hold_seconds(), 0.025);
    // ...and the dashboard says HOLD, not LOST CONTACT.
    EXPECT_TRUE(has_warning_prefix(f.mi.rest_local_stats(), "MWEB HOLD for "));

    // The next good template ends the HOLD and freezes the HOLD total.
    f.node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb, new_prev);
    f.mi.refresh_work();
    EXPECT_EQ(f.mi.get_current_gbt_prevhash(), new_prev);
    EXPECT_EQ(f.mi.get_mweb_template_refusals(), 3u);
    EXPECT_FALSE(f.mi.is_mweb_holding());
    const double total = f.mi.get_mweb_hold_seconds();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    EXPECT_EQ(f.mi.get_mweb_hold_seconds(), total);
    EXPECT_FALSE(has_warning_prefix(f.mi.rest_local_stats(), "MWEB HOLD for "));
}

// ------------------------------ template-tx check -------------------------

TEST(LtcMwebHogex, TemplateTxCheckHoldsAndRefusesAtAssembly)
{
    Fixture f;
    const std::string t1 = txid_hex(kTx1), th = txid_hex(kHogexStripped), ts = txid_hex(kStub);
    f.node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb);
    stub_ref_hash(f.mi);
    f.mi.refresh_work();
    const auto good = f.mi.get_current_work_template();
    ASSERT_FALSE(good.is_null());

    // A tx without inputs before the HogEx: HOLD, counted by code.
    const std::string new_prev = rep("0", 62) + "cd";
    f.node.work_data = mweb_template({{kTx1, t1}, {kStub, ts}, {kHogex, th}}, kMweb, new_prev);
    f.mi.refresh_work();
    EXPECT_EQ(f.mi.get_current_work_template(), good) << "previous template must stay (HOLD)";
    EXPECT_TRUE(f.mi.is_mweb_holding());
    EXPECT_FALSE(f.mi.is_work_degraded());
    auto refusals = f.mi.get_template_tx_refusals_json();
    EXPECT_EQ(refusals["total"], 1);
    EXPECT_EQ(refusals["by_code"]["tx-vin-empty"], 1);
    EXPECT_EQ(refusals["last"]["index"], 1);
    EXPECT_EQ(refusals["last"]["txid"], ts);
    auto stats = f.mi.rest_local_stats();
    EXPECT_EQ(stats["template_tx_refusals"]["by_code"]["tx-vin-empty"], 1);
    EXPECT_EQ(stats["template_tx_check"], "strict");

    // A block from a job frozen with that tx never reaches the daemon.
    Job j = make_job({kTx1, kStub, kHogex}, {t1, ts, th}, kMweb, /*mweb_active=*/true);
    submit(f, j);
    EXPECT_EQ(f.node.submit_calls, 0);
    EXPECT_TRUE(f.fires.empty());
    EXPECT_EQ(f.mi.get_mweb_refusals_by_code_json()["tx-vin-empty"], 1);
    EXPECT_EQ(f.mi.get_aux_checks(), 1u) << "the merged-mining check still sees the share";

    // Warn mode: counted and served; the block is submitted.
    f.mi.set_template_tx_check_strict(false);
    f.mi.refresh_work();
    EXPECT_EQ(f.mi.get_current_gbt_prevhash(), new_prev);
    EXPECT_FALSE(f.mi.is_mweb_holding());
    EXPECT_EQ(f.mi.get_template_tx_refusals_json()["by_code"]["tx-vin-empty"], 2);
    submit(f, j);
    EXPECT_EQ(f.node.submit_calls, 1);
    EXPECT_EQ(f.mi.get_mweb_refusals_by_code_json()["tx-vin-empty"], 2);
}

TEST(LtcMwebHogex, TemplateTxCheckRefusesWrongTxidAndCountsCoinRefusals)
{
    Fixture f;
    const std::string t1 = txid_hex(kTx1), th = txid_hex(kHogexStripped);
    f.node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb);
    f.mi.refresh_work();
    const auto good = f.mi.get_current_work_template();
    ASSERT_FALSE(good.is_null());

    // The merkle branches and shares use the template's txids.
    f.node.work_data = mweb_template({{kTx1, rep("0", 64)}, {kHogex, th}}, kMweb, rep("0", 62) + "cd");
    f.mi.refresh_work();
    EXPECT_EQ(f.mi.get_current_work_template(), good);
    EXPECT_EQ(f.mi.get_template_tx_refusals_json()["by_code"]["txid-mismatch"], 1);

    // The embedded builder refused its own template (handed out for HOLD).
    auto marked = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb, rep("0", 62) + "ef");
    marked[core::coin::kTemplateRefusalKey] = "mempool-not-cleaned-for-tip";
    f.node.work_data = marked;
    f.mi.refresh_work();
    EXPECT_EQ(f.mi.get_current_work_template(), good);
    EXPECT_EQ(f.mi.get_template_tx_refusals_json()["by_code"]["mempool-not-cleaned-for-tip"], 1);
    EXPECT_EQ(f.mi.get_template_tx_refusals_json()["total"], 2);
}

// A block found on the held template builds on the previous tip: submitblock
// still forwards it but records it as a stale race, so a daemon reject shows
// as ORPHAN (253) instead of firing nothing.
TEST(LtcMwebHogex, BlockDuringHoldIsTelemetryStale)
{
    Fixture f;
    const std::string t1 = txid_hex(kTx1), th = txid_hex(kHogexStripped);
    f.node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb);
    stub_ref_hash(f.mi);
    f.mi.refresh_work();
    FrozenJob j = freeze_cached_job(f.mi, kPrev);

    f.node.work_data = mweb_template({{kTx1, t1}}, kMweb, rep("0", 62) + "cd");
    f.mi.refresh_work();
    ASSERT_TRUE(f.mi.is_mweb_holding());

    f.node.accept = false;
    f.mi.mining_submit("mweb-kat-miner", "j1", kEn1, kEn2, kNtime, j.nonce, "1", {}, &j.snap);
    EXPECT_EQ(f.node.submit_calls, 1) << "a HOLD never stops a block from reaching the daemon";
    EXPECT_EQ(f.fires, std::vector<int>{253}) << "rejected during HOLD: recorded as a stale race";
}

// Cold/warm start: MWEB is active but there is no MWEB state yet, so the only
// template is HogEx-less (what EmbeddedCoinNode::getwork hands out). With no
// valid template to hold it is served degraded: work is valid, the merged
// check runs on every share, and no LTC block reaches the daemon.
TEST(LtcMwebHogex, DegradedStartServesWorkButNeverSubmitsLtcBlocks)
{
    Fixture f;
    const std::string t1 = txid_hex(kTx1), th = txid_hex(kHogexStripped);
    f.node.work_data = mweb_template({{kTx1, t1}}, "");  // rules name mweb; no HogEx, no mweb
    stub_ref_hash(f.mi);
    f.mi.refresh_work();

    ASSERT_FALSE(f.mi.get_current_work_template().is_null()) << "degraded start serves work";
    EXPECT_TRUE(f.mi.is_work_degraded());
    EXPECT_FALSE(f.mi.is_mweb_holding());
    EXPECT_TRUE(f.mi.get_cached_mweb_active());
    EXPECT_EQ(f.mi.get_mweb_template_refusals(), 1u);

    FrozenJob j = freeze_cached_job(f.mi, kPrev);
    EXPECT_TRUE(j.snap.mweb_active);
    EXPECT_TRUE(j.snap.mweb.empty());
    f.mi.mining_submit("mweb-kat-miner", "j1", kEn1, kEn2, kNtime, j.nonce, "1", {}, &j.snap);
    EXPECT_EQ(f.node.submit_calls, 0) << "no LTC block from a degraded template";
    EXPECT_TRUE(f.fires.empty());
    EXPECT_EQ(f.mi.get_mweb_refusals(), 1u);
    EXPECT_EQ(f.mi.get_aux_checks(), 1u) << "the merged-mining check still sees the share";

    // A newer degraded template (tip moved, MWEB state still missing) replaces
    // the degraded one: there is nothing valid to hold.
    const std::string new_prev = rep("0", 62) + "cd";
    f.node.work_data = mweb_template({{kTx1, t1}}, "", new_prev);
    f.mi.refresh_work();
    EXPECT_EQ(f.mi.get_current_gbt_prevhash(), new_prev);
    EXPECT_TRUE(f.mi.is_work_degraded());
    EXPECT_FALSE(f.mi.is_mweb_holding());

    // MWEB state lands: a valid template ends the degraded start.
    f.node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb, new_prev);
    f.mi.refresh_work();
    EXPECT_FALSE(f.mi.is_work_degraded());
    EXPECT_EQ(f.mi.get_cached_mweb(), kMweb);
}

// A cold start whose first template has its HogEx and mweb but that ingress
// refuses for another reason (here a wrong txid): with nothing valid to hold
// it is served degraded, and the job carries that. Block assembly's shape
// check passes, so only the degraded flag keeps the block from the daemon.
TEST(LtcMwebHogex, DegradedStartOnANonShapeRefusalNeverSubmitsLtcBlocks)
{
    Fixture f;
    const std::string th = txid_hex(kHogexStripped);
    f.node.work_data = mweb_template({{kTx1, rep("0", 64)}, {kHogex, th}}, kMweb);
    stub_ref_hash(f.mi);
    f.mi.refresh_work();

    ASSERT_FALSE(f.mi.get_current_work_template().is_null()) << "degraded start serves work";
    EXPECT_TRUE(f.mi.is_work_degraded());
    EXPECT_EQ(f.mi.get_template_tx_refusals_json()["by_code"]["txid-mismatch"], 1);

    FrozenJob j = freeze_cached_job(f.mi, kPrev);
    EXPECT_TRUE(j.snap.degraded);
    EXPECT_FALSE(j.snap.mweb.empty()) << "the shape check alone would pass this job";
    f.mi.mining_submit("mweb-kat-miner", "j1", kEn1, kEn2, kNtime, j.nonce, "1", {}, &j.snap);
    EXPECT_EQ(f.node.submit_calls, 0) << "no LTC block from a degraded job";
    EXPECT_EQ(f.mi.get_mweb_refusals_by_code_json()["degraded-job"], 1);
    EXPECT_EQ(f.mi.get_aux_checks(), 1u) << "the merged-mining check still sees the share";
}

// A template failure that is not an MWEB shape refusal still invalidates the
// work, as before.
TEST(LtcMwebHogex, NonMwebTemplateFailureStillInvalidatesWork)
{
    Fixture f;
    f.node.work_data = mweb_template({{kTx1, txid_hex(kTx1)}, {kHogex, txid_hex(kHogexStripped)}}, kMweb);
    f.mi.refresh_work();
    ASSERT_FALSE(f.mi.get_current_work_template().is_null());

    f.node.throw_failure = true;
    f.mi.refresh_work();
    EXPECT_TRUE(f.mi.get_current_work_template().is_null());
}

TEST(LtcMwebHogex, CountersInLocalStats)
{
    Fixture f;
    Job j = make_job({kTx1}, {txid_hex(kTx1)}, kMweb, /*mweb_active=*/true);
    submit(f, j);
    f.node.work_data = mweb_template({{kTx1, txid_hex(kTx1)}}, "");  // degraded start
    f.mi.refresh_work();

    auto stats = f.mi.rest_local_stats();
    EXPECT_EQ(stats.value("aux_checks", uint64_t(0)), 1u);
    EXPECT_EQ(stats.value("mweb_refusals", uint64_t(0)), 1u);
    EXPECT_EQ(stats.value("mweb_template_refusals", uint64_t(0)), 1u);
    EXPECT_EQ(stats.value("mweb_degraded", false), true);
    ASSERT_TRUE(stats.contains("mweb_hold_seconds") && stats["mweb_hold_seconds"].is_number());
    EXPECT_EQ(stats["mweb_hold_seconds"].get<double>(), 0.0) << "a degraded start is not a HOLD";
}

// HOLD ends on the MWEB update: main_ltc calls the immediate
// WebServer::trigger_work_refresh() once MWEBTracker::update succeeds (the
// debounced variant can drop a call that lands within 300 ms of the
// tip-change refresh). The refresh replaces the held template at once and
// the HOLD total stops rising.
TEST(LtcMwebHogex, HoldEndsOnImmediateRefreshAfterMwebUpdate)
{
    boost::asio::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, /*testnet=*/true);
    MockCoinNode node;
    MiningInterface* mi = ws.get_mining_interface();
    ASSERT_NE(mi, nullptr);
    mi->set_coin_node(&node);
    const std::string t1 = txid_hex(kTx1), th = txid_hex(kHogexStripped);
    const std::string new_prev = rep("0", 62) + "cd";

    node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb);
    ws.trigger_work_refresh();
    ASSERT_EQ(mi->get_current_gbt_prevhash(), kPrev);

    // New tip, MWEB state invalidated: the builder's template has no HogEx.
    node.work_data = mweb_template({{kTx1, t1}}, "", new_prev);
    ws.trigger_work_refresh();
    ASSERT_TRUE(mi->is_mweb_holding());
    EXPECT_EQ(mi->get_current_gbt_prevhash(), kPrev) << "HOLD keeps the previous template";
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    EXPECT_GE(mi->get_mweb_hold_seconds(), 0.025);

    // MWEB state for the new tip lands -> the immediate refresh.
    node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb, new_prev);
    ws.trigger_work_refresh();
    EXPECT_FALSE(mi->is_mweb_holding());
    EXPECT_EQ(mi->get_current_gbt_prevhash(), new_prev) << "template replaced on the update";
    const double total = mi->get_mweb_hold_seconds();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    EXPECT_EQ(mi->get_mweb_hold_seconds(), total) << "HOLD seconds stop rising";
}

// A degraded template (MWEB active, no MWEB state yet) is never handed to an
// external getblocktemplate client: it would build LTC blocks no daemon
// accepts. The placeholder is served until MWEB state lands.
TEST(LtcMwebHogex, GetblocktemplateWithholdsDegradedTemplate)
{
    Fixture f;
    const std::string t1 = txid_hex(kTx1), th = txid_hex(kHogexStripped);
    f.node.work_data = mweb_template({{kTx1, t1}}, "");  // degraded start
    f.mi.refresh_work();
    ASSERT_TRUE(f.mi.is_work_degraded());
    ASSERT_FALSE(f.mi.get_current_work_template().is_null());

    auto gbt = f.mi.getblocktemplate(nlohmann::json::object(), "1");
    EXPECT_NE(gbt.value("previousblockhash", std::string()), kPrev)
        << "the degraded template leaked to GBT";

    f.node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb);
    f.mi.refresh_work();
    ASSERT_FALSE(f.mi.is_work_degraded());
    gbt = f.mi.getblocktemplate(nlohmann::json::object(), "2");
    EXPECT_EQ(gbt.value("previousblockhash", std::string()), kPrev);
    EXPECT_EQ(gbt.value("mweb", std::string()), kMweb);
}

// HOLD, then the held template is lost (a non-MWEB failure invalidates the
// work), then the next template is served degraded. Nothing is held any more:
// the HOLD window closes, its clock stops and the dashboard stops saying HOLD
// (and submitblock stops marking blocks stale for it).
TEST(LtcMwebHogex, DegradedAfterHoldClosesTheHoldWindow)
{
    Fixture f;
    const std::string t1 = txid_hex(kTx1), th = txid_hex(kHogexStripped);
    const std::string new_prev = rep("0", 62) + "cd";
    f.node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb);
    f.mi.refresh_work();
    f.node.work_data = mweb_template({{kTx1, t1}}, "", new_prev);
    f.mi.refresh_work();
    ASSERT_TRUE(f.mi.is_mweb_holding());
    std::this_thread::sleep_for(std::chrono::milliseconds(30));

    f.node.throw_failure = true;
    f.mi.refresh_work();
    ASSERT_TRUE(f.mi.get_current_work_template().is_null());
    f.node.throw_failure = false;
    f.mi.refresh_work();  // same HogEx-less template, nothing valid to hold

    EXPECT_TRUE(f.mi.is_work_degraded());
    EXPECT_FALSE(f.mi.is_mweb_holding()) << "degraded work must close the HOLD window";
    const double total = f.mi.get_mweb_hold_seconds();
    EXPECT_GE(total, 0.025);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    EXPECT_EQ(f.mi.get_mweb_hold_seconds(), total) << "HOLD clock must stop";
    EXPECT_FALSE(has_warning_prefix(f.mi.rest_local_stats(), "MWEB HOLD for "));
}

// HOLD ends on the MWEB update even when the update lands right after the
// tip-change refresh. The tip change refreshes through the debounced path
// (leading edge: HOLD starts); a second debounced call inside its 300 ms
// window is coalesced into a trailing refresh gated on a SHARECHAIN change,
// so an MWEB update that used it would leave the HOLD in place. The update
// path calls the immediate refresh, which ends the HOLD at once.
TEST(LtcMwebHogex, HoldEndsOnUpdateRightAfterTipChangeRefresh)
{
    boost::asio::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, /*testnet=*/true);
    MockCoinNode node;
    MiningInterface* mi = ws.get_mining_interface();
    ASSERT_NE(mi, nullptr);
    mi->set_coin_node(&node);
    const std::string t1 = txid_hex(kTx1), th = txid_hex(kHogexStripped);
    const std::string new_prev = rep("0", 62) + "cd";

    node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb);
    ws.trigger_work_refresh();
    ASSERT_EQ(mi->get_current_gbt_prevhash(), kPrev);

    // Tip change (debounced refresh, leading edge): no MWEB state yet -> HOLD.
    node.work_data = mweb_template({{kTx1, t1}}, "", new_prev);
    ws.trigger_work_refresh_debounced();
    ASSERT_TRUE(mi->is_mweb_holding());
    EXPECT_EQ(mi->get_current_gbt_prevhash(), kPrev);

    // The MWEB state lands a few ms later. Through the debounced path the
    // call is only scheduled: nothing changes now.
    node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb, new_prev);
    ws.trigger_work_refresh_debounced();
    EXPECT_TRUE(mi->is_mweb_holding()) << "a debounced call inside the window is deferred";
    EXPECT_EQ(mi->get_current_gbt_prevhash(), kPrev);

    // The immediate refresh the update path uses: the HOLD ends now.
    ws.trigger_work_refresh();
    EXPECT_FALSE(mi->is_mweb_holding());
    EXPECT_EQ(mi->get_current_gbt_prevhash(), new_prev);
    const double total = mi->get_mweb_hold_seconds();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    EXPECT_EQ(mi->get_mweb_hold_seconds(), total) << "HOLD seconds stop rising";
}

// Coin-side metrics (LTC embedded: "ltc_mweb") are merged into /local_stats
// next to the MWEB counters; a non-object result or a throwing provider
// leaves the payload intact.
TEST(LtcMwebHogex, CoinMetricsMergedIntoLocalStats)
{
    Fixture f;
    auto stats = f.mi.rest_local_stats();
    EXPECT_FALSE(stats.contains("ltc_mweb")) << "nothing without a provider";

    f.mi.set_coin_metrics_fn([]() {
        return nlohmann::json{{"ltc_mweb", {{"window_count", 7}, {"cmpct_received", 3}}}};
    });
    stats = f.mi.rest_local_stats();
    ASSERT_TRUE(stats.contains("ltc_mweb"));
    EXPECT_EQ(stats["ltc_mweb"]["window_count"].get<int>(), 7);
    EXPECT_EQ(stats["ltc_mweb"]["cmpct_received"].get<int>(), 3);
    EXPECT_TRUE(stats.contains("mweb_hold_seconds"));

    f.mi.set_coin_metrics_fn([]() { return nlohmann::json::array({1, 2}); });
    stats = f.mi.rest_local_stats();
    EXPECT_FALSE(stats.contains("ltc_mweb"));
    EXPECT_TRUE(stats.contains("mweb_hold_seconds"));

    f.mi.set_coin_metrics_fn([]() -> nlohmann::json { throw std::runtime_error("boom"); });
    stats = f.mi.rest_local_stats();
    EXPECT_TRUE(stats.contains("mweb_hold_seconds")) << "a failing provider never breaks the payload";
}

// N4 (#2137 S3, ltc_mweb_ext litecoind): the job frozen from a template with
// litecoind's extension (REAL 3200601: the peg-in 92dd3109.., the HogEx
// spending the previous HogEx and the pegin output, the 2-kernel mw::Block)
// assembles header | coinbase | peg-in | HogEx | 01 mw::Block from its own
// frozen data after the template moved on to the empty body, and the
// sessions of one generation share one tx-data vector (S1 fold).
TEST(LtcMwebHogex, N4_FrozenJobWithLitecoindsExtensionAssemblesItsOwnBlock)
{
    namespace xf = ltc_mweb_ext_fixture;
    namespace tf = ltc_mweb_tx_fixture;
    Fixture f;
    stub_ref_hash(f.mi);
    const std::string pegin = xf::kPeginTx3200601Hex;
    const std::string hogex = tf::kBlock3200601HogexHex;
    const std::string mweb = tf::kBlock3200601MwebRawHex;
    auto with_ext = mweb_template({{pegin, xf::kPeginTx3200601Txid}, {hogex, tf::kBlock3200601HogexTxid}}, mweb);
    with_ext["transactions"][0]["hash"] = xf::kPeginTx3200601Wtxid;
    f.node.work_data = with_ext;
    f.mi.refresh_work();
    ASSERT_FALSE(f.mi.is_work_degraded());
    ASSERT_EQ(f.mi.get_cached_mweb(), mweb) << "the 2-input HogEx passes the ingress checks (rule 7)";
    FrozenJob a = freeze_cached_job(f.mi, kPrev);
    FrozenJob a2 = freeze_cached_job(f.mi, kPrev);
    ASSERT_TRUE(a.snap.tx_data && a2.snap.tx_data);
    EXPECT_EQ(a.snap.tx_data.get(), a2.snap.tx_data.get()) << "one tx-data vector per generation";
    ASSERT_EQ(a.snap.tx_data->size(), 2u);
    EXPECT_EQ(a.snap.mweb, mweb);

    // The template moves on: the empty body, c2pool's own HogEx.
    const std::string t1 = txid_hex(kTx1), th = txid_hex(kHogexStripped);
    f.node.work_data = mweb_template({{kTx1, t1}, {kHogex, th}}, kMweb);
    f.mi.refresh_work();
    ASSERT_EQ(f.mi.get_cached_mweb(), kMweb);
    FrozenJob b = freeze_cached_job(f.mi, kPrev);
    EXPECT_NE(a.snap.tx_data.get(), b.snap.tx_data.get());

    f.mi.mining_submit("mweb-kat-miner", "j1", kEn1, kEn2, kNtime, a.nonce, "1", {}, &a.snap);
    ASSERT_EQ(f.node.submit_calls, 1);
    const std::string& hex = f.node.last_submitted_hex;
    EXPECT_TRUE(ends_with(hex, "01" + mweb)) << "the job's own mw::Block, not the current template's";
    auto blk = parse_block(hex);
    ASSERT_EQ(blk.m_txs.size(), 3u) << "coinbase | peg-in | HogEx";
    EXPECT_EQ(HexStr(pack(ltc::coin::TX_WITH_WITNESS(blk.m_txs[1])).get_span()), pegin);
    const auto& hog = blk.m_txs.back();
    ASSERT_TRUE(hog.m_hogEx);
    ASSERT_EQ(hog.vin.size(), 2u);
    EXPECT_EQ(hog.vin[1].prevout.hash.GetHex(), xf::kPeginTx3200601Txid);
    EXPECT_EQ(hog.vin[1].prevout.index, 0u);
    EXPECT_EQ(hog.vout.size(), 2u) << "the HogAddr and the peg-out";
    EXPECT_EQ(HexStr(std::span<const unsigned char>(blk.m_mweb_raw.data(), blk.m_mweb_raw.size())), mweb);
    EXPECT_EQ(f.relay_hex, hex);
    EXPECT_EQ(f.mi.get_mweb_refusals(), 0u);

    // And the current job still gets its own block.
    f.mi.mining_submit("mweb-kat-miner", "j2", kEn1, kEn2, kNtime, b.nonce, "1", {}, &b.snap);
    ASSERT_EQ(f.node.submit_calls, 2);
    EXPECT_TRUE(ends_with(f.node.last_submitted_hex, "01" + kMweb));
    EXPECT_EQ(parse_block(f.node.last_submitted_hex).m_txs.size(), 3u);
}

// ---------------------------------------------------------------------------
// The found-block submit scope, driven through a real stratum block hit.
//
// The block-submitted callback records the finder's /recent_blocks row from
// MiningInterface::found_block_submit_context(), which mining_submit installs
// around submitblock(): the share it just minted (on a p2pool chain the share
// hash IS the block header hash), that share's payout script rendered as an
// address, the BIP34 height of its coinbase and the coinbase value it
// committed to -- what every peer reads off the gossiped share. Before it the
// finder recorded the sharechain BEST share (the winner's parent) and its own
// --address. These pin the scope from the outside: delete it, or feed it
// other values, and they fail.
// ---------------------------------------------------------------------------

namespace {

// A coinbase whose scriptSig starts with a BIP34 push of 3211872 (03 600231),
// followed by en1 + en2: 4 + 4 + 4 = 0x0c bytes.
const std::string kCoinb1Bip34 = "01000000" "01" + rep("00", 32) + "ffffffff" "0c" "03600231";
// P2PKH over the 2026-11-12 finder's hash160.
const std::vector<unsigned char> kScopePayout{
    0x76, 0xa9, 0x14, 0x75, 0xfd, 0x41, 0x16, 0xec, 0x87, 0xe3, 0x96, 0x23, 0xe8,
    0x37, 0xe1, 0xd9, 0x52, 0xd7, 0x70, 0xf0, 0xdf, 0x5c, 0x08, 0x88, 0xac};
constexpr uint64_t kScopeSubsidy = 625549157;

// A pre-MWEB job whose payout is frozen with it (decide_job_payout), with the
// share target frozen too, and the nonce that meets the block target.
Job scoped_job()
{
    Job j;
    j.snap.coinb1 = kCoinb1Bip34;
    j.snap.coinb2 = kCoinb2;
    j.snap.gbt_prevhash = kPrev;
    j.snap.nbits = kBits;
    j.snap.block_nbits = kBits;
    j.snap.version = kVersion;
    j.snap.merkle_branches = MiningInterface::compute_merkle_branches(std::vector<std::string>{});
    j.snap.tx_data = std::make_shared<std::vector<std::string>>();
    j.snap.segwit_active = true;
    j.snap.share_bits = 0x207fffff;
    j.snap.frozen_ref.bits = 0x207fffff;
    j.snap.subsidy = kScopeSubsidy;
    j.snap.has_payout = true;
    j.snap.payout_script = kScopePayout;
    const uint256 root = MiningInterface::reconstruct_merkle_root(
        kCoinb1Bip34 + kEn1 + kEn2 + kCoinb2, j.snap.merkle_branches);
    j.nonce = find_block_nonce(kVersion, kPrev, root, kBits, &j.header);
    return j;
}

uint256 header_hash(const Job& j)
{
    return Hash(std::span<const unsigned char>(j.header.data(), j.header.size()));
}

// What the block-submitted callback sees of the scope.
struct ScopeSeen {
    int fired = 0;
    bool had_ctx = false;
    core::FoundBlockSubmitContext ctx;
};

void watch_scope(Fixture& f, ScopeSeen& seen)
{
    f.mi.set_on_block_submitted([&seen](const std::string&, int) {
        ++seen.fired;
        const auto* c = MiningInterface::found_block_submit_context();
        seen.had_ctx = (c != nullptr);
        if (c) seen.ctx = *c;
    });
}

} // namespace

TEST(FoundBlockSubmitScope, BlockHitNamesTheMintedShareInsideTheCallback)
{
    Fixture f;
    const Job j = scoped_job();
    const uint256 block = header_hash(j);
    // p2pool: the share minted for this submit has the header's hash.
    f.mi.set_create_share_fn([block](const MiningInterface::ShareCreationParams&) { return block; });
    ScopeSeen seen;
    watch_scope(f, seen);

    EXPECT_EQ(MiningInterface::found_block_submit_context(), nullptr);
    submit(f, j);

    ASSERT_EQ(f.node.submit_calls, 1) << "a block-target share must reach the daemon";
    ASSERT_EQ(seen.fired, 1);
    ASSERT_TRUE(seen.had_ctx) << "the block-submitted callback must run inside the submit scope";
    EXPECT_EQ(seen.ctx.miner, core::script_to_address(kScopePayout, /*is_litecoin=*/true,
                                                      /*testnet=*/true))
        << "the share's payout script rendered for LTC, not the login '" << "mweb-kat-miner" << "'";
    EXPECT_EQ(seen.ctx.share_hash, block.GetHex()) << "the minted share is the block";
    EXPECT_EQ(seen.ctx.height, 3211872u) << "BIP34 of the share's coinbase";
    EXPECT_EQ(seen.ctx.subsidy, kScopeSubsidy) << "the coinbase value the job froze";
    EXPECT_GT(seen.ctx.share_difficulty, 0.0) << "the frozen share target";
    EXPECT_EQ(MiningInterface::found_block_submit_context(), nullptr)
        << "the scope ends with the submit";
}

TEST(FoundBlockSubmitScope, AShareThatIsNotTheBlockIsNotNamed)
{
    Fixture f;
    const Job j = scoped_job();
    const uint256 other = uint256S(rep("7", 64));
    f.mi.set_create_share_fn([other](const MiningInterface::ShareCreationParams&) { return other; });
    ScopeSeen seen;
    watch_scope(f, seen);
    submit(f, j);
    ASSERT_EQ(seen.fired, 1);
    ASSERT_TRUE(seen.had_ctx);
    EXPECT_TRUE(seen.ctx.share_hash.empty());
    EXPECT_EQ(seen.ctx.height, 3211872u) << "same header: the coinbase is the block's";
    EXPECT_EQ(seen.ctx.miner, core::script_to_address(kScopePayout, true, true));
}

// A job handed out before a work hold (core/share_gate.hpp), solved during it:
// the mint makes no share of it, its block is submitted all the same, and what
// its record is made from is what it is without a hold.
TEST(FoundBlockSubmitScope, ABlockOnAHeldJobIsSubmittedWithoutAShare)
{
    core::FoundBlockSubmitContext ctx[2];
    nlohmann::json tmpl[2];
    for (const bool held : {false, true}) {
        SCOPED_TRACE(held ? "held" : "no hold");
        Fixture f;
        f.node.work_data = {{"previousblockhash", kPrev}, {"version", kVersion}, {"height", 100},
                            {"bits", kBits}, {"curtime", 1600000000}, {"coinbasevalue", 5000000000LL},
                            {"transactions", nlohmann::json::array()},
                            {"rules", nlohmann::json::array({"csv", "!segwit", "taproot"})}};
        f.mi.refresh_work();
        const Job j = scoped_job();
        int mint_asked = 0;
        f.mi.set_create_share_fn([&mint_asked](const MiningInterface::ShareCreationParams&) {
            ++mint_asked;
            return uint256();
        });
        if (held)
            f.mi.set_work_hold("p2pool is downloading shares");
        ScopeSeen seen;
        // The record's last resort for the height and the subsidy (main_ltc.cpp).
        f.mi.set_on_block_submitted([&, fired = 0](const std::string&, int) mutable {
            seen.fired = ++fired;
            const auto* c = MiningInterface::found_block_submit_context();
            seen.had_ctx = c != nullptr;
            if (c) seen.ctx = *c;
            tmpl[held] = f.mi.cached_work_template();
        });
        submit(f, j);
        EXPECT_EQ(mint_asked, 1);
        EXPECT_EQ(f.node.submit_calls, 1);
        ASSERT_EQ(seen.fired, 1);
        ASSERT_TRUE(seen.had_ctx);
        EXPECT_TRUE(seen.ctx.share_hash.empty());
        ctx[held] = seen.ctx;
    }
    EXPECT_EQ(ctx[1].height, 3211872u);
    EXPECT_EQ(ctx[1].height, ctx[0].height);
    EXPECT_EQ(ctx[1].subsidy, kScopeSubsidy);
    EXPECT_EQ(ctx[1].subsidy, ctx[0].subsidy);
    ASSERT_TRUE(tmpl[1].contains("height") && tmpl[1].contains("coinbasevalue")) << tmpl[1].dump();
    EXPECT_EQ(tmpl[1]["height"], tmpl[0]["height"]);
    EXPECT_EQ(tmpl[1]["coinbasevalue"], tmpl[0]["coinbasevalue"]);
}

TEST(FoundBlockSubmitScope, NoShareMintedNamesTheLoginAndNoShare)
{
    Fixture f;   // no create_share_fn: no share, no payout script kept
    const Job j = scoped_job();
    ScopeSeen seen;
    watch_scope(f, seen);
    submit(f, j);
    ASSERT_EQ(seen.fired, 1);
    ASSERT_TRUE(seen.had_ctx);
    EXPECT_EQ(seen.ctx.miner, "mweb-kat-miner");
    EXPECT_TRUE(seen.ctx.share_hash.empty());
}
