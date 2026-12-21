// SPDX-License-Identifier: AGPL-3.0-or-later
/// Tip mnlistdiff authentication KATs (tip_sml_auth.hpp, tip_mnlist_ask_book.hpp,
/// CoinStateMaintainer::on_mnlistdiff with the header lookup wired).
///
/// Rules pinned here:
///   * Strict (default): a tip diff is applied only when its cbTx is a type-5
///     CbTx with nHeight > 0, the block is the best-chain header at that
///     height, the cbTxMerkleTree proves dash_txid(cbTx) at index 0 into that
///     header's merkle root, and the SML and quorum set rebuilt (on copies)
///     hash to the cbTx roots. A refused diff changes no SML, quorum,
///     have_sml, currency, credit-pool or bestCL state.
///   * Checked in this order: proof, base continuity, target already held
///     (any base: a no-op, nothing persisted or notified), NotNewer (proven
///     height <= held height while the held block is on the best chain:
///     refused, any base; while the best chain is below the held height, or
///     the held height is unknown, every diff is refused except one we asked
///     for whose target is the best-chain header tip), quorum tail, then the
///     copies.
///   * Only a getmnlistd sent for the tip feed makes its reply solicited; a
///     historical ask (member-set, fold or anchor snapshot) is not recorded.
///   * A diff whose header is not held yet is parked (solicited only, one
///     slot) and retried by on_header_tip_changed(); a parked diff older than
///     600 s (from its first park) is dropped.
///   * Unsolicited refusal: counted only (no re-ask, no full resync, no wipe).
///     NotOnBestChain and NotNewer: counted only, solicited or not. Other
///     solicited refusals: a re-ask naming the refused peer while the
///     per-header-tip budget (3) lasts; the re-ask that uses the last of it
///     also asks once for a full list, unless that re-ask is itself a full
///     list ask for a held block off the best chain (with nothing held it is
///     asked). The budget is refilled by every header tip change and by every
///     diff that moves the SML to another block.
///   * A full list ask for a held block off the best chain is outstanding
///     for 30 s (no further tip ask meanwhile); a clock that reads earlier
///     than its start ends it.
///   * Shadow: the diff is handled exactly as without the lookup; the checks
///     are counted.
///   * Hook unset: as before the hook existed.
///
/// The genuine case is the real testnet capture of block 1518412
/// (test/fixtures/dash_testnet_mnlistdiff_1518412.bin, see
/// test_dash_mnlistdiff_root_parity.cpp): its cbTx is the only transaction
/// of its proof and commits the roots our rebuilt SML/quorum set reproduce.
/// Crafted blocks put the cbTx as the only transaction, so the header merkle
/// root is dash_txid(cbTx) and the proof is one matched leaf.

#include <gtest/gtest.h>

#include <impl/dash/coin/coin_state_maintainer.hpp>
#include <impl/dash/coin/node_coin_state.hpp>
#include <impl/dash/coin/tip_sml_auth.hpp>
#include <impl/dash/coin/tip_mnlist_ask_book.hpp>
#include <impl/dash/coin/quorum_root.hpp>
#include <impl/dash/coin/block.hpp>
#include <impl/dash/coin/block_producer.hpp>   // compute_merkle_root
#include <impl/dash/coin/mn_state_machine.hpp>
#include <impl/dash/coin/transaction.hpp>
#include <impl/dash/coin/embedded_gbt.hpp>     // encode_cbtx
#include <impl/dash/coin/utxo_adapter.hpp>     // dash_txid
#include <impl/dash/coin/vendor/smldiff.hpp>
#include <impl/dash/coin/vendor/simplifiedmns.hpp>
#include <impl/dash/coin/vendor/quorum_tail.hpp>
#include <impl/dash/coin/vendor/cbtx.hpp>

#include <core/uint256.hpp>
#include <core/pack.hpp>

#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace {

using dash::coin::CbTxProof;
using dash::coin::CoinStateMaintainer;
using dash::coin::HeldHeader;
using dash::coin::NodeCoinState;
using dash::coin::SmlAuthMode;
using dash::coin::TipDiffContext;
using dash::coin::TipHeaderLookup;
using dash::coin::TipMnlistAskBook;
using dash::coin::vendor::CCbTx;
using dash::coin::vendor::CSimplifiedMNList;
using dash::coin::vendor::CSimplifiedMNListDiff;
using dash::coin::vendor::CSimplifiedMNListEntry;

constexpr uint32_t kFixHeight     = 1518412;
constexpr int64_t  kFixCreditPool = 33957998621814LL;
// dashd's committed roots for block 1518412 (== the fixture cbTx roots).
const char* const kExpMnListRoot =
    "6bbc07fd07c1ef0deb0e1c547d1047bb008d80186a742a54702506c41639d48f";
const char* const kExpQuorumRoot =
    "1901c17202846e585a92ee7b858f5716a5a3c33d0afae06f245ae07e7bff1dfb";

CSimplifiedMNListDiff fixture_diff()
{
    const std::string path =
        std::string(DASH_FIXTURE_DIR) + "/dash_testnet_mnlistdiff_1518412.bin";
    std::ifstream f(path, std::ios::binary);
    EXPECT_TRUE(f.good()) << "cannot open fixture: " << path;
    std::vector<unsigned char> bytes{std::istreambuf_iterator<char>(f),
                                     std::istreambuf_iterator<char>()};
    ::PackStream in(bytes);
    CSimplifiedMNListDiff d;
    in >> d;
    return d;
}

uint256 proof_root(const CSimplifiedMNListDiff& d)
{
    std::vector<uint256> m;
    std::vector<unsigned int> i;
    return d.cbTxMerkleTree.ExtractMatches(m, i);
}

CCbTx cbtx_of(const CSimplifiedMNListDiff& d)
{
    CCbTx c;
    EXPECT_TRUE(dash::coin::vendor::parse_cbtx(d.cbTx.extra_payload, c));
    return c;
}

uint256 h256(uint32_t seed, uint8_t salt = 0x5A)
{
    uint256 h;
    std::array<uint8_t, 32> p{};
    for (size_t i = 0; i < 32; ++i) p[i] = static_cast<uint8_t>(salt + i * 7);
    std::memcpy(p.data(), &seed, sizeof(seed));
    std::memcpy(h.data(), p.data(), 32);
    return h;
}

CSimplifiedMNListEntry mn_entry(uint8_t seed)
{
    CSimplifiedMNListEntry e;
    e.proRegTxHash  = h256(seed, 0x10);
    e.confirmedHash = h256(seed, 0x20);
    e.isValid = true;
    return e;
}

// The cbTx (carrying `cb`) as the only transaction of its block: the header
// merkle root is dash_txid(cbTx) and the proof is one leaf, matched.
void set_cbtx_only_tx(CSimplifiedMNListDiff& d, const CCbTx& cb)
{
    d.cbTx = dash::coin::MutableTransaction{};
    d.cbTx.version = 3;
    d.cbTx.type    = 5;
    d.cbTx.extra_payload = dash::coin::encode_cbtx(cb);
    d.cbTxMerkleTree.nTransactions = 1;
    d.cbTxMerkleTree.vHash      = {dash::coin::dash_txid(d.cbTx)};
    d.cbTxMerkleTree.vBitsBytes = {0x01};
}

// The same cbTx at index 1 of a two-transaction block (a real proof, but not
// at the coinbase position). Returns the header merkle root of that block.
uint256 set_cbtx_at_index_1(CSimplifiedMNListDiff& d, const CCbTx& cb)
{
    set_cbtx_only_tx(d, cb);
    const uint256 txid  = dash::coin::dash_txid(d.cbTx);
    const uint256 other = h256(0xC0FFEE, 0x33);
    d.cbTxMerkleTree.nTransactions = 2;
    d.cbTxMerkleTree.vHash      = {other, txid};
    d.cbTxMerkleTree.vBitsBytes = {0x05};   // bits 1,0,1: parent, leaf 0 unmatched, leaf 1 matched
    return dash::coin::compute_merkle_root({other, txid});
}

// The cbTx at index 0 of a two-transaction block with both leaves matched: a
// valid proof, but two matches. Returns the header merkle root of that block.
uint256 set_cbtx_two_matches(CSimplifiedMNListDiff& d, const CCbTx& cb)
{
    set_cbtx_only_tx(d, cb);
    const uint256 txid  = dash::coin::dash_txid(d.cbTx);
    const uint256 other = h256(0xC0FFEE, 0x34);
    d.cbTxMerkleTree.nTransactions = 2;
    d.cbTxMerkleTree.vHash      = {txid, other};
    d.cbTxMerkleTree.vBitsBytes = {0x07};   // bits 1,1,1: parent, leaf 0 matched, leaf 1 matched
    return dash::coin::compute_merkle_root({txid, other});
}

// A quorum tail deleting one quorum (no new quorums, no clsigs).
std::vector<unsigned char> tail_deleting(uint8_t llmq_type, const uint256& qhash)
{
    std::vector<unsigned char> t;
    t.push_back(0x01);
    t.push_back(llmq_type);
    t.insert(t.end(), qhash.data(), qhash.data() + 32);
    t.push_back(0x00);
    t.push_back(0x00);
    return t;
}
const std::vector<unsigned char> kBadTail{0x00, 0x00, 0x00, 0x00};   // trailing byte

// Best-chain header store the lookup hook reads.
struct Chain {
    uint32_t best_height{0};
    std::map<uint32_t, HeldHeader> at;
    void hold(uint32_t h, const uint256& hash, const uint256& root)
    {
        at[h] = HeldHeader{hash, root};
        if (h > best_height) best_height = h;
    }
    TipHeaderLookup lookup(const uint256& bh, uint32_t h) const
    {
        std::optional<HeldHeader> e;
        if (auto it = at.find(h); it != at.end()) e = it->second;
        return dash::coin::classify_tip_header(best_height, h, bh, e);
    }
    // A header switch to a best chain whose tip is at h: headers above h are
    // gone and the best height is h.
    void rewind_to(uint32_t h)
    {
        at.erase(at.upper_bound(h), at.end());
        best_height = h;
    }
    // The best-chain header tip: the header held at the best height (ZERO
    // when none is held there).
    uint256 tip_hash() const
    {
        const auto it = at.find(best_height);
        return it != at.end() ? it->second.hash : uint256::ZERO;
    }
};

struct Rig {
    NodeCoinState st;
    CoinStateMaintainer m{st};
    Chain chain;
    TipDiffContext ctx{"peerA:19999", true};
    int64_t now{1'800'000'000};
    int rerequests{0};
    std::vector<uint256> rerequest_targets;
    std::vector<std::string> refusal_peers;   // peer named by each refusal re-ask
    int full_resyncs{0};
    int persists{0};
    int dirty{0};

    explicit Rig(SmlAuthMode mode = SmlAuthMode::Strict)
    {
        m.set_now_fn([this] { return now; });
        m.set_tip_header_root_fn(
            [this](const uint256& bh, uint32_t h) { return chain.lookup(bh, h); });
        m.set_best_header_tip_fn([this] { return chain.tip_hash(); });
        m.set_tip_diff_context_fn([this] { return ctx; });
        m.set_on_sml_rerequest([this](const uint256&, const uint256& target) {
            ++rerequests;
            rerequest_targets.push_back(target);
        });
        m.set_on_tip_refusal_reask(
            [this](const uint256&, const uint256& target, const std::string& peer) {
                ++rerequests;
                rerequest_targets.push_back(target);
                refusal_peers.push_back(peer);
            });
        m.set_on_full_resync([this] { ++full_resyncs; });
        m.set_on_sml_persist([this](const uint256&) { ++persists; });
        m.set_on_state_dirty([this] { ++dirty; });
        m.set_sml_auth_mode(mode);
    }
};

void apply_fixture(Rig& r, const CSimplifiedMNListDiff& fx)
{
    r.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));
    r.m.on_mnlistdiff(fx);
    ASSERT_EQ(r.st.sml_current_hash(), fx.blockHash) << "fixture must apply";
}

struct Snap {
    size_t      sml_size;
    std::string sml_root;
    std::string q_root;
    size_t      q_active;
    bool        have_sml;
    uint256     sml_hash;
    uint32_t    sml_height;
    int64_t     credit_pool;
    int32_t     best_cl_h;
    std::array<uint8_t, 96> best_cl_sig;
    int32_t     tip_cbtx_at;
    bool        quorum_healthy;
};

Snap snap(const NodeCoinState& st, const CoinStateMaintainer& m)
{
    return Snap{st.sml().size(),
                st.sml().CalcMerkleRoot().GetHex(),
                dash::coin::compute_merkle_root_quorums(st.qmgr()).GetHex(),
                st.qmgr().active_count(),
                st.have_sml(),
                st.sml_current_hash(),
                m.sml_current_height(),
                st.credit_pool(),
                st.best_cl_height(),
                st.best_cl_signature(),
                st.tip_cbtx_at_height(),
                st.quorum_healthy()};
}
Snap snap(const Rig& r) { return snap(r.st, r.m); }

// The warm restore main_dash does from SMLDb/QuorumDb: the lists of `done`,
// the block they are current at, and the stored height (0 = none stored,
// which leaves the height unpaired).
void warm_restore(Rig& r, const Rig& done, const uint256& at, uint32_t height)
{
    const NodeCoinState& held = done.st;
    r.st.sml()  = held.sml();
    r.st.qmgr() = held.qmgr();
    r.st.set_have_sml(r.st.sml().size() != 0);
    r.st.set_sml_current_hash(at);
    r.m.restore_sml_height(height);
}

void expect_unchanged(const Snap& a, const Snap& b)
{
    EXPECT_EQ(a.sml_size, b.sml_size);
    EXPECT_EQ(a.sml_root, b.sml_root);
    EXPECT_EQ(a.q_root, b.q_root);
    EXPECT_EQ(a.q_active, b.q_active);
    EXPECT_EQ(a.have_sml, b.have_sml);
    EXPECT_EQ(a.sml_hash, b.sml_hash);
    EXPECT_EQ(a.sml_height, b.sml_height);
    EXPECT_EQ(a.credit_pool, b.credit_pool);
    EXPECT_EQ(a.best_cl_h, b.best_cl_h);
    EXPECT_EQ(a.best_cl_sig, b.best_cl_sig);
    EXPECT_EQ(a.tip_cbtx_at, b.tip_cbtx_at);
    EXPECT_EQ(a.quorum_healthy, b.quorum_healthy);
}

uint64_t total_refusals(const CoinStateMaintainer::TipDiffAuthCounters& c)
{
    return c.refused_unproven + c.refused_not_on_best_chain + c.refused_mn_root
           + c.refused_quorum_root + c.refused_tail + c.refused_not_newer;
}

// An incremental diff on top of the fixture, at 1518413, whose cbTx carries
// the fixture's roots (no list or quorum change), proven as the only tx.
CSimplifiedMNListDiff no_change_incremental(const CSimplifiedMNListDiff& fx,
                                            const uint256& block,
                                            uint32_t height = kFixHeight + 1)
{
    CSimplifiedMNListDiff x;
    x.baseBlockHash = fx.blockHash;
    x.blockHash     = block;
    CCbTx cb = cbtx_of(fx);
    cb.nHeight = static_cast<int32_t>(height);
    set_cbtx_only_tx(x, cb);
    return x;
}

// The fixture SML plus `extra`, rebuilt the way the maintainer does.
uint256 fixture_root_plus(const Rig& r, const CSimplifiedMNListDiff& add)
{
    const NodeCoinState& st = r.st;
    CSimplifiedMNList s = st.sml();
    dash::coin::vendor::apply_diff(s, add);
    return s.CalcMerkleRoot();
}

std::string strip_line_comments(const std::string& src)
{
    std::string code;
    std::istringstream lines(src);
    for (std::string line; std::getline(lines, line);) {
        const auto c = line.find("//");
        code += (c == std::string::npos ? line : line.substr(0, c)) + "\n";
    }
    return code;
}

std::string read_source(const char* path)
{
    std::ifstream in(path);
    EXPECT_TRUE(in.good()) << "cannot open " << path;
    std::stringstream buf;
    buf << in.rdbuf();
    return strip_line_comments(buf.str());
}

std::string without_whitespace(const std::string& src)
{
    std::string out;
    for (const char ch : src)
        if (ch != ' ' && ch != '\n' && ch != '\t' && ch != '\r') out += ch;
    return out;
}

size_t count_of(const std::string& hay, const std::string& needle)
{
    size_t n = 0;
    for (size_t p = hay.find(needle); p != std::string::npos;
         p = hay.find(needle, p + needle.size()))
        ++n;
    return n;
}

} // namespace

// ════════════════════════════════════════════════════════════════════════
// H1: the pure cbTx proof and the header classification.
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, H1_ProofHelperAndHeaderClassification)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    CCbTx cb;
    EXPECT_EQ(dash::coin::prove_cbtx_against_header_root(fx, proof_root(fx), cb),
              CbTxProof::Proven);
    EXPECT_EQ(cb.nHeight, static_cast<int32_t>(kFixHeight));
    EXPECT_EQ(dash::coin::prove_cbtx_against_header_root(fx, h256(1), cb),
              CbTxProof::RootMismatch);
    EXPECT_EQ(dash::coin::prove_cbtx_against_header_root(fx, uint256::ZERO, cb),
              CbTxProof::HeaderRootNull);
    CSimplifiedMNListDiff not_cb = fx;
    not_cb.cbTx.type = 0;
    EXPECT_EQ(dash::coin::read_tip_cbtx(not_cb, cb), CbTxProof::NotCbTx);
    CSimplifiedMNListDiff idx1 = fx;
    const uint256 root1 = set_cbtx_at_index_1(idx1, cbtx_of(fx));
    EXPECT_EQ(dash::coin::prove_cbtx_merkle_path(idx1, root1), CbTxProof::NotAtCoinbase);

    const uint256 a = h256(0xA1), b = h256(0xB1), root = h256(0x77);
    using S = TipHeaderLookup::Status;
    EXPECT_EQ(dash::coin::classify_tip_header(99, 100, a, std::nullopt).status, S::NotYetHeld);
    EXPECT_EQ(dash::coin::classify_tip_header(100, 100, a, std::nullopt).status, S::NotOnBestChain);
    EXPECT_EQ(dash::coin::classify_tip_header(100, 100, a, HeldHeader{b, root}).status,
              S::NotOnBestChain);
    const auto held = dash::coin::classify_tip_header(101, 100, a, HeldHeader{a, root});
    EXPECT_EQ(held.status, S::Held);
    EXPECT_EQ(held.merkle_root, root);
}

TEST(DashTipMnlistdiffAuth, M1_ModeParseAndDefaults)
{
    EXPECT_EQ(dash::coin::parse_sml_auth_mode("strict"), SmlAuthMode::Strict);
    EXPECT_EQ(dash::coin::parse_sml_auth_mode("shadow"), SmlAuthMode::Shadow);
    EXPECT_FALSE(dash::coin::parse_sml_auth_mode("quorum").has_value());
    EXPECT_FALSE(dash::coin::parse_sml_auth_mode("").has_value());
    EXPECT_EQ(dash::coin::sml_auth_mode_setting(), SmlAuthMode::Strict);
    NodeCoinState st;
    CoinStateMaintainer m(st);
    EXPECT_EQ(m.sml_auth_mode(), SmlAuthMode::Strict);
    EXPECT_FALSE(m.sml_auth_strict_active()) << "no lookup wired: not active";
}

// ════════════════════════════════════════════════════════════════════════
// G1: the genuine full snapshot is applied; roots equal the cbTx roots; the
// credit pool, height and bestCL are seeded from the proven cbTx.
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, G1_GenuineFullSnapshotApplied)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    ASSERT_TRUE(r.m.sml_auth_strict_active());
    apply_fixture(r, fx);
    const NodeCoinState& st = r.st;
    EXPECT_EQ(st.sml().CalcMerkleRoot().GetHex(), std::string(kExpMnListRoot));
    EXPECT_EQ(dash::coin::compute_merkle_root_quorums(st.qmgr()).GetHex(),
              std::string(kExpQuorumRoot));
    EXPECT_TRUE(st.have_sml());
    EXPECT_EQ(r.m.sml_current_height(), kFixHeight);
    EXPECT_TRUE(r.m.sml_height_paired());
    EXPECT_EQ(st.credit_pool(), kFixCreditPool);
    EXPECT_EQ(st.best_cl_height(), static_cast<int32_t>(kFixHeight - 1));
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.proven, 1u);
    EXPECT_EQ(total_refusals(c), 0u);
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
}

// ════════════════════════════════════════════════════════════════════════
// G2: the full-resync recovery path. A proven ZERO-base snapshot above the
// held height replaces held state: an MN and an active quorum the snapshot
// does not carry are gone, the roots equal the cbTx roots, and the quorum
// that left the active set is retained (clear_for_reorg, not clear()).
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, G2_ZeroBaseSnapshotOverHeldStateReplacesIt)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const NodeCoinState& cst = r.st;
    const size_t sml_n = cst.sml().size();
    const size_t q_n   = cst.qmgr().active_count();

    // Held state the snapshot does not carry: one more MN, and one more
    // active quorum (a fixture commitment under another quorum hash).
    r.st.sml().mnList.push_back(mn_entry(0x79));
    auto extra_q = cst.qmgr().active_entries().front().commitment;
    extra_q.quorumHash = h256(0xC1, 0x44);
    dash::coin::vendor::QuorumTail extra_tail;
    extra_tail.newQuorums.push_back(extra_q);
    r.st.qmgr().apply(extra_tail);
    ASSERT_EQ(cst.sml().size(), sml_n + 1);
    ASSERT_EQ(cst.qmgr().active_count(), q_n + 1);
    const int persists0 = r.persists;

    CSimplifiedMNListDiff x = fx;   // ZERO base, the fixture's list and quorums
    x.blockHash = h256(0xC2);
    CCbTx cb = cbtx_of(fx);
    cb.nHeight = static_cast<int32_t>(kFixHeight + 1);
    set_cbtx_only_tx(x, cb);
    r.chain.hold(kFixHeight + 1, x.blockHash, proof_root(x));
    r.m.on_mnlistdiff(x);

    EXPECT_EQ(cst.sml_current_hash(), x.blockHash);
    EXPECT_EQ(r.m.sml_current_height(), kFixHeight + 1);
    EXPECT_EQ(cst.sml().size(), sml_n);
    EXPECT_EQ(cst.sml().CalcMerkleRoot().GetHex(), std::string(kExpMnListRoot));
    EXPECT_EQ(cst.qmgr().active_count(), q_n);
    EXPECT_EQ(dash::coin::compute_merkle_root_quorums(cst.qmgr()).GetHex(),
              std::string(kExpQuorumRoot));
    bool retained = false;
    for (const auto& e : cst.qmgr().retired_entries())
        if (e.key.llmqType == extra_q.llmqType && e.key.quorumHash == extra_q.quorumHash)
            retained = true;
    EXPECT_TRUE(retained) << "the quorum that left the active set stays retained";
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(total_refusals(c), 0u);
    EXPECT_EQ(c.copies, 2u);
    EXPECT_EQ(r.persists, persists0 + 1);
}

// ════════════════════════════════════════════════════════════════════════
// R1: a ZERO-base diff at a higher height whose SML is not the one its cbTx
// commits (one MN removed) is refused on the MN root.
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, R1_ZeroBaseHigherHeightWrongMnRootRefused)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);

    CSimplifiedMNListDiff x = fx;   // ZERO base, same quorum tail
    x.blockHash = h256(0x31);
    x.mnList.pop_back();
    CCbTx cb = cbtx_of(fx);
    cb.nHeight = static_cast<int32_t>(kFixHeight + 1);
    set_cbtx_only_tx(x, cb);
    r.chain.hold(kFixHeight + 1, x.blockHash, proof_root(x));
    r.m.on_mnlistdiff(x);

    expect_unchanged(before, snap(r));
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.refused_mn_root, 1u);
    EXPECT_EQ(total_refusals(c), 1u);
}

// R2: an incremental on our block adding an MN its cbTx root does not commit.
TEST(DashTipMnlistdiffAuth, R2_IncrementalUncommittedMnChangeRefused)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);

    CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0x32));
    x.mnList = {mn_entry(0x70)};
    r.chain.hold(kFixHeight + 1, x.blockHash, proof_root(x));
    r.m.on_mnlistdiff(x);

    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.m.tip_diff_auth_counters().refused_mn_root, 1u);
}

// R3: the SML change is committed, but the quorum tail deletes a quorum the
// cbTx quorum root still commits. Strict refuses; Shadow applies as master
// and counts the mismatch.
TEST(DashTipMnlistdiffAuth, R3_QuorumSetChangeStrictRefusesShadowCounts)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    for (const SmlAuthMode mode : {SmlAuthMode::Strict, SmlAuthMode::Shadow}) {
        SCOPED_TRACE(dash::coin::sml_auth_mode_name(mode));
        Rig r(mode);
        apply_fixture(r, fx);
        const Snap before = snap(r);
        const NodeCoinState& cst = r.st;
        const auto& q0 = cst.qmgr().active_entries().front();

        CSimplifiedMNListDiff x;
        x.baseBlockHash = fx.blockHash;
        x.blockHash     = h256(0x33);
        x.mnList        = {mn_entry(0x71)};
        x.quorum_tail   = tail_deleting(q0.key.llmqType, q0.key.quorumHash);
        CCbTx cb = cbtx_of(fx);
        cb.nHeight = static_cast<int32_t>(kFixHeight + 1);
        cb.merkleRootMNList = fixture_root_plus(r, x);   // the SML change is committed
        set_cbtx_only_tx(x, cb);
        r.chain.hold(kFixHeight + 1, x.blockHash, proof_root(x));
        r.m.on_mnlistdiff(x);

        const auto& c = r.m.tip_diff_auth_counters();
        if (mode == SmlAuthMode::Strict) {
            expect_unchanged(before, snap(r));
            EXPECT_EQ(c.refused_quorum_root, 1u);
            EXPECT_EQ(c.refused_mn_root, 0u);
        } else {
            EXPECT_EQ(r.st.sml_current_hash(), x.blockHash) << "shadow applies";
            EXPECT_EQ(r.st.sml().size(), before.sml_size + 1);
            EXPECT_EQ(cst.qmgr().active_count(), before.q_active - 1);
            EXPECT_EQ(c.shadow_quorum_root_mismatch, 1u);
            EXPECT_EQ(c.shadow_mn_root_mismatch, 0u);
            EXPECT_EQ(total_refusals(c), 0u);
        }
    }
}

// ════════════════════════════════════════════════════════════════════════
// R4: the cbTx is not proven. A content-valid diff (positive control first)
// is refused when the block is not the best-chain header at its height, when
// the held header has another merkle root, and when the proof matches at
// index 1 instead of 0.
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, R4_UnprovenCbTxRefused)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    {   // positive control: the same content, proven, applies
        Rig r;
        apply_fixture(r, fx);
        const CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0x40));
        r.chain.hold(kFixHeight + 1, x.blockHash, proof_root(x));
        r.m.on_mnlistdiff(x);
        EXPECT_EQ(r.st.sml_current_hash(), x.blockHash);
        EXPECT_EQ(r.m.tip_diff_auth_counters().proven, 2u);
    }
    {   // (a) another block is the best-chain header at that height
        Rig r;
        apply_fixture(r, fx);
        const Snap before = snap(r);
        const CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0x41));
        r.chain.hold(kFixHeight + 1, h256(0x99), proof_root(x));
        r.m.on_mnlistdiff(x);
        expect_unchanged(before, snap(r));
        EXPECT_EQ(r.m.tip_diff_auth_counters().refused_not_on_best_chain, 1u);
    }
    {   // (b) held header, different merkle root
        Rig r;
        apply_fixture(r, fx);
        const Snap before = snap(r);
        const CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0x42));
        r.chain.hold(kFixHeight + 1, x.blockHash, h256(0x98));
        r.m.on_mnlistdiff(x);
        expect_unchanged(before, snap(r));
        EXPECT_EQ(r.m.tip_diff_auth_counters().refused_unproven, 1u);
    }
    {   // (c) proof matches the cbTx at index 1
        Rig r;
        apply_fixture(r, fx);
        const Snap before = snap(r);
        CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0x43));
        CCbTx cb = cbtx_of(fx);
        cb.nHeight = static_cast<int32_t>(kFixHeight + 1);
        const uint256 root = set_cbtx_at_index_1(x, cb);
        r.chain.hold(kFixHeight + 1, x.blockHash, root);
        r.m.on_mnlistdiff(x);
        expect_unchanged(before, snap(r));
        EXPECT_EQ(r.m.tip_diff_auth_counters().refused_unproven, 1u);
    }
    {   // (d) the proof matches two leaves (the cbTx at index 0 and another)
        Rig r;
        apply_fixture(r, fx);
        const Snap before = snap(r);
        CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0x44));
        CCbTx cb = cbtx_of(fx);
        cb.nHeight = static_cast<int32_t>(kFixHeight + 1);
        const uint256 root = set_cbtx_two_matches(x, cb);
        r.chain.hold(kFixHeight + 1, x.blockHash, root);
        r.m.on_mnlistdiff(x);
        expect_unchanged(before, snap(r));
        EXPECT_EQ(r.m.tip_diff_auth_counters().refused_unproven, 1u);
    }
}

// R5: an unproven cbTx carrying a bestCL above the one we hold changes
// neither bestCL nor the tip cbTx chainlock record.
TEST(DashTipMnlistdiffAuth, R5_UnprovenHigherBestClRefused)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    ASSERT_EQ(before.best_cl_h, static_cast<int32_t>(kFixHeight - 1));

    CSimplifiedMNListDiff x;
    x.baseBlockHash = fx.blockHash;
    x.blockHash     = h256(0x50);
    CCbTx cb = cbtx_of(fx);
    cb.nHeight          = static_cast<int32_t>(kFixHeight + 1);
    cb.bestCLHeightDiff = 0;                    // bestCL = 1518412
    cb.bestCLSignature.fill(0xAB);
    cb.creditPoolBalance = kFixCreditPool + 1;
    set_cbtx_only_tx(x, cb);
    r.chain.hold(kFixHeight + 1, x.blockHash, h256(0x97));   // not this cbTx's root
    r.m.on_mnlistdiff(x);

    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.st.best_cl_height(), static_cast<int32_t>(kFixHeight - 1));
    EXPECT_EQ(r.m.tip_diff_auth_counters().refused_unproven, 1u);
}

// ════════════════════════════════════════════════════════════════════════
// R6: 1000 unsolicited refused diffs (five reasons, including a tail that
// does not parse): no state change, no re-ask, no full resync.
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, R6_UnsolicitedBurstChangesNothing)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    const NodeCoinState& cst = r.st;
    const auto q0 = cst.qmgr().active_entries().front().key;
    r.ctx = TipDiffContext{"peerX:19999", false};

    for (uint32_t i = 0; i < 1000; ++i) {
        const uint32_t h = kFixHeight + 1 + i;
        CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0x100000 + i), h);
        switch (i % 5) {
        case 0:   // another block at that height
            r.chain.hold(h, h256(0x200000 + i), proof_root(x));
            break;
        case 1:   // held, wrong merkle root
            r.chain.hold(h, x.blockHash, h256(0x300000 + i));
            break;
        case 2:   // proven, uncommitted MN
            x.mnList = {mn_entry(static_cast<uint8_t>(i))};
            r.chain.hold(h, x.blockHash, proof_root(x));
            break;
        case 3:   // proven, quorum deleted against the committed root
            x.quorum_tail = tail_deleting(q0.llmqType, q0.quorumHash);
            r.chain.hold(h, x.blockHash, proof_root(x));
            break;
        default:  // proven, tail does not parse
            x.quorum_tail = kBadTail;
            r.chain.hold(h, x.blockHash, proof_root(x));
            break;
        }
        r.m.on_mnlistdiff(x);
    }

    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.refused_unsolicited, 1000u);
    EXPECT_EQ(c.refused_not_on_best_chain, 200u);
    EXPECT_EQ(c.refused_unproven, 200u);
    EXPECT_EQ(c.refused_mn_root, 200u);
    EXPECT_EQ(c.refused_quorum_root, 200u);
    EXPECT_EQ(c.refused_tail, 200u);
    EXPECT_EQ(c.solicited_rerequests, 0u);
    EXPECT_EQ(c.refusal_full_resyncs, 0u);
    EXPECT_FALSE(r.m.has_parked_tip_diff());
}

// R6t: a solicited diff whose tail does not parse is refused; the held state
// is NOT wiped; one re-ask, no full resync.
TEST(DashTipMnlistdiffAuth, R6t_SolicitedTailFailureRefusedNotWiped)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0x60));
    x.quorum_tail = kBadTail;
    r.chain.hold(kFixHeight + 1, x.blockHash, proof_root(x));
    r.m.on_mnlistdiff(x);

    expect_unchanged(before, snap(r));
    EXPECT_TRUE(r.st.have_sml());
    EXPECT_EQ(r.st.sml_current_hash(), fx.blockHash);
    EXPECT_EQ(r.m.tip_diff_auth_counters().refused_tail, 1u);
    EXPECT_EQ(r.rerequests, 1);
    EXPECT_EQ(r.full_resyncs, 0);
}

// ════════════════════════════════════════════════════════════════════════
// R7: peer A answers target Y with a list its cbTx does not commit -> refused
// and one re-ask for Y; peer B's genuine answer for Y is then applied.
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, R7_SolicitedRefusalThenGenuineReplyApplied)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);

    CSimplifiedMNListDiff good;
    good.baseBlockHash = fx.blockHash;
    good.blockHash     = h256(0x70);
    good.mnList        = {mn_entry(0x72)};
    CCbTx cb = cbtx_of(fx);
    cb.nHeight = static_cast<int32_t>(kFixHeight + 1);
    cb.merkleRootMNList = fixture_root_plus(r, good);
    set_cbtx_only_tx(good, cb);
    r.chain.hold(kFixHeight + 1, good.blockHash, proof_root(good));

    CSimplifiedMNListDiff bad = good;   // same cbTx + proof, extra MN
    bad.mnList.push_back(mn_entry(0x73));

    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(bad);
    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.m.tip_diff_auth_counters().refused_mn_root, 1u);
    ASSERT_EQ(r.rerequests, 1);
    EXPECT_EQ(r.rerequest_targets.at(0), good.blockHash);
    ASSERT_EQ(r.refusal_peers.size(), 1u);
    EXPECT_EQ(r.refusal_peers.at(0), "peerA:19999") << "the re-ask names the refused peer";
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync - 1);

    r.ctx = TipDiffContext{"peerB:19999", true};
    r.m.on_mnlistdiff(good);
    const NodeCoinState& st = r.st;
    EXPECT_EQ(st.sml_current_hash(), good.blockHash);
    EXPECT_EQ(st.sml().CalcMerkleRoot(), cb.merkleRootMNList);
    EXPECT_EQ(dash::coin::compute_merkle_root_quorums(st.qmgr()), cb.merkleRootQuorums);
    EXPECT_EQ(r.m.sml_current_height(), kFixHeight + 1);
    EXPECT_EQ(r.rerequests, 1);
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync)
        << "the applied reply refills the budget";
}

// R8: with one header tip, solicited refusals 1-2 for one target re-ask, the
// third re-asks and asks once for a full list, and refusals 4-10 re-ask
// nothing and resync nothing (counted in refused_no_budget).
TEST(DashTipMnlistdiffAuth, R8_ReaskBudgetPerHeaderTipThenCountOnly)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    CSimplifiedMNListDiff bad = no_change_incremental(fx, h256(0x80));
    bad.mnList = {mn_entry(0x74)};
    r.chain.hold(kFixHeight + 1, bad.blockHash, proof_root(bad));
    ASSERT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);
    ASSERT_EQ(CoinStateMaintainer::kTipDiffRefusalsBeforeResync, 3u);

    const char* peers[] = {"peerA:19999", "peerB:19999", "peerC:19999"};
    for (int i = 0; i < 10; ++i) {
        r.ctx = TipDiffContext{peers[i % 3], true};
        r.m.on_mnlistdiff(bad);
        EXPECT_EQ(r.rerequests, i < 3 ? i + 1 : 3) << "after refusal " << (i + 1);
        EXPECT_EQ(r.full_resyncs, i < 2 ? 0 : 1) << "after refusal " << (i + 1);
    }
    expect_unchanged(before, snap(r));
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.refused_mn_root, 10u);
    EXPECT_EQ(c.solicited_rerequests, 3u);
    EXPECT_EQ(c.refusal_full_resyncs, 1u);
    EXPECT_EQ(c.refused_no_budget, 7u);
    EXPECT_EQ(r.m.tip_reask_budget(), 0u);
    EXPECT_TRUE(r.m.tip_resync_spent());
}

// R9: an unsolicited diff whose header is not held yet is not parked; a later
// header connect applies nothing.
TEST(DashTipMnlistdiffAuth, R9_UnsolicitedNotYetHeldNotParked)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    const CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0x90));
    r.ctx = TipDiffContext{"peerX:19999", false};
    r.m.on_mnlistdiff(x);   // best header is 1518412: not held yet

    EXPECT_FALSE(r.m.has_parked_tip_diff());
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.parked, 0u);
    EXPECT_EQ(c.dropped_unsolicited_not_held, 1u);
    EXPECT_EQ(total_refusals(c), 0u);

    r.chain.hold(kFixHeight + 1, x.blockHash, proof_root(x));
    r.m.on_header_tip_changed();
    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
}

// R10: the budget is per header tip, not per target: 20 solicited refusals
// alternating between two targets give exactly 3 re-asks and 1 full resync.
// A header tip change with no parked diff refills it: the next solicited
// refusal re-asks again, and the third after the refill resyncs again.
TEST(DashTipMnlistdiffAuth, R10_ReaskBudgetSpansTargetsRefilledByHeaderTip)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    CSimplifiedMNListDiff t1 = no_change_incremental(fx, h256(0x81), kFixHeight + 1);
    t1.mnList = {mn_entry(0x76)};
    CSimplifiedMNListDiff t2 = no_change_incremental(fx, h256(0x82), kFixHeight + 2);
    t2.mnList = {mn_entry(0x77)};
    r.chain.hold(kFixHeight + 1, t1.blockHash, proof_root(t1));
    r.chain.hold(kFixHeight + 2, t2.blockHash, proof_root(t2));

    for (int i = 0; i < 20; ++i) {
        r.ctx = TipDiffContext{i % 2 ? "peerB:19999" : "peerA:19999", true};
        r.m.on_mnlistdiff(i % 2 ? t2 : t1);
    }
    expect_unchanged(before, snap(r));
    {
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.refused_mn_root, 20u);
        EXPECT_EQ(r.rerequests, 3);
        EXPECT_EQ(r.full_resyncs, 1);
        EXPECT_EQ(c.solicited_rerequests, 3u);
        EXPECT_EQ(c.refusal_full_resyncs, 1u);
        EXPECT_EQ(c.refused_no_budget, 17u);
    }
    ASSERT_EQ(r.rerequest_targets.size(), 3u);
    EXPECT_EQ(r.rerequest_targets[0], t1.blockHash);
    EXPECT_EQ(r.rerequest_targets[1], t2.blockHash);
    EXPECT_EQ(r.rerequest_targets[2], t1.blockHash);

    ASSERT_FALSE(r.m.has_parked_tip_diff());
    r.m.on_header_tip_changed();
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);
    EXPECT_FALSE(r.m.tip_resync_spent());

    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(t2);
    EXPECT_EQ(r.rerequests, 4);
    EXPECT_EQ(r.full_resyncs, 1);
    EXPECT_EQ(r.rerequest_targets.back(), t2.blockHash);

    r.m.on_mnlistdiff(t1);
    r.m.on_mnlistdiff(t2);
    EXPECT_EQ(r.rerequests, 6);
    EXPECT_EQ(r.full_resyncs, 2);
    r.m.on_mnlistdiff(t1);
    EXPECT_EQ(r.rerequests, 6);
    EXPECT_EQ(r.full_resyncs, 2);
    EXPECT_EQ(r.m.tip_diff_auth_counters().refused_no_budget, 18u);
    expect_unchanged(before, snap(r));
}

// R11: a solicited NotOnBestChain refusal re-asks nothing, resyncs nothing
// and leaves the budget as it was; a following solicited MnRoot refusal
// still re-asks.
TEST(DashTipMnlistdiffAuth, R11_NotOnBestChainNeverReasks)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    CSimplifiedMNListDiff held = no_change_incremental(fx, h256(0x83));
    held.mnList = {mn_entry(0x78)};
    r.chain.hold(kFixHeight + 1, held.blockHash, proof_root(held));
    const CSimplifiedMNListDiff other = no_change_incremental(fx, h256(0x84));

    for (int i = 0; i < 5; ++i) {
        r.ctx = TipDiffContext{"peerA:19999", true};
        r.m.on_mnlistdiff(other);
    }
    expect_unchanged(before, snap(r));
    {
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.refused_not_on_best_chain, 5u);
        EXPECT_EQ(c.solicited_rerequests, 0u);
        EXPECT_EQ(c.refusal_full_resyncs, 0u);
        EXPECT_EQ(c.refused_no_budget, 0u);
    }
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);
    EXPECT_FALSE(r.m.tip_resync_spent());

    r.ctx = TipDiffContext{"peerB:19999", true};
    r.m.on_mnlistdiff(held);
    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.m.tip_diff_auth_counters().refused_mn_root, 1u);
    ASSERT_EQ(r.rerequests, 1);
    EXPECT_EQ(r.rerequest_targets.at(0), held.blockHash);
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync - 1);
}

// ════════════════════════════════════════════════════════════════════════
// R12: the header chain switches to a best chain whose tip T' is below the
// held height, so the held block T is no longer on the best chain. main_dash
// asks for T' (the header-tip ask; on_sml_reorg clears the list, so that ask
// then has a ZERO base), so the replies are solicited and their target is the
// header tip, and NotNewer does not apply to them: (a) the proven diff
// (T, T') is applied; (b) without a wipe, a proven ZERO-base snapshot at T'
// is applied; (c) after the main_dash wipe (on_sml_reorg) the snapshot is
// applied cold. No re-ask, no full resync. (R16: the same diff unasked; R20:
// asked for, but for a block below the header tip.)
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, R12_HeaderSwitchToLowerTipStillApplies)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    const uint32_t low = kFixHeight - 2;
    {   // (a) incremental from the held base
        Rig r;
        apply_fixture(r, fx);
        r.chain.rewind_to(low);
        const CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xE2), low);
        r.chain.hold(low, x.blockHash, proof_root(x));
        r.ctx = TipDiffContext{"peerA:19999", true};   // the reply to our ask for T'
        r.m.on_mnlistdiff(x);
        EXPECT_EQ(r.st.sml_current_hash(), x.blockHash);
        EXPECT_EQ(r.m.sml_current_height(), low);
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.refused_not_newer, 0u);
        EXPECT_EQ(total_refusals(c), 0u);
        EXPECT_EQ(r.rerequests, 0);
        EXPECT_EQ(r.full_resyncs, 0);
    }
    for (const bool wiped : {false, true}) {   // (b) and (c): ZERO-base snapshot
        SCOPED_TRACE(wiped ? "after on_sml_reorg" : "no wipe");
        Rig r;
        apply_fixture(r, fx);
        r.chain.rewind_to(low);
        if (wiped) r.m.on_sml_reorg();
        CSimplifiedMNListDiff x = fx;
        x.blockHash = h256(wiped ? 0xE4 : 0xE3);
        CCbTx cb = cbtx_of(fx);
        cb.nHeight = static_cast<int32_t>(low);
        set_cbtx_only_tx(x, cb);
        r.chain.hold(low, x.blockHash, proof_root(x));
        r.ctx = TipDiffContext{"peerA:19999", true};   // the reply to our ask for T'
        r.m.on_mnlistdiff(x);
        EXPECT_EQ(r.st.sml_current_hash(), x.blockHash);
        EXPECT_EQ(r.m.sml_current_height(), low);
        EXPECT_EQ(r.st.sml().CalcMerkleRoot().GetHex(), std::string(kExpMnListRoot));
        EXPECT_EQ(total_refusals(r.m.tip_diff_auth_counters()), 0u);
        EXPECT_EQ(r.rerequests, 0);
        EXPECT_EQ(r.full_resyncs, 0);
    }
}

// R13: the SML is at T, on the best chain. A proven diff (T, T-5) carrying
// T-5's cbTx and the fixture lists (roots match) is refused NotNewer, asked
// or not, and so is a proven ZERO-base snapshot at T-3: no state change, no
// persist, no notify, no copy, no re-ask, no park, budget unchanged.
TEST(DashTipMnlistdiffAuth, R13_BackwardDiffRefusedNotNewer)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    const int persists0 = r.persists;
    const int dirty0    = r.dirty;
    ASSERT_EQ(r.m.tip_diff_auth_counters().copies, 1u);

    const CSimplifiedMNListDiff back = no_change_incremental(fx, h256(0xD5), kFixHeight - 5);
    r.chain.hold(kFixHeight - 5, back.blockHash, proof_root(back));
    r.ctx = TipDiffContext{"peerX:19999", false};
    r.m.on_mnlistdiff(back);
    r.ctx = TipDiffContext{"peerB:19999", true};
    r.m.on_mnlistdiff(back);

    CSimplifiedMNListDiff snap3 = fx;   // ZERO base
    snap3.blockHash = h256(0xD3);
    CCbTx cb = cbtx_of(fx);
    cb.nHeight = static_cast<int32_t>(kFixHeight - 3);
    set_cbtx_only_tx(snap3, cb);
    r.chain.hold(kFixHeight - 3, snap3.blockHash, proof_root(snap3));
    r.m.on_mnlistdiff(snap3);

    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.st.sml_current_hash(), fx.blockHash);
    EXPECT_EQ(r.m.sml_current_height(), kFixHeight);
    EXPECT_EQ(r.persists, persists0);
    EXPECT_EQ(r.dirty, dirty0);
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.refused_not_newer, 3u);
    EXPECT_EQ(total_refusals(c), 3u);
    EXPECT_EQ(c.copies, 1u) << "no copy for a diff that is not above the held height";
    EXPECT_EQ(c.proven, 4u);
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_FALSE(r.m.has_parked_tip_diff());
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);
}

// R14: solicited bad replies interleaved with unasked no-op diffs for the
// held block: the budget still runs out after 3 re-asks and the full resync
// runs once; the next header tip refills it.
TEST(DashTipMnlistdiffAuth, R14_NoOpDiffsDoNotRefillTheBudget)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    CSimplifiedMNListDiff bad = no_change_incremental(fx, h256(0x85));
    bad.mnList = {mn_entry(0x7A)};
    r.chain.hold(kFixHeight + 1, bad.blockHash, proof_root(bad));
    CSimplifiedMNListDiff same = fx;   // (T, T)
    same.baseBlockHash = fx.blockHash;

    for (int i = 0; i < 4; ++i) {
        r.ctx = TipDiffContext{"peerA:19999", true};
        r.m.on_mnlistdiff(bad);
        r.ctx = TipDiffContext{"peerX:19999", false};
        r.m.on_mnlistdiff(same);
    }
    expect_unchanged(before, snap(r));
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.noop_target_held, 4u);
    EXPECT_EQ(r.rerequests, 3);
    EXPECT_EQ(r.full_resyncs, 1);
    EXPECT_EQ(c.refused_no_budget, 1u);
    EXPECT_EQ(r.m.tip_reask_budget(), 0u);

    r.m.on_header_tip_changed();
    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(bad);
    EXPECT_EQ(r.rerequests, 4);
    EXPECT_EQ(r.full_resyncs, 1);
}

// R15: a proven diff whose target is the held block is a no-op whatever its
// base (the held block, another block, ZERO): no state change, no persist,
// no notify, no copy, no refusal, no re-ask.
TEST(DashTipMnlistdiffAuth, R15_TargetAlreadyHeldIsANoOpWhateverTheBase)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    const int persists0 = r.persists;
    const int dirty0    = r.dirty;

    CSimplifiedMNListDiff tt = fx;
    tt.baseBlockHash = fx.blockHash;
    CSimplifiedMNListDiff xt = fx;
    xt.baseBlockHash = h256(0xF1);
    CSimplifiedMNListDiff zt = fx;   // ZERO base
    for (const CSimplifiedMNListDiff* d : {&tt, &xt, &zt}) {
        r.m.on_mnlistdiff(*d);
        expect_unchanged(before, snap(r));
    }
    EXPECT_EQ(r.persists, persists0);
    EXPECT_EQ(r.dirty, dirty0);
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.noop_target_held, 3u);
    EXPECT_EQ(c.copies, 1u);
    EXPECT_EQ(total_refusals(c), 0u);
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
}

// R16: a warm restart whose header chain is still below the held height H
// (the persisted SML at T, the best chain at T' < H). An unsolicited proven
// diff (T, T') and an unsolicited proven ZERO-base snapshot at T' are refused
// NotNewer: no state change, no persist, no notify, no copy, no re-ask, no
// park. The same diff (T, T') as the reply to our ask is applied.
TEST(DashTipMnlistdiffAuth, R16_WarmRestartBelowHeldHeightUnaskedDiffRefused)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    const NodeCoinState& held = done.st;

    // The warm restore main_dash does from SMLDb/QuorumDb.
    Rig r;
    r.st.sml()  = held.sml();
    r.st.qmgr() = held.qmgr();
    r.st.set_have_sml(r.st.sml().size() != 0);
    r.st.set_sml_current_hash(fx.blockHash);
    r.m.restore_sml_height(kFixHeight);
    ASSERT_TRUE(r.m.sml_height_paired());

    const uint32_t low = kFixHeight - 4;
    const CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xE6), low);
    r.chain.hold(low, x.blockHash, proof_root(x));
    ASSERT_EQ(r.chain.best_height, low) << "the best chain is below the held height";
    CSimplifiedMNListDiff z = fx;   // ZERO base
    z.blockHash = x.blockHash;
    set_cbtx_only_tx(z, cbtx_of(x));

    const Snap before = snap(r);
    const int persists0 = r.persists;
    const int dirty0    = r.dirty;
    r.ctx = TipDiffContext{"peerX:19999", false};
    r.m.on_mnlistdiff(x);
    r.m.on_mnlistdiff(z);
    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.persists, persists0);
    EXPECT_EQ(r.dirty, dirty0);
    {
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.proven, 2u);
        EXPECT_EQ(c.refused_not_newer, 2u);
        EXPECT_EQ(c.refused_unsolicited, 2u);
        EXPECT_EQ(total_refusals(c), 2u);
        EXPECT_EQ(c.copies, 0u);
    }
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_FALSE(r.m.has_parked_tip_diff());

    r.ctx = TipDiffContext{"peerA:19999", true};   // the reply to our ask for T'
    r.m.on_mnlistdiff(x);
    EXPECT_EQ(r.st.sml_current_hash(), x.blockHash);
    EXPECT_EQ(r.m.sml_current_height(), low);
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.refused_not_newer, 2u);
    EXPECT_EQ(total_refusals(c), 2u);
    EXPECT_EQ(c.copies, 1u);
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
}

// R17: the best chain has another header at the held height, so the held
// block T is off the best chain. NotNewer does not apply, asked for or not:
// an unasked proven diff (T, T-1) is applied.
TEST(DashTipMnlistdiffAuth, R17_HeldBlockOffTheBestChainUnaskedLowerDiffApplied)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    r.chain.hold(kFixHeight, h256(0xAB, 0x17), h256(0xAB, 0x18));   // another block at T's height
    const uint32_t low = kFixHeight - 1;
    const CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xE7), low);
    r.chain.hold(low, x.blockHash, proof_root(x));
    ASSERT_EQ(r.chain.best_height, kFixHeight);
    r.ctx = TipDiffContext{"peerX:19999", false};
    r.m.on_mnlistdiff(x);
    EXPECT_EQ(r.st.sml_current_hash(), x.blockHash);
    EXPECT_EQ(r.m.sml_current_height(), low);
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.refused_not_newer, 0u);
    EXPECT_EQ(total_refusals(c), 0u);
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
}

// R18: NotNewer runs before the quorum tail. A solicited proven diff (T, T-2)
// whose tail does not parse is refused NotNewer, not Tail: no re-ask, no
// full resync, the budget unchanged, no state change.
TEST(DashTipMnlistdiffAuth, R18_NotNewerBeforeTheQuorumTail)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xD8), kFixHeight - 2);
    x.quorum_tail = kBadTail;
    r.chain.hold(kFixHeight - 2, x.blockHash, proof_root(x));
    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(x);
    expect_unchanged(before, snap(r));
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.refused_not_newer, 1u);
    EXPECT_EQ(c.refused_tail, 0u);
    EXPECT_EQ(total_refusals(c), 1u);
    EXPECT_EQ(c.copies, 1u);
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);
}

// R19: the tip-feed half of a historical ask answered twice. The second copy
// of the snapshot is not claimed by the historical consumer and reaches the
// tip feed as a diff we did not ask for (a historical ask is not recorded in
// the tip ask book). While the best chain is below the held height it is
// refused NotNewer: no state change, no persist, no notify, no copy, no
// re-ask, no park.
TEST(DashTipMnlistdiffAuth, R19_SecondCopyOfHistoricalSnapshotRefused)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    Rig r;
    warm_restore(r, done, fx.blockHash, kFixHeight);
    ASSERT_TRUE(r.m.sml_height_paired());

    const uint32_t tip_h = kFixHeight - 4;
    const CSimplifiedMNListDiff tip = no_change_incremental(fx, h256(0xE8), tip_h);
    r.chain.hold(tip_h, tip.blockHash, proof_root(tip));
    CSimplifiedMNListDiff old = fx;   // ZERO base: a full snapshot of an older block
    old.blockHash = h256(0xE9);
    CCbTx cb = cbtx_of(fx);
    cb.nHeight = static_cast<int32_t>(kFixHeight - 30);
    set_cbtx_only_tx(old, cb);
    r.chain.hold(kFixHeight - 30, old.blockHash, proof_root(old));
    ASSERT_EQ(r.chain.best_height, tip_h) << "the best chain is below the held height";

    const Snap before = snap(r);
    const int persists0 = r.persists;
    const int dirty0    = r.dirty;
    r.ctx = TipDiffContext{"peerA:19999", false};   // the second copy
    r.m.on_mnlistdiff(old);
    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.persists, persists0);
    EXPECT_EQ(r.dirty, dirty0);
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.proven, 1u);
    EXPECT_EQ(c.refused_not_newer, 1u);
    EXPECT_EQ(c.refused_unsolicited, 1u);
    EXPECT_EQ(total_refusals(c), 1u);
    EXPECT_EQ(c.copies, 0u);
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_FALSE(r.m.has_parked_tip_diff());
}

// R20: while the best chain is below the held height, a diff we asked for is
// exempt from NotNewer only when its target is the best-chain header tip. A
// solicited proven ZERO-base snapshot of a block below the header tip, and a
// solicited proven diff (T, Y) to a block Y below the header tip, are refused
// NotNewer: no state change, no copy, no re-ask, budget unchanged. The
// solicited diff (T, T') to the header tip T' is applied.
TEST(DashTipMnlistdiffAuth, R20_SolicitedDiffBelowTheHeaderTipRefused)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    Rig r;
    warm_restore(r, done, fx.blockHash, kFixHeight);

    const uint32_t tip_h = kFixHeight - 4;
    const CSimplifiedMNListDiff tip = no_change_incremental(fx, h256(0xEA), tip_h);
    r.chain.hold(tip_h, tip.blockHash, proof_root(tip));
    const CSimplifiedMNListDiff below = no_change_incremental(fx, h256(0xEB), tip_h - 2);
    r.chain.hold(tip_h - 2, below.blockHash, proof_root(below));
    CSimplifiedMNListDiff old = fx;   // ZERO base
    old.blockHash = h256(0xEC);
    CCbTx cb = cbtx_of(fx);
    cb.nHeight = static_cast<int32_t>(tip_h - 20);
    set_cbtx_only_tx(old, cb);
    r.chain.hold(tip_h - 20, old.blockHash, proof_root(old));
    ASSERT_EQ(r.chain.best_height, tip_h);
    ASSERT_EQ(r.chain.tip_hash(), tip.blockHash);

    const Snap before = snap(r);
    const int persists0 = r.persists;
    const int dirty0    = r.dirty;
    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(old);
    r.m.on_mnlistdiff(below);
    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.persists, persists0);
    EXPECT_EQ(r.dirty, dirty0);
    {
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.proven, 2u);
        EXPECT_EQ(c.refused_not_newer, 2u);
        EXPECT_EQ(c.refused_unsolicited, 0u);
        EXPECT_EQ(total_refusals(c), 2u);
        EXPECT_EQ(c.copies, 0u);
    }
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_FALSE(r.m.has_parked_tip_diff());
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);

    r.m.on_mnlistdiff(tip);   // asked for, and its target is the header tip
    EXPECT_EQ(r.st.sml_current_hash(), tip.blockHash);
    EXPECT_EQ(r.m.sml_current_height(), tip_h);
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.refused_not_newer, 2u);
    EXPECT_EQ(total_refusals(c), 2u);
    EXPECT_EQ(c.copies, 1u);
}

// R21: a warm restore with no stored height (restore_sml_height(0)): an SML
// is held but its height is unknown (unpaired). Every diff is refused
// NotNewer except one we asked for whose target is the best-chain header
// tip: an unasked diff to a block below the held block, the same diff asked
// for, and an unasked diff to the header tip are refused (no state change,
// no copy, no re-ask, no park). The asked-for diff to the header tip is
// applied and pairs the height.
TEST(DashTipMnlistdiffAuth, R21_UnpairedHeldHeightRefusesAllButAskedTipDiff)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    Rig r;
    warm_restore(r, done, fx.blockHash, 0);
    ASSERT_FALSE(r.m.sml_height_paired());
    ASSERT_EQ(r.m.sml_current_height(), 0u);
    ASSERT_EQ(r.st.sml_current_hash(), fx.blockHash);

    r.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));   // the held block is on the best chain
    const CSimplifiedMNListDiff back = no_change_incremental(fx, h256(0xED), kFixHeight - 5);
    r.chain.hold(kFixHeight - 5, back.blockHash, proof_root(back));
    const CSimplifiedMNListDiff tip = no_change_incremental(fx, h256(0xEE), kFixHeight + 1);
    r.chain.hold(kFixHeight + 1, tip.blockHash, proof_root(tip));
    ASSERT_EQ(r.chain.tip_hash(), tip.blockHash);

    const Snap before = snap(r);
    const int persists0 = r.persists;
    const int dirty0    = r.dirty;
    r.ctx = TipDiffContext{"peerX:19999", false};
    r.m.on_mnlistdiff(back);   // not asked for, below the held block
    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(back);   // asked for, but not the header tip
    r.ctx = TipDiffContext{"peerX:19999", false};
    r.m.on_mnlistdiff(tip);    // the header tip, but not asked for
    expect_unchanged(before, snap(r));
    EXPECT_FALSE(r.m.sml_height_paired());
    EXPECT_EQ(r.persists, persists0);
    EXPECT_EQ(r.dirty, dirty0);
    {
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.proven, 3u);
        EXPECT_EQ(c.refused_not_newer, 3u);
        EXPECT_EQ(c.refused_unsolicited, 2u);
        EXPECT_EQ(total_refusals(c), 3u);
        EXPECT_EQ(c.copies, 0u);
    }
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_FALSE(r.m.has_parked_tip_diff());
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);

    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(tip);    // asked for, and its target is the header tip
    EXPECT_EQ(r.st.sml_current_hash(), tip.blockHash);
    EXPECT_EQ(r.m.sml_current_height(), kFixHeight + 1);
    EXPECT_TRUE(r.m.sml_height_paired());
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.refused_not_newer, 3u);
    EXPECT_EQ(total_refusals(c), 3u);
    EXPECT_EQ(c.copies, 1u);
}

// R22: with the header tip source unset no diff counts as a diff for the
// header tip. While the best chain is below the held height, the asked-for
// diff to the header tip is then refused NotNewer; with the source set it is
// applied.
TEST(DashTipMnlistdiffAuth, R22_UnsetHeaderTipSourceLiftsNothing)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    const uint32_t low = kFixHeight - 2;
    Rig r;
    apply_fixture(r, fx);
    r.chain.rewind_to(low);
    const CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xEF), low);
    r.chain.hold(low, x.blockHash, proof_root(x));
    ASSERT_EQ(r.chain.tip_hash(), x.blockHash);
    const Snap before = snap(r);

    r.m.set_best_header_tip_fn(nullptr);
    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(x);
    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.m.tip_diff_auth_counters().refused_not_newer, 1u);
    EXPECT_EQ(total_refusals(r.m.tip_diff_auth_counters()), 1u);
    EXPECT_EQ(r.rerequests, 0);

    r.m.set_best_header_tip_fn([&r] { return r.chain.tip_hash(); });
    r.m.on_mnlistdiff(x);
    EXPECT_EQ(r.st.sml_current_hash(), x.blockHash);
    EXPECT_EQ(r.m.sml_current_height(), low);
    EXPECT_EQ(total_refusals(r.m.tip_diff_auth_counters()), 1u);
}

// R23: the held block T is off the best chain (another header at its
// height). NotNewer does not apply: an unasked proven ZERO-base snapshot at
// T-1 is applied.
TEST(DashTipMnlistdiffAuth, R23_HeldBlockOffTheBestChainZeroBaseSnapshotApplied)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    r.chain.hold(kFixHeight, h256(0xAC, 0x17), h256(0xAC, 0x18));   // another block at T's height
    const uint32_t low = kFixHeight - 1;
    CSimplifiedMNListDiff z = fx;   // ZERO base
    z.blockHash = h256(0xF0);
    CCbTx cb = cbtx_of(fx);
    cb.nHeight = static_cast<int32_t>(low);
    set_cbtx_only_tx(z, cb);
    r.chain.hold(low, z.blockHash, proof_root(z));
    ASSERT_EQ(r.chain.best_height, kFixHeight);
    r.ctx = TipDiffContext{"peerX:19999", false};
    r.m.on_mnlistdiff(z);
    EXPECT_EQ(r.st.sml_current_hash(), z.blockHash);
    EXPECT_EQ(r.m.sml_current_height(), low);
    EXPECT_EQ(r.st.sml().CalcMerkleRoot().GetHex(), std::string(kExpMnListRoot));
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.refused_not_newer, 0u);
    EXPECT_EQ(total_refusals(c), 0u);
    EXPECT_EQ(c.copies, 2u);
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
}

// R24: the held-block no-op with the payee re-seed latch set. A proven diff
// for the block the SML is current at, asked for or not, clears the latch
// and drives the re-seed once; nothing else changes (no SML, quorum or
// height change, no persist, no notify, no copy, no refusal, no re-ask). A
// second such diff, with the latch clear, drives nothing.
TEST(DashTipMnlistdiffAuth, R24_HeldBlockNoOpClearsTheReseedLatchOnly)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    int reseeds = 0;
    r.m.set_on_mn_reseed([&reseeds] { ++reseeds; });
    apply_fixture(r, fx);

    // Set the latch the way production does: a payee queue with one MN, then
    // a connected block whose coinbase pays another script.
    constexpr uint32_t kPayeeHeight = 2'400'000;
    const auto script = [](uint8_t seed) {
        std::vector<unsigned char> sc{0x76, 0xa9, 0x14};
        for (int i = 0; i < 20; ++i) sc.push_back(static_cast<unsigned char>(seed + i));
        sc.push_back(0x88);
        sc.push_back(0xac);
        return sc;
    };
    dash::coin::MNState mn;
    mn.isValid = true;
    mn.nRegisteredHeight = 2'300'000;
    mn.nLastPaidHeight = 0;
    mn.scriptPayout.m_data = script(0x30);
    mn.payoutSplitProvenance = dash::coin::MNState::SPLIT_KNOWN;
    r.m.on_mn_list_update(
        std::vector<std::pair<uint256, dash::coin::MNState>>{{h256(0x01, 0x61), mn}},
        kPayeeHeight - 1);
    r.m.on_new_tip(kPayeeHeight - 1, h256(0xAB, 0x62), 0x1b104be3u, 1'700'000'000u,
                   76, 16, 1'700'000'123u, 0x20000000u);
    dash::coin::BlockType blk;
    {
        dash::coin::MutableTransaction tx;
        tx.version = 1;
        tx.type = 0;
        tx.locktime = 1;
        ::bitcoin_family::coin::TxIn in;
        in.prevout.hash = h256(0x90, 0x63);
        in.prevout.index = 0;
        in.sequence = 0xffffffffu;
        tx.vin.push_back(in);
        ::bitcoin_family::coin::TxOut out;
        out.value = 500000000;
        out.scriptPubKey.m_data = script(0x77);   // not the MN's script
        tx.vout.push_back(out);
        blk.m_txs.push_back(tx);
    }
    blk.m_merkle_root = dash::coin::compute_merkle_root({dash::coin::dash_txid(blk.m_txs[0])});
    const auto fold = r.m.on_block_connected(blk, kPayeeHeight);
    ASSERT_TRUE(fold.payee_desync);
    ASSERT_TRUE(r.m.mn_needs_reseed_latched());
    ASSERT_EQ(reseeds, 1);

    const NodeCoinState& cst = r.st;
    const Snap before = snap(r);
    const int persists0   = r.persists;
    const int dirty0      = r.dirty;
    const int rerequests0 = r.rerequests;
    const uint64_t copies0 = r.m.tip_diff_auth_counters().copies;
    const size_t payees0   = cst.mnstates().size();

    r.ctx = TipDiffContext{"peerX:19999", false};
    r.m.on_mnlistdiff(fx);   // ZERO base, target = the held block
    EXPECT_FALSE(r.m.mn_needs_reseed_latched()) << "the latch is cleared";
    EXPECT_FALSE(cst.mn_needs_reseed());
    EXPECT_EQ(reseeds, 2) << "the re-seed is driven once";
    expect_unchanged(before, snap(r));
    EXPECT_EQ(cst.mnstates().size(), payees0);
    EXPECT_EQ(r.persists, persists0);
    EXPECT_EQ(r.dirty, dirty0);
    EXPECT_EQ(r.rerequests, rerequests0);
    EXPECT_EQ(r.full_resyncs, 0);
    {
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.noop_target_held, 1u);
        EXPECT_EQ(c.copies, copies0);
        EXPECT_EQ(total_refusals(c), 0u);
    }
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);

    r.m.on_mnlistdiff(fx);   // the latch is clear: nothing is driven
    EXPECT_EQ(reseeds, 2);
    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.m.tip_diff_auth_counters().noop_target_held, 2u);
    EXPECT_EQ(r.dirty, dirty0);
}

// A ZERO-base diff at `height` for `block`, carrying the fixture lists and a
// quorum tail that does not parse.
static CSimplifiedMNListDiff bad_tail_snapshot(const CSimplifiedMNListDiff& fx,
                                               const uint256& block, uint32_t height)
{
    CSimplifiedMNListDiff x = fx;   // ZERO base
    x.blockHash = block;
    CCbTx cb = cbtx_of(fx);
    cb.nHeight = static_cast<int32_t>(height);
    set_cbtx_only_tx(x, cb);
    x.quorum_tail = kBadTail;
    return x;
}

// R25: an unasked ZERO-base diff with a quorum tail that does not parse and
// a cbTx height the proof does not back changes nothing in Strict: no wipe,
// no demote, no persist, no notify, no copy, no re-ask, no full resync.
// Which check stops it:
//   (a) a height above the best header: dropped before any refusal (header
//       not held, not asked for), not parked;
//   (b) a height where the block is the best-chain header but the cbTx is
//       not in that header's merkle root: refused Unproven, before the tail;
//   (c) control, a height the proof does back: the tail is reached and the
//       diff is refused Tail, again with no wipe.
TEST(DashTipMnlistdiffAuth, R25_UnparseableTailWithUnbackedHeightChangesNothing)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    const int persists0 = r.persists;
    const int dirty0    = r.dirty;
    const auto& c = r.m.tip_diff_auth_counters();
    ASSERT_EQ(c.copies, 1u);
    r.ctx = TipDiffContext{"peerX:19999", false};

    // (a) a height above the best header.
    r.m.on_mnlistdiff(bad_tail_snapshot(fx, h256(0xF2), kFixHeight + 1000));
    expect_unchanged(before, snap(r));
    EXPECT_EQ(c.dropped_unsolicited_not_held, 1u);
    EXPECT_EQ(total_refusals(c), 0u);
    EXPECT_FALSE(r.m.has_parked_tip_diff());

    // (b) the block is the best-chain header at the cbTx height, but that
    // header's merkle root does not commit this cbTx.
    const CSimplifiedMNListDiff b = bad_tail_snapshot(fx, h256(0xF3), kFixHeight + 1);
    r.chain.hold(kFixHeight + 1, b.blockHash, h256(0x97));
    r.m.on_mnlistdiff(b);
    expect_unchanged(before, snap(r));
    EXPECT_EQ(c.refused_unproven, 1u);
    EXPECT_EQ(c.refused_tail, 0u) << "the proof is checked before the tail";
    EXPECT_EQ(total_refusals(c), 1u);

    // (c) control: the height is backed by the proof, so the tail is reached.
    const CSimplifiedMNListDiff ok_h = bad_tail_snapshot(fx, h256(0xF4), kFixHeight + 2);
    r.chain.hold(kFixHeight + 2, ok_h.blockHash, proof_root(ok_h));
    r.m.on_mnlistdiff(ok_h);
    expect_unchanged(before, snap(r));
    EXPECT_EQ(c.refused_tail, 1u);
    EXPECT_EQ(total_refusals(c), 2u);

    EXPECT_TRUE(r.st.have_sml());
    EXPECT_EQ(r.st.sml_current_hash(), fx.blockHash);
    EXPECT_EQ(r.m.sml_current_height(), kFixHeight);
    EXPECT_EQ(r.persists, persists0);
    EXPECT_EQ(r.dirty, dirty0) << "no demote, no notify";
    EXPECT_EQ(c.copies, 1u);
    EXPECT_EQ(c.refused_unsolicited, 2u);
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);
}

// ════════════════════════════════════════════════════════════════════════
// K1-K5, K7, K8 (with K2b, K3b, K7b, K8b-K8d): the base of a tip getmnlistd
// (plan_tip_ask / next_tip_ask).
// Dash Core answers a getmnlistd only when its base is on its active chain
// and not above the target. Rule: no getmnlistd(held, target) while the held
// block is above the header tip (Skip) or off the best chain (Full, ZERO
// base, no further one while that ask is outstanding); the cold path (Full)
// and the held block on the best chain (Incremental) are as before.
// K6 (the SmlResyncWatchdog timeout re-ask) is in
// test_dash_coin_state_maintainer.cpp, beside the helpers it needs.
// ════════════════════════════════════════════════════════════════════════
namespace {

using dash::coin::TipAskPlan;

// The warm restore main_dash does from SMLDb/QuorumDb: the list and quorum
// set of `from`, current at (`at`, `height`).
void warm_restore(Rig& r, const NodeCoinState& from, const uint256& at, uint32_t height)
{
    r.st.sml()  = from.sml();
    r.st.qmgr() = from.qmgr();
    r.st.set_have_sml(r.st.sml().size() != 0);
    r.st.set_sml_current_hash(at);
    r.m.restore_sml_height(height);
    ASSERT_TRUE(r.m.sml_height_paired());
}

// Every re-ask the maintainer hands out, with its base.
struct ReaskLog {
    struct Ask {
        uint256     base;
        uint256     target;
        std::string peer;   // empty: the timeout re-ask callback
    };
    std::vector<Ask> asks;
};

void record_reasks(Rig& r, ReaskLog& log)
{
    r.m.set_on_sml_rerequest([&log](const uint256& base, const uint256& target) {
        log.asks.push_back({base, target, std::string()});
    });
    r.m.set_on_tip_refusal_reask(
        [&log](const uint256& base, const uint256& target, const std::string& peer) {
            log.asks.push_back({base, target, peer});
        });
}

} // namespace

// K1: a warm restart at H with the header tip below H. The plan is Skip on
// the handshake and header tip paths, and a refused solicited diff sends no
// re-ask and takes nothing from the budget. Once the headers hold the held
// block at H the plan is Incremental from it.
TEST(DashTipMnlistdiffAuth, K1_HeldAboveHeaderTipSendsNoTipAsk)
{
    using S = TipHeaderLookup::Status;
    EXPECT_EQ(dash::coin::plan_tip_ask(h256(1), S::NotYetHeld).kind, TipAskPlan::Kind::Skip);
    EXPECT_TRUE(dash::coin::plan_tip_ask(h256(1), S::NotYetHeld).base.IsNull());

    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    Rig r;
    warm_restore(r, done.st, fx.blockHash, kFixHeight);
    ReaskLog log;
    record_reasks(r, log);

    const uint32_t low = kFixHeight - 4;
    CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xF1), low);
    x.quorum_tail = kBadTail;
    r.chain.hold(low, x.blockHash, proof_root(x));
    ASSERT_EQ(r.chain.best_height, low) << "the header tip is below the held height";

    EXPECT_EQ(r.m.plan_tip_ask().kind, TipAskPlan::Kind::Skip);
    EXPECT_EQ(r.m.next_tip_ask(x.blockHash).kind, TipAskPlan::Kind::Skip) << "handshake";
    r.m.on_header_tip_changed();
    EXPECT_EQ(r.m.next_tip_ask(x.blockHash).kind, TipAskPlan::Kind::Skip)
        << "header tip change";
    EXPECT_EQ(r.m.tip_diff_auth_counters().asks_skipped_above_tip, 2u);
    EXPECT_FALSE(r.m.tip_full_ask_outstanding());

    // A solicited reply refused for its quorum tail: the re-ask path.
    const Snap before = snap(r);
    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(x);
    expect_unchanged(before, snap(r));
    {
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.refused_tail, 1u);
        EXPECT_EQ(total_refusals(c), 1u);
        EXPECT_EQ(c.solicited_rerequests, 0u);
        EXPECT_EQ(c.asks_skipped_above_tip, 3u);
        EXPECT_EQ(c.asks_full_off_best_chain, 0u);
    }
    EXPECT_TRUE(log.asks.empty()) << "no re-ask from a held block above the header tip";
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);

    // The headers reach H and hold the held block there.
    r.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));
    r.m.on_header_tip_changed();
    const TipAskPlan p = r.m.next_tip_ask(fx.blockHash);
    EXPECT_EQ(p.kind, TipAskPlan::Kind::Incremental);
    EXPECT_EQ(p.base, fx.blockHash);
    EXPECT_EQ(r.m.tip_diff_auth_counters().asks_skipped_above_tip, 3u);
}

// K2: a warm restart onto a block that is not the best-chain header at its
// height H (the header tip is at or above H). The plan is Full with a ZERO
// base, never (held, tip). One such ask is outstanding at a time: a second
// header tip change gets Skip until kTipFullAskHoldSec has passed. A refusal
// re-ask is not held back and also carries the ZERO base. The proven full
// list replaces the held list, and the next plan is Incremental.
TEST(DashTipMnlistdiffAuth, K2_HeldOffBestChainAsksOneFullList)
{
    using S = TipHeaderLookup::Status;
    EXPECT_EQ(dash::coin::plan_tip_ask(h256(1), S::NotOnBestChain).kind, TipAskPlan::Kind::Full);
    EXPECT_TRUE(dash::coin::plan_tip_ask(h256(1), S::NotOnBestChain).base.IsNull());

    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    Rig r;
    const uint256 gone = h256(0xB1, 0x21);   // the restored block; another header is at H
    warm_restore(r, done.st, gone, kFixHeight);
    r.st.sml().mnList.push_back(mn_entry(0x7A));   // an entry the best chain's list lacks
    const NodeCoinState& cst = r.st;
    ASSERT_NE(cst.sml().CalcMerkleRoot().GetHex(), std::string(kExpMnListRoot));
    ReaskLog log;
    record_reasks(r, log);
    r.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));

    EXPECT_EQ(r.m.plan_tip_ask().kind, TipAskPlan::Kind::Full);
    const TipAskPlan first = r.m.next_tip_ask(fx.blockHash);
    EXPECT_EQ(first.kind, TipAskPlan::Kind::Full);
    EXPECT_TRUE(first.base.IsNull()) << "ZERO base, not the held block";
    EXPECT_TRUE(r.m.tip_full_ask_outstanding());
    EXPECT_EQ(r.m.tip_diff_auth_counters().asks_full_off_best_chain, 1u);

    // A second header tip change while that ask is outstanding.
    const uint256 t2 = h256(0xB2);
    r.chain.hold(kFixHeight + 1, t2, h256(0xB2, 0x22));
    r.m.on_header_tip_changed();
    EXPECT_EQ(r.m.next_tip_ask(t2).kind, TipAskPlan::Kind::Skip);
    r.now += CoinStateMaintainer::kTipFullAskHoldSec - 1;
    EXPECT_EQ(r.m.next_tip_ask(t2).kind, TipAskPlan::Kind::Skip);
    EXPECT_EQ(r.m.next_tip_ask(fx.blockHash).kind, TipAskPlan::Kind::Skip)
        << "the target of the outstanding ask is held back too";
    EXPECT_EQ(r.m.tip_diff_auth_counters().asks_full_held_back, 3u);
    EXPECT_EQ(r.m.tip_diff_auth_counters().asks_full_off_best_chain, 1u);
    EXPECT_EQ(r.m.plan_tip_ask().kind, TipAskPlan::Kind::Full) << "the rule itself is unchanged";
    // The hold has passed: one more.
    r.now += 1;
    EXPECT_FALSE(r.m.tip_full_ask_outstanding());
    const TipAskPlan again = r.m.next_tip_ask(t2);
    EXPECT_EQ(again.kind, TipAskPlan::Kind::Full);
    EXPECT_TRUE(again.base.IsNull());
    EXPECT_EQ(r.m.next_tip_ask(t2).kind, TipAskPlan::Kind::Skip);
    EXPECT_EQ(r.m.tip_diff_auth_counters().asks_full_off_best_chain, 2u);

    // The full list comes back with a tail that does not parse: refused, and
    // the re-ask carries the ZERO base.
    const Snap before = snap(r);
    CSimplifiedMNListDiff bad = fx;
    bad.quorum_tail = kBadTail;
    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(bad);
    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.m.tip_diff_auth_counters().refused_tail, 1u);
    ASSERT_EQ(log.asks.size(), 1u);
    EXPECT_TRUE(log.asks[0].base.IsNull()) << "the re-ask base is ZERO, not the held block";
    EXPECT_EQ(log.asks[0].target, fx.blockHash);
    EXPECT_EQ(log.asks[0].peer, "peerA:19999");
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync - 1);
    EXPECT_EQ(r.m.tip_diff_auth_counters().asks_full_off_best_chain, 3u);
    EXPECT_TRUE(r.m.tip_full_ask_outstanding());

    // The proven full list replaces the held list.
    r.ctx = TipDiffContext{"peerB:19999", true};
    r.m.on_mnlistdiff(fx);
    EXPECT_EQ(cst.sml_current_hash(), fx.blockHash);
    EXPECT_EQ(r.m.sml_current_height(), kFixHeight);
    EXPECT_EQ(cst.sml().CalcMerkleRoot().GetHex(), std::string(kExpMnListRoot));
    EXPECT_EQ(dash::coin::compute_merkle_root_quorums(cst.qmgr()).GetHex(),
              std::string(kExpQuorumRoot));
    EXPECT_FALSE(r.m.tip_full_ask_outstanding());
    const TipAskPlan next = r.m.next_tip_ask(t2);
    EXPECT_EQ(next.kind, TipAskPlan::Kind::Incremental);
    EXPECT_EQ(next.base, fx.blockHash);
    EXPECT_EQ(log.asks.size(), 1u);
}

// K2b: the wall clock steps back during the hold of a full list ask for a
// held block off the best chain. A clock that reads earlier than the start
// of the hold ends it: the next header tip ask is the full list again (ZERO
// base), and that ask starts a new hold at the clock as it reads now.
TEST(DashTipMnlistdiffAuth, K2b_ClockSteppedBackEndsTheFullAskHold)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    Rig r;
    warm_restore(r, done.st, h256(0xB3, 0x23), kFixHeight);   // another header is at H
    r.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));
    const int64_t t0 = r.now;
    const int64_t hold = CoinStateMaintainer::kTipFullAskHoldSec;
    ASSERT_EQ(r.m.next_tip_ask(fx.blockHash).kind, TipAskPlan::Kind::Full);
    r.now = t0 + 5;
    EXPECT_TRUE(r.m.tip_full_ask_outstanding());
    EXPECT_EQ(r.m.next_tip_ask(fx.blockHash).kind, TipAskPlan::Kind::Skip);

    r.now = t0 - 1;   // the clock steps back past the start of the hold
    EXPECT_FALSE(r.m.tip_full_ask_outstanding());
    const TipAskPlan again = r.m.next_tip_ask(fx.blockHash);
    EXPECT_EQ(again.kind, TipAskPlan::Kind::Full);
    EXPECT_TRUE(again.base.IsNull());
    EXPECT_TRUE(r.m.tip_full_ask_outstanding()) << "the new hold starts at t0-1";
    EXPECT_EQ(r.m.next_tip_ask(fx.blockHash).kind, TipAskPlan::Kind::Skip);
    r.now = t0 - 1 + hold - 1;
    EXPECT_EQ(r.m.next_tip_ask(fx.blockHash).kind, TipAskPlan::Kind::Skip);
    r.now += 1;
    EXPECT_EQ(r.m.next_tip_ask(fx.blockHash).kind, TipAskPlan::Kind::Full);
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.asks_full_off_best_chain, 3u);
    EXPECT_EQ(c.asks_full_held_back, 3u);
}

// K3: unchanged cases. The held block on the best chain with the tip above
// it: Incremental from the held block, on every call, and the refusal re-ask
// carries the held block as its base. The held block is the header tip
// itself: Incremental from it. Nothing held: Full (ZERO base) on every call,
// with no hold. Lookup unset: Incremental from the held block.
TEST(DashTipMnlistdiffAuth, K3_HeldOnBestChainAndColdPathUnchanged)
{
    using S = TipHeaderLookup::Status;
    const uint256 held = h256(7);
    EXPECT_EQ(dash::coin::plan_tip_ask(uint256::ZERO, std::nullopt).kind, TipAskPlan::Kind::Full);
    EXPECT_EQ(dash::coin::plan_tip_ask(uint256::ZERO, S::NotYetHeld).kind, TipAskPlan::Kind::Full);
    EXPECT_EQ(dash::coin::plan_tip_ask(held, S::Held).kind, TipAskPlan::Kind::Incremental);
    EXPECT_EQ(dash::coin::plan_tip_ask(held, S::Held).base, held);
    EXPECT_EQ(dash::coin::plan_tip_ask(held, std::nullopt).kind, TipAskPlan::Kind::Incremental);
    EXPECT_EQ(dash::coin::plan_tip_ask(held, std::nullopt).base, held);

    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    ReaskLog log;
    record_reasks(r, log);
    {   // held == the header tip
        ASSERT_EQ(r.chain.best_height, kFixHeight);
        const TipAskPlan at_tip = r.m.next_tip_ask(fx.blockHash);
        EXPECT_EQ(at_tip.kind, TipAskPlan::Kind::Incremental);
        EXPECT_EQ(at_tip.base, fx.blockHash);
    }
    CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xF3));
    x.quorum_tail = kBadTail;
    r.chain.hold(kFixHeight + 1, x.blockHash, proof_root(x));
    r.m.on_header_tip_changed();
    for (int i = 0; i < 3; ++i) {
        const TipAskPlan p = r.m.next_tip_ask(x.blockHash);
        EXPECT_EQ(p.kind, TipAskPlan::Kind::Incremental);
        EXPECT_EQ(p.base, fx.blockHash);
    }
    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(x);
    ASSERT_EQ(log.asks.size(), 1u);
    EXPECT_EQ(log.asks[0].base, fx.blockHash);
    EXPECT_EQ(log.asks[0].target, x.blockHash);
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync - 1);
    {
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.solicited_rerequests, 1u);
        EXPECT_EQ(c.asks_skipped_above_tip, 0u);
        EXPECT_EQ(c.asks_full_off_best_chain, 0u);
        EXPECT_EQ(c.asks_full_held_back, 0u);
    }

    Rig cold;
    for (int i = 0; i < 3; ++i) {
        const TipAskPlan p = cold.m.next_tip_ask(h256(9));
        EXPECT_EQ(p.kind, TipAskPlan::Kind::Full);
        EXPECT_TRUE(p.base.IsNull());
    }
    EXPECT_FALSE(cold.m.tip_full_ask_outstanding());
    EXPECT_EQ(cold.m.tip_diff_auth_counters().asks_full_off_best_chain, 0u);
    EXPECT_EQ(cold.m.tip_diff_auth_counters().asks_full_held_back, 0u);

    NodeCoinState plain_st;
    CoinStateMaintainer plain(plain_st);   // no lookup
    plain_st.set_sml_current_hash(held);
    plain.restore_sml_height(kFixHeight);
    EXPECT_EQ(plain.next_tip_ask(h256(9)).kind, TipAskPlan::Kind::Incremental);
    EXPECT_EQ(plain.next_tip_ask(h256(9)).base, held);
}

// K3b: a warm restore with no stored height (restore_sml_height(0)) and the
// lookup set. The held height is not paired, so held_block_status() is
// nullopt and the lookup is not read: the member plan_tip_ask() and
// next_tip_ask() give Incremental from the held block, with no hold and no
// Skip or Full counted.
TEST(DashTipMnlistdiffAuth, K3b_UnpairedHeldHeightPlansIncrementalFromTheHeldBlock)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    Rig r;
    warm_restore(r, done, fx.blockHash, 0);
    ASSERT_FALSE(r.m.sml_height_paired());
    r.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));
    const uint256 tip = h256(0xF4);
    r.chain.hold(kFixHeight + 1, tip, h256(0xF4, 0x24));
    r.m.on_header_tip_changed();

    const TipAskPlan p = r.m.plan_tip_ask();
    EXPECT_EQ(p.kind, TipAskPlan::Kind::Incremental);
    EXPECT_EQ(p.base, fx.blockHash);
    for (int i = 0; i < 2; ++i) {
        const TipAskPlan n = r.m.next_tip_ask(tip);
        EXPECT_EQ(n.kind, TipAskPlan::Kind::Incremental);
        EXPECT_EQ(n.base, fx.blockHash);
    }
    EXPECT_FALSE(r.m.tip_full_ask_outstanding());
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.asks_skipped_above_tip, 0u);
    EXPECT_EQ(c.asks_full_off_best_chain, 0u);
    EXPECT_EQ(c.asks_full_held_back, 0u);
}

// K4: source pin. No getmnlistd send in main_dash takes sml_current_hash()
// as its base: the handshake and header tip sites take the base of
// next_tip_ask(), and the two re-ask callbacks leave the maintainer in one
// place with the plan's base.
TEST(DashTipMnlistdiffAuth, K4_EveryHeldBaseAskGoesThroughThePlan)
{
    const std::string code = read_source(DASH_MAIN_SRC);
    size_t sends = 0;
    for (size_t p = code.find("send_getmnlistd"); p != std::string::npos;
         p = code.find("send_getmnlistd", p + 1)) {
        ++sends;
        const size_t end = code.find(';', p);
        ASSERT_NE(end, std::string::npos);
        EXPECT_EQ(code.substr(p, end - p).find("sml_current_hash"), std::string::npos)
            << "a getmnlistd send takes the held block as its base directly: "
            << code.substr(p, end - p);
    }
    EXPECT_GE(sends, 8u);
    EXPECT_EQ(count_of(code, "->next_tip_ask("), 2u);
    for (const char* needle : {
             "const dash::coin::TipAskPlan ask = m->next_tip_ask(new_tip);",
             "if (send_ask) cp->send_getmnlistd(ask.base, new_tip, dash::coin::AskPurpose::Tip);",
             "cp->send_getmnlistd_second(ask.base, new_tip);",
             "if (maint) hs_ask = maint->next_tip_ask(tip);",
             "cp->send_getmnlistd(hs_ask.base, tip, dash::coin::AskPurpose::Tip);",
         }) {
        EXPECT_NE(code.find(needle), std::string::npos) << "main_dash.cpp lacks: " << needle;
    }

    std::string maint_path = DASH_P2P_CLIENT_SRC;
    const std::string leaf = "p2p_client.hpp";
    ASSERT_GE(maint_path.size(), leaf.size());
    maint_path.replace(maint_path.size() - leaf.size(), leaf.size(),
                       "coin_state_maintainer.hpp");
    const std::string maint = read_source(maint_path.c_str());
    EXPECT_EQ(count_of(maint, "m_on_sml_rerequest("), 1u);
    EXPECT_EQ(count_of(maint, "m_on_tip_refusal_reask("), 1u);
    EXPECT_NE(maint.find("m_on_sml_rerequest(plan.base, target);"), std::string::npos);
    EXPECT_NE(maint.find("m_on_tip_refusal_reask(plan.base, target, *refused_peer);"),
              std::string::npos);
    EXPECT_NE(maint.find("refused_peer ? TipAskPath::RefusalReask : TipAskPath::TimeoutReask, target);"),
              std::string::npos);
    EXPECT_EQ(count_of(maint, "send_tip_reask("), 4u)
        << "its definition, the refusal re-ask, the timeout re-ask and the "
           "empty-list re-ask";
    EXPECT_EQ(count_of(maint, "send_tip_reask(req->target, nullptr"), 2u)
        << "the timeout re-ask and the empty-list re-ask go through the plan";
    EXPECT_EQ(count_of(maint, "m_on_sml_rerequest_no_strike("), 1u);
    EXPECT_NE(maint.find("m_on_sml_rerequest_no_strike(plan.base, target);"), std::string::npos)
        << "the no-strike re-ask also takes its base from the plan";
}

// K5: Shadow counts NotNewer with the diff's own context. With the header
// tip below the held height, a proven lower diff we did not ask for is
// counted in shadow_would_refuse_not_newer, and the same diff as the reply
// to our ask is not.
TEST(DashTipMnlistdiffAuth, K5_ShadowNotNewerUsesTheDiffContext)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    const uint32_t low = kFixHeight - 4;
    const CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xF5), low);
    for (const bool solicited : {false, true}) {
        Rig r(SmlAuthMode::Shadow);
        warm_restore(r, done.st, fx.blockHash, kFixHeight);
        r.chain.hold(low, x.blockHash, proof_root(x));
        ASSERT_EQ(r.chain.best_height, low);
        r.ctx = TipDiffContext{"peerA:19999", solicited};
        r.m.on_mnlistdiff(x);
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.shadow_checked, 1u);
        EXPECT_EQ(c.shadow_would_refuse_not_newer, solicited ? 0u : 1u)
            << "solicited=" << solicited;
        EXPECT_EQ(total_refusals(c), 0u);
    }
}

// K7: the held block is off the best chain and three solicited full list
// replies in a row are refused. Each re-ask carries the ZERO base. The third
// takes the budget to 0; it is itself a full list ask, so the full resync
// callback is not called beside it. With the held block on the best chain
// (Incremental re-asks) the third refusal still calls it once.
TEST(DashTipMnlistdiffAuth, K7_FullReaskAtBudgetZeroSendsNoSecondFullAsk)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    const uint32_t k = CoinStateMaintainer::kTipDiffRefusalsBeforeResync;
    {
        Rig r;
        warm_restore(r, done.st, h256(0xB7, 0x27), kFixHeight);
        ReaskLog log;
        record_reasks(r, log);
        r.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));
        ASSERT_EQ(r.m.next_tip_ask(fx.blockHash).kind, TipAskPlan::Kind::Full);
        CSimplifiedMNListDiff bad = fx;
        bad.quorum_tail = kBadTail;
        r.ctx = TipDiffContext{"peerA:19999", true};
        for (uint32_t i = 0; i < k; ++i) r.m.on_mnlistdiff(bad);
        ASSERT_EQ(log.asks.size(), k);
        for (const auto& a : log.asks) {
            EXPECT_TRUE(a.base.IsNull());
            EXPECT_EQ(a.target, fx.blockHash);
        }
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.refused_tail, k);
        EXPECT_EQ(c.solicited_rerequests, k);
        EXPECT_EQ(c.asks_full_off_best_chain, 1u + k);
        EXPECT_EQ(r.m.tip_reask_budget(), 0u);
        EXPECT_TRUE(r.m.tip_resync_spent());
        EXPECT_EQ(r.full_resyncs, 0) << "the third re-ask is already a full list ask";
        EXPECT_EQ(c.refusal_full_resyncs, 0u);
        r.m.on_mnlistdiff(bad);   // the budget is 0: counted only
        EXPECT_EQ(c.refused_no_budget, 1u);
        EXPECT_EQ(log.asks.size(), k);
        EXPECT_EQ(r.full_resyncs, 0);
    }
    {
        Rig r;
        apply_fixture(r, fx);
        CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xF7));
        x.quorum_tail = kBadTail;
        r.chain.hold(kFixHeight + 1, x.blockHash, proof_root(x));
        r.m.on_header_tip_changed();
        r.ctx = TipDiffContext{"peerA:19999", true};
        for (uint32_t i = 0; i < k; ++i) r.m.on_mnlistdiff(x);
        EXPECT_EQ(r.rerequests, static_cast<int>(k));
        EXPECT_EQ(r.m.tip_reask_budget(), 0u);
        EXPECT_TRUE(r.m.tip_resync_spent());
        EXPECT_EQ(r.full_resyncs, 1);
        EXPECT_EQ(r.m.tip_diff_auth_counters().refusal_full_resyncs, 1u);
    }
}

// K7b: nothing held (the cold path), Strict. Three solicited full list
// replies in a row are refused. Each re-ask is a full list ask (ZERO base)
// for the refused block, with no hold. The third takes the budget to 0 and
// also calls the full resync callback once (the full list to the header
// tip): with nothing held, a Full re-ask does not stand in for it.
TEST(DashTipMnlistdiffAuth, K7b_ColdRefusalAtBudgetZeroStillAsksTheFullResync)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    const uint32_t k = CoinStateMaintainer::kTipDiffRefusalsBeforeResync;
    Rig r;
    ReaskLog log;
    record_reasks(r, log);
    r.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));
    ASSERT_TRUE(r.st.sml_current_hash().IsNull());
    ASSERT_EQ(r.m.next_tip_ask(fx.blockHash).kind, TipAskPlan::Kind::Full);
    CSimplifiedMNListDiff bad = fx;
    bad.quorum_tail = kBadTail;
    r.ctx = TipDiffContext{"peerA:19999", true};
    const Snap before = snap(r);
    for (uint32_t i = 0; i < k; ++i) r.m.on_mnlistdiff(bad);
    expect_unchanged(before, snap(r));
    ASSERT_EQ(log.asks.size(), k);
    for (const auto& a : log.asks) {
        EXPECT_TRUE(a.base.IsNull());
        EXPECT_EQ(a.target, fx.blockHash);
        EXPECT_EQ(a.peer, "peerA:19999");
    }
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.refused_tail, k);
    EXPECT_EQ(c.solicited_rerequests, k);
    EXPECT_EQ(c.asks_full_off_best_chain, 0u) << "the cold path has no hold";
    EXPECT_FALSE(r.m.tip_full_ask_outstanding());
    EXPECT_EQ(r.m.tip_reask_budget(), 0u);
    EXPECT_TRUE(r.m.tip_resync_spent());
    EXPECT_EQ(r.full_resyncs, 1) << "cold: the full resync is asked as before";
    EXPECT_EQ(c.refusal_full_resyncs, 1u);
    r.m.on_mnlistdiff(bad);   // the budget is 0: counted only
    EXPECT_EQ(c.refused_no_budget, 1u);
    EXPECT_EQ(log.asks.size(), k);
    EXPECT_EQ(r.full_resyncs, 1);
}

// K8: Shadow, a warm restart onto a block that is not the best-chain header
// at its height H. The full list at H (ZERO base, cbTx height == H, so not
// above the held height) is applied only when it passes every proof check
// Shadow runs: cbTx proven against the best-chain header, rebuilt roots
// equal to the cbTx roots. A reply with a broken merkle branch, and one
// whose list does not hash to the cbTx root, are rejected by the ZERO-base
// height test as before: no state change, no persist, no notify, no copy.
// With the held block on the best chain, or above the header tip, a proven
// ZERO-base snapshot below the held height is rejected as before.
TEST(DashTipMnlistdiffAuth, K8_ShadowHeldOffBestChainHealsOnlyWithAProvenFullList)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    const uint32_t low = kFixHeight - 3;
    // A proven ZERO-base snapshot of the fixture's list at `low`.
    CSimplifiedMNListDiff z = fx;
    z.blockHash = h256(0xF8);
    {
        CCbTx cb = cbtx_of(fx);
        cb.nHeight = static_cast<int32_t>(low);
        set_cbtx_only_tx(z, cb);
    }

    {
        Rig r(SmlAuthMode::Shadow);
        const uint256 gone = h256(0xB8, 0x28);
        warm_restore(r, done.st, gone, kFixHeight);
        r.st.sml().mnList.push_back(mn_entry(0x7B));   // an entry the best chain's list lacks
        r.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));
        const NodeCoinState& cst = r.st;
        ASSERT_EQ(r.m.next_tip_ask(fx.blockHash).kind, TipAskPlan::Kind::Full);
        r.ctx = TipDiffContext{"peerA:19999", true};

        CSimplifiedMNListDiff bad_branch = fx;
        ASSERT_FALSE(bad_branch.cbTxMerkleTree.vHash.empty());
        bad_branch.cbTxMerkleTree.vHash[0] = h256(0xBAD, 0x61);
        CSimplifiedMNListDiff bad_root = fx;
        ASSERT_FALSE(bad_root.mnList.empty());
        bad_root.mnList.pop_back();

        const Snap before = snap(r);
        const int persists0 = r.persists;
        const int dirty0    = r.dirty;
        r.m.on_mnlistdiff(bad_branch);
        EXPECT_EQ(r.m.tip_diff_auth_counters().shadow_would_refuse_proof, 1u);
        r.m.on_mnlistdiff(bad_root);
        EXPECT_EQ(r.m.tip_diff_auth_counters().shadow_mn_root_mismatch, 1u);
        expect_unchanged(before, snap(r));
        EXPECT_EQ(cst.sml_current_hash(), gone);
        EXPECT_EQ(r.m.sml_current_height(), kFixHeight);
        EXPECT_EQ(r.persists, persists0);
        EXPECT_EQ(r.dirty, dirty0);
        EXPECT_EQ(r.m.tip_diff_auth_counters().copies, 0u);
        EXPECT_TRUE(r.m.tip_full_ask_outstanding());

        r.m.on_mnlistdiff(fx);   // the proven full list
        EXPECT_EQ(cst.sml_current_hash(), fx.blockHash);
        EXPECT_EQ(r.m.sml_current_height(), kFixHeight);
        EXPECT_EQ(cst.sml().CalcMerkleRoot().GetHex(), std::string(kExpMnListRoot));
        EXPECT_EQ(dash::coin::compute_merkle_root_quorums(cst.qmgr()).GetHex(),
                  std::string(kExpQuorumRoot));
        EXPECT_EQ(r.persists, persists0 + 1);
        EXPECT_FALSE(r.m.tip_full_ask_outstanding());
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.shadow_checked, 3u);
        EXPECT_EQ(c.shadow_would_refuse_proof, 1u);
        EXPECT_EQ(c.shadow_mn_root_mismatch, 1u);
        EXPECT_EQ(total_refusals(c), 0u);
        const TipAskPlan next = r.m.next_tip_ask(fx.blockHash);
        EXPECT_EQ(next.kind, TipAskPlan::Kind::Incremental);
        EXPECT_EQ(next.base, fx.blockHash);
    }
    {   // the held block is the best-chain header at its height
        Rig r(SmlAuthMode::Shadow);
        apply_fixture(r, fx);
        r.chain.hold(low, z.blockHash, proof_root(z));
        const Snap before = snap(r);
        const int persists0 = r.persists;
        r.ctx = TipDiffContext{"peerA:19999", true};
        r.m.on_mnlistdiff(z);
        expect_unchanged(before, snap(r));
        EXPECT_EQ(r.persists, persists0);
        EXPECT_EQ(r.m.tip_diff_auth_counters().shadow_would_refuse_proof, 0u);
        EXPECT_EQ(r.m.tip_diff_auth_counters().shadow_mn_root_mismatch, 0u);
        EXPECT_EQ(r.m.tip_diff_auth_counters().shadow_quorum_root_mismatch, 0u);
    }
    {   // the held block is above the header tip
        Rig r(SmlAuthMode::Shadow);
        warm_restore(r, done.st, fx.blockHash, kFixHeight);
        r.chain.hold(low, z.blockHash, proof_root(z));
        ASSERT_EQ(r.chain.best_height, low);
        const Snap before = snap(r);
        const int persists0 = r.persists;
        r.ctx = TipDiffContext{"peerA:19999", true};
        r.m.on_mnlistdiff(z);
        expect_unchanged(before, snap(r));
        EXPECT_EQ(r.persists, persists0);
        EXPECT_EQ(r.m.tip_diff_auth_counters().shadow_would_refuse_proof, 0u);
        EXPECT_EQ(r.m.tip_diff_auth_counters().shadow_mn_root_mismatch, 0u);
    }
}

// K8b-K8d: Shadow, the held block off the best chain (another header at the
// held height), and a ZERO-base full list proven against the best-chain
// header at its own height.
//   (b) its list hashes to the cbTx list root, its quorum set does not hash
//       to the cbTx quorum root: not applied, no state change;
//   (c) its quorum tail does not parse: not applied, no wipe, no full
//       resync, no state change;
//   (d) its cbTx height is strictly below the held height and it passes
//       every check: applied, and the held height becomes its height.
namespace {

// A Shadow Rig holding the fixture's list and quorum set at (`gone`,
// `held_h`), with the fixture block as the best-chain header at kFixHeight
// and, when held_h is above it, another header at held_h.
void shadow_off_chain(Rig& r, const Rig& done, const CSimplifiedMNListDiff& fx,
                      const uint256& gone, uint32_t held_h)
{
    warm_restore(r, done.st, gone, held_h);
    r.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));
    if (held_h != kFixHeight) r.chain.hold(held_h, h256(0xBB, 0x2B), h256(0xBB, 0x2C));
    ASSERT_EQ(r.m.plan_tip_ask().kind, TipAskPlan::Kind::Full) << "held block off the best chain";
    r.ctx = TipDiffContext{"peerA:19999", true};
}

} // namespace

TEST(DashTipMnlistdiffAuth, K8b_ShadowOffChainQuorumRootMismatchNotApplied)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    const NodeCoinState& dst = done.st;
    ASSERT_GT(dst.qmgr().active_count(), 0u);
    Rig r(SmlAuthMode::Shadow);
    const uint256 gone = h256(0xB9, 0x29);
    shadow_off_chain(r, done, fx, gone, kFixHeight);
    CSimplifiedMNListDiff q_bad = fx;
    q_bad.quorum_tail.clear();   // parses; the full list then has no quorums

    const Snap before = snap(r);
    const int persists0 = r.persists;
    const int dirty0    = r.dirty;
    r.m.on_mnlistdiff(q_bad);
    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.st.sml_current_hash(), gone);
    EXPECT_EQ(r.persists, persists0);
    EXPECT_EQ(r.dirty, dirty0);
    EXPECT_EQ(r.full_resyncs, 0);
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.shadow_checked, 1u);
    EXPECT_EQ(c.shadow_quorum_root_mismatch, 1u);
    EXPECT_EQ(c.shadow_mn_root_mismatch, 0u);
    EXPECT_EQ(c.shadow_would_refuse_proof, 0u);
    EXPECT_EQ(total_refusals(c), 0u);
}

TEST(DashTipMnlistdiffAuth, K8c_ShadowOffChainUnparseableTailNotApplied)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    Rig r(SmlAuthMode::Shadow);
    const uint256 gone = h256(0xBC, 0x2C);
    shadow_off_chain(r, done, fx, gone, kFixHeight);
    CSimplifiedMNListDiff t_bad = fx;
    t_bad.quorum_tail = kBadTail;   // cbTx proven, tail does not parse

    const Snap before = snap(r);
    const int persists0 = r.persists;
    const int dirty0    = r.dirty;
    r.m.on_mnlistdiff(t_bad);
    expect_unchanged(before, snap(r));
    EXPECT_TRUE(r.st.have_sml()) << "no wipe";
    EXPECT_EQ(r.st.sml_current_hash(), gone);
    EXPECT_EQ(r.m.sml_current_height(), kFixHeight);
    EXPECT_EQ(r.persists, persists0);
    EXPECT_EQ(r.dirty, dirty0);
    EXPECT_EQ(r.full_resyncs, 0) << "no full resync";
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.shadow_checked, 1u);
    EXPECT_EQ(c.shadow_would_refuse_proof, 0u);
    EXPECT_EQ(c.shadow_mn_root_mismatch, 0u);
    EXPECT_EQ(c.shadow_quorum_root_mismatch, 0u);
    EXPECT_EQ(total_refusals(c), 0u);
}

TEST(DashTipMnlistdiffAuth, K8d_ShadowOffChainProvenSnapshotBelowTheHeldHeightApplied)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    Rig r(SmlAuthMode::Shadow);
    const uint32_t held_h = kFixHeight + 2;
    const uint256 gone = h256(0xBA, 0x2A);
    shadow_off_chain(r, done, fx, gone, held_h);
    r.st.sml().mnList.push_back(mn_entry(0x7C));   // an entry the best chain's list lacks
    const NodeCoinState& cst = r.st;
    ASSERT_NE(cst.sml().CalcMerkleRoot().GetHex(), std::string(kExpMnListRoot));
    ASSERT_EQ(r.chain.best_height, held_h);

    const int persists0 = r.persists;
    r.m.on_mnlistdiff(fx);   // ZERO base, cbTx height kFixHeight < held_h
    EXPECT_EQ(cst.sml_current_hash(), fx.blockHash);
    EXPECT_EQ(r.m.sml_current_height(), kFixHeight);
    EXPECT_TRUE(r.m.sml_height_paired());
    EXPECT_EQ(cst.sml().CalcMerkleRoot().GetHex(), std::string(kExpMnListRoot));
    EXPECT_EQ(dash::coin::compute_merkle_root_quorums(cst.qmgr()).GetHex(),
              std::string(kExpQuorumRoot));
    EXPECT_EQ(r.persists, persists0 + 1);
    EXPECT_EQ(r.full_resyncs, 0);
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.shadow_checked, 1u);
    EXPECT_EQ(c.shadow_would_refuse_proof, 0u);
    EXPECT_EQ(c.shadow_would_refuse_not_newer, 0u);
    EXPECT_EQ(c.shadow_mn_root_mismatch, 0u);
    EXPECT_EQ(c.shadow_quorum_root_mismatch, 0u);
    EXPECT_EQ(total_refusals(c), 0u);
    const TipAskPlan next = r.m.next_tip_ask(r.chain.tip_hash());
    EXPECT_EQ(next.kind, TipAskPlan::Kind::Incremental);
    EXPECT_EQ(next.base, fx.blockHash);
}

// ════════════════════════════════════════════════════════════════════════
// P1-P5, N11: park and retry.
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, P1_ParkedThenAppliedWhenHeaderConnects)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);

    CSimplifiedMNListDiff x;
    x.baseBlockHash = fx.blockHash;
    x.blockHash     = h256(0xA0);
    x.mnList        = {mn_entry(0x75)};
    CCbTx cb = cbtx_of(fx);
    cb.nHeight = static_cast<int32_t>(kFixHeight + 1);
    cb.merkleRootMNList = fixture_root_plus(r, x);
    set_cbtx_only_tx(x, cb);

    r.m.on_mnlistdiff(x);   // header not held yet
    expect_unchanged(before, snap(r));
    EXPECT_TRUE(r.m.has_parked_tip_diff());
    EXPECT_EQ(r.m.parked_tip_diff_height(), kFixHeight + 1);
    EXPECT_EQ(r.m.tip_diff_auth_counters().parked, 1u);

    r.chain.hold(kFixHeight + 1, x.blockHash, proof_root(x));   // header connects
    r.now += 30;
    r.m.on_header_tip_changed();

    const NodeCoinState& st = r.st;
    EXPECT_EQ(st.sml_current_hash(), x.blockHash);
    EXPECT_EQ(st.sml().CalcMerkleRoot(), cb.merkleRootMNList);
    EXPECT_EQ(dash::coin::compute_merkle_root_quorums(st.qmgr()), cb.merkleRootQuorums);
    EXPECT_FALSE(r.m.has_parked_tip_diff());
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(total_refusals(c), 0u);
    EXPECT_EQ(c.park_retries, 1u);
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
}

TEST(DashTipMnlistdiffAuth, P2_ParkedThenOtherHeaderAtHeightRefused)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    const CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xA1));
    r.m.on_mnlistdiff(x);
    ASSERT_TRUE(r.m.has_parked_tip_diff());

    r.chain.hold(kFixHeight + 1, h256(0xA2), proof_root(x));   // another block connects
    r.m.on_header_tip_changed();
    expect_unchanged(before, snap(r));
    EXPECT_FALSE(r.m.has_parked_tip_diff());
    EXPECT_EQ(r.m.tip_diff_auth_counters().refused_not_on_best_chain, 1u);
}

TEST(DashTipMnlistdiffAuth, P3_ParkedDiffOlderThanLimitDropped)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    const CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xA3));
    r.m.on_mnlistdiff(x);
    ASSERT_TRUE(r.m.has_parked_tip_diff());

    // A header tip change before the header connects: retried, parked again
    // with its first time.
    r.now += 400;
    r.m.on_header_tip_changed();
    ASSERT_TRUE(r.m.has_parked_tip_diff());
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.park_retries, 1u);

    // 601 s after the first park, 201 s after the retry: dropped for age.
    r.now += CoinStateMaintainer::kParkedTipDiffMaxAgeSec + 1 - 400;
    r.chain.hold(kFixHeight + 1, x.blockHash, proof_root(x));
    r.m.on_header_tip_changed();
    expect_unchanged(before, snap(r));
    EXPECT_FALSE(r.m.has_parked_tip_diff());
    EXPECT_EQ(c.parked_expired, 1u);
    EXPECT_EQ(c.park_retries, 1u);
    EXPECT_EQ(total_refusals(c), 0u);
}

TEST(DashTipMnlistdiffAuth, P4_SlotKeepsTheHighestParkedDiff)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const auto& c = r.m.tip_diff_auth_counters();
    r.m.on_mnlistdiff(no_change_incremental(fx, h256(0xA4), kFixHeight + 2));
    r.m.on_mnlistdiff(no_change_incremental(fx, h256(0xA5), kFixHeight + 1));
    EXPECT_EQ(r.m.parked_tip_diff_height(), kFixHeight + 2) << "a lower diff does not replace";
    EXPECT_EQ(c.park_declined_lower, 1u);
    EXPECT_EQ(c.park_superseded, 0u);
    r.m.on_mnlistdiff(no_change_incremental(fx, h256(0xA6), kFixHeight + 3));
    EXPECT_EQ(r.m.parked_tip_diff_height(), kFixHeight + 3) << "a higher diff replaces";
    EXPECT_EQ(c.park_superseded, 1u);
    EXPECT_EQ(c.parked, 2u);

    // An expired slot is free: a lower diff takes it, counted as expired.
    r.now += CoinStateMaintainer::kParkedTipDiffMaxAgeSec + 1;
    r.m.on_mnlistdiff(no_change_incremental(fx, h256(0xA7), kFixHeight + 1));
    EXPECT_EQ(r.m.parked_tip_diff_height(), kFixHeight + 1);
    EXPECT_EQ(c.parked_expired, 1u);
    EXPECT_EQ(c.park_superseded, 1u);
    EXPECT_EQ(c.park_declined_lower, 1u);
    EXPECT_EQ(c.parked, 3u);
}

// P5 (current behaviour): a solicited reply whose cbTx names a height above
// the best header is parked like any other, and the slot keeps the highest
// height. So a reply naming height 2^31-1 replaces a parked diff for the
// next block, and a later diff for the next blocks is declined. None of
// them writes live state: no SML change, no persist, no notify, no copy, no
// refusal, no re-ask. When the header of the replaced diff connects, the
// retry parks the high one again and the state stays.
TEST(DashTipMnlistdiffAuth, P5_HeightAboveBestHeaderTakesTheParkSlot)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r;
    apply_fixture(r, fx);
    const Snap before = snap(r);
    const int persists0 = r.persists;
    const int dirty0    = r.dirty;
    const auto& c = r.m.tip_diff_auth_counters();
    constexpr uint32_t kHigh = 0x7fffffffu;

    const CSimplifiedMNListDiff next = no_change_incremental(fx, h256(0xA8), kFixHeight + 1);
    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(next);   // header not held yet: parked
    ASSERT_EQ(r.m.parked_tip_diff_height(), kFixHeight + 1);

    r.ctx = TipDiffContext{"peerB:19999", true};
    r.m.on_mnlistdiff(no_change_incremental(fx, h256(0xA9), kHigh));
    EXPECT_TRUE(r.m.has_parked_tip_diff());
    EXPECT_EQ(r.m.parked_tip_diff_height(), kHigh) << "the higher height takes the slot";
    EXPECT_EQ(c.parked, 2u);
    EXPECT_EQ(c.park_superseded, 1u);
    EXPECT_EQ(c.park_declined_lower, 0u);

    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(no_change_incremental(fx, h256(0xAA), kFixHeight + 2));
    EXPECT_EQ(r.m.parked_tip_diff_height(), kHigh);
    EXPECT_EQ(c.park_declined_lower, 1u);
    EXPECT_EQ(c.parked, 2u);

    r.chain.hold(kFixHeight + 1, next.blockHash, proof_root(next));   // its header connects
    r.m.on_header_tip_changed();
    EXPECT_EQ(c.park_retries, 1u);
    EXPECT_EQ(r.m.parked_tip_diff_height(), kHigh) << "the retry parks it again";

    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.st.sml_current_hash(), fx.blockHash);
    EXPECT_EQ(r.persists, persists0);
    EXPECT_EQ(r.dirty, dirty0);
    EXPECT_EQ(c.proven, 1u);
    EXPECT_EQ(c.copies, 1u);
    EXPECT_EQ(total_refusals(c), 0u);
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);
}

// N11: a parked diff retried after the header tip moved past its target. A
// warm restore with no stored height (restore_sml_height(0)): an SML is held
// at H, its height unpaired, and the held block is the best-chain header at
// H. A diff we asked for, (held, T1) with T1 at H+1, arrives before its
// header and is parked. One header tip change then brings T1 and T2 (H+2),
// so the header tip is T2 when the parked diff is retried. It is no longer a
// diff asked for the header tip:
//   * refused NotNewer, counted as solicited; nothing else is counted;
//   * state unchanged: no SML, quorum or height change, the height still
//     unpaired, no persist, no notify, no copy, no re-ask, no full resync,
//     nothing parked, the re-ask budget unchanged;
//   * the header tip ask main_dash sends next (next_tip_ask for T2) goes out,
//     Incremental from the held block, and its reply (held, T2), asked for
//     and to the header tip, is applied and pairs the height at H+2.
// Control: the same parked diff retried while the header tip is T1 is
// applied and pairs the height at H+1.
TEST(DashTipMnlistdiffAuth, N11_ParkedDiffRetriedAfterTheHeaderTipMovedRefused)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig done;
    apply_fixture(done, fx);
    const CSimplifiedMNListDiff t1 = no_change_incremental(fx, h256(0xF9), kFixHeight + 1);
    const CSimplifiedMNListDiff t2 = no_change_incremental(fx, h256(0xFA), kFixHeight + 2);

    {   // control: the header tip is T1 at the retry
        Rig ctl;
        warm_restore(ctl, done, fx.blockHash, 0);
        ASSERT_FALSE(ctl.m.sml_height_paired());
        ctl.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));
        ctl.ctx = TipDiffContext{"peerA:19999", true};
        ctl.m.on_mnlistdiff(t1);   // its header is not held yet
        ASSERT_TRUE(ctl.m.has_parked_tip_diff());
        ctl.chain.hold(kFixHeight + 1, t1.blockHash, proof_root(t1));
        ASSERT_EQ(ctl.chain.tip_hash(), t1.blockHash);
        ctl.m.on_header_tip_changed();
        EXPECT_EQ(ctl.st.sml_current_hash(), t1.blockHash);
        EXPECT_EQ(ctl.m.sml_current_height(), kFixHeight + 1);
        EXPECT_TRUE(ctl.m.sml_height_paired());
        EXPECT_FALSE(ctl.m.has_parked_tip_diff());
        const auto& c = ctl.m.tip_diff_auth_counters();
        EXPECT_EQ(c.park_retries, 1u);
        EXPECT_EQ(total_refusals(c), 0u);
        EXPECT_EQ(c.copies, 1u);
    }

    Rig r;
    warm_restore(r, done, fx.blockHash, 0);
    ASSERT_FALSE(r.m.sml_height_paired());
    r.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));   // the held block is on the best chain
    ASSERT_EQ(r.chain.tip_hash(), fx.blockHash);

    const Snap before = snap(r);
    const int persists0 = r.persists;
    const int dirty0    = r.dirty;
    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(t1);   // its header is not held yet: parked
    ASSERT_TRUE(r.m.has_parked_tip_diff());
    ASSERT_EQ(r.m.parked_tip_diff_height(), kFixHeight + 1);
    expect_unchanged(before, snap(r));

    // One header tip change brings T1 and T2: the header tip is T2.
    r.chain.hold(kFixHeight + 1, t1.blockHash, proof_root(t1));
    r.chain.hold(kFixHeight + 2, t2.blockHash, proof_root(t2));
    ASSERT_EQ(r.chain.tip_hash(), t2.blockHash);
    r.now += 5;
    r.m.on_header_tip_changed();

    expect_unchanged(before, snap(r));
    EXPECT_EQ(r.st.sml_current_hash(), fx.blockHash);
    EXPECT_FALSE(r.m.sml_height_paired());
    EXPECT_EQ(r.persists, persists0);
    EXPECT_EQ(r.dirty, dirty0);
    EXPECT_FALSE(r.m.has_parked_tip_diff());
    {
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.parked, 1u);
        EXPECT_EQ(c.park_retries, 1u);
        EXPECT_EQ(c.proven, 1u);
        EXPECT_EQ(c.refused_not_newer, 1u);
        EXPECT_EQ(c.refused_unsolicited, 0u);
        EXPECT_EQ(total_refusals(c), 1u);
        EXPECT_EQ(c.copies, 0u);
    }
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(r.full_resyncs, 0);
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);

    // The header tip ask for T2, sent by main_dash after on_header_tip_changed().
    const TipAskPlan ask = r.m.next_tip_ask(t2.blockHash);
    EXPECT_EQ(ask.kind, TipAskPlan::Kind::Incremental);
    EXPECT_EQ(ask.base, fx.blockHash);
    // Its reply: asked for, and its target is the header tip.
    r.ctx = TipDiffContext{"peerA:19999", true};
    r.m.on_mnlistdiff(t2);
    EXPECT_EQ(r.st.sml_current_hash(), t2.blockHash);
    EXPECT_EQ(r.m.sml_current_height(), kFixHeight + 2);
    EXPECT_TRUE(r.m.sml_height_paired());
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.refused_not_newer, 1u);
    EXPECT_EQ(total_refusals(c), 1u);
    EXPECT_EQ(c.copies, 1u);
    EXPECT_EQ(r.rerequests, 0);
}

// ════════════════════════════════════════════════════════════════════════
// S1-S3: Shadow behaves exactly like master and only counts.
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, S1_ShadowAppliesUnprovenWrongRootsLikeMaster)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r(SmlAuthMode::Shadow);
    NodeCoinState master_st;
    CoinStateMaintainer master(master_st);   // no lookup: master behaviour

    CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xB0));
    x.mnList = {mn_entry(0x76)};                              // uncommitted MN
    r.chain.hold(kFixHeight, fx.blockHash, proof_root(fx));
    r.chain.hold(kFixHeight + 1, x.blockHash, h256(0x96));    // proof fails

    r.m.on_mnlistdiff(fx);
    r.m.on_mnlistdiff(x);
    master.on_mnlistdiff(fx);
    master.on_mnlistdiff(x);

    expect_unchanged(snap(master_st, master), snap(r));
    EXPECT_EQ(r.st.sml_current_hash(), x.blockHash) << "shadow applied the diff";
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.shadow_checked, 2u);
    EXPECT_EQ(c.shadow_would_refuse_proof, 1u);
    EXPECT_EQ(c.shadow_mn_root_mismatch, 1u);
    EXPECT_EQ(c.shadow_quorum_root_mismatch, 0u);
    EXPECT_EQ(c.proven, 0u);
    EXPECT_EQ(total_refusals(c), 0u);
}

TEST(DashTipMnlistdiffAuth, S2_ShadowGenuineFixtureNoMismatch)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r(SmlAuthMode::Shadow);
    apply_fixture(r, fx);
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.shadow_checked, 1u);
    EXPECT_EQ(c.shadow_would_refuse_proof, 0u);
    EXPECT_EQ(c.shadow_would_park, 0u);
    EXPECT_EQ(c.shadow_would_refuse_not_best, 0u);
    EXPECT_EQ(c.shadow_mn_root_mismatch, 0u);
    EXPECT_EQ(c.shadow_quorum_root_mismatch, 0u);
    EXPECT_EQ(c.shadow_unsolicited, 0u);
    EXPECT_EQ(r.st.sml().CalcMerkleRoot().GetHex(), std::string(kExpMnListRoot));
}

// S4: Shadow counts NotNewer and handles the backward diff as master does
// (applied in place).
TEST(DashTipMnlistdiffAuth, S4_ShadowNotNewerCountedOnly)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r(SmlAuthMode::Shadow);
    NodeCoinState master_st;
    CoinStateMaintainer master(master_st);   // no lookup: master behaviour
    apply_fixture(r, fx);
    master.on_mnlistdiff(fx);

    const CSimplifiedMNListDiff back = no_change_incremental(fx, h256(0xD6), kFixHeight - 5);
    r.chain.hold(kFixHeight - 5, back.blockHash, proof_root(back));
    r.m.on_mnlistdiff(back);
    master.on_mnlistdiff(back);

    expect_unchanged(snap(master_st, master), snap(r));
    EXPECT_EQ(r.st.sml_current_hash(), back.blockHash) << "shadow applied the diff";
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.shadow_would_refuse_not_newer, 1u);
    EXPECT_EQ(total_refusals(c), 0u);
    EXPECT_EQ(c.noop_target_held, 0u);
}

// S5: Shadow counts NotNewer with the same inputs as Strict. While the best
// chain is below the held height, a solicited diff to the header tip is not
// counted; a solicited diff to a block below the header tip is.
TEST(DashTipMnlistdiffAuth, S5_ShadowNotNewerReadsTheHeaderTip)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    const uint32_t low = kFixHeight - 2;
    for (const bool to_tip : {true, false}) {
        SCOPED_TRACE(to_tip ? "target = header tip" : "target below the header tip");
        Rig r(SmlAuthMode::Shadow);
        apply_fixture(r, fx);
        r.chain.rewind_to(low);
        const CSimplifiedMNListDiff tip = no_change_incremental(fx, h256(0xD7), low);
        r.chain.hold(low, tip.blockHash, proof_root(tip));
        const CSimplifiedMNListDiff below = no_change_incremental(fx, h256(0xD9), low - 2);
        r.chain.hold(low - 2, below.blockHash, proof_root(below));
        ASSERT_EQ(r.chain.tip_hash(), tip.blockHash);
        r.ctx = TipDiffContext{"peerA:19999", true};
        r.m.on_mnlistdiff(to_tip ? tip : below);
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.shadow_checked, 2u);
        EXPECT_EQ(c.shadow_would_refuse_proof, 0u);
        EXPECT_EQ(c.shadow_would_refuse_not_newer, to_tip ? 0u : 1u);
        EXPECT_EQ(total_refusals(c), 0u);
    }
}

// S6: the documented legacy behaviour, kept until Shadow is retired. Shadow
// handles a diff as without the lookup, so the R25 (a) input (unasked, ZERO
// base, a cbTx height above the best header, a tail that does not parse)
// passes the legacy height check on its unproven height and then takes the
// tail-failure path: the SML is wiped and one full resync is asked for.
// Strict changes nothing for the same input (R25).
TEST(DashTipMnlistdiffAuth, S6_ShadowUnparseableTailWithUnbackedHeightStillWipes)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r(SmlAuthMode::Shadow);
    apply_fixture(r, fx);
    ASSERT_TRUE(r.st.have_sml());
    r.ctx = TipDiffContext{"peerX:19999", false};
    r.m.on_mnlistdiff(bad_tail_snapshot(fx, h256(0xF5), kFixHeight + 1000));

    EXPECT_FALSE(r.st.have_sml()) << "legacy tail-failure wipe";
    EXPECT_TRUE(r.st.sml_current_hash().IsNull());
    EXPECT_EQ(r.st.sml().size(), 0u);
    EXPECT_EQ(r.m.sml_current_height(), 0u);
    EXPECT_EQ(r.full_resyncs, 1);
    EXPECT_EQ(r.rerequests, 0);
    const auto& c = r.m.tip_diff_auth_counters();
    EXPECT_EQ(c.shadow_checked, 2u);
    EXPECT_EQ(c.shadow_unsolicited, 1u);
    EXPECT_EQ(total_refusals(c), 0u);
}

// S7: Shadow reads the diff's own context for its two counters that depend
// on it. A proven-shape diff whose header is not held yet counts in
// shadow_would_park only when it was asked for (Strict parks a solicited diff
// and drops an unsolicited one), and shadow_unsolicited counts only a diff
// that was not asked for. Nothing is parked or refused in Shadow.
TEST(DashTipMnlistdiffAuth, S7_ShadowParkAndUnsolicitedCountsReadTheDiffContext)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    for (const bool solicited : {false, true}) {
        SCOPED_TRACE(solicited ? "asked for" : "not asked for");
        Rig r(SmlAuthMode::Shadow);
        apply_fixture(r, fx);   // asked for (the Rig default context)
        r.ctx = TipDiffContext{"peerA:19999", solicited};
        r.m.on_mnlistdiff(no_change_incremental(fx, h256(0xFB), kFixHeight + 1));   // header not held
        const auto& c = r.m.tip_diff_auth_counters();
        EXPECT_EQ(c.shadow_checked, 2u);
        EXPECT_EQ(c.shadow_would_park, solicited ? 1u : 0u);
        EXPECT_EQ(c.shadow_unsolicited, solicited ? 0u : 1u);
        EXPECT_EQ(c.shadow_would_refuse_proof, 0u);
        EXPECT_EQ(c.shadow_would_refuse_not_best, 0u);
        EXPECT_EQ(c.parked, 0u);
        EXPECT_EQ(c.dropped_unsolicited_not_held, 0u);
        EXPECT_FALSE(r.m.has_parked_tip_diff());
        EXPECT_EQ(total_refusals(c), 0u);
    }
}

TEST(DashTipMnlistdiffAuth, S3_ShadowTailFailureStillWipesAndResyncs)
{
    const CSimplifiedMNListDiff fx = fixture_diff();
    Rig r(SmlAuthMode::Shadow);
    apply_fixture(r, fx);
    CSimplifiedMNListDiff x = no_change_incremental(fx, h256(0xB1));
    x.quorum_tail = kBadTail;
    r.chain.hold(kFixHeight + 1, x.blockHash, proof_root(x));
    r.m.on_mnlistdiff(x);

    EXPECT_FALSE(r.st.have_sml()) << "master's tail-failure wipe";
    EXPECT_TRUE(r.st.sml_current_hash().IsNull());
    EXPECT_EQ(r.st.sml().size(), 0u);
    EXPECT_EQ(r.full_resyncs, 1);
    EXPECT_EQ(r.rerequests, 0);
    EXPECT_EQ(total_refusals(r.m.tip_diff_auth_counters()), 0u);
}

// ════════════════════════════════════════════════════════════════════════
// U1: lookup unset = the behaviour before it existed (an unproven diff with
// arbitrary roots applies; a tail failure wipes and resyncs).
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, U1_HookUnsetBehavesAsBefore)
{
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int resyncs = 0, ctx_reads = 0;
    m.set_on_full_resync([&] { ++resyncs; });
    m.set_tip_diff_context_fn([&] { ++ctx_reads; return TipDiffContext{}; });

    CSimplifiedMNListDiff d;
    d.blockHash = h256(0xC0);
    d.mnList    = {mn_entry(0x40), mn_entry(0x41)};
    CCbTx cb;
    cb.nVersion = CCbTx::VERSION_CLSIG_AND_BALANCE;
    cb.nHeight  = 1518700;
    cb.creditPoolBalance = 123;
    d.cbTx.version = 3;
    d.cbTx.type    = 5;
    d.cbTx.extra_payload = dash::coin::encode_cbtx(cb);   // no proof, null roots
    m.on_mnlistdiff(d);
    EXPECT_TRUE(st.have_sml());
    EXPECT_EQ(st.sml_current_hash(), d.blockHash);
    EXPECT_EQ(st.credit_pool(), 123);

    CSimplifiedMNListDiff t;
    t.baseBlockHash = d.blockHash;
    t.blockHash     = h256(0xC1);
    t.quorum_tail   = kBadTail;
    m.on_mnlistdiff(t);
    EXPECT_FALSE(st.have_sml());
    EXPECT_TRUE(st.sml_current_hash().IsNull());
    EXPECT_EQ(resyncs, 1);
    EXPECT_EQ(ctx_reads, 0);
    const auto& c = m.tip_diff_auth_counters();
    EXPECT_EQ(c.proven + total_refusals(c) + c.shadow_checked + c.parked, 0u);
}

// ════════════════════════════════════════════════════════════════════════
// Ask book.
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, A1_ReplyFromUnaskedPeerIsUnsolicited)
{
    TipMnlistAskBook b;
    const uint256 t = h256(1);
    b.note_ask(t, "peerA", 1000);
    EXPECT_FALSE(b.consume(t, "peerB", 1000));
    EXPECT_FALSE(b.consume(h256(2), "peerA", 1000));
    EXPECT_TRUE(b.consume(t, "peerA", 1000));
}

TEST(DashTipMnlistdiffAuth, A2_SecondReplyFromAskedPeerIsUnsolicited)
{
    TipMnlistAskBook b;
    const uint256 t = h256(3);
    b.note_ask(t, "peerA", 1000);
    b.note_ask(t, "peerA", 1001);   // asked again while outstanding: one credit
    EXPECT_TRUE(b.consume(t, "peerA", 1001));
    EXPECT_FALSE(b.consume(t, "peerA", 1001));
    b.note_ask(t, "", 1002);         // no peer key: nothing recorded
    EXPECT_EQ(b.ask_count(), 0u);
}

TEST(DashTipMnlistdiffAuth, A3_PruneDropsOldAsk)
{
    TipMnlistAskBook b;
    const uint256 t = h256(4);
    b.note_ask(t, "peerA", 1000);
    b.prune(1000 + TipMnlistAskBook::kMaxAskAgeSec);
    EXPECT_TRUE(b.has_ask(t, "peerA")) << "exactly 10 min old is kept";
    b.prune(1000 + TipMnlistAskBook::kMaxAskAgeSec + 1);
    EXPECT_FALSE(b.has_ask(t, "peerA"));
    EXPECT_FALSE(b.consume(t, "peerA", 1000 + TipMnlistAskBook::kMaxAskAgeSec + 1));
    EXPECT_EQ(b.target_count(), 0u);
}

// A5: consume prunes first: a reply to an ask older than 10 min is
// unsolicited even when nothing pruned the book in between.
TEST(DashTipMnlistdiffAuth, A5_ConsumeIgnoresExpiredAsk)
{
    TipMnlistAskBook b;
    const uint256 t = h256(6);
    b.note_ask(t, "peerA", 1000);
    EXPECT_FALSE(b.consume(t, "peerA", 1000 + TipMnlistAskBook::kMaxAskAgeSec + 1));
    EXPECT_EQ(b.ask_count(), 0u);
    b.note_ask(t, "peerA", 5000);
    EXPECT_TRUE(b.consume(t, "peerA", 5000 + TipMnlistAskBook::kMaxAskAgeSec))
        << "exactly 10 min old still counts";
}

TEST(DashTipMnlistdiffAuth, A4_BoundEvictsOldest)
{
    TipMnlistAskBook b;
    for (uint32_t i = 0; i <= TipMnlistAskBook::kMaxTargets; ++i)
        b.note_ask(h256(100 + i), "peerA", 1000 + i);
    EXPECT_EQ(b.target_count(), TipMnlistAskBook::kMaxTargets);
    EXPECT_FALSE(b.has_ask(h256(100), "peerA")) << "oldest target evicted";
    EXPECT_TRUE(b.has_ask(h256(101), "peerA"));
    EXPECT_TRUE(b.has_ask(h256(100 + TipMnlistAskBook::kMaxTargets), "peerA"));

    TipMnlistAskBook p;
    const uint256 t = h256(5);
    for (uint32_t i = 0; i <= TipMnlistAskBook::kMaxPeersPerTarget; ++i)
        p.note_ask(t, "peer" + std::to_string(i), 2000 + i);
    EXPECT_EQ(p.ask_count(), TipMnlistAskBook::kMaxPeersPerTarget);
    EXPECT_FALSE(p.has_ask(t, "peer0")) << "oldest ask evicted";
    EXPECT_TRUE(p.has_ask(t, "peer1"));
    EXPECT_TRUE(p.has_ask(t, "peer" + std::to_string(TipMnlistAskBook::kMaxPeersPerTarget)));
}

// ════════════════════════════════════════════════════════════════════════
// W1-W5: source pins.
// ════════════════════════════════════════════════════════════════════════
TEST(DashTipMnlistdiffAuth, W1_MainDashWiresTheProofHookAndRetry)
{
    const std::string code = read_source(DASH_MAIN_SRC);
    for (const char* needle : {
             "maintainer->set_tip_header_root_fn(",
             "hc->get_header_by_height(height)",
             "dash::coin::classify_tip_header(",
             "maintainer->set_tip_diff_context_fn(",
             "maintainer->set_best_header_tip_fn(",
             "cp->current_tip_diff_context()",
             "maintainer->set_sml_auth_mode(dash::coin::sml_auth_mode_setting())",
             "m->on_header_tip_changed()",
             "\"--coin-sml-auth\"",
             "maintainer->set_on_tip_refusal_reask(",
             "cp->send_getmnlistd_reask_refused(base, target, peer)",
         }) {
        EXPECT_NE(code.find(needle), std::string::npos) << "main_dash.cpp lacks: " << needle;
    }
}

// W2: every getmnlistd send site passes its ask through
// note_getmnlistd_ask, with the purpose its caller stated or, for the
// second-peer tip ask, AskPurpose::Tip. Only that helper writes to the tip
// ask book, and it records a Tip ask only.
TEST(DashTipMnlistdiffAuth, W2_EveryGetmnlistdSendStatesItsPurpose)
{
    const std::string code = read_source(DASH_P2P_CLIENT_SRC);
    const size_t sends      = count_of(code, "message_getmnlistd::make_raw(");
    const size_t by_purpose = count_of(code, "note_getmnlistd_ask(purpose, block_hash, ");
    const size_t tip_only   =
        count_of(code, "note_getmnlistd_ask(dash::coin::AskPurpose::Tip, block_hash, ");
    EXPECT_GE(sends, 5u);
    EXPECT_EQ(sends, by_purpose + tip_only)
        << "every getmnlistd send site must pass its ask through note_getmnlistd_ask";
    EXPECT_EQ(tip_only, 1u) << "only the second-peer tip ask has a fixed purpose";
    EXPECT_EQ(count_of(code, "m_tip_ask_book.note_ask("), 1u)
        << "only note_getmnlistd_ask writes to the tip ask book";
    EXPECT_NE(code.find("if (purpose != dash::coin::AskPurpose::Tip) return;\n"
                        "        m_tip_ask_book.note_ask(target, peer_key, tip_ask_now_sec());"),
              std::string::npos)
        << "note_getmnlistd_ask must record a Tip ask only";
    EXPECT_EQ(count_of(code, "AskPurpose::Historical"), 0u)
        << "the client never picks Historical itself; the caller states it";
    EXPECT_NE(code.find("m_tip_ask_book.consume(d.blockHash, key, tip_ask_now_sec())"),
              std::string::npos)
        << "the mnlistdiff tip feed must consume the ask of the answering peer";
    EXPECT_NE(code.find("m_coin->new_mnlistdiff.happened(d);"), std::string::npos);
}

TEST(DashTipMnlistdiffAuth, W3_RefusalReaskStrikesTheRefusedPeer)
{
    const std::string code = read_source(DASH_P2P_CLIENT_SRC);
    const size_t at = code.find("void send_getmnlistd_reask_refused(");
    ASSERT_NE(at, std::string::npos);
    const size_t end = code.find("void reask_getmnlistd(", at);
    ASSERT_NE(end, std::string::npos);
    const std::string body = code.substr(at, end - at);
    EXPECT_NE(body.find("note_bulk_nonserver(refused_peer)"), std::string::npos);
    EXPECT_EQ(body.find("m_last_stateful_peer"), std::string::npos)
        << "the refusal re-ask must not strike the last stateful carrier";
    EXPECT_NE(body.find("reask_getmnlistd(base_block_hash, block_hash, dash::coin::AskPurpose::Tip)"),
              std::string::npos);
}

// W4: every getmnlistd main_dash sends states its purpose. Historical: the
// quorum member source (a work-block snapshot), the per-height fold snapshot
// and its re-ask, and the anchor feeder. Tip: every other send.
TEST(DashTipMnlistdiffAuth, W4_MainDashStatesThePurposeOfEveryGetmnlistd)
{
    const std::string code = without_whitespace(read_source(DASH_MAIN_SRC));
    for (const char* needle : {
             "cp->send_getmnlistd(base,tgt,dash::coin::AskPurpose::Historical)",
             "cp->send_getmnlistd_rotating(uint256::ZERO,block_hash,dash::coin::AskPurpose::Historical)",
             "cp->send_getmnlistd_reask(uint256::ZERO,block_hash,dash::coin::AskPurpose::Historical)",
             "cp->send_getmnlistd(base,target,dash::coin::AskPurpose::Historical)",
             "cp->send_getmnlistd(uint256::ZERO,tip,dash::coin::AskPurpose::Tip)",
             "cp->send_getmnlistd_reask(base,target,dash::coin::AskPurpose::Tip)",
         }) {
        EXPECT_NE(code.find(needle), std::string::npos) << "main_dash.cpp lacks: " << needle;
    }
    const size_t calls = count_of(code, "cp->send_getmnlistd(")
                         + count_of(code, "cp->send_getmnlistd_rotating(")
                         + count_of(code, "cp->send_getmnlistd_reask(");
    EXPECT_GE(calls, 8u);
    EXPECT_EQ(calls, count_of(code, "dash::coin::AskPurpose::"))
        << "every send with a purpose argument states it";
    EXPECT_EQ(count_of(code, "dash::coin::AskPurpose::Historical"), 4u)
        << "the four historical sends, and no other, are Historical";
}

// W5: source pin over the two NotNewer inputs main_dash sets and no unit
// harness reaches. The header tip source returns the hash of
// HeaderChain::tip(), and a null hash when there is no tip. The warm restore
// takes the SML height from SMLDb's stored best height. Each is set in one
// place.
TEST(DashTipMnlistdiffAuth, W5_MainDashHeaderTipSourceAndRestoredHeight)
{
    const std::string code = without_whitespace(read_source(DASH_MAIN_SRC));
    for (const char* needle : {
             "maintainer->set_best_header_tip_fn([hc=header_chain.get()](){"
             "autotip_entry=hc->tip();"
             "returntip_entry?tip_entry->hash:uint256::ZERO;});",
             "maintainer->restore_sml_height(sml_db->get_best_height());",
         }) {
        EXPECT_NE(code.find(needle), std::string::npos) << "main_dash.cpp lacks: " << needle;
    }
    EXPECT_EQ(count_of(code, "set_best_header_tip_fn("), 1u);
    EXPECT_EQ(count_of(code, "restore_sml_height("), 1u);
}
