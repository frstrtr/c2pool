// SPDX-License-Identifier: AGPL-3.0-or-later
/// SML serve-tip hold KATs (CoinStateMaintainer with strict tip diff
/// authentication, body-first serving, the credit-pool / ChainLock serve-tip
/// rule and the SML switch on, unless a test says otherwise).
///
/// Rules pinned here:
///   * A verified tip diff for a block above the serve tip is held: the live
///     SML, quorum set, current hash and height stay the serve tip's until the
///     promotion that makes the diff's block the serve tip. The promotion
///     commits it in the same step, before the credit pool, the ChainLock and
///     the serve tip itself, and nothing in that step notifies.
///   * Arrival effects run when the diff arrives, held or not: the re-ask
///     budget refill, quorum_healthy, the quorum-commitment tee, and the
///     credit-pool publish + seed (held by the serve-tip rule).
///   * The SML + quorum + credit-pool persist runs after the notify that
///     follows the promotion, with one (hash, height); nothing is persisted at
///     a hold.
///   * Every accept and ask site reads the held block: base continuity, the
///     target-already-held no-op, NotNewer, the ask plan, the SML-behind
///     watchdog and the verification copy.
///   * A duplicate of the held target is a no-op and leaves the reseed latch;
///     the commit clears it and the re-seed is asked once, after the notify.
///   * The wipe drops a held diff; a header switch that takes its block off
///     the best chain drops it; the 30 s overdue demote keeps it; a
///     write-through replaces it.
///   * Shadow mode, an unset lookup, the cold path, no serve tip, the SML
///     switch off, or the serve-tip rule off: the diff is applied when
///     verified, as before.
///   * Startup forces the switch off without the serve-tip rule switch or
///     with the external-daemon arm armed.
///
/// Blocks carry the cbTx as their only transaction, so the header merkle root
/// is dash_txid(cbTx), the tip diff's proof is that one leaf, and the body
/// binds to the same header. The test keeps its own model of the list and the
/// quorum set; every root a diff commits is computed from that model.

#include <gtest/gtest.h>

#include <impl/dash/coin/coin_state_maintainer.hpp>
#include <impl/dash/coin/node_coin_state.hpp>
#include <impl/dash/coin/tip_sml_auth.hpp>
#include <impl/dash/coin/tip_mnlist_ask_book.hpp>
#include <impl/dash/coin/quorum_root.hpp>
#include <impl/dash/coin/block.hpp>
#include <impl/dash/coin/block_producer.hpp>   // compute_merkle_root
#include <impl/dash/coin/embedded_gbt.hpp>     // encode_cbtx
#include <impl/dash/coin/mn_state_machine.hpp>
#include <impl/dash/coin/transaction.hpp>
#include <impl/dash/coin/utxo_adapter.hpp>     // dash_txid
#include <impl/dash/coin/vendor/smldiff.hpp>
#include <impl/dash/coin/vendor/simplifiedmns.hpp>
#include <impl/dash/coin/vendor/quorum_tail.hpp>
#include <impl/dash/coin/vendor/llmq_commitment.hpp>
#include <impl/dash/coin/vendor/cbtx.hpp>
#include <impl/dash/crypto/hash_x11.hpp>

#include <core/uint256.hpp>
#include <core/pack.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

using dash::coin::BlockType;
using dash::coin::CoinStateMaintainer;
using dash::coin::DashWorkData;
using dash::coin::HeldHeader;
using dash::coin::MNState;
using dash::coin::MutableTransaction;
using dash::coin::NodeCoinState;
using dash::coin::QuorumManager;
using dash::coin::SmlAuthMode;
using dash::coin::TipAskPlan;
using dash::coin::TipDiffContext;
using dash::coin::TipHeaderLookup;
using dash::coin::WorkSelection;
using dash::coin::WorkSource;
using dash::coin::vendor::CCbTx;
using dash::coin::vendor::CFinalCommitment;
using dash::coin::vendor::CSimplifiedMNList;
using dash::coin::vendor::CSimplifiedMNListDiff;
using dash::coin::vendor::CSimplifiedMNListEntry;

constexpr uint32_t H          = 2'400'000;   // past MN_RR
constexpr uint8_t  kPubkeyVer = 76;
constexpr uint8_t  kP2shVer   = 16;
constexpr uint32_t kBits      = 0x1b104be3u;
constexpr uint32_t kMtp       = 1'700'000'000u;
constexpr uint32_t kCurtime   = 1'700'000'123u;
constexpr uint32_t kVersion   = 0x20000000u;
constexpr uint8_t  kPayee     = 0x30;
const std::vector<unsigned char> kEmptyTail{0x00, 0x00, 0x00};

uint256 h256(uint32_t seed, uint8_t salt)
{
    uint256 h;
    std::array<uint8_t, 32> p{};
    for (size_t i = 0; i < 32; ++i) p[i] = static_cast<uint8_t>(salt + i * 7);
    std::memcpy(p.data(), &seed, sizeof(seed));
    std::memcpy(h.data(), p.data(), 32);
    return h;
}

std::vector<unsigned char> p2pkh(uint8_t seed)
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    for (int i = 0; i < 20; ++i) s.push_back(static_cast<unsigned char>(seed + i));
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

CSimplifiedMNListEntry mn_entry(uint16_t seed)
{
    CSimplifiedMNListEntry e;
    e.proRegTxHash  = h256(seed, 0x10);
    e.confirmedHash = h256(seed, 0x20);
    e.isValid = true;
    return e;
}

std::vector<CSimplifiedMNListEntry> mn_entries(uint16_t first, uint16_t n)
{
    std::vector<CSimplifiedMNListEntry> v;
    for (uint16_t i = 0; i < n; ++i) v.push_back(mn_entry(static_cast<uint16_t>(first + i)));
    return v;
}

// A structurally complete LLMQ_50_60 commitment (non-indexed).
CFinalCommitment commitment(const uint256& qh, uint8_t seed)
{
    CFinalCommitment c;
    c.nVersion    = CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION;
    c.llmqType    = 1;
    c.quorumHash  = qh;
    c.quorumIndex = 0;
    c.signers.assign(50, true);
    c.validMembers.assign(50, true);
    c.quorumPublicKey.fill(seed);
    uint256 vv;
    std::memset(vv.data(), seed, 32);
    c.quorumVvecHash = vv;
    c.quorumSig.fill(seed);
    c.membersSig.fill(seed);
    return c;
}

// A quorum tail carrying only new commitments.
std::vector<unsigned char> tail_adding(const std::vector<CFinalCommitment>& qcs)
{
    ::PackStream s;
    WriteCompactSize(s, 0);
    WriteCompactSize(s, qcs.size());
    for (const auto& c : qcs) s << c;
    WriteCompactSize(s, 0);
    auto sp = s.get_span();
    return std::vector<unsigned char>(
        reinterpret_cast<const unsigned char*>(sp.data()),
        reinterpret_cast<const unsigned char*>(sp.data()) + sp.size());
}

uint256 block_hash_of(const BlockType& b)
{
    auto packed = ::pack(static_cast<const dash::coin::BlockHeaderType&>(b));
    return dash::crypto::hash_x11(packed.get_span());
}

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
    void rewind_to(uint32_t h)
    {
        at.erase(at.upper_bound(h), at.end());
        best_height = h;
    }
    uint256 tip_hash() const
    {
        const auto it = at.find(best_height);
        return it != at.end() ? it->second.hash : uint256::ZERO;
    }
};

// One block: its body (cbTx only), its header hash and root, its tip diff,
// and the list, quorum set and pool the diff commits.
struct Step {
    uint32_t              height{0};
    BlockType             body;
    uint256               hash;
    uint256               root;
    CSimplifiedMNListDiff diff;
    CSimplifiedMNList     list_after;
    QuorumManager         q_after;
    int64_t               balance{0};
};

struct Options {
    bool        sml_switch{true};
    bool        cp_switch{true};
    SmlAuthMode mode{SmlAuthMode::Strict};
    bool        lookup{true};
};

struct Rig {
    NodeCoinState st;
    CoinStateMaintainer m{st};
    Chain chain;
    TipDiffContext ctx{"peerA:19999", true};
    int64_t now{1'800'000'000};

    // Everything the maintainer hands out, in order.
    std::vector<std::string> events;
    // At each notify: (serve tip height, the block the SML is current at).
    std::vector<std::pair<uint32_t, uint256>> at_notify;
    // At each re-seed ask: (serve tip height, latch still set).
    std::vector<std::pair<uint32_t, bool>> at_reseed;
    std::vector<uint256> persisted;
    std::vector<std::pair<uint256, uint32_t>> cp_persisted;
    std::vector<uint256> rerequest_targets;
    std::vector<uint256> rerequest_bases;
    std::vector<bool> rerequest_strikes;   // per re-ask: does it strike the carrier asked last
    int dirty{0};
    int full_resyncs{0};
    int reseeds{0};
    int tee_batches{0};
    std::vector<std::pair<uint256, uint256>> asks;   // (base, target) of the refusal re-asks

    // The test's own model of the applied list and quorum set.
    CSimplifiedMNList model;
    QuorumManager     qmodel;
    int64_t           balance{111'000'000LL};

    explicit Rig(Options o = {})
    {
        m.set_now_fn([this] { return now; });
        if (o.lookup) {
            m.set_tip_header_root_fn(
                [this](const uint256& bh, uint32_t h) { return chain.lookup(bh, h); });
            m.set_best_header_tip_fn([this] { return chain.tip_hash(); });
            m.set_tip_diff_context_fn([this] { return ctx; });
        }
        m.set_sml_auth_mode(o.mode);
        m.set_on_sml_rerequest([this](const uint256& base, const uint256& target) {
            events.push_back("rerequest");
            rerequest_targets.push_back(target);
            rerequest_bases.push_back(base);
            rerequest_strikes.push_back(true);
        });
        m.set_on_sml_rerequest_no_strike([this](const uint256& base, const uint256& target) {
            events.push_back("rerequest");
            rerequest_targets.push_back(target);
            rerequest_bases.push_back(base);
            rerequest_strikes.push_back(false);
        });
        m.set_on_tip_refusal_reask(
            [this](const uint256& base, const uint256& target, const std::string&) {
                events.push_back("reask");
                asks.emplace_back(base, target);
            });
        m.set_on_full_resync([this] {
            ++full_resyncs;
            events.push_back("full-resync");
        });
        m.set_on_sml_persist([this](const uint256& h) {
            persisted.push_back(h);
            events.push_back("persist");
        });
        m.set_on_credit_pool_persist([this](const uint256& h, uint32_t height, int64_t) {
            cp_persisted.emplace_back(h, height);
            events.push_back("cp-persist");
        });
        m.set_on_state_dirty([this] {
            ++dirty;
            events.push_back("notify");
            at_notify.emplace_back(m.serve_tip_height(), st.sml_current_hash());
        });
        m.set_on_mn_reseed([this] {
            ++reseeds;
            events.push_back("reseed");
            at_reseed.emplace_back(m.serve_tip_height(), m.mn_needs_reseed_latched());
        });
        m.set_on_new_quorum_commitments(
            [this](const std::vector<CFinalCommitment>&) { ++tee_batches; });

        m.set_body_first_serve_tip(true);
        m.set_credit_pool_publish_at_serve_tip(o.cp_switch);
        m.set_sml_publish_at_serve_tip(o.sml_switch);
        st.set_require_fresh_credit_pool(true);
        st.set_require_sml(true);

        // The payment queue, as of H-2: H-1 is the next block it folds.
        MNState s;
        s.isValid = true;
        s.nRegisteredHeight = 2'300'000;
        s.nLastPaidHeight = 0;
        s.scriptPayout.m_data = p2pkh(kPayee);
        s.payoutSplitProvenance = MNState::SPLIT_KNOWN;
        m.on_mn_list_update(
            std::vector<std::pair<uint256, MNState>>{{h256(0x01, 0x61), s}}, H - 2);
    }

    // The block at `h` on top of the model: `adds` registered and `tail`
    // applied from `base` (ZERO = a full list). `salt` varies the coinbase so
    // two blocks at one height differ.
    Step make(uint32_t h, const uint256& base,
              const std::vector<CSimplifiedMNListEntry>& adds,
              const std::vector<unsigned char>& tail = kEmptyTail,
              uint8_t payee = kPayee, uint32_t salt = 0)
    {
        Step s;
        s.height = h;
        CSimplifiedMNListDiff d;
        d.baseBlockHash = base;
        d.mnList        = adds;
        d.quorum_tail   = tail;
        s.list_after = model;
        s.q_after    = qmodel;
        if (base.IsNull()) {
            s.list_after.mnList.clear();
            s.q_after.clear_for_reorg();
        }
        dash::coin::vendor::apply_diff(s.list_after, d);
        dash::coin::vendor::QuorumTail qt;
        EXPECT_TRUE(dash::coin::vendor::parse_quorum_tail(tail, qt));
        s.q_after.apply(qt);

        s.balance = h == H - 1
                        ? balance
                        : balance + dash::coin::compute_dash_platform_reward_post_v20_mn_rr(
                                        h, st.mn_rr_height());
        CCbTx cb;
        cb.nVersion          = CCbTx::VERSION_CLSIG_AND_BALANCE;
        cb.nHeight           = static_cast<int32_t>(h);
        cb.merkleRootMNList  = s.list_after.CalcMerkleRoot();
        cb.merkleRootQuorums = dash::coin::compute_merkle_root_quorums(s.q_after);
        cb.creditPoolBalance = s.balance;

        MutableTransaction tx;
        tx.version  = 3;   // special version: a typed v1 coinbase is bad-txns-type
        tx.type     = 5;   // CbTx
        tx.locktime = h + salt;
        ::bitcoin_family::coin::TxIn in;
        in.prevout.hash  = h256(0x90, 0x63);
        in.prevout.index = 0;
        in.sequence = 0xffffffffu;
        tx.vin.push_back(in);
        ::bitcoin_family::coin::TxOut out;
        out.value = 500000000;
        out.scriptPubKey.m_data = p2pkh(payee);
        tx.vout.push_back(out);
        tx.extra_payload = dash::coin::encode_cbtx(cb);
        s.body.m_txs.push_back(tx);
        s.body.m_merkle_root = dash::coin::compute_merkle_root({dash::coin::dash_txid(tx)});
        s.root = s.body.m_merkle_root;
        s.hash = block_hash_of(s.body);

        d.blockHash = s.hash;
        d.cbTx = tx;
        d.cbTxMerkleTree.nTransactions = 1;
        d.cbTxMerkleTree.vHash      = {dash::coin::dash_txid(tx)};
        d.cbTxMerkleTree.vBitsBytes = {0x01};
        s.diff = d;
        return s;
    }

    // The model follows a block once the next block is built on it.
    void advance_model(const Step& s)
    {
        model   = s.list_after;
        qmodel  = s.q_after;
        balance = s.balance;
    }

    void header(const Step& s)
    {
        chain.hold(s.height, s.hash, s.root);
        m.on_new_tip(s.height, s.hash, kBits, kMtp, kPubkeyVer, kP2shVer, kCurtime, kVersion);
        m.on_header_tip_changed();
    }

    // Serve tip and applied SML at H-1 through the production paths: header,
    // body, then the cold full list (at the serve tip, so applied).
    Step establish(uint16_t mns = 8,
                   const std::vector<unsigned char>& tail = kEmptyTail,
                   uint8_t payee = kPayee)
    {
        Step s1 = make(H - 1, uint256::ZERO, mn_entries(1, mns), tail, payee);
        header(s1);
        m.on_block_connected(s1.body, H - 1);
        m.on_mnlistdiff(s1.diff);
        advance_model(s1);
        EXPECT_EQ(m.serve_tip_height(), H - 1);
        EXPECT_EQ(st.sml_current_hash(), s1.hash);
        EXPECT_FALSE(m.held_sml().has_value()) << "a diff at the serve tip is applied";
        events.clear();
        at_notify.clear();
        at_reseed.clear();
        persisted.clear();
        cp_persisted.clear();
        return s1;
    }

    uint256 sml_root() const
    {
        const NodeCoinState& c = st;
        return c.sml().CalcMerkleRoot();
    }
    uint256 quorum_root() const
    {
        const NodeCoinState& c = st;
        return dash::coin::compute_merkle_root_quorums(c.qmgr());
    }
};

size_t index_of(const std::vector<std::string>& v, const std::string& s, size_t from = 0)
{
    for (size_t i = from; i < v.size(); ++i)
        if (v[i] == s) return i;
    return v.size();
}

int count_in(const std::vector<std::string>& v, const std::string& s)
{
    return static_cast<int>(std::count(v.begin(), v.end(), s));
}

std::string read_text(const std::string& path)
{
    std::ifstream in(path);
    EXPECT_TRUE(in.good()) << "cannot open " << path;
    std::stringstream buf;
    buf << in.rdbuf();
    return buf.str();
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

std::string maintainer_path()
{
    std::string p = DASH_P2P_CLIENT_SRC;
    const std::string leaf = "p2p_client.hpp";
    p.replace(p.size() - leaf.size(), leaf.size(), "coin_state_maintainer.hpp");
    return p;
}

// The body of the first function whose signature contains `sig`.
std::string body_of(const std::string& src, const std::string& sig)
{
    const size_t at = src.find(sig);
    EXPECT_NE(at, std::string::npos) << "missing: " << sig;
    if (at == std::string::npos) return {};
    const size_t open = src.find('{', at);
    int depth = 0;
    for (size_t i = open; i < src.size(); ++i) {
        if (src[i] == '{') ++depth;
        else if (src[i] == '}' && --depth == 0) return src.substr(open, i - open + 1);
    }
    return {};
}

} // namespace

// ════════════════════════════════════════════════════════════════════════
// The window: diff H before body H, and body H before diff H.
// ════════════════════════════════════════════════════════════════════════

TEST(DashSmlServeTipHold, HeldDiffWaitsForThePromotion)
{
    Rig r;
    const Step s1 = r.establish();
    const uint256 root1 = r.sml_root();
    const uint256 q1 = r.quorum_root();

    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);

    // Held: the live list, quorum set, current hash and height are H-1's.
    ASSERT_TRUE(r.m.held_sml().has_value());
    EXPECT_EQ(r.m.held_sml()->first, s2.hash);
    EXPECT_EQ(r.m.held_sml()->second, H);
    EXPECT_EQ(r.st.sml_current_hash(), s1.hash);
    EXPECT_EQ(r.m.sml_current_height(), H - 1);
    EXPECT_EQ(r.sml_root(), root1);
    EXPECT_EQ(r.quorum_root(), q1);
    EXPECT_EQ(r.m.serve_tip_height(), H - 1);
    EXPECT_TRUE(r.persisted.empty()) << "nothing is persisted at a hold";
    EXPECT_EQ(r.m.sml_hold_counters().held, 1u);
    EXPECT_EQ(r.m.tip_diff_auth_counters().refused_mn_root, 0u);

    // Body H: the promotion commits the held diff.
    r.m.on_block_connected(s2.body, H);
    EXPECT_EQ(r.m.serve_tip_height(), H);
    EXPECT_EQ(r.st.sml_current_hash(), s2.hash);
    EXPECT_EQ(r.m.sml_current_height(), H);
    EXPECT_TRUE(r.m.sml_height_paired());
    EXPECT_EQ(r.sml_root(), s2.list_after.CalcMerkleRoot());
    EXPECT_FALSE(r.m.held_sml().has_value());
    EXPECT_EQ(r.m.sml_hold_counters().published, 1u);
    ASSERT_EQ(r.persisted.size(), 1u);
    EXPECT_EQ(r.persisted[0], s2.hash);
}

TEST(DashSmlServeTipHold, BodyFirstThenDiffPromotesInTheSameStep)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_block_connected(s2.body, H);
    ASSERT_EQ(r.m.serve_tip_height(), H - 1) << "the SML axis holds the promotion";
    r.events.clear();

    r.m.on_mnlistdiff(s2.diff);
    EXPECT_EQ(r.m.serve_tip_height(), H) << "the held diff was the last axis";
    EXPECT_EQ(r.st.sml_current_hash(), s2.hash);
    EXPECT_FALSE(r.m.held_sml().has_value());
    EXPECT_EQ(r.m.sml_hold_counters().held, 1u);
    EXPECT_EQ(r.m.sml_hold_counters().published, 1u);
    EXPECT_EQ(count_in(r.events, "notify"), 1) << "one notify, for the promotion";
    EXPECT_LT(index_of(r.events, "notify"), index_of(r.events, "persist"));
}

// The held list completes the inputs of the new tip last: the next payee is
// settled with the masternode store before the work for it is issued.
TEST(DashSmlServeTipHold, ThePayeeIsSettledBeforeTheWorkForANewTipIsIssued)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    const uint256 theirs = h256(0x02, 0x61);
    r.m.set_payee_store({[&](uint32_t h, const uint256& bh) -> std::optional<uint256> {
                             if (h != H || bh != s2.hash) return std::nullopt;
                             return theirs;
                         },
                         [&] {
                             std::vector<std::pair<uint256, MNState>> list;
                             for (const auto& e : std::as_const(r.st).mnstates().entries())
                                 list.emplace_back(e.first, e.second);
                             list.push_back(list[0]);
                             list.back().first = theirs;
                             list.back().second.nLastPaidHeight = H - 9;
                             return list;
                         }});
    std::vector<std::optional<uint256>> named;
    r.m.set_on_state_dirty([&] {
        if (r.m.serve_tip_height() == H)
            named.push_back(std::as_const(r.st).mnstates().find_expected_payee());
    });
    r.header(s2);
    r.m.on_block_connected(s2.body, H);
    ASSERT_EQ(r.m.serve_tip_height(), H - 1);
    r.m.on_mnlistdiff(s2.diff);
    ASSERT_EQ(r.m.serve_tip_height(), H);
    EXPECT_EQ(r.m.payee_check_stats().taken, 1u);
    ASSERT_FALSE(named.empty());
    for (const auto& n : named) EXPECT_EQ(n, theirs);
}

TEST(DashSmlServeTipHold, WindowTemplateCommitsTheServeTipRoots)
{
    Rig r;
    const Step s1 = r.establish();
    const uint256 want_mn = s1.list_after.CalcMerkleRoot();
    const uint256 want_q  = dash::coin::compute_merkle_root_quorums(s1.q_after);

    const Step s2 = r.make(H, s1.hash, {mn_entry(100), mn_entry(101)});
    ASSERT_NE(s2.list_after.CalcMerkleRoot(), want_mn);
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());

    const auto d = r.st.describe_decline();
    EXPECT_NE(d.cause, "dmn-stale");
    EXPECT_TRUE(d.viable) << "cause=" << d.cause << " value=" << d.value;
    WorkSelection sel = r.st.select_work([] { return DashWorkData{}; });
    ASSERT_EQ(sel.source, WorkSource::Embedded);
    EXPECT_EQ(sel.work.m_height, H) << "work on the serve tip H-1";
    CCbTx cb;
    ASSERT_TRUE(dash::coin::vendor::parse_cbtx(sel.work.m_coinbase_payload, cb));
    EXPECT_EQ(cb.merkleRootMNList, want_mn) << "the serve tip's list";
    EXPECT_EQ(cb.merkleRootQuorums, want_q);
}

TEST(DashSmlServeTipHold, SwitchOffAppliesWhenVerified)
{
    Options o;
    o.sml_switch = false;
    Rig r(o);
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    EXPECT_FALSE(r.m.held_sml().has_value());
    EXPECT_EQ(r.st.sml_current_hash(), s2.hash);
    EXPECT_EQ(r.m.serve_tip_height(), H - 1);
    EXPECT_EQ(r.st.describe_decline().cause, "dmn-stale") << "the window, as before";
    ASSERT_EQ(r.persisted.size(), 1u) << "persisted when applied, as before";
    EXPECT_LT(index_of(r.events, "persist"), index_of(r.events, "notify"))
        << "the persist runs before the notify, as before";
    EXPECT_EQ(r.m.sml_hold_counters().held, 0u);
}

TEST(DashSmlServeTipHold, ServeTipRuleOffAppliesWhenVerified)
{
    Options o;
    o.cp_switch = false;
    Rig r(o);
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    EXPECT_FALSE(r.m.held_sml().has_value())
        << "the hold rides the serve-tip rule; without it nothing is held";
    EXPECT_EQ(r.st.sml_current_hash(), s2.hash);
}

TEST(DashSmlServeTipHold, ShadowModeAndUnsetLookupApplyWhenVerified)
{
    {
        Options o;
        o.mode = SmlAuthMode::Shadow;
        Rig r(o);
        const Step s1 = r.establish();
        const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
        r.header(s2);
        r.m.on_mnlistdiff(s2.diff);
        EXPECT_FALSE(r.m.held_sml().has_value());
        EXPECT_EQ(r.st.sml_current_hash(), s2.hash);
    }
    {
        Options o;
        o.lookup = false;
        Rig r(o);
        const Step s1 = r.establish();
        const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
        r.header(s2);
        r.m.on_mnlistdiff(s2.diff);
        EXPECT_FALSE(r.m.held_sml().has_value());
        EXPECT_EQ(r.st.sml_current_hash(), s2.hash);
    }
}

TEST(DashSmlServeTipHold, ColdPathAndNoServeTipApplyWhenVerified)
{
    // Cold: nothing applied yet, header only, no serve tip.
    Rig r;
    const Step s1 = r.make(H - 1, uint256::ZERO, mn_entries(1, 8));
    r.header(s1);
    r.m.on_mnlistdiff(s1.diff);
    EXPECT_FALSE(r.m.held_sml().has_value());
    EXPECT_EQ(r.st.sml_current_hash(), s1.hash);

    // Still no serve tip (no body came): the next diff is applied too.
    r.advance_model(s1);
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    ASSERT_EQ(r.m.serve_tip_height(), 0u);
    r.m.on_mnlistdiff(s2.diff);
    EXPECT_FALSE(r.m.held_sml().has_value());
    EXPECT_EQ(r.st.sml_current_hash(), s2.hash);
}

// ════════════════════════════════════════════════════════════════════════
// Arrival effects stay at arrival.
// ════════════════════════════════════════════════════════════════════════

TEST(DashSmlServeTipHold, ArrivalEffectsRunWhileHeld)
{
    Rig r;
    const Step s1 = r.establish();
    const uint256 qh = h256(0xC1, 0x51);
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)}, tail_adding({commitment(qh, 0x11)}));
    ASSERT_NE(dash::coin::compute_merkle_root_quorums(s2.q_after),
              dash::coin::compute_merkle_root_quorums(s1.q_after));
    r.header(s2);
    r.st.set_quorum_healthy(false);
    const int dirty0 = r.dirty;
    r.m.on_mnlistdiff(s2.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());

    EXPECT_EQ(r.tee_batches, 1) << "the tee is handed H's commitment at arrival";
    EXPECT_TRUE(r.st.quorum_healthy());
    EXPECT_EQ(r.m.held_credit_pool_height(), static_cast<int32_t>(H))
        << "the pool for H is held by the serve-tip rule";
    EXPECT_EQ(r.m.tip_reask_budget(), CoinStateMaintainer::kTipDiffRefusalsBeforeResync);
    EXPECT_GT(r.dirty, dirty0) << "a hold that fed the tee notifies";

    // The quorum set is H-1's in the window and H's after the promotion.
    {
        const NodeCoinState& c = r.st;
        EXPECT_FALSE(c.qmgr().find(1, qh).has_value());
    }
    r.m.on_block_connected(s2.body, H);
    ASSERT_EQ(r.m.serve_tip_height(), H);
    {
        const NodeCoinState& c = r.st;
        EXPECT_TRUE(c.qmgr().find(1, qh).has_value());
    }
    EXPECT_EQ(r.quorum_root(), dash::coin::compute_merkle_root_quorums(s2.q_after));
}

TEST(DashSmlServeTipHold, HoldWithoutCommitmentsDoesNotNotify)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    const int dirty0 = r.dirty;
    r.m.on_mnlistdiff(s2.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());
    EXPECT_EQ(r.dirty, dirty0) << "nothing served changed";
}

TEST(DashSmlServeTipHold, FundingThresholdFollowsTheCommit)
{
    Rig r;
    r.m.set_gov_params(false, 1);
    const Step s1 = r.establish(15);   // 15 MNs: max(1, 15/10) = 1
    EXPECT_EQ(r.m.gov_store().funding_threshold(), 1);
    const Step s2 = r.make(H, s1.hash, mn_entries(200, 20));   // 35 MNs: 3
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    EXPECT_EQ(r.m.gov_store().funding_threshold(), 1) << "the applied list is H-1's";
    r.m.on_block_connected(s2.body, H);
    EXPECT_EQ(r.m.gov_store().funding_threshold(), 3) << "re-derived at the commit";
}

// ════════════════════════════════════════════════════════════════════════
// After the notify, paired.
// ════════════════════════════════════════════════════════════════════════

TEST(DashSmlServeTipHold, PersistRunsAfterTheNotifyAndIsPaired)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    EXPECT_TRUE(r.persisted.empty());
    r.events.clear();
    r.cp_persisted.clear();

    r.m.on_block_connected(s2.body, H);
    const size_t n = index_of(r.events, "notify");
    const size_t p = index_of(r.events, "persist");
    ASSERT_LT(n, r.events.size());
    ASSERT_LT(p, r.events.size());
    EXPECT_LT(n, p) << "the new-tip notify does not wait on the persist";
    ASSERT_EQ(r.persisted.size(), 1u);
    EXPECT_EQ(r.persisted[0], s2.hash);
    // The credit pool is persisted with it, for the same block.
    const size_t cp = index_of(r.events, "cp-persist", p);
    ASSERT_LT(cp, r.events.size()) << "the pool goes with the SML";
    ASSERT_FALSE(r.cp_persisted.empty());
    EXPECT_EQ(r.cp_persisted.back().first, s2.hash);
    EXPECT_EQ(r.cp_persisted.back().second, H);
}

TEST(DashSmlServeTipHold, NoNotifySeesTheSmlAheadOfTheServeTip)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    r.m.on_block_connected(s2.body, H);
    r.advance_model(s2);
    const Step s3 = r.make(H + 1, s2.hash, {mn_entry(101)});
    r.header(s3);
    r.m.on_block_connected(s3.body, H + 1);
    r.m.on_mnlistdiff(s3.diff);
    ASSERT_EQ(r.m.serve_tip_height(), H + 1);
    ASSERT_FALSE(r.at_notify.empty());
    for (const auto& [serve_h, sml_at] : r.at_notify) {
        if (sml_at == s2.hash) EXPECT_GE(serve_h, H);
        if (sml_at == s3.hash) EXPECT_GE(serve_h, H + 1);
    }
    EXPECT_EQ(r.at_notify.back(), std::make_pair(H + 1, s3.hash));
}

// ════════════════════════════════════════════════════════════════════════
// The held block at every accept and ask site.
// ════════════════════════════════════════════════════════════════════════

TEST(DashSmlServeTipHold, NextDiffContinuesFromTheHeldBlock)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());

    // Header H+1 before H is promoted: the ask is incremental from the held H.
    r.advance_model(s2);
    const Step s3 = r.make(H + 1, s2.hash, {mn_entry(101)});
    r.header(s3);
    const TipAskPlan plan = r.m.next_tip_ask(s3.hash);
    EXPECT_EQ(plan.kind, TipAskPlan::Kind::Incremental);
    EXPECT_EQ(plan.base, s2.hash) << "the base is the held block";

    // diff(H -> H+1) verifies on a copy of the held list and replaces the slot.
    r.m.on_mnlistdiff(s3.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());
    EXPECT_EQ(r.m.held_sml()->first, s3.hash);
    EXPECT_EQ(r.st.sml_current_hash(), s1.hash) << "live stays the serve tip's";
    EXPECT_EQ(r.m.sml_hold_counters().replaced, 1u);
    EXPECT_NE(r.st.describe_decline().cause, "dmn-stale");

    // Bodies H and H+1: the promotion to H+1 commits H+1.
    r.m.on_block_connected(s2.body, H);
    EXPECT_EQ(r.m.serve_tip_height(), H - 1) << "the header tip is H+1";
    r.m.on_block_connected(s3.body, H + 1);
    EXPECT_EQ(r.m.serve_tip_height(), H + 1);
    EXPECT_EQ(r.st.sml_current_hash(), s3.hash);
    EXPECT_EQ(r.sml_root(), s3.list_after.CalcMerkleRoot());
}

TEST(DashSmlServeTipHold, OlderBlockIsNotNewerThanTheHeldOne)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.advance_model(s2);
    const Step s3 = r.make(H + 1, s2.hash, {mn_entry(101)});
    r.header(s3);
    r.m.on_mnlistdiff(s2.diff);
    r.m.on_mnlistdiff(s3.diff);
    ASSERT_EQ(r.m.held_sml()->first, s3.hash);

    // A full list for H (ZERO base passes base continuity): H is not above
    // the held H+1.
    CSimplifiedMNListDiff full = s2.diff;
    full.baseBlockHash = uint256::ZERO;
    full.mnList = s2.list_after.mnList;
    const uint64_t nn0 = r.m.tip_diff_auth_counters().refused_not_newer;
    r.m.on_mnlistdiff(full);
    EXPECT_EQ(r.m.tip_diff_auth_counters().refused_not_newer, nn0 + 1);
    EXPECT_EQ(r.m.held_sml()->first, s3.hash);
    EXPECT_EQ(r.st.sml_current_hash(), s1.hash) << "never written through";
}

TEST(DashSmlServeTipHold, DiffFromTheAppliedBlockIsRefusedWhileHeld)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());

    // diff(H-1 -> H+1): its base is the applied block, not the held one.
    const Step s3 = r.make(H + 1, s1.hash, {mn_entry(101)});
    r.chain.hold(H + 1, s3.hash, s3.root);
    const uint64_t copies0 = r.m.tip_diff_auth_counters().copies;
    r.m.on_mnlistdiff(s3.diff);
    EXPECT_EQ(r.m.tip_diff_auth_counters().copies, copies0) << "never rebuilt";
    EXPECT_EQ(r.m.held_sml()->first, s2.hash);
    EXPECT_EQ(r.st.sml_current_hash(), s1.hash);
}

TEST(DashSmlServeTipHold, DuplicateOfTheHeldTargetIsANoOp)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    const uint64_t copies0 = r.m.tip_diff_auth_counters().copies;
    const size_t asks0 = r.asks.size();
    r.m.on_mnlistdiff(s2.diff);
    EXPECT_EQ(r.m.tip_diff_auth_counters().copies, copies0) << "not verified again";
    EXPECT_EQ(r.asks.size(), asks0) << "not asked again";
    EXPECT_EQ(r.m.sml_hold_counters().duplicates, 1u);
    EXPECT_EQ(r.m.sml_hold_counters().held, 1u);
    EXPECT_EQ(r.st.sml_current_hash(), s1.hash);

    // A full list for the held block (ZERO base) is the same no-op.
    CSimplifiedMNListDiff full = s2.diff;
    full.baseBlockHash = uint256::ZERO;
    full.mnList = s2.list_after.mnList;
    r.m.on_mnlistdiff(full);
    EXPECT_EQ(r.m.tip_diff_auth_counters().copies, copies0);
    EXPECT_EQ(r.m.sml_hold_counters().duplicates, 2u);
    EXPECT_EQ(r.m.held_sml()->first, s2.hash);
}

TEST(DashSmlServeTipHold, ColdFullListAboveTheServeTipIsApplied)
{
    // A serve tip with no SML yet (the ZERO carve-out promotes it), then the
    // first full list, for a block above the serve tip: nothing is applied to
    // hold it back from, so it is applied.
    Rig r;
    const Step s1 = r.make(H - 1, uint256::ZERO, mn_entries(1, 8));
    r.header(s1);
    r.m.on_block_connected(s1.body, H - 1);
    ASSERT_EQ(r.m.serve_tip_height(), H - 1);
    ASSERT_TRUE(r.st.sml_current_hash().IsNull());
    r.advance_model(s1);
    const Step s2 = r.make(H, uint256::ZERO, mn_entries(1, 9));
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    EXPECT_FALSE(r.m.held_sml().has_value());
    EXPECT_EQ(r.st.sml_current_hash(), s2.hash);
    EXPECT_EQ(r.sml_root(), s2.list_after.CalcMerkleRoot());
}

TEST(DashSmlServeTipHold, UnboundBodyKeepsTheSlot)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());

    BlockType bad = s2.body;
    bad.m_merkle_root = h256(0xBAD, 0x44);   // does not fold to the header's root
    r.m.on_block_connected(bad, H);
    EXPECT_EQ(r.m.serve_tip_height(), H - 1) << "an unbound body promotes nothing";
    ASSERT_TRUE(r.m.held_sml().has_value()) << "and leaves the slot";
    EXPECT_EQ(r.st.sml_current_hash(), s1.hash);

    r.m.on_block_connected(s2.body, H);
    EXPECT_EQ(r.m.serve_tip_height(), H);
    EXPECT_EQ(r.st.sml_current_hash(), s2.hash);
}

TEST(DashSmlServeTipHold, WatchdogQuietWhileTheHeldDiffIsTheHeaderTip)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    r.rerequest_targets.clear();
    r.asks.clear();
    for (int i = 0; i < 20; ++i) {
        r.now += 1;
        r.m.on_clock_tick();
    }
    EXPECT_TRUE(r.rerequest_targets.empty()) << "the held diff is the header tip";
    EXPECT_TRUE(r.asks.empty());
}

// The list is wiped when the header tip switches branches, and the full list
// asked at the new tip is never answered: the clock alone asks for it again
// (ZERO base, the header tip as target) min_quiet after the wipe, then with the
// back-off, before any next block. main_dash sends that repeat to a peer not
// asked for that block yet (DashTipSml.tip_reask_goes_to_a_peer_not_asked_for_that_block).
TEST(DashSmlServeTipHold, WipedListIsAskedAgainBeforeTheNextBlock)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_sml_reorg();
    ASSERT_TRUE(r.st.sml_current_hash().IsNull());
    ASSERT_FALSE(r.m.held_sml().has_value());
    ASSERT_EQ(r.m.next_tip_ask(s2.hash).kind, TipAskPlan::Kind::Full);
    r.rerequest_targets.clear();
    r.rerequest_bases.clear();
    r.asks.clear();
    const int64_t t0 = r.now;

    auto tick_to = [&r](int64_t t) {
        while (r.now < t) {
            r.now += 1;
            r.m.on_clock_tick();
        }
    };
    tick_to(t0 + 3);
    EXPECT_TRUE(r.rerequest_targets.empty()) << "not inside the quiet period";
    tick_to(t0 + 6);
    ASSERT_EQ(r.rerequest_targets.size(), 1u) << "the full list is asked again";
    EXPECT_TRUE(r.rerequest_bases[0].IsNull()) << "ZERO base: the full list";
    EXPECT_EQ(r.rerequest_targets[0], s2.hash) << "at the header tip";
    tick_to(t0 + 15);
    ASSERT_EQ(r.rerequest_targets.size(), 2u) << "the back-off: 4 s, then 8 s";
    EXPECT_TRUE(r.rerequest_bases[1].IsNull());
    EXPECT_EQ(r.rerequest_targets[1], s2.hash);
    EXPECT_TRUE(r.asks.empty());

    // The full list arrives: no further ask.
    CSimplifiedMNListDiff full = s2.diff;
    full.baseBlockHash = uint256::ZERO;
    full.mnList = s2.list_after.mnList;
    r.m.on_mnlistdiff(full);
    const bool have = r.st.sml_current_hash() == s2.hash
                   || (r.m.held_sml().has_value() && r.m.held_sml()->first == s2.hash);
    ASSERT_TRUE(have) << "the full list is applied or held";
    const size_t n = r.rerequest_targets.size();
    tick_to(r.now + 60);
    EXPECT_EQ(r.rerequest_targets.size(), n);
}

// The empty-list repeat strikes the carrier asked last only from the third
// attempt on (about 28 s without a list); the first two repeats only ask
// another carrier. Every start begins with an empty list, and a full list can
// take more than 4 s.
TEST(DashSmlServeTipHold, EmptyListRepeatStrikesFromTheThirdAttempt)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_sml_reorg();
    ASSERT_TRUE(r.st.sml_current_hash().IsNull());
    r.rerequest_targets.clear();
    r.rerequest_bases.clear();
    r.rerequest_strikes.clear();
    const int64_t t0 = r.now;

    auto tick_until = [&r](size_t n, int64_t limit) {
        while (r.rerequest_strikes.size() < n && r.now < limit) {
            r.now += 1;
            r.m.on_clock_tick();
        }
    };
    tick_until(3, t0 + 40);
    ASSERT_EQ(r.rerequest_strikes.size(), 3u) << "three repeats inside 40 s";
    EXPECT_FALSE(r.rerequest_strikes[0]) << "attempt 1: no strike";
    EXPECT_FALSE(r.rerequest_strikes[1]) << "attempt 2: no strike";
    EXPECT_TRUE(r.rerequest_strikes[2]) << "attempt 3: the carrier asked last is struck";
    EXPECT_GE(r.now - t0, 28) << "the first strike after about 28 s without a list";

    tick_until(4, r.now + 40);
    ASSERT_EQ(r.rerequest_strikes.size(), 4u) << "the repeat goes on at the clamped interval";
    EXPECT_TRUE(r.rerequest_strikes[3]);
    for (size_t i = 0; i < r.rerequest_targets.size(); ++i) {
        EXPECT_TRUE(r.rerequest_bases[i].IsNull()) << "repeat " << i << ": the full list";
        EXPECT_EQ(r.rerequest_targets[i], s2.hash) << "repeat " << i;
    }
}

TEST(DashSmlServeTipHold, OverdueDemoteKeepsTheHeldDiff)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    r.now += 120;
    r.m.on_clock_tick();
    ASSERT_EQ(r.m.serve_tip_height(), 0u) << "the overdue demote ran";
    ASSERT_TRUE(r.m.held_sml().has_value()) << "the slot is kept";
    r.m.on_block_connected(s2.body, H);
    EXPECT_EQ(r.m.serve_tip_height(), H);
    EXPECT_EQ(r.st.sml_current_hash(), s2.hash);
}

TEST(DashSmlServeTipHold, NoServeTipWritesThroughAndClearsTheSlot)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    r.now += 120;
    r.m.on_clock_tick();
    ASSERT_EQ(r.m.serve_tip_height(), 0u);
    ASSERT_TRUE(r.m.held_sml().has_value());

    // With no serve tip, the next diff (continuing from the held H) is applied.
    r.advance_model(s2);
    const Step s3 = r.make(H + 1, s2.hash, {mn_entry(101)});
    r.header(s3);
    r.m.on_mnlistdiff(s3.diff);
    EXPECT_FALSE(r.m.held_sml().has_value()) << "a write-through clears the slot";
    EXPECT_EQ(r.st.sml_current_hash(), s3.hash);
    EXPECT_EQ(r.sml_root(), s3.list_after.CalcMerkleRoot());
    EXPECT_EQ(r.m.sml_hold_counters().discarded_superseded, 1u);
}

TEST(DashSmlServeTipHold, HeaderSwitchDropsAnOffChainHeldDiff)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());

    // Another block at H becomes the best header: the held block is off the
    // best chain and is dropped.
    r.chain.rewind_to(H - 1);
    const Step s2b = r.make(H, s1.hash, {mn_entry(102)}, kEmptyTail, kPayee, /*salt=*/7);
    ASSERT_NE(s2b.hash, s2.hash);
    r.header(s2b);
    EXPECT_FALSE(r.m.held_sml().has_value()) << "its block is off the best chain";
    EXPECT_EQ(r.m.sml_hold_counters().discarded_off_chain, 1u);
    EXPECT_EQ(r.st.sml_current_hash(), s1.hash);

    // The other block's own diff is held and published at its promotion.
    r.m.on_mnlistdiff(s2b.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());
    EXPECT_EQ(r.m.held_sml()->first, s2b.hash);
    r.m.on_block_connected(s2b.body, H);
    EXPECT_EQ(r.m.serve_tip_height(), H);
    EXPECT_EQ(r.st.sml_current_hash(), s2b.hash);
    EXPECT_EQ(r.sml_root(), s2b.list_after.CalcMerkleRoot());
}

TEST(DashSmlServeTipHold, WipeDropsTheHeldDiff)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());

    r.m.on_sml_reorg();
    EXPECT_FALSE(r.m.held_sml().has_value());
    EXPECT_EQ(r.m.sml_hold_counters().discarded_wipe, 1u);
    EXPECT_TRUE(r.st.sml_current_hash().IsNull());
    EXPECT_EQ(r.m.next_tip_ask(s2.hash).kind, TipAskPlan::Kind::Full)
        << "the next ask is a full list";
    // A body for H publishes nothing from the dropped slot.
    r.m.on_block_connected(s2.body, H);
    EXPECT_TRUE(r.st.sml_current_hash().IsNull());
    EXPECT_TRUE(r.persisted.empty());
    EXPECT_EQ(r.m.sml_hold_counters().published, 0u);

    // Production wiring: a header switch to another branch calls the wipe.
    const std::string main_src = strip_line_comments(read_text(DASH_MAIN_SRC));
    const size_t at = main_src.find("if (was_reorg && m) {");
    ASSERT_NE(at, std::string::npos);
    const size_t wipe = main_src.find("m->on_sml_reorg();", at);
    ASSERT_NE(wipe, std::string::npos);
    EXPECT_LT(wipe - at, 400u) << "the wipe is inside that branch";
}

TEST(DashSmlServeTipHold, ParkedNextDiffVerifiesAgainstTheSlot)
{
    Rig r;
    const Step s1 = r.establish();
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());

    // diff(H -> H+1) before header H+1: parked, nothing verified.
    r.advance_model(s2);
    const Step s3 = r.make(H + 1, s2.hash, {mn_entry(101)});
    const auto copies0 = r.m.tip_diff_auth_counters().copies;
    r.m.on_mnlistdiff(s3.diff);
    EXPECT_EQ(r.m.tip_diff_auth_counters().copies, copies0) << "parked";
    EXPECT_EQ(r.m.held_sml()->first, s2.hash);

    // Header H+1: the retry continues from the held H and replaces the slot.
    r.header(s3);
    EXPECT_EQ(r.m.tip_diff_auth_counters().park_retries, 1u);
    ASSERT_TRUE(r.m.held_sml().has_value());
    EXPECT_EQ(r.m.held_sml()->first, s3.hash);
    EXPECT_EQ(r.m.sml_hold_counters().replaced, 1u);
    EXPECT_EQ(r.st.sml_current_hash(), s1.hash);
}

TEST(DashSmlServeTipHold, DiffFirstAndBodyFirstEndTheSame)
{
    // Diff first (held, committed at the promotion) and body first (the
    // diff is then at the serve tip and applied) end in the same state.
    Rig a;
    Rig b;
    const Step a1 = a.establish();
    const Step b1 = b.establish();
    ASSERT_EQ(a1.hash, b1.hash);
    const Step a2 = a.make(H, a1.hash, {mn_entry(100), mn_entry(101)});
    const Step b2 = b.make(H, b1.hash, {mn_entry(100), mn_entry(101)});
    ASSERT_EQ(a2.hash, b2.hash);

    a.header(a2);
    a.m.on_mnlistdiff(a2.diff);
    ASSERT_TRUE(a.m.held_sml().has_value());
    a.m.on_block_connected(a2.body, H);

    b.header(b2);
    b.m.on_block_connected(b2.body, H);
    b.m.on_mnlistdiff(b2.diff);
    EXPECT_FALSE(b.m.held_sml().has_value());

    EXPECT_EQ(a.m.serve_tip_height(), b.m.serve_tip_height());
    EXPECT_EQ(a.st.sml_current_hash(), b.st.sml_current_hash());
    EXPECT_EQ(a.sml_root(), b.sml_root());
    EXPECT_EQ(a.st.credit_pool(), b.st.credit_pool());
    EXPECT_EQ(a.st.credit_pool_height(), b.st.credit_pool_height());
    EXPECT_EQ(a.st.mnstates().size(), b.st.mnstates().size());
    EXPECT_EQ(a.st.mnstates().last_applied_height(),
              b.st.mnstates().last_applied_height());
    EXPECT_EQ(a.st.describe_decline().cause, b.st.describe_decline().cause);
    EXPECT_EQ(a.persisted, b.persisted);
}

TEST(DashSmlServeTipHold, ReseedLatchWaitsForTheCommit)
{
    // The latch, set the way production sets it: block H-1 does not pay the
    // queue's masternode. The queue is wiped, so it holds no promotion back.
    Rig r;
    const Step s1 = r.establish(8, kEmptyTail, /*payee=*/0x77);
    ASSERT_TRUE(r.m.mn_needs_reseed_latched());
    const int reseeds0 = r.reseeds;

    // With the queue wiped the payee axis is skipped, so a diff whose cbTx
    // derives the pool at the header tip promotes at once. The header tip is
    // H+1 here, so diff H stays held until diff H+1.
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.advance_model(s2);
    const Step s3 = r.make(H + 1, s2.hash, {mn_entry(101)});
    r.header(s2);
    r.header(s3);
    r.m.on_mnlistdiff(s2.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());
    ASSERT_EQ(r.m.held_sml()->first, s2.hash);

    r.m.on_mnlistdiff(s2.diff);   // a duplicate of the held target
    EXPECT_EQ(r.m.sml_hold_counters().duplicates, 1u);
    EXPECT_TRUE(r.m.mn_needs_reseed_latched()) << "the latch waits for the commit";
    EXPECT_EQ(r.reseeds, reseeds0) << "no re-seed ask while held";

    r.m.on_mnlistdiff(s3.diff);   // continues from the slot and promotes to H+1
    ASSERT_FALSE(r.m.held_sml().has_value());
    ASSERT_EQ(r.st.sml_current_hash(), s3.hash);
    EXPECT_EQ(r.m.serve_tip_height(), H + 1);
    EXPECT_FALSE(r.m.mn_needs_reseed_latched()) << "cleared at the commit";
    ASSERT_EQ(r.reseeds, reseeds0 + 1) << "asked exactly once";
    EXPECT_EQ(r.at_reseed.back(), std::make_pair(H + 1, false))
        << "asked after the promotion, with the latch cleared";
    EXPECT_LT(index_of(r.events, "notify"), index_of(r.events, "reseed"));
}

TEST(DashSmlServeTipHold, OwedReseedEndsWithItsLatchEpisode)
{
    // A duplicate of the held target owes the latch's clear and re-seed ask
    // to the latch it was seen under. An authoritative re-seed ends that
    // latch; a later desync starts a new one, which the old duplicate does
    // not prove current.
    Rig r;
    const Step s1 = r.establish(8, kEmptyTail, /*payee=*/0x77);
    ASSERT_TRUE(r.m.mn_needs_reseed_latched());

    // Block H does not pay the queue's masternode either.
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)}, kEmptyTail, /*payee=*/0x77);
    r.advance_model(s2);
    const Step s3 = r.make(H + 1, s2.hash, {mn_entry(101)});
    r.header(s2);
    r.header(s3);
    r.m.on_mnlistdiff(s2.diff);
    ASSERT_TRUE(r.m.held_sml().has_value());
    r.m.on_mnlistdiff(s2.diff);   // a duplicate of the held target, latched
    ASSERT_EQ(r.m.sml_hold_counters().duplicates, 1u);
    EXPECT_TRUE(r.m.sml_reseed_redrive_owed());

    // The authoritative re-seed ends the latch, and the owed ask with it.
    MNState s;
    s.isValid = true;
    s.nRegisteredHeight = 2'300'000;
    s.nLastPaidHeight = 0;
    s.scriptPayout.m_data = p2pkh(kPayee);
    s.payoutSplitProvenance = MNState::SPLIT_KNOWN;
    r.m.on_mn_list_update(
        std::vector<std::pair<uint256, MNState>>{{h256(0x01, 0x61), s}}, H - 1);
    ASSERT_FALSE(r.m.mn_needs_reseed_latched());
    EXPECT_FALSE(r.m.sml_reseed_redrive_owed()) << "ended with its latch";
    ASSERT_TRUE(r.m.held_sml().has_value());

    // Block H's body does not pay the queue's masternode: a new latch and
    // its own re-seed ask.
    const int reseeds0 = r.reseeds;
    r.m.on_block_connected(s2.body, H);
    ASSERT_TRUE(r.m.mn_needs_reseed_latched());
    ASSERT_EQ(r.reseeds, reseeds0 + 1);
    EXPECT_FALSE(r.m.sml_reseed_redrive_owed());

    // Diff H+1 continues from the slot and promotes to H+1. Its commit
    // leaves the new latch alone.
    r.m.on_mnlistdiff(s3.diff);
    ASSERT_FALSE(r.m.held_sml().has_value());
    ASSERT_EQ(r.st.sml_current_hash(), s3.hash);
    EXPECT_EQ(r.m.serve_tip_height(), H + 1);
    EXPECT_TRUE(r.m.mn_needs_reseed_latched())
        << "no duplicate proved the new latch current";
    EXPECT_EQ(r.reseeds, reseeds0 + 1) << "no second ask";
}

TEST(DashSmlServeTipHold, NoDuplicateKeepsTheLatchAsBefore)
{
    Rig r;
    const Step s1 = r.establish(8, kEmptyTail, /*payee=*/0x77);
    ASSERT_TRUE(r.m.mn_needs_reseed_latched());
    const int reseeds0 = r.reseeds;
    const Step s2 = r.make(H, s1.hash, {mn_entry(100)});
    r.header(s2);
    r.m.on_mnlistdiff(s2.diff);
    r.m.on_block_connected(s2.body, H);
    ASSERT_EQ(r.st.sml_current_hash(), s2.hash);
    EXPECT_TRUE(r.m.mn_needs_reseed_latched())
        << "a commit without a duplicate leaves the latch to the re-seed";
    EXPECT_EQ(r.reseeds, reseeds0);
}

// ════════════════════════════════════════════════════════════════════════
// Startup.
// ════════════════════════════════════════════════════════════════════════

TEST(DashSmlServeTipHold, StartupForcesTheSwitchOff)
{
    using dash::coin::resolve_sml_publish_at_serve_tip;
    EXPECT_FALSE(resolve_sml_publish_at_serve_tip(false, true, false).on);
    EXPECT_TRUE(resolve_sml_publish_at_serve_tip(true, true, false).on);
    EXPECT_FALSE(resolve_sml_publish_at_serve_tip(true, false, false).on)
        << "needs the serve-tip rule switch";
    EXPECT_FALSE(resolve_sml_publish_at_serve_tip(true, true, true).on)
        << "not with the external-daemon arm armed";
    EXPECT_FALSE(resolve_sml_publish_at_serve_tip(true, false, true).on);
    EXPECT_NE(std::string(resolve_sml_publish_at_serve_tip(true, false, false).line)
                  .find("WARNING"), std::string::npos);
    EXPECT_NE(std::string(resolve_sml_publish_at_serve_tip(true, true, true).line)
                  .find("WARNING"), std::string::npos);

    NodeCoinState st;
    CoinStateMaintainer m(st);
    EXPECT_FALSE(m.sml_publish_at_serve_tip()) << "off by default";

    const std::string main_src = strip_line_comments(read_text(DASH_MAIN_SRC));
    EXPECT_NE(main_src.find("\"--embedded-sml-publish-at-serve-tip\""), std::string::npos);
    const size_t call = main_src.find("resolve_sml_publish_at_serve_tip(");
    ASSERT_NE(call, std::string::npos);
    const std::string args = main_src.substr(call, main_src.find(';', call) - call);
    EXPECT_NE(args.find("embedded_sml_publish_at_serve_tip"), std::string::npos);
    EXPECT_NE(args.find("embedded_creditpool_publish_at_serve_tip"), std::string::npos);
    EXPECT_NE(args.find("static_cast<bool>(rpc)"), std::string::npos);
    EXPECT_NE(main_src.find("set_sml_publish_at_serve_tip("), std::string::npos);
}

// ════════════════════════════════════════════════════════════════════════
// Source pins: the publish step, the accept/ask sites and the reseed latch.
// ════════════════════════════════════════════════════════════════════════

TEST(DashSmlServeTipHold, SourcePublishStepAndCommitNeverNotify)
{
    const std::string src = strip_line_comments(read_text(maintainer_path()));
    for (const char* sig : {"bool publish_held_sml_at(", "void commit_applied_sml(",
                            "void hold_tip_sml(", "void run_after_commit(",
                            "void note_held_duplicate("}) {
        const std::string b = body_of(src, sig);
        ASSERT_FALSE(b.empty()) << sig;
        EXPECT_EQ(b.find("notify_state_dirty"), std::string::npos) << sig;
        EXPECT_EQ(b.find("republish"), std::string::npos) << sig;
        EXPECT_EQ(b.find("maybe_promote_pending_tip"), std::string::npos) << sig;
        EXPECT_EQ(b.find("m_on_state_dirty"), std::string::npos) << sig;
    }
    // The promotion publishes the SML first, then the pool, the ChainLock and
    // the serve tip, and does not notify.
    const std::string promo = body_of(src, "bool maybe_promote_pending_tip(");
    const size_t a = promo.find("publish_held_sml_at(");
    const size_t b = promo.find("publish_held_credit_pool_at(");
    const size_t c = promo.find("publish_held_chain_committed_chainlock_at(");
    const size_t d = promo.find("promote_serve_tip()");
    ASSERT_NE(a, std::string::npos);
    ASSERT_NE(d, std::string::npos);
    EXPECT_LT(a, b);
    EXPECT_LT(b, c);
    EXPECT_LT(c, d);
    EXPECT_EQ(promo.find("notify_state_dirty"), std::string::npos);
    // The owed effects run after the sink.
    const std::string notify = body_of(src, "void notify_state_dirty(");
    const size_t sink = notify.find("m_on_state_dirty()");
    const size_t owed = notify.find("run_owed_after_notify()");
    ASSERT_NE(sink, std::string::npos);
    ASSERT_NE(owed, std::string::npos);
    EXPECT_LT(sink, owed);
}

TEST(DashSmlServeTipHold, SourceEveryAcceptAndAskSiteReadsTheHeldBlock)
{
    const std::string raw = read_text(maintainer_path());
    for (int site = 1; site <= 11; ++site) {
        const std::string mark = "effective_held() site " + std::to_string(site);
        bool found = false;
        for (size_t p = raw.find(mark); p != std::string::npos; p = raw.find(mark, p + 1))
            if (p + mark.size() < raw.size()
                && !(raw[p + mark.size()] >= '0' && raw[p + mark.size()] <= '9'))
                found = true;
        EXPECT_TRUE(found) << "site " << site;
    }
    const std::string src = strip_line_comments(raw);
    for (const char* sig : {"bool tip_diff_not_newer(const vendor::CCbTx& proven",
                            "std::optional<TipHeaderLookup::Status> held_block_status() const",
                            "TipAskPlan take_tip_ask(TipAskPath path",
                            "TipAskPlan plan_tip_ask() const",
                            "std::optional<VerifiedTipSml> verify_tip_diff_on_copies(",
                            "void check_tip_body_overdue() {",
                            "void reask_empty_list() {",
                            "void refuse_tip_diff(const vendor::CSimplifiedMNListDiff& diff"}) {
        const std::string b = body_of(src, sig);
        ASSERT_FALSE(b.empty()) << sig;
        EXPECT_EQ(b.find("m_state.sml_current_hash()"), std::string::npos) << sig;
        EXPECT_EQ(b.find("m_sml_current_height"), std::string::npos) << sig;
    }
    const std::string apply = body_of(src, "void apply_tip_mnlistdiff(");
    EXPECT_NE(apply.find("const HeldSml held = effective_held();"), std::string::npos);
    EXPECT_NE(apply.find("tip_diff_not_newer(*proven, held,"), std::string::npos);
    // Sites 1-5: the strict section of apply_tip_mnlistdiff, from the held
    // read through the NotNewer refusal, reads the held block only.
    const size_t from = apply.find("const HeldSml held = effective_held();");
    ASSERT_NE(from, std::string::npos);
    const size_t to = apply.find("TipRefusal::NotNewer", from);
    ASSERT_NE(to, std::string::npos);
    const std::string strict_part = apply.substr(from, to - from);
    EXPECT_NE(strict_part.find("diff.blockHash == have_at"), std::string::npos)
        << "the section reaches the target-held checks";
    EXPECT_NE(strict_part.find("note_held_duplicate(diff)"), std::string::npos);
    EXPECT_EQ(strict_part.find("m_state.sml_current_hash()"), std::string::npos);
    EXPECT_EQ(strict_part.find("m_sml_current_height"), std::string::npos);
}

TEST(DashSmlServeTipHold, SourceReseedLatchClearedAtTheCommitOnly)
{
    const std::string src = strip_line_comments(read_text(maintainer_path()));
    const std::string dup = body_of(src, "void note_held_duplicate(");
    EXPECT_EQ(dup.find("m_mn_needs_reseed = false"), std::string::npos);
    EXPECT_EQ(dup.find("m_on_mn_reseed"), std::string::npos);
    const std::string commit = body_of(src, "void commit_applied_sml(");
    EXPECT_NE(commit.find("m_mn_needs_reseed = false"), std::string::npos);
    EXPECT_EQ(commit.find("m_on_mn_reseed"), std::string::npos)
        << "the ask runs after the notify";
    // The held duplicate returns before the applied-target carve-out.
    const std::string apply = body_of(src, "void apply_tip_mnlistdiff(");
    const size_t held_dup = apply.find("note_held_duplicate(diff)");
    const size_t carve    = apply.find("m_mn_needs_reseed = false");
    ASSERT_NE(held_dup, std::string::npos);
    ASSERT_NE(carve, std::string::npos);
    EXPECT_LT(held_dup, carve);
    // The funding threshold is part of the commit: it is re-derived before
    // any phase 3 effect of an arrival commit runs.
    const size_t funding = commit.find("reseed_funding_threshold()");
    const size_t phase3  = commit.find("run_after_commit(owed)");
    ASSERT_NE(funding, std::string::npos);
    ASSERT_NE(phase3, std::string::npos);
    EXPECT_LT(funding, phase3);
}

TEST(DashSmlServeTipHold, SourcePersistReadsTheListsReadOnly)
{
    // With the hold the persist runs after the notify. The non-const
    // accessors would move the root-memo epoch past the template the notify
    // just built, so the persist reads through the const ones.
    const std::string main_src = strip_line_comments(read_text(DASH_MAIN_SRC));
    const size_t at = main_src.find("set_on_sml_persist(");
    ASSERT_NE(at, std::string::npos);
    const size_t end = main_src.find("});", at);
    ASSERT_NE(end, std::string::npos);
    const std::string persist = main_src.substr(at, end - at);
    EXPECT_NE(persist.find("write_sml(std::as_const(node_coin_state).sml(),"),
              std::string::npos);
    EXPECT_NE(persist.find("write_quorums(std::as_const(node_coin_state).qmgr(),"),
              std::string::npos);
    EXPECT_EQ(persist.find("node_coin_state.sml()"), std::string::npos);
    EXPECT_EQ(persist.find("node_coin_state.qmgr()"), std::string::npos);
}
