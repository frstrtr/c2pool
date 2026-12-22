// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// ltc_mweb_p2_node (rides share_test) -- MWEB P2 (#2137), the parts that need
// no libmw: the node rule pass (MWEBBuilder::p2_node_pass), the walk, the
// parent rules, the refusal text update() logs, the per-network values and
// the helper protocol's P2 trailer. On the REAL mainnet block 3200572
// (ltc_mweb_tx_fixtures.hpp: 91 txs, a peg-in at tx 10, the HogEx last),
// changed one field at a time. Rule numbers and reasons: mweb_p2.hpp, pinned
// to Litecoin v0.21.5.8 src/mweb/mweb_node.cpp @ec1b6489.
//   - the real block fails no node rule and gives the peg-in, the HogEx
//     txid and the HogEx values the helper and the parent rules read;
//   - each node rule fails on its own change, and the pass stops there;
//   - the value pre-check (rules 4-6 of Core's CheckTransaction) on the
//     coinbase, the peg-in txs and the HogEx only, before #1;
//   - bytes c2pool cannot parse as one mw::Block name no rule;
//   - #2 and #3 by the activation pin (pin - 1, pin, pin + 1; no pin);
//   - #13 starts at HogEx input 0 at the pin and at input 1 after it;
//   - the walk: the first failure decides, partial after a rule that did
//     not run, #22 carries apply=not_run;
//   - the parent rules #16-#21 one by one;
//   - every V1 refusal path is named by a P2 failure (the consistency KAT
//     of the P2 note §2), with the documented exceptions;
//   - the trailer: exact sizes, round trip, every bad encoding refused.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string>
#include <vector>

#include <btclibs/util/strencodings.h>
#include <core/coin/utxo.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <impl/ltc/coin/header_chain.hpp>
#include <impl/ltc/coin/mempool.hpp>
#include <impl/ltc/coin/mweb_builder.hpp>
#include <impl/ltc/coin/mweb_p2.hpp>
#include <impl/ltc/coin/p2p_messages.hpp>
#include <impl/ltc/mweb_check/mweb_check_protocol.hpp>

#include "ltc_mweb_tx_fixtures.hpp"
#include "mweb_block_layout.hpp"

namespace {

using namespace ltc::coin;
namespace fx = ltc_mweb_tx_fixture;
namespace mc = ltc::mweb_check;
using Bytes = std::vector<unsigned char>;

const uint32_t kPin = make_ltc_chain_params_mainnet().mweb_activation_height;
constexpr uint32_t kHeight = fx::kBlock3200572Height;

BlockType parse_block(const Bytes& b)
{
    PackStream ps(b);
    BlockType blk;
    ps >> blk;
    return blk;
}

const BlockType& real_block()
{
    static const BlockType b = parse_block(ParseHex(fx::kBlock3200572Hex));
    return b;
}

MutableTransaction parse_tx(const char* hex)
{
    PackStream ps(ParseHex(hex));
    auto msg = p2p::message_tx::make(ps);
    return msg->m_tx;
}

p2::NodeData run(const BlockType& b, uint32_t h = kHeight, const p2::NetParams& net = p2::net_mainnet(kPin))
{
    return MWEBBuilder::p2_node_pass(b, h, net, b.m_mweb_raw);
}

int first_fail(const p2::NodeData& d) { return p2::first_failed(d.states); }

std::string reason_of(const p2::NodeData& d)
{
    const int n = first_fail(d);
    return n == 0 ? "" : d.states[n].reason;
}

// Every rule after `n` is untouched: the pass stopped at `n`.
void expect_stopped_at(const p2::NodeData& d, int n)
{
    for (int k = n + 1; k <= p2::kRules; ++k)
        EXPECT_EQ(d.states[k].st, p2::St::Unset) << "rule #" << k << " after #" << n;
}

OPScript script_of(const Bytes& b)
{
    OPScript s;
    s.m_data.assign(b.begin(), b.end());
    return s;
}

Bytes pegin_script(unsigned char fill)
{
    Bytes s{0x59, 0x20};
    s.insert(s.end(), 32, fill);
    return s;
}

// The mw::Block header's kernel count, at the byte after the header's
// output MMR size (mweb_block_layout.hpp order).
size_t kernel_count_at(const Bytes& raw)
{
    ltc_mweb_layout::Reader r{raw};
    r.varint();
    r.skip(5 * 32);
    r.varint();
    return r.p;
}

// Re-points the HogAddr at the block's (changed) MWEB header.
void rebind_hogaddr(BlockType& b)
{
    ltc_mweb_layout::Reader r{b.m_mweb_raw};
    r.varint();
    r.skip(5 * 32);
    r.varint();
    r.varint();
    const Bytes header(b.m_mweb_raw.begin(), b.m_mweb_raw.begin() + r.p);
    const uint256 h = blake3_hash(header);
    std::memcpy(b.m_txs.back().vout[0].scriptPubKey.m_data.data() + 2, h.data(), 32);
}

} // namespace

// ─── the real block ─────────────────────────────────────────────────────────

TEST(LtcMwebP2Node, RealBlockFailsNoNodeRule)
{
    const BlockType& b = real_block();
    const p2::NodeData d = run(b);
    ASSERT_TRUE(d.ran);
    EXPECT_FALSE(d.pre_p2_bad);
    EXPECT_FALSE(d.parse_bad);
    EXPECT_FALSE(d.pre_activation);
    EXPECT_EQ(first_fail(d), 0) << reason_of(d);
    for (int n : {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 13, 14})
        EXPECT_EQ(d.states[n].st, p2::St::Pass) << "#" << n;
    for (int n : {11, 12, 15, 16, 17, 18, 19, 20, 21, 22})
        EXPECT_EQ(d.states[n].st, p2::St::Unset) << "#" << n;

    EXPECT_TRUE(d.has_pin);
    EXPECT_FALSE(d.first_hogex);
    EXPECT_EQ(std::memcmp(d.prev_block.data(), b.m_previous_block.data(), 32), 0);
    ASSERT_EQ(d.pegins.size(), 1u);
    EXPECT_EQ(d.pegins[0].amount, fx::kBlock3200572PeginValue);
    EXPECT_EQ(HexStr(d.pegins[0].kernel_id), fx::kBlock3200572KernelId);
    EXPECT_TRUE(d.pegouts.empty());
    ASSERT_TRUE(d.has_hogex);
    EXPECT_EQ(uint256(std::vector<unsigned char>(d.hogex_txid.begin(), d.hogex_txid.end())).GetHex(),
              fx::kBlock3200572HogexTxid);
    EXPECT_EQ(d.hogex_vout0, b.m_txs.back().vout[0].value);
    EXPECT_EQ(d.hogex_value_out, b.m_txs.back().vout[0].value);
    ASSERT_TRUE(d.hogex_has_vin);
    EXPECT_EQ(d.hogex_vin0_n, 0u);

    // The tracker takes it and logs no refusal.
    MWEBTracker tracker;
    tracker.set_p2_network(p2::net_mainnet(kPin));
    EXPECT_TRUE(tracker.update(b, kHeight, b.m_mweb_raw));
    EXPECT_EQ(tracker.last_refusal(), "");
}

// ─── one rule at a time ─────────────────────────────────────────────────────

TEST(LtcMwebP2Node, Rule1MwebDataInATx)
{
    BlockType b = real_block();
    b.m_txs.insert(b.m_txs.begin() + fx::kBlock3200572PeginTxIndex + 1, parse_tx(fx::kPeginTxHex));
    ASSERT_TRUE(b.m_txs[fx::kBlock3200572PeginTxIndex + 1].HasMWEBTx());
    const p2::NodeData d = run(b);
    EXPECT_EQ(first_fail(d), 1);
    EXPECT_EQ(reason_of(d), "unexpected-mweb-data");
    expect_stopped_at(d, 1);
}

TEST(LtcMwebP2Node, Rules2And3ByThePin)
{
    BlockType b = real_block();
    // MWEB data below the pin: #2.
    p2::NodeData d = run(b, kHeight, p2::net_mainnet(kHeight + 1));
    EXPECT_EQ(first_fail(d), 2);
    EXPECT_EQ(reason_of(d), "unexpected-mweb-data");
    expect_stopped_at(d, 2);
    // At the pin and after it, #2 holds.
    EXPECT_EQ(first_fail(run(b, kHeight, p2::net_mainnet(kHeight))), 13);   // first HogEx: below
    EXPECT_EQ(first_fail(run(b, kHeight, p2::net_mainnet(kHeight - 1))), 0);

    // No MWEB bytes at or after the pin: #3.
    BlockType empty = b;
    empty.m_mweb_raw.clear();
    d = run(empty);
    EXPECT_EQ(first_fail(d), 3);
    EXPECT_EQ(reason_of(d), "mweb-missing");
    expect_stopped_at(d, 3);

    // A HogEx without MWEB bytes below the pin: #2.
    d = run(empty, kHeight, p2::net_mainnet(kHeight + 1));
    EXPECT_EQ(first_fail(d), 2);

    // Below the pin with neither: no P2 rule applies (mweb_node.cpp:35-45).
    BlockType plain = empty;
    plain.m_txs.pop_back();
    d = run(plain, kHeight, p2::net_mainnet(kHeight + 1));
    EXPECT_TRUE(d.pre_activation);
    EXPECT_EQ(first_fail(d), 0);
    EXPECT_EQ(d.states[2].st, p2::St::Pass);
    expect_stopped_at(d, 2);
}

TEST(LtcMwebP2Node, NoPinRunsNeither2Nor13)
{
    const BlockType& b = real_block();
    p2::NodeData d = run(b, kHeight, p2::net_regtest());
    EXPECT_FALSE(d.has_pin);
    EXPECT_EQ(first_fail(d), 0);
    EXPECT_EQ(d.states[2].st, p2::St::NotRun);
    EXPECT_EQ(d.states[2].cause, p2::Cause::NoPin);
    EXPECT_EQ(d.states[3].st, p2::St::Pass);
    for (int n : {13, 14}) {
        EXPECT_EQ(d.states[n].st, p2::St::NotRun) << n;
        EXPECT_EQ(d.states[n].cause, p2::Cause::NoPin) << n;
    }
    // The node-only verdict names nothing and lists what did not run.
    const p2::Verdict v = p2::node_only_verdict(d, p2::Cause::NotPosted);
    EXPECT_EQ(v.kind, p2::Kind::NoRuleFailed);
    EXPECT_EQ(v.not_run.front(), (std::pair<int, p2::Cause>{2, p2::Cause::NoPin}));

    // No MWEB bytes and no HogEx: #3 cannot be told.
    BlockType plain = b;
    plain.m_mweb_raw.clear();
    plain.m_txs.pop_back();
    d = run(plain, kHeight, p2::net_regtest());
    EXPECT_EQ(d.states[2].st, p2::St::Pass);
    EXPECT_EQ(d.states[3].st, p2::St::NotRun);
    EXPECT_EQ(d.states[3].cause, p2::Cause::NoPin);
    expect_stopped_at(d, 3);
}

TEST(LtcMwebP2Node, Rules4And5TheHogExPlace)
{
    // The last tx is not a HogEx: #4.
    BlockType b = real_block();
    b.m_txs.back().m_hogEx = false;
    p2::NodeData d = run(b);
    EXPECT_EQ(first_fail(d), 4);
    EXPECT_EQ(reason_of(d), "hogex-missing");
    expect_stopped_at(d, 4);

    // Another HogEx before the last: #5.
    b = real_block();
    b.m_txs[1].m_hogEx = true;
    d = run(b);
    EXPECT_EQ(first_fail(d), 5);
    EXPECT_EQ(reason_of(d), "bad-hogex-position");

    // Two HogEx txs and the last is neither: #4 (P2 note §2 example).
    b = real_block();
    b.m_txs[1].m_hogEx = true;
    b.m_txs.back().m_hogEx = false;
    d = run(b);
    EXPECT_EQ(first_fail(d), 4);
}

TEST(LtcMwebP2Node, Rule6PegInOutputInCoinbaseOrHogEx)
{
    BlockType b = real_block();
    TxOut out;
    out.value = 0;
    out.scriptPubKey = script_of(pegin_script(0x33));
    b.m_txs[0].vout.push_back(out);
    p2::NodeData d = run(b);
    EXPECT_EQ(first_fail(d), 6);
    EXPECT_EQ(reason_of(d), "bad-tx-unexpected-pegin");

    b = real_block();
    b.m_txs.back().vout.push_back(out);
    d = run(b);
    EXPECT_EQ(first_fail(d), 6);

    // A version 9 program of another length is not a peg-in.
    b = real_block();
    Bytes s{0x59, 0x14};
    s.insert(s.end(), 20, 0x33);
    out.scriptPubKey = script_of(s);
    b.m_txs[0].vout.push_back(out);
    EXPECT_EQ(first_fail(run(b)), 0);
}

TEST(LtcMwebP2Node, Rule7TheHogAddr)
{
    BlockType b = real_block();
    b.m_txs.back().vout[0].scriptPubKey.m_data.pop_back();
    p2::NodeData d = run(b);
    EXPECT_EQ(first_fail(d), 7);
    EXPECT_EQ(reason_of(d), "bad-hogex");
    EXPECT_FALSE(d.has_hogex);

    b = real_block();
    b.m_txs.back().vout[0].scriptPubKey.m_data[0] = 0x51;
    EXPECT_EQ(first_fail(run(b)), 7);

    b = real_block();
    b.m_txs.back().vout.clear();
    EXPECT_EQ(first_fail(run(b)), 7);
}

TEST(LtcMwebP2Node, Rules8To10TheMwebHeader)
{
    // #8: the HogAddr names another header.
    BlockType b = real_block();
    b.m_txs.back().vout[0].scriptPubKey.m_data[5] ^= 0x01;
    p2::NodeData d = run(b);
    EXPECT_EQ(first_fail(d), 8);
    EXPECT_EQ(reason_of(d), "mweb-hash-mismatch");
    expect_stopped_at(d, 8);
    EXPECT_TRUE(d.has_hogex);   // collected before #8

    // #9: the header's height is not the block's.
    d = run(real_block(), kHeight + 1);
    EXPECT_EQ(first_fail(d), 9);
    EXPECT_EQ(reason_of(d), "mweb-height-mismatch");

    // #10 (node half): the header's kernel count is not the body's, with
    // the HogAddr pointed at the changed header so #8 holds.
    b = real_block();
    const size_t at = kernel_count_at(b.m_mweb_raw);
    ASSERT_EQ(b.m_mweb_raw.at(at), 1u);
    b.m_mweb_raw[at] = 2;
    d = run(b);
    EXPECT_EQ(first_fail(d), 8);   // not rebound yet
    rebind_hogaddr(b);
    d = run(b);
    EXPECT_EQ(first_fail(d), 10) << reason_of(d);
    EXPECT_EQ(reason_of(d), "bad-blk-mweb");
}

TEST(LtcMwebP2Node, Rules13And14HogExInputsArePegIns)
{
    // The peg-in input dropped: #13 pegins-missing.
    BlockType b = real_block();
    ASSERT_EQ(b.m_txs.back().vin.size(), 2u);
    b.m_txs.back().vin.pop_back();
    p2::NodeData d = run(b);
    EXPECT_EQ(first_fail(d), 13);
    EXPECT_EQ(reason_of(d), "pegins-missing");

    // The peg-in input points at another output: #13 pegin-mismatch.
    b = real_block();
    b.m_txs.back().vin[1].prevout.index += 1;
    d = run(b);
    EXPECT_EQ(first_fail(d), 13);
    EXPECT_EQ(reason_of(d), "pegin-mismatch");
    b = real_block();
    b.m_txs.back().vin[1].prevout.hash = uint256::ONE;
    EXPECT_EQ(reason_of(run(b)), "pegin-mismatch");

    // One input more: #14.
    b = real_block();
    b.m_txs.back().vin.push_back(b.m_txs.back().vin[1]);
    d = run(b);
    EXPECT_EQ(first_fail(d), 14);
    EXPECT_EQ(reason_of(d), "extra-hogex-input");

    // At the pin the first HogEx's inputs are all peg-ins: input 0 is the
    // previous HogEx here, so the peg-in does not match (start index 0).
    d = run(real_block(), kHeight, p2::net_mainnet(kHeight));
    EXPECT_TRUE(d.first_hogex);
    EXPECT_EQ(first_fail(d), 13);
    EXPECT_EQ(reason_of(d), "pegin-mismatch");
    // pin + 1: index 1.
    d = run(real_block(), kHeight, p2::net_mainnet(kHeight - 1));
    EXPECT_FALSE(d.first_hogex);
    EXPECT_EQ(first_fail(d), 0);
}

TEST(LtcMwebP2Node, ValuePreCheckBeforeRule1)
{
    const auto pre = [](const BlockType& b) {
        const p2::NodeData d = run(b);
        return d.pre_p2_bad ? d.pre_p2_reason : std::string("none");
    };
    BlockType b = real_block();
    b.m_txs[0].vout[0].value = -1;
    EXPECT_EQ(pre(b), "bad-txns-vout-negative (tx 0)");
    b = real_block();
    b.m_txs[0].vout[0].value = core::coin::LTC_LIMITS.max_money + 1;
    EXPECT_EQ(pre(b), "bad-txns-vout-toolarge (tx 0)");
    b = real_block();
    b.m_txs[0].vout[0].value = core::coin::LTC_LIMITS.max_money;
    b.m_txs[0].vout.push_back(b.m_txs[0].vout[0]);
    EXPECT_EQ(pre(b), "bad-txns-txouttotal-toolarge (tx 0)");

    // The peg-in tx and the HogEx are checked.
    b = real_block();
    b.m_txs[fx::kBlock3200572PeginTxIndex].vout.back().value = -5;
    EXPECT_EQ(pre(b), "bad-txns-vout-negative (tx " + std::to_string(fx::kBlock3200572PeginTxIndex) + ")");
    b = real_block();
    b.m_txs.back().vout[0].value = -1;
    EXPECT_EQ(pre(b), "bad-txns-vout-negative (tx " + std::to_string(b.m_txs.size() - 1) + ")");

    // A middle tx without a peg-in is not P2's to check.
    b = real_block();
    b.m_txs[1].vout[0].value = -1;
    EXPECT_EQ(pre(b), "none");
    EXPECT_EQ(first_fail(run(b)), 0);

    // Before #1: a value failure hides a later rule failure.
    b = real_block();
    b.m_txs[0].vout[0].value = -1;
    b.m_txs.back().m_hogEx = false;
    const p2::NodeData d = run(b);
    EXPECT_TRUE(d.pre_p2_bad);
    EXPECT_EQ(first_fail(d), 0);
    const p2::Verdict v = p2::node_only_verdict(d, p2::Cause::NotPosted);
    EXPECT_EQ(v.kind, p2::Kind::PreP2);
    EXPECT_EQ(p2::verdict_text(v), "pre_p2 bad-txns-vout-negative (tx 0)");
}

TEST(LtcMwebP2Node, UnparsedMwebBytesNameNoRule)
{
    BlockType b = real_block();
    b.m_mweb_raw.push_back(0x00);
    p2::NodeData d = run(b);
    EXPECT_TRUE(d.parse_bad);
    EXPECT_EQ(first_fail(d), 0);
    b = real_block();
    b.m_mweb_raw.resize(b.m_mweb_raw.size() / 2);
    d = run(b);
    EXPECT_TRUE(d.parse_bad);
    const p2::Verdict v = p2::node_only_verdict(d, p2::Cause::NotPosted);
    EXPECT_EQ(v.kind, p2::Kind::ParseBad);
    EXPECT_TRUE(p2::verdict_bad(v));
    EXPECT_EQ(p2::verdict_text(v), "parse_bad c2pool parse");
}

// ─── the walk ───────────────────────────────────────────────────────────────

// A child is not checked against a parent that fails in every copy: class C
// and the tx values, not class M or bytes that do not parse.
TEST(LtcMwebP2Walk, BlockBadIsClassCOrATxValue)
{
    for (int n = 1; n <= p2::kRules; ++n) {
        p2::States s{};
        p2::fail(s, n);
        const p2::Verdict v = p2::walk(s);
        ASSERT_EQ(v.rule, n);
        EXPECT_TRUE(p2::verdict_bad(v)) << n;
        // #22 is class C, but its apply step did not run: one copy's fault.
        EXPECT_EQ(p2::block_bad(v), p2::rule_info(n).cls == p2::Cls::C && n != 22) << n;
    }
    EXPECT_EQ(p2::rule_info(22).cls, p2::Cls::C);
    p2::Verdict v;
    EXPECT_FALSE(p2::block_bad(v));
    v.kind = p2::Kind::PreP2;
    EXPECT_TRUE(p2::block_bad(v));
    v.kind = p2::Kind::ParseBad;
    EXPECT_FALSE(p2::block_bad(v));
    v.kind = p2::Kind::ProtoBad;
    EXPECT_FALSE(p2::block_bad(v));
}

TEST(LtcMwebP2Walk, FirstFailureDecidesPartialAfterNotRun)
{
    p2::States s{};
    p2::Verdict v = p2::walk(s);
    EXPECT_EQ(v.kind, p2::Kind::NoRuleFailed);
    EXPECT_FALSE(p2::verdict_bad(v));
    EXPECT_EQ(p2::verdict_text(v), "rule=none no P2 rule failed");

    // Node #13 fails, the helper faulted at #8: partial (P2 note §7 example).
    for (int n = 1; n <= 7; ++n) p2::pass(s, n);
    p2::not_run(s, 8, p2::Cause::HelperFault);
    p2::pass(s, 9);
    p2::pass(s, 10);
    p2::fail(s, 13, "pegin-mismatch");
    v = p2::walk(s);
    EXPECT_EQ(v.kind, p2::Kind::RuleBadPartial);
    EXPECT_EQ(v.rule, 13);
    EXPECT_EQ(v.partial, 8);
    EXPECT_EQ(v.partial_cause, p2::Cause::HelperFault);
    EXPECT_TRUE(p2::verdict_bad(v));
    EXPECT_EQ(p2::verdict_text(v), "rule=#13 pegin-mismatch cls=C partial=#8 helper_fault");

    // No parent and #22 fails: partial #22 (not_run #16), apply=not_run.
    p2::States t{};
    for (int n = 1; n <= 15; ++n) p2::pass(t, n);
    for (int n = 16; n <= 21; ++n) p2::not_run(t, n, p2::Cause::ParentMissing);
    p2::fail(t, 22);
    v = p2::walk(t);
    EXPECT_EQ(v.kind, p2::Kind::RuleBadPartial);
    EXPECT_EQ(v.rule, 22);
    EXPECT_EQ(v.partial, 16);
    EXPECT_TRUE(v.apply_not_run);
    EXPECT_EQ(p2::verdict_text(v),
              "rule=#22 frozen-mweb-output-spent cls=C apply=not_run partial=#16 parent_missing");
    // With the parent rules passed: a plain #22.
    for (int n = 16; n <= 21; ++n) p2::pass(t, n);
    v = p2::walk(t);
    EXPECT_EQ(v.kind, p2::Kind::RuleBad);
    EXPECT_EQ(p2::verdict_text(v), "rule=#22 frozen-mweb-output-spent cls=C apply=not_run");

    // A node failure at #1-#7 is final whatever follows.
    p2::States u{};
    p2::fail(u, 5);
    p2::not_run(u, 8, p2::Cause::Timeout);
    p2::fail(u, 15);
    v = p2::walk(u);
    EXPECT_EQ(v.kind, p2::Kind::RuleBad);
    EXPECT_EQ(v.rule, 5);
    EXPECT_TRUE(v.not_run.empty());
    EXPECT_EQ(p2::verdict_text(v), "rule=#5 bad-hogex-position cls=M");

    // Nothing failed: the not_run list is in the text.
    p2::States w{};
    p2::not_run(w, 16, p2::Cause::ParentPending);
    p2::not_run(w, 22, p2::Cause::Oversize);
    v = p2::walk(w);
    EXPECT_EQ(p2::verdict_text(v), "rule=none no P2 rule failed (not_run #16:parent_pending #22:oversize)");
}

TEST(LtcMwebP2Walk, RuleTableAndValues)
{
    // M for the rules whose failure says nothing about another body with
    // the same hash; C for the rest (mweb_node.cpp).
    const std::string m_rules = "1 2 3 4 5 8 10 11 12 15";
    for (int n = 1; n <= p2::kRules; ++n) {
        const auto& r = p2::rule_info(n);
        EXPECT_STRNE(r.reason, "") << n;
        const bool is_m = (" " + m_rules + " ").find(" " + std::to_string(n) + " ") != std::string::npos;
        EXPECT_EQ(r.cls, is_m ? p2::Cls::M : p2::Cls::C) << n;
    }
    EXPECT_STREQ(p2::rule_info(0).reason, "");
    EXPECT_STREQ(p2::rule_info(23).reason, "");

    EXPECT_EQ(p2::kMaxMoney, core::coin::LTC_LIMITS.max_money);
    EXPECT_TRUE(p2::money_range(0));
    EXPECT_TRUE(p2::money_range(p2::kMaxMoney));
    EXPECT_FALSE(p2::money_range(-1));
    EXPECT_FALSE(p2::money_range(p2::kMaxMoney + 1));

    // Per network (chainparams.cpp @ec1b6489 :60-65, :111-112, :234-235, :332-333).
    const p2::NetParams main = p2::net_mainnet(kPin);
    EXPECT_EQ(main.pin, 2265984u);
    EXPECT_EQ(main.pegout_feature_height, 3154440u);
    EXPECT_EQ(main.extradata_feature_height, 3172640u);
    EXPECT_TRUE(main.has_frozen);
    EXPECT_EQ(HexStr(main.frozen_id), "2f3a08d9f5ef5f388386c11efe935394b14b524220cff4ec5c81942b82e694f7");
    const p2::NetParams t4 = p2::net_testnet4(make_ltc_chain_params_testnet().mweb_activation_height);
    EXPECT_EQ(t4.pin, 2215584u);
    EXPECT_EQ(t4.pegout_feature_height, 0u);
    EXPECT_EQ(t4.extradata_feature_height, 0u);
    EXPECT_FALSE(t4.has_frozen);
    const p2::NetParams reg = p2::net_regtest();
    EXPECT_EQ(reg.pin, 0u);
    EXPECT_TRUE(reg.has_frozen);
    EXPECT_EQ(reg.frozen_id, main.frozen_id);
}

// ─── the parent rules ───────────────────────────────────────────────────────

namespace {

p2::NodeData child_of(const p2::Hash32& parent_txid, int64_t vout0, int64_t value_out,
                      std::vector<int64_t> pegins = {})
{
    p2::NodeData d;
    d.ran = true;
    d.has_pin = true;
    d.has_hogex = true;
    d.hogex_has_vin = true;
    d.hogex_vin0_hash = parent_txid;
    d.hogex_vin0_n = 0;
    d.hogex_vout0 = vout0;
    d.hogex_value_out = value_out;
    for (int64_t a : pegins) d.pegins.push_back({a, {}});
    return d;
}

p2::Amounts amounts(int64_t fee, int64_t supply)
{
    return p2::Amounts{true, true, fee, true, supply};
}

p2::States parent_states(const p2::NodeData& d, const p2::ParentData* parent, const p2::Amounts& am,
                         p2::Cause cause = p2::Cause::ParentMissing)
{
    p2::States s{};
    p2::parent_rules(d, parent, cause, am, p2::Cause::HelperFault, s);
    return s;
}

std::string states_line(const p2::States& s)
{
    std::string t;
    for (int n = 16; n <= 21; ++n) {
        const char c = s[n].st == p2::St::Pass ? 'P' : s[n].st == p2::St::Fail ? 'F'
                     : s[n].st == p2::St::NotRun ? 'N' : '.';
        t += c;
    }
    return t;
}

} // namespace

TEST(LtcMwebP2Parent, Rules16To21)
{
    p2::Hash32 ptx{};
    ptx[0] = 0xaa;
    const p2::ParentData parent{ptx, 1000};
    // The parent's 1000 + a peg-in of 50, a fee of 7 and a peg-out of 3:
    // HogEx vout[0] = 1040, value out 1043 (vout[0] + the peg-out), supply
    // change 50 - 3 - 7 = 40.
    const p2::NodeData good = child_of(ptx, 1040, 1043, {50});
    EXPECT_EQ(states_line(parent_states(good, &parent, amounts(7, 40))), "PPPPPP");

    // #16: input 0 is not the parent HogEx output 0.
    p2::NodeData d = good;
    d.hogex_vin0_n = 1;
    EXPECT_EQ(states_line(parent_states(d, &parent, amounts(7, 40))), "FPPPPP");
    d = good;
    d.hogex_vin0_hash[31] ^= 1;
    EXPECT_EQ(states_line(parent_states(d, &parent, amounts(7, 40))), "FPPPPP");
    d = good;
    d.hogex_has_vin = false;
    EXPECT_EQ(parent_states(d, &parent, amounts(7, 40))[16].st, p2::St::Fail);
    // The first HogEx has no previous one: #16 holds.
    d.first_hogex = true;
    EXPECT_EQ(parent_states(d, &parent, amounts(7, 40))[16].st, p2::St::Pass);

    // #17: a running sum out of range stops the rules after it.
    const p2::ParentData rich{ptx, p2::kMaxMoney - 10};
    d = child_of(ptx, 0, 0, {5, 6, 0});
    EXPECT_EQ(states_line(parent_states(d, &rich, amounts(0, 0))), "PFP...");
    // The parent's own amount is not range checked without a peg-in.
    const p2::ParentData over{ptx, p2::kMaxMoney + 1};
    EXPECT_EQ(parent_states(child_of(ptx, 0, 0), &over, amounts(0, 0))[17].st, p2::St::Pass);

    // #18: a fee or a supply change missing.
    p2::Amounts am = amounts(7, 40);
    am.fee_present = false;
    EXPECT_EQ(states_line(parent_states(good, &parent, am)), "PPFNNN");
    am = amounts(7, 40);
    am.supply_present = false;
    EXPECT_EQ(states_line(parent_states(good, &parent, am)), "PPFNNN");

    // #19: the HogEx fee (1050 - 1043 = 7) is not the MWEB fee.
    EXPECT_EQ(states_line(parent_states(good, &parent, amounts(8, 39))), "PPPF..");
    d = good;
    d.hogex_value_out = 1051;   // a negative HogEx fee
    EXPECT_EQ(states_line(parent_states(d, &parent, amounts(-1, 40))), "PPPF..");

    // #20: the new amount overflows.
    const p2::ParentData top{ptx, std::numeric_limits<int64_t>::max() - 5};
    d = child_of(ptx, 0, std::numeric_limits<int64_t>::max() - 5);
    EXPECT_EQ(states_line(parent_states(d, &top, amounts(0, 6))), "PPPPF.");

    // #21: the new amount is not vout[0], or out of range.
    d = good;
    d.hogex_vout0 = 1041;
    EXPECT_EQ(states_line(parent_states(d, &parent, amounts(7, 40))), "PPPPPF");
    // vout[0] over MAX_MONEY with a fee of 0 (value out = the parent's
    // amount): #19 and #20 pass, #21 fails on the range.
    d = child_of(ptx, p2::kMaxMoney + 1, p2::kMaxMoney);
    const p2::ParentData full{ptx, p2::kMaxMoney};
    EXPECT_EQ(states_line(parent_states(d, &full, amounts(0, 1))), "PPPPPF");
    EXPECT_STREQ(parent_states(d, &full, amounts(0, 1))[21].reason, "mweb-amount-mismatch");

    // No parent: #16, #17, #19-#21 not run with its cause; #18 from the
    // amounts.
    p2::States s = parent_states(good, nullptr, amounts(7, 40), p2::Cause::ParentPending);
    EXPECT_EQ(states_line(s), "NNPNNN");
    for (int n : {16, 17, 19, 20, 21}) EXPECT_EQ(s[n].cause, p2::Cause::ParentPending) << n;
    // No amounts (the helper did not reach step 7).
    p2::Amounts none;
    s = parent_states(good, &parent, none);
    EXPECT_EQ(states_line(s), "PPNNNN");
    EXPECT_EQ(s[18].cause, p2::Cause::HelperFault);
}

TEST(LtcMwebP2Parent, TrySafeAdd)
{
    int64_t out = 0;
    EXPECT_TRUE(p2::try_safe_add(1, 2, out));
    EXPECT_EQ(out, 3);
    EXPECT_FALSE(p2::try_safe_add(std::numeric_limits<int64_t>::max(), 1, out));
    EXPECT_FALSE(p2::try_safe_add(std::numeric_limits<int64_t>::min(), -1, out));
    EXPECT_TRUE(p2::try_safe_add(std::numeric_limits<int64_t>::max(), -1, out));
    EXPECT_TRUE(p2::try_safe_add(std::numeric_limits<int64_t>::min(), 1, out));
}

// ─── V1's refusals, named by P2 (P2 note §2) ────────────────────────────────

namespace {

struct Refusal {
    bool refused;
    std::string text;
};

Refusal refusal_of(const BlockType& b, uint32_t h = kHeight, const p2::NetParams& net = p2::net_mainnet(kPin))
{
    MWEBTracker tracker;
    tracker.set_p2_network(net);
    const bool ok = tracker.update(b, h, b.m_mweb_raw);
    return {!ok, tracker.last_refusal()};
}

} // namespace

TEST(LtcMwebP2Consistency, EveryV1RefusalIsAP2Failure)
{
    struct Case {
        const char* what;
        BlockType block;
        uint32_t height;
        std::string text;   // the logged refusal
    };
    std::vector<Case> cases;
    const auto add = [&](const char* what, BlockType b, std::string text, uint32_t h = kHeight) {
        cases.push_back({what, std::move(b), h, std::move(text)});
    };

    BlockType b = real_block();
    b.m_mweb_raw.clear();
    add("no MWEB raw data (mb no-raw)", b, "rule=#3 mweb-missing cls=M");

    b = real_block();
    b.m_txs.back().m_hogEx = false;
    add("last tx is not a HogEx", b, "rule=#4 hogex-missing cls=M");

    b = real_block();
    b.m_txs[1].m_hogEx = true;
    add("more than one HogEx, the last one too", b, "rule=#5 bad-hogex-position cls=M");

    b.m_txs.back().m_hogEx = false;
    add("more than one HogEx, the last not", b, "rule=#4 hogex-missing cls=M");

    b = real_block();
    b.m_txs.insert(b.m_txs.begin() + fx::kBlock3200572PeginTxIndex + 1, parse_tx(fx::kPeginTxHex));
    add("unexpected-mweb-data", b, "rule=#1 unexpected-mweb-data cls=M");

    b = real_block();
    b.m_txs.back().vout.clear();
    add("last tx has no outputs", b, "rule=#7 bad-hogex cls=C");

    b = real_block();
    b.m_txs.back().vout[0].scriptPubKey.m_data.pop_back();
    add("first output not HogAddr", b, "rule=#7 bad-hogex cls=C");

    b = real_block();
    b.m_mweb_raw.push_back(0x00);
    add("bytes after the mw::Block", b, "parse_bad c2pool parse");

    b = real_block();
    b.m_mweb_raw.resize(100);
    add("MWEB block does not parse", b, "parse_bad c2pool parse");

    b = real_block();
    b.m_mweb_raw[kernel_count_at(b.m_mweb_raw)] = 2;
    add("header kernel count, HogAddr on the original header", b, "rule=#8 mweb-hash-mismatch cls=M");
    rebind_hogaddr(b);
    add("header kernel count", b, "rule=#10 bad-blk-mweb cls=M");

    b = real_block();
    b.m_txs.back().vout[0].scriptPubKey.m_data[5] ^= 0x01;
    add("mweb-hash-mismatch", b, "rule=#8 mweb-hash-mismatch cls=M");

    add("mweb-height-mismatch", real_block(), "rule=#9 mweb-height-mismatch cls=C", kHeight + 1);

    for (const Case& c : cases) {
        SCOPED_TRACE(c.what);
        const Refusal r = refusal_of(c.block, c.height);
        EXPECT_TRUE(r.refused);
        EXPECT_EQ(r.text, c.text);
        const p2::NodeData d = run(c.block, c.height);
        EXPECT_TRUE(p2::verdict_bad(p2::node_only_verdict(d, p2::Cause::NotPosted)));
    }
}

TEST(LtcMwebP2Consistency, DocumentedExceptions)
{
    // Below the pin with no MWEB data: litecoind runs no P2 rule; V1's
    // reason stands, with the P2 verdict after it.
    BlockType b = real_block();
    b.m_mweb_raw.clear();
    b.m_txs.pop_back();
    Refusal r = refusal_of(b, kHeight, p2::net_mainnet(kHeight + 1));
    EXPECT_TRUE(r.refused);
    EXPECT_EQ(r.text, "no MWEB raw data (rule=none no P2 rule failed)");

    // No pin (regtest) and no MWEB data: #3 cannot be told.
    r = refusal_of(b, kHeight, p2::net_regtest());
    EXPECT_EQ(r.text, "no MWEB raw data (rule=none no P2 rule failed (not_run #3:no_pin))");

    // No pin and no MWEB data, with a HogEx: litecoind refuses the block at
    // #2 (MWEB not active) or #3 (active); without a pin neither is named.
    b = real_block();
    b.m_mweb_raw.clear();
    r = refusal_of(b, kHeight, p2::net_regtest());
    EXPECT_TRUE(r.refused);
    EXPECT_EQ(r.text,
              "no MWEB raw data (rule=none no P2 rule failed (not_run #2:no_pin #3:no_pin))");

    // A block of one tx, the HogEx: litecoind refuses it before #1
    // (bad-cb-missing, a non-P2 rule); no P2 rule fails.
    b = real_block();
    BlockType one;
    static_cast<BlockHeaderType&>(one) = static_cast<const BlockHeaderType&>(b);
    one.m_txs.push_back(b.m_txs.back());
    one.m_txs.back().vin.resize(1);
    one.m_mweb_raw = b.m_mweb_raw;
    r = refusal_of(one);
    EXPECT_TRUE(r.refused);
    EXPECT_EQ(r.text.rfind("need >=2 txs for HogEx (rule=none no P2 rule failed", 0), 0u) << r.text;
}

// ─── the P2 trailer (P2 note §6) ────────────────────────────────────────────

TEST(LtcMwebP2Trailer, ExactSizesAndRoundTrip)
{
    mc::Trailer t;
    t.height = kHeight;
    EXPECT_EQ(mc::trailer_size(t), 6u);
    EXPECT_EQ(mc::encode_trailer(t).size(), 6u);

    // A peg-in entry is 40 bytes against its 43-byte output; a peg-out
    // entry is its output's own bytes (8 + compact size + script).
    for (size_t len : {size_t{0}, size_t{1}, size_t{22}, size_t{25}, size_t{34}, size_t{252},
                       size_t{253}, size_t{10000}}) {
        mc::Trailer u;
        u.height = 7;
        u.pegins.push_back({fx::kBlock3200572PeginValue, {}});
        u.pegouts.push_back({-1, std::vector<uint8_t>(len, 0x51)});
        const auto bytes = mc::encode_trailer(u);
        const uint64_t want = 4 + 1 + 40 + 1 + 8 + (len < 253 ? 1 : 3) + len;
        EXPECT_EQ(bytes.size(), want) << len;
        EXPECT_EQ(mc::trailer_size(u), want) << len;
        mc::Trailer back;
        ASSERT_TRUE(mc::decode_trailer(bytes.data(), bytes.size(), back)) << len;
        EXPECT_EQ(back.height, 7u);
        ASSERT_EQ(back.pegins.size(), 1u);
        EXPECT_EQ(back.pegins[0].amount, fx::kBlock3200572PeginValue);
        ASSERT_EQ(back.pegouts.size(), 1u);
        EXPECT_EQ(back.pegouts[0].amount, -1);
        EXPECT_EQ(back.pegouts[0].script.size(), len);
    }

    // The node's own lists (the real block): sent as they are.
    const p2::NodeData d = run(real_block());
    mc::Trailer u;
    u.height = kHeight;
    for (const auto& p : d.pegins) u.pegins.push_back({p.amount, p.kernel_id});
    const auto bytes = mc::encode_trailer(u);
    EXPECT_EQ(bytes.size(), 4u + 1 + 40 + 1);
    mc::Trailer back;
    ASSERT_TRUE(mc::decode_trailer(bytes.data(), bytes.size(), back));
    EXPECT_EQ(back.pegins.at(0).kernel_id, d.pegins.at(0).kernel_id);

    // The bound: 4,000,000 bytes of entries plus the 12-byte worst case of
    // the fixed part.
    EXPECT_EQ(mc::kMaxTrailerBytes, 4'000'012u);
    EXPECT_EQ(mc::wire::compact_size(65535), 3u);
    EXPECT_EQ(mc::wire::compact_size(65536), 5u);
}

TEST(LtcMwebP2Trailer, BadEncodingsAreRefused)
{
    mc::Trailer t;
    t.height = 9;
    t.pegins.push_back({5, {}});
    t.pegouts.push_back({6, {0x51, 0x52}});
    const auto good = mc::encode_trailer(t);
    mc::Trailer out;
    ASSERT_TRUE(mc::decode_trailer(good.data(), good.size(), out));

    // Every cut is refused; so is a byte more.
    for (size_t n = 0; n < good.size(); ++n)
        EXPECT_FALSE(mc::decode_trailer(good.data(), n, out)) << n;
    auto longer = good;
    longer.push_back(0);
    EXPECT_FALSE(mc::decode_trailer(longer.data(), longer.size(), out));

    // Counts larger than the bytes left, before any allocation.
    std::vector<uint8_t> huge{9, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};
    EXPECT_FALSE(mc::decode_trailer(huge.data(), huge.size(), out));
    std::vector<uint8_t> many_out{9, 0, 0, 0, 0x00, 0xfe, 0xff, 0xff, 0xff, 0x0f};
    EXPECT_FALSE(mc::decode_trailer(many_out.data(), many_out.size(), out));

    // A compact size that is not minimal.
    std::vector<uint8_t> loose{9, 0, 0, 0, 0xfd, 0x00, 0x00, 0x00};
    EXPECT_FALSE(mc::decode_trailer(loose.data(), loose.size(), out));
    std::vector<uint8_t> tight{9, 0, 0, 0, 0x00, 0x00};
    EXPECT_TRUE(mc::decode_trailer(tight.data(), tight.size(), out));
}

TEST(LtcMwebP2Trailer, RequestHeaderCarriesTheNetwork)
{
    mc::RequestHeader h;
    h.job_id = 77;
    h.p2 = true;
    h.trailer_length = 46;
    h.pegout_feature_height = 3154440;
    h.extradata_feature_height = 3172640;
    h.has_frozen = true;
    h.frozen_id = p2::litecoin_frozen_id();
    const auto b = mc::encode_request_header(h);
    mc::RequestHeader back;
    ASSERT_TRUE(mc::decode_request_header(b.data(), back));
    EXPECT_TRUE(back.p2);
    EXPECT_EQ(back.trailer_length, 46u);
    EXPECT_EQ(back.pegout_feature_height, 3154440u);
    EXPECT_EQ(back.extradata_feature_height, 3172640u);
    EXPECT_TRUE(back.has_frozen);
    EXPECT_EQ(back.frozen_id, h.frozen_id);
    EXPECT_EQ(mc::kProtocolVersion, 2);
    for (int s = 1; s <= mc::kSteps; ++s) EXPECT_EQ(mc::step_bit(s), 1u << (s - 1));
    for (int r = 0; r <= 23; ++r)
        EXPECT_EQ(mc::is_helper_rule(static_cast<uint8_t>(r)),
                  r == 0 || r == 8 || r == 10 || r == 11 || r == 12 || r == 15 || r == 22) << r;
}
