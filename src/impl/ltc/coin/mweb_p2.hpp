// SPDX-License-Identifier: AGPL-3.0-or-later
// Advisory P2 verdict on MWEB block copies (#2137): litecoind's block-level
// MWEB rules (Litecoin v0.21.5.8 src/mweb/mweb_node.cpp: Node::CheckBlock,
// Node::ContextualCheckBlock with ValidateMWEBBlock, and the parts of
// Node::ConnectBlock that need no coins view), in litecoind's order.
//
// A P2 verdict names the first P2 rule that fails, among the rules that
// ran. It is litecoind's reason only for a block that passes every non-P2
// rule litecoind runs before it. Its ok is "no P2 rule failed", never
// "valid". It is logged and counted on the copy; it changes nothing else.
//
// Who runs what:
//   the node pass (MWEBBuilder::p2_node_pass, mweb_builder.hpp): #1-#7,
//     #8 and #10 (node halves), #9, #13, #14, on the caller's thread;
//   the helper (c2pool-ltc-mweb-check, libmw): #8 and #10 (libmw halves),
//     #11, #12, #15, #22, plus the fee and supply change for #18-#21;
//   combine() on the advisor's I/O thread: #16-#21 against the parent's
//     HogEx data in the advisor's per-hash table, then the walk.
//
// Standard library only, so the advisor can include it.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace ltc {
namespace coin {
namespace p2 {

using Hash32 = std::array<uint8_t, 32>;

constexpr int kRules = 22;

// Litecoin's BlockValidationResult for the rule: M = BLOCK_MUTATED,
// C = BLOCK_CONSENSUS.
enum class Cls : uint8_t { M, C };

struct RuleInfo {
    const char* reason;   // the rule's first reason; #13 has two (see Fail)
    Cls cls;
};

// Index = rule #. mweb_node.cpp pins: #1 :22-26, #2 :33-46, #3 :47-49,
// #4 :54-57, #5 :60-64, #6 :68-77, #7 :84-86, #8 :89-91, #9 :94-96,
// #10 :101-103, #11 :106-115, #12 :118-126, #13 :129-155, #14 :158-161,
// #15 :164-166 (decided at :199), #16 :211-222, #17 :231-241,
// #18 :243-248, #19 :250-254, #20 :259-262, #21 :264-266, #22 :281-288.
inline const RuleInfo& rule_info(int n)
{
    static const RuleInfo kTable[kRules + 1] = {
        {"", Cls::M},
        {"unexpected-mweb-data", Cls::M},
        {"unexpected-mweb-data", Cls::M},
        {"mweb-missing", Cls::M},
        {"hogex-missing", Cls::M},
        {"bad-hogex-position", Cls::M},
        {"bad-tx-unexpected-pegin", Cls::C},
        {"bad-hogex", Cls::C},
        {"mweb-hash-mismatch", Cls::M},
        {"mweb-height-mismatch", Cls::C},
        {"bad-blk-mweb", Cls::M},
        {"bad-mweb-empty-pegout", Cls::M},
        {"bad-mweb-empty-extradata", Cls::M},
        {"pegins-missing", Cls::C},
        {"extra-hogex-input", Cls::C},
        {"bad-blk-mweb", Cls::M},
        {"invalid-hogex-input", Cls::C},
        {"accumulated-pegin-outofrange", Cls::C},
        {"bad-mweb-amount", Cls::C},
        {"bad-txns-mweb-fee-mismatch", Cls::C},
        {"bad-mweb-amount", Cls::C},
        {"mweb-amount-mismatch", Cls::C},
        {"frozen-mweb-output-spent", Cls::C},
    };
    return kTable[(n >= 1 && n <= kRules) ? n : 0];
}

inline const char* cls_name(Cls c) { return c == Cls::M ? "M" : "C"; }

// Litecoin's MAX_MONEY (amount.h: 84,000,000 * COIN); the KAT pins it to
// core::coin::LTC_LIMITS.max_money.
constexpr int64_t kMaxMoney = 8'400'000'000'000'000LL;
inline bool money_range(int64_t v) { return v >= 0 && v <= kMaxMoney; }

// Why a rule did not run.
enum class Cause : uint8_t {
    None = 0,
    NoPin,           // no activation pin (regtest): #2, #3, #13, #14
    ParentMissing,   // no table entry for the parent
    ParentPending,   // the parent's entry has no final verdict yet
    ParentBad,       // the parent block fails in every copy (block_bad)
    HelperFault,     // a helper step faulted, or the helper did not reach it
    Timeout,         // the helper gave no reply in time
    HelperDied,      // the helper ended before its reply
    ReplyBad,        // the reply did not parse or named another job
    Oversize,        // the copy was over the limits and never sent
    NotPosted,       // update() refused the block: no helper job (§2)
};
inline const char* cause_name(Cause c)
{
    switch (c) {
    case Cause::None: return "none";
    case Cause::NoPin: return "no_pin";
    case Cause::ParentMissing: return "parent_missing";
    case Cause::ParentPending: return "parent_pending";
    case Cause::ParentBad: return "parent_bad";
    case Cause::HelperFault: return "helper_fault";
    case Cause::Timeout: return "timeout";
    case Cause::HelperDied: return "helper_died";
    case Cause::ReplyBad: return "reply_bad";
    case Cause::Oversize: return "oversize";
    case Cause::NotPosted: return "not_posted";
    }
    return "none";
}

enum class St : uint8_t { Unset = 0, Pass, Fail, NotRun };

struct RuleState {
    St st = St::Unset;
    Cause cause = Cause::None;   // when NotRun
    const char* reason = "";     // when Fail: the reason string litecoind gives
};

using States = std::array<RuleState, kRules + 1>;

inline void pass(States& s, int n) { s[n] = RuleState{St::Pass, Cause::None, ""}; }
inline void fail(States& s, int n, const char* reason = nullptr)
{
    s[n] = RuleState{St::Fail, Cause::None, reason != nullptr ? reason : rule_info(n).reason};
}
inline void not_run(States& s, int n, Cause c) { s[n] = RuleState{St::NotRun, c, ""}; }

// Per-network consensus values the P2 rules read (Litecoin chainparams.cpp:
// main :111-113, testnet4 :234-235 and none frozen, regtest :332-334).
struct NetParams {
    uint32_t pin = 0;                        // first MWEB height; 0: none (regtest)
    uint32_t pegout_feature_height = 0;      // #11 from this height
    uint32_t extradata_feature_height = 0;   // #12 from this height
    bool has_frozen = false;                 // one frozen output id (#22)
    Hash32 frozen_id{};                      // ParseHex bytes of chainparams.cpp:63
    // The one block whose MWEB inputs are not checked against the stored
    // outputs' data (chainparams.cpp:109); uint256 bytes as stored.
    bool has_grandfathered = false;
    Hash32 grandfathered_block{};
};

// chainparams.cpp:63 "2f3a08d9…94f7" as ParseHex gives it (bytes in text
// order). litecoind compares uint256(GetOutputID().vec()) with
// uint256(ParseHex(text)) (mweb_node.cpp:284): both raw byte copies.
inline Hash32 litecoin_frozen_id()
{
    return {{0x2f, 0x3a, 0x08, 0xd9, 0xf5, 0xef, 0x5f, 0x38, 0x83, 0x86, 0xc1,
             0x1e, 0xfe, 0x93, 0x53, 0x94, 0xb1, 0x4b, 0x52, 0x42, 0x20, 0xcf,
             0xf4, 0xec, 0x5c, 0x81, 0x94, 0x2b, 0x82, 0xe6, 0x94, 0xf7}};
}

// chainparams.cpp:109 "d1695b5d…e622", last byte of the text first.
inline Hash32 litecoin_grandfathered_block()
{
    return {{0x22, 0xe6, 0x8b, 0x00, 0x6f, 0x8f, 0xa0, 0x1f, 0x68, 0xa0, 0xe1,
             0x44, 0x58, 0x31, 0x8b, 0xa8, 0x8b, 0x11, 0x18, 0x82, 0x76, 0x63,
             0x97, 0x7a, 0x92, 0x86, 0x5f, 0x11, 0x5d, 0x5b, 0x69, 0xd1}};
}

inline NetParams net_mainnet(uint32_t pin)
{
    return NetParams{pin, 3'154'440, 3'172'640, true, litecoin_frozen_id(), true, litecoin_grandfathered_block()};
}
inline NetParams net_testnet4(uint32_t pin) { return NetParams{pin, 0, 0, false, {}, false, {}}; }
// Litecoin regtest activates MWEB by signalling (chainparams.cpp:326-328),
// so there is no pin.
inline NetParams net_regtest() { return NetParams{0, 0, 0, true, litecoin_frozen_id(), false, {}}; }

struct PegIn {
    int64_t amount = 0;
    Hash32 kernel_id{};   // the witness program of `0x59 0x20 <32 bytes>`
};

struct PegOut {
    int64_t amount = 0;
    std::vector<uint8_t> script;   // the HogEx output script, as is
};

// What the node pass hands to the advisor with a post.
struct NodeData {
    bool ran = false;
    // A tx's output values failed Core's CheckTransaction rules 4-6
    // (check_transaction.hpp:13-15); litecoind refuses the block before #1.
    bool pre_p2_bad = false;
    std::string pre_p2_reason;
    // c2pool could not parse the MWEB bytes as exactly one mw::Block:
    // litecoind would not deserialize the block, so no P2 rule is named.
    bool parse_bad = false;
    // h < pin and the block has no MWEB data: litecoind returns before #3
    // (mweb_node.cpp:35-45); no later P2 rule applies.
    bool pre_activation = false;
    // No pin and no MWEB data: #3 is not_run{no_pin}. Either MWEB is active
    // and #3 fails, or it is not and no later P2 rule applies; so no later
    // rule is listed as not_run.
    bool no_pin_no_mweb = false;
    States states{};   // the node rules and node halves
    bool has_pin = false;
    bool first_hogex = false;   // h == pin (mweb_node.cpp:130, :216)
    Hash32 prev_block{};        // the header's previous block hash
    std::vector<PegIn> pegins;
    std::vector<PegOut> pegouts;
    bool has_hogex = false;     // the last tx is a HogEx with outputs
    Hash32 hogex_txid{};
    int64_t hogex_vout0 = 0;        // the new MWEB amount the block claims
    int64_t hogex_value_out = 0;    // GetValueOut
    bool hogex_has_vin = false;
    Hash32 hogex_vin0_hash{};
    uint32_t hogex_vin0_n = 0;
};

// The first node rule that failed, 0 when none.
inline int first_failed(const States& s)
{
    for (int n = 1; n <= kRules; ++n)
        if (s[n].st == St::Fail) return n;
    return 0;
}

// The parent's data, from its table entry.
struct ParentData {
    Hash32 hogex_txid{};
    int64_t mweb_amount = 0;   // the parent HogEx vout[0] value
};

// The helper's amounts (step 7, TxBody.cpp:52-89).
struct Amounts {
    bool ran = false;
    bool fee_present = false;
    int64_t fee = 0;
    bool supply_present = false;
    int64_t supply_change = 0;
};

// Overflow-safe add, as AmountUtil::TrySafeAdd: false when a + b does not
// fit in int64.
inline bool try_safe_add(int64_t a, int64_t b, int64_t& out)
{
    constexpr int64_t kMax = std::numeric_limits<int64_t>::max();
    constexpr int64_t kMin = std::numeric_limits<int64_t>::min();
    if ((b > 0 && a > kMax - b) || (b < 0 && a < kMin - b)) return false;
    out = a + b;
    return true;
}

// #16, #17 and #19-#21 against the parent, #18 from the helper's amounts
// (mweb_node.cpp:211-266). `parent` is nullptr when the parent rules do not
// run; `cause` says why. Before a call the helper amounts were range checked
// (combine step 1), and the node values passed rules 4-6.
inline void parent_rules(const NodeData& d, const ParentData* parent, Cause cause,
                         const Amounts& am, Cause amounts_cause, States& s)
{
    // #16: the first HogEx has no previous HogEx to spend (mweb_node.cpp:216).
    if (d.first_hogex) {
        pass(s, 16);
    } else if (parent == nullptr) {
        not_run(s, 16, cause);
    } else if (!d.hogex_has_vin || d.hogex_vin0_n != 0 || d.hogex_vin0_hash != parent->hogex_txid) {
        fail(s, 16);
    } else {
        pass(s, 16);
    }

    // #17: the parent's MWEB amount plus each peg-in, in range at every step.
    // Every partial sum is <= 2 * MAX_MONEY < 2^63.
    int64_t hogex_input_amount = 0;
    if (parent == nullptr) {
        not_run(s, 17, cause);
    } else {
        hogex_input_amount = parent->mweb_amount;
        bool ok = true;
        for (const PegIn& p : d.pegins) {
            hogex_input_amount += p.amount;
            if (!money_range(hogex_input_amount)) {
                ok = false;
                break;
            }
        }
        if (ok)
            pass(s, 17);
        else
            fail(s, 17);
    }

    // #18: a fee and a supply change exist.
    if (!am.ran)
        not_run(s, 18, amounts_cause);
    else if (!am.fee_present || !am.supply_present)
        fail(s, 18);
    else
        pass(s, 18);

    if (parent == nullptr || !am.ran || !am.fee_present || !am.supply_present) {
        const Cause c = parent == nullptr ? cause : amounts_cause;
        for (int n = 19; n <= 21; ++n) not_run(s, n, c);
        return;
    }
    if (s[17].st != St::Pass) {
        // litecoind stops at #17; the later rules never run.
        return;
    }

    // #19: the HogEx fee is the MWEB fee.
    const int64_t hogex_fee = hogex_input_amount - d.hogex_value_out;
    if (!money_range(hogex_fee) || hogex_fee != am.fee) {
        fail(s, 19);
        return;
    }
    pass(s, 19);

    // #20: the new MWEB amount = the parent's + the supply change.
    int64_t mweb_amount = 0;
    if (!try_safe_add(parent->mweb_amount, am.supply_change, mweb_amount)) {
        fail(s, 20);
        return;
    }
    pass(s, 20);

    // #21: ... and it is the HogEx vout[0] value.
    if (!money_range(mweb_amount) || mweb_amount != d.hogex_vout0)
        fail(s, 21);
    else
        pass(s, 21);
}

enum class Kind : uint8_t {
    NoRuleFailed = 0,
    RuleBad,          // rule #k failed and every earlier rule ran
    RuleBadPartial,   // rule #k failed after a rule that did not run
    PreP2,            // a tx value failed rules 4-6 (before #1)
    ParseBad,         // the MWEB bytes do not parse as one mw::Block
    ProtoBad,         // the helper sent a value libmw never returns
};

struct Verdict {
    Kind kind = Kind::NoRuleFailed;
    int rule = 0;                    // #k for RuleBad / RuleBadPartial
    const char* reason = "";         // its reason
    int partial = 0;                 // the first rule that did not run before #k
    Cause partial_cause = Cause::None;
    std::string detail;              // PreP2 / ParseBad / ProtoBad text
    std::vector<std::pair<int, Cause>> not_run;   // every rule that did not run
    bool apply_not_run = false;      // #22: P2 cannot run ApplyBlock (§7)
};

// The walk (§7): rules in order; the first that failed decides, partial when
// an earlier rule did not run. Rules after the decider are not looked at.
inline Verdict walk(const States& s)
{
    Verdict v;
    for (int n = 1; n <= kRules; ++n) {
        const RuleState& r = s[n];
        if (r.st == St::NotRun) {
            v.not_run.emplace_back(n, r.cause);
            continue;
        }
        if (r.st != St::Fail) continue;
        v.rule = n;
        v.reason = r.reason;
        if (v.not_run.empty()) {
            v.kind = Kind::RuleBad;
        } else {
            v.kind = Kind::RuleBadPartial;
            v.partial = v.not_run.front().first;
            v.partial_cause = v.not_run.front().second;
        }
        v.apply_not_run = n == 22;
        return v;
    }
    v.kind = Kind::NoRuleFailed;
    return v;
}

// A verdict on which litecoind refuses the copy.
inline bool verdict_bad(const Verdict& v)
{
    return v.kind == Kind::RuleBad || v.kind == Kind::RuleBadPartial || v.kind == Kind::PreP2
        || v.kind == Kind::ParseBad;
}

// A verdict that holds for every copy of the block: a tx value, or a
// consensus rule (class C) on data the block hash commits to. A child is not
// checked against such a parent (§3). A class M failure or bytes that do
// not parse is a fault of one copy: litecoind can take the block from
// another peer, and the parent data a child needs (the HogEx id and its
// first output value) is the same in every copy. #22 with apply=not_run
// counts as one copy's fault too: it reads the body's inputs, which only
// the apply step compares with the header.
inline bool block_bad(const Verdict& v)
{
    if (v.apply_not_run) return false;
    if (v.kind == Kind::PreP2) return true;
    return (v.kind == Kind::RuleBad || v.kind == Kind::RuleBadPartial)
        && rule_info(v.rule).cls == Cls::C;
}

// "#k:reason", the counter key.
inline std::string rule_key(int n, const char* reason)
{
    return std::to_string(n) + ":" + reason;
}

// The log text of a verdict: `rule=#k reason cls` (plus `apply=not_run` for
// #22, `partial=#j cause` for a partial), or `rule=none no P2 rule failed`.
inline std::string verdict_text(const Verdict& v)
{
    std::string t;
    switch (v.kind) {
    case Kind::NoRuleFailed:
        t = "rule=none no P2 rule failed";
        break;
    case Kind::RuleBad:
    case Kind::RuleBadPartial:
        t = "rule=#" + std::to_string(v.rule) + " " + v.reason + " cls="
          + cls_name(rule_info(v.rule).cls);
        if (v.apply_not_run) t += " apply=not_run";
        if (v.kind == Kind::RuleBadPartial)
            t += " partial=#" + std::to_string(v.partial) + " " + cause_name(v.partial_cause);
        break;
    case Kind::PreP2:
        t = "pre_p2 " + v.detail;
        break;
    case Kind::ParseBad:
        t = "parse_bad " + v.detail;
        break;
    case Kind::ProtoBad:
        t = "proto_bad " + v.detail;
        break;
    }
    if (v.kind == Kind::NoRuleFailed && !v.not_run.empty()) {
        t += " (not_run";
        for (const auto& [n, c] : v.not_run) t += " #" + std::to_string(n) + ":" + cause_name(c);
        t += ")";
    }
    return t;
}

// A verdict from the node pass alone (no helper reply): node failures,
// pre_p2 and parse_bad. `helper_cause` marks the helper rules that did not
// run; a node half of #8 or #10 stands for its helper half (§2).
inline Verdict node_only_verdict(const NodeData& d, Cause helper_cause)
{
    Verdict v;
    if (d.pre_p2_bad) {
        v.kind = Kind::PreP2;
        v.detail = d.pre_p2_reason;
        return v;
    }
    if (d.parse_bad) {
        v.kind = Kind::ParseBad;
        v.detail = "c2pool parse";
        return v;
    }
    States s = d.states;
    if (!d.pre_activation && !d.no_pin_no_mweb) {
        for (int n : {11, 12, 15, 22})
            if (s[n].st == St::Unset) not_run(s, n, helper_cause);
        for (int n : {16, 17, 18, 19, 20, 21})
            if (s[n].st == St::Unset) not_run(s, n, helper_cause);
    }
    return walk(s);
}

} // namespace p2
} // namespace coin
} // namespace ltc
