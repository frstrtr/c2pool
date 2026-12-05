// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// binding.hpp: the Dash coinbase value differential fuzzer, the binding that
// diff_oracle_template.cpp (vendored beside it) compiles against.
//
// Production side, NOT part of the locked spec (../dash-coinbase): it lives
// with the fuzz target and can change without a new lock signature. The
// oracle it calls, dash_coinbase_oracle, is exported from the locked
// ../dash-coinbase/spec/challenge/DashSpec/Oracle.lean and built from the
// closed part only (see CMakeLists.txt).
//
// One template operation = one structured case, generated from a chunk of the
// fuzz input. Both sides see the same case: the C++ side runs the production
// functions and writes the reply in the oracle's wire layout; the oracle side
// sends the request bytes to the Lean export. The template compares the two
// replies bit for bit. The state is the last reply: nothing carries over.
//
//   op 1  subsidy, platform share, treasury budget, masternode payment
//         coin/subsidy.hpp, coin/superblock.hpp superblock_budget
//   op 2  masternode payee outputs
//         coin/vendor/masternode_payments.hpp GetBlockTxOutsForPayee
//   op 3  v36 amounts rule over a weight map accumulated with +=
//         pplns_v36.hpp compute_v36_amounts
//   op 4  one block: the template value lines and payee packing of
//         coin/embedded_gbt.hpp (:820, :1335-1340, :1505-1600, restated here
//         because build_embedded_workdata also needs a mempool, a UTXO view and
//         the masternode state), then BOTH v36 builders on that template:
//         coinbase_builder.hpp compute_dash_payouts (stratum coinbase) and
//         share_check.hpp build_v36_gentx (the share's generation tx)
//   op 5  credit-pool step, embedded_gbt.hpp:1666-1669 (restated; the
//         platform term comes from the production function)
//   op 6  as op 1, answered by a transcription of Dash Core v24.0.0
//         (validation.cpp GetBlockSubsidyHelper, masternode/payments.cpp
//         GetMasternodePayment and PlatformShare) instead of c2pool
//   op 7  the payee match, strict and loose:
//         coin/vendor/masternode_payments.hpp FindUnmatchedMasternodePayment
//   op 8  the payee of a masternode state: masternode_payments.hpp
//         dmn_payee_of over the production state type (mn_state_db.hpp MNState
//         with its MnStateV24Ext, v24_state.hpp)
//
// Ranges kept by the generators (the statements' hypotheses where they have
// one): heights below 2^30; fees at most 2^49 - 4 COIN; masternode rewards
// of magnitude at most 2^48 (below 2^44 with an operator rate above 10000); share amounts in [1, 2^40]; weight maps whose
// weights total at most T; treasury amounts in [1, 2^40]. Payees outside the
// registration rules (payout rewards not summing to 10000, an operator rate
// above 10000, a platform share above the masternode reward) ARE generated,
// one case in eight: outside the hypotheses, fuzzed to pin the defined
// behaviour.
// ---------------------------------------------------------------------------
#pragma once
#include <algorithm>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <lean/lean.h>

#include <impl/dash/coin/utxo_adapter.hpp>   // dash_txid, needed before subsidy.hpp
#include <impl/dash/coin/subsidy.hpp>
#include <impl/dash/coin/superblock.hpp>
#include <impl/dash/coin/vendor/masternode_payments.hpp>
#include <impl/dash/coin/mn_state_db.hpp>
#include <impl/dash/share_check.hpp>
#include <impl/dash/coinbase_builder.hpp>
#include <impl/dash/params.hpp>
#include <core/address_utils.hpp>

extern "C" lean_object* dash_coinbase_oracle(lean_object* request);

namespace dashfuzz {

using Bytes = std::vector<std::uint8_t>;
using Script = std::vector<unsigned char>;
namespace pay = ::dash::coin::vendor::payments;

// ---- wire helpers (the layout of DashSpec/Oracle.lean) ----
inline void put_le(Bytes& b, std::uint64_t x, int len) {
    for (int i = 0; i < len; ++i) b.push_back(static_cast<std::uint8_t>(i < 8 ? x >> (8 * i) : 0));
}
inline void put_i64(Bytes& b, std::int64_t x) { put_le(b, static_cast<std::uint64_t>(x), 8); }
inline void put_script(Bytes& b, const Script& s) {
    put_le(b, s.size(), 2);
    b.insert(b.end(), s.begin(), s.end());
}
// A 320-bit little-endian value from five 64-bit limbs.
struct U320 { std::uint64_t v[5] = {0, 0, 0, 0, 0}; };
inline void put_u320(Bytes& b, const U320& x) { for (auto l : x.v) put_le(b, l, 8); }
inline uint288 to_uint288(const U320& x) {   // x.v[4] < 2^32
    uint288 r;
    for (int i = 0; i < 9; ++i) {
        const std::uint64_t limb = x.v[i / 2];
        r.pn[i] = static_cast<std::uint32_t>(i % 2 ? limb >> 32 : limb);
    }
    return r;
}
inline void put_outputs(Bytes& b, const std::vector<std::pair<Script, std::uint64_t>>& outs) {
    put_le(b, outs.size(), 4);
    for (const auto& [s, a] : outs) { put_script(b, s); put_le(b, a, 8); }
}

// ---- the reader over the libFuzzer input; exhausted input reads as zero ----
struct Reader {
    const std::uint8_t* d;
    std::size_t n;
    std::size_t at = 0;
    std::uint8_t u8() { return at < n ? d[at++] : 0; }
    std::uint64_t le(int len) {
        std::uint64_t x = 0;
        for (int i = 0; i < len; ++i) x |= static_cast<std::uint64_t>(u8()) << (8 * i);
        return x;
    }
    // A value in [0, bound], biased toward 0, 1, bound and powers of two.
    std::uint64_t upto(std::uint64_t bound) {
        std::uint64_t x;
        switch (u8() % 8) {
            case 0: x = 0; break;
            case 1: x = 1; break;
            case 2: x = bound; break;
            case 3: x = bound - std::min<std::uint64_t>(bound, u8()); break;
            case 4: x = std::uint64_t{1} << (u8() % 64); break;
            case 5: x = le(2); break;
            case 6: x = le(4); break;
            default: x = le(8); break;
        }
        return bound == ~std::uint64_t{0} ? x : x % (bound + 1);
    }
};

constexpr std::int64_t COIN = 100000000;
constexpr std::uint64_t FEES_MAX = (std::uint64_t{1} << 49) - 4 * COIN;
constexpr std::uint32_t MNRR_MAINNET = 2128896, MNRR_TESTNET = 1066900;
constexpr std::uint32_t ANCHOR = 2563800;

// ---- scripts ----
inline Script hash20(Reader& r) {
    Script h(20, 0);
    const std::uint8_t c = r.u8();
    h[0] = c & 0x0f;                        // a palette of 16, so scripts repeat
    if (c & 0x80) h[19] = r.u8();           // and a wider set
    return h;
}
inline Script gen_script(Reader& r) {
    switch (r.u8() % 8) {
        case 0: case 1: case 2: {            // P2PKH
            Script s{0x76, 0xa9, 0x14};
            auto h = hash20(r);
            s.insert(s.end(), h.begin(), h.end());
            s.push_back(0x88); s.push_back(0xac);
            return s;
        }
        case 3: case 4: {                    // P2SH
            Script s{0xa9, 0x14};
            auto h = hash20(r);
            s.insert(s.end(), h.begin(), h.end());
            s.push_back(0x87);
            return s;
        }
        case 5: return Script{0x6a};         // OP_RETURN
        case 6: return Script(::dash::DONATION_SCRIPT.begin(), ::dash::DONATION_SCRIPT.end());
        default: {                           // any other script, 1..40 bytes
            Script s(1 + r.u8() % 40);
            for (auto& x : s) x = r.u8() % 4;
            return s;
        }
    }
}

// ---- the payee ----
struct PayeeCase {
    bool present = false;
    std::uint16_t op_reward = 0;
    Script op_script;
    std::vector<std::tuple<std::int64_t, Script, Script>> shares;   // amount, refund, reward
    std::vector<std::pair<Script, std::uint16_t>> owners;
};

inline PayeeCase gen_payee(Reader& r, bool allow_invalid) {
    PayeeCase p;
    if (r.u8() % 8 == 0) return p;                  // no payee
    p.present = true;
    const bool invalid = allow_invalid && r.u8() % 8 == 0;
    p.op_reward = static_cast<std::uint16_t>(invalid ? r.le(2) : r.upto(10000));
    p.op_script = r.u8() % 4 == 0 ? Script{} : gen_script(r);
    if (r.u8() % 4 == 0) {                          // shared masternode, 2..8 shares
        const int n = 2 + r.u8() % 7;
        for (int i = 0; i < n; ++i) {
            const std::int64_t a = 1 + static_cast<std::int64_t>(r.upto((std::uint64_t{1} << 40) - 1));
            Script refund = gen_script(r);
            Script reward = r.u8() % 2 ? Script{} : gen_script(r);
            p.shares.emplace_back(a, refund, reward);
        }
    } else {                                        // payout list, 1..8 entries
        const int n = 1 + r.u8() % 8;
        if (invalid) {
            for (int i = 0; i < n; ++i)
                p.owners.emplace_back(gen_script(r), static_cast<std::uint16_t>(r.upto(10000)));
        } else {                                    // each >= 100, summing to 10000
            std::uint32_t left = 10000;
            for (int i = 0; i < n; ++i) {
                const int rest = n - i - 1;
                std::uint32_t x;
                if (rest == 0) x = left;
                else {
                    const std::uint32_t hi = left - 100 * rest;
                    x = 100 + static_cast<std::uint32_t>(r.le(2)) % (hi - 100 + 1);
                }
                left -= x;
                p.owners.emplace_back(gen_script(r), static_cast<std::uint16_t>(x));
            }
        }
    }
    return p;
}

inline void put_payee(Bytes& b, const PayeeCase& p) {
    b.push_back(p.present ? 1 : 0);
    if (!p.present) return;
    put_le(b, p.op_reward, 2);
    put_script(b, p.op_script);
    b.push_back(static_cast<std::uint8_t>(p.shares.size()));
    for (const auto& [a, refund, reward] : p.shares) {
        put_i64(b, a); put_script(b, refund); put_script(b, reward);
    }
    b.push_back(static_cast<std::uint8_t>(p.owners.size()));
    for (const auto& [s, rw] : p.owners) { put_script(b, s); put_le(b, rw, 2); }
}

inline OPScript ops(const Script& s) { return OPScript(s.data(), s.data() + s.size()); }

inline pay::DmnPayee to_dmn(const PayeeCase& p) {
    pay::DmnPayee d;
    d.nOperatorReward = p.op_reward;
    d.scriptOperatorPayout = p.op_script;
    for (const auto& [a, refund, reward] : p.shares) {
        ::dash::coin::vendor::CCollateralShare c;
        c.amount = a;
        c.scriptRefund = ops(refund);
        c.scriptReward = ops(reward);
        d.shares.push_back(c);
    }
    for (const auto& [s, rw] : p.owners) {
        ::dash::coin::vendor::MasternodePayoutShare o;
        o.scriptPayout = ops(s);
        o.reward = rw;
        d.owner_payouts.push_back(o);
    }
    return d;
}

// ---- params: the private v36 profile (v36 shares, P2PKH donation) ----
inline const core::CoinParams& v36_params() {
    static const core::CoinParams p = [] {
        core::CoinParams q = ::dash::make_coin_params(false);
        q.current_share_version = 36;
        q.donation_script_func = [](int64_t) { return ::dash::DONATION_SCRIPT; };
        return q;
    }();
    return p;
}

// embedded_gbt.hpp:1511-1527, script_to_payee_token, restated.
inline std::string payee_token(const Script& script) {
    const auto& p = v36_params();
    std::string addr = ::core::script_to_address(script, "", p.address_version, p.address_p2sh_version);
    if (!addr.empty()) return addr;
    static const char* digits = "0123456789abcdef";
    std::string hex{"!"};
    for (std::uint8_t c : script) { hex.push_back(digits[c >> 4]); hex.push_back(digits[c & 0xF]); }
    return hex;
}

// ---- Dash Core v24.0.0, transcribed (V20 active, EvoReward era) ----
namespace core_v24 {
// validation.cpp GetBlockSubsidyHelper, fV20Active: fixed base of 5.
inline std::pair<std::int64_t, std::int64_t> GetBlockSubsidyHelper(int nPrevHeight) {
    const int nSubsidyHalvingInterval = 210240;
    const int nBudgetPaymentsStartBlock = 328008;
    std::int64_t nSubsidyBase = 5;
    std::int64_t nSubsidy = nSubsidyBase * COIN;
    for (int i = nSubsidyHalvingInterval; i <= nPrevHeight; i += nSubsidyHalvingInterval) {
        nSubsidy -= nSubsidy / 14;
    }
    std::int64_t nSuperblockPart{};
    if (nPrevHeight > nBudgetPaymentsStartBlock) {
        nSuperblockPart = nSubsidy / 5;   // fV20Active
    }
    return {nSubsidy - nSuperblockPart, nSuperblockPart};
}
// masternode/payments.cpp GetMasternodePayment, era != Classic.
inline std::int64_t GetMasternodePayment(std::int64_t blockValue) { return blockValue * 3 / 4; }
// masternode/payments.cpp PlatformShare.
inline std::int64_t PlatformShare(std::int64_t reward) { return reward * 375 / 1000; }
}  // namespace core_v24

// ---- the cases ----
struct Case {
    Bytes request;
    Bytes cxx;   // the C++ side's reply, in the oracle's layout
};

struct Stats {
    unsigned long op[9] = {0, 0, 0, 0, 0, 0, 0, 0, 0};
    unsigned long match_strict = 0, match_found = 0, state_v3 = 0, state_shared = 0;
    unsigned long payee_shared = 0, payee_list = 0, payee_none = 0, payee_invalid_outputs = 0;
    unsigned long amounts_moved = 0, amounts_zero_total = 0, amounts_donkey = 0, max_miners = 0;
    unsigned long block_superblock = 0, block_outputs = 0, block_gentx_ok = 0, block_payments = 0;
    unsigned long cxx_throw = 0;
};
inline Stats& stats() { static Stats s; return s; }
inline void print_stats() {
    if (!std::getenv("DASH_FUZZ_STATS")) return;
    const Stats& s = stats();
    std::fprintf(stderr,
                 "dash-fuzz-stats subsidy=%lu payee=%lu amounts=%lu block=%lu credit=%lu core=%lu "
                 "payee_shared=%lu payee_list=%lu payee_none=%lu payee_nonpositive_outputs=%lu "
                 "amounts_moved=%lu amounts_zero_total=%lu amounts_donation_key=%lu max_miners=%lu "
                 "block_superblock=%lu block_outputs=%lu block_gentx_ok=%lu block_payments=%lu "
                 "cxx_throw=%lu match=%lu state=%lu match_strict=%lu match_unmatched=%lu state_v3=%lu state_shared=%lu\n",
                 s.op[1], s.op[2], s.op[3], s.op[4], s.op[5], s.op[6], s.payee_shared, s.payee_list,
                 s.payee_none, s.payee_invalid_outputs, s.amounts_moved, s.amounts_zero_total,
                 s.amounts_donkey, s.max_miners, s.block_superblock, s.block_outputs,
                 s.block_gentx_ok, s.block_payments, s.cxx_throw, s.op[7], s.op[8], s.match_strict, s.match_found,
                 s.state_v3, s.state_shared);
}

inline std::uint32_t gen_height(Reader& r, std::uint32_t lo) {
    switch (r.u8() % 6) {
        case 0: return lo;
        case 1: {   // around a subsidy step
            const std::uint64_t k = 1 + r.u8() % 40;
            const std::uint64_t h = k * 210240 + 1 + (static_cast<int>(r.u8() % 5) - 2);
            return static_cast<std::uint32_t>(std::max<std::uint64_t>(lo, h));
        }
        case 2: return std::max<std::uint32_t>(lo, ANCHOR + static_cast<std::uint32_t>(r.le(3)));
        case 3: return std::max<std::uint32_t>(lo, MNRR_MAINNET - 2 + r.u8() % 5);
        default: return std::max<std::uint32_t>(lo, static_cast<std::uint32_t>(r.le(4) % (1u << 30)));
    }
}
inline std::uint32_t gen_mnrr(Reader& r) {
    switch (r.u8() % 4) {
        case 0: return MNRR_TESTNET;
        case 1: return 0;
        case 2: return static_cast<std::uint32_t>(r.le(4) % (1u << 30));
        default: return MNRR_MAINNET;
    }
}

// op 1 and op 6
inline Case gen_subsidy(Reader& r, bool core) {
    Case c;
    std::uint32_t mnrr = core ? (r.u8() % 2 ? MNRR_MAINNET : MNRR_TESTNET) : gen_mnrr(r);
    const std::uint32_t h = gen_height(r, core ? std::max<std::uint32_t>(mnrr, ANCHOR) : 1);
    const std::uint32_t cycle = r.u8() % 4 == 0 ? 0 : (r.u8() % 2 ? 16616 : static_cast<std::uint32_t>(r.le(2)));
    const std::uint64_t fees = r.upto(FEES_MAX);
    c.request.push_back(core ? 6 : 1);
    put_le(c.request, h, 4); put_le(c.request, mnrr, 4); put_le(c.request, cycle, 4); put_le(c.request, fees, 8);
    if (!core) {
        const std::int64_t reward = ::dash::coin::compute_dash_block_reward_post_v20(h);
        const std::int64_t platform =
            ::dash::coin::compute_dash_platform_reward_post_v20_mn_rr(h, static_cast<int>(mnrr));
        const std::int64_t budget = ::dash::coin::superblock_budget(h, static_cast<int>(cycle));
        const std::int64_t mn =
            ::dash::coin::compute_dash_mn_payment_post_v20(reward + static_cast<std::int64_t>(fees)) - platform;
        put_i64(c.cxx, reward); put_i64(c.cxx, platform); put_i64(c.cxx, budget); put_i64(c.cxx, mn);
    } else {
        // GetBlockSubsidy(pindex) = helper(pprev->nHeight).first; GetPaymentsLimit uses
        // GetSuperblockSubsidyInner(.., nBlockHeight - 1) * nSuperblockCycle.
        const auto [reward, part] = core_v24::GetBlockSubsidyHelper(static_cast<int>(h) - 1);
        const std::int64_t mn_sub = core_v24::GetMasternodePayment(reward);
        const std::int64_t platform = core_v24::PlatformShare(mn_sub);   // EvoReward era (h >= MN_RR)
        const std::int64_t budget = part * static_cast<std::int64_t>(cycle > 0 ? cycle : 1);
        const std::int64_t mn =
            core_v24::GetMasternodePayment(reward + static_cast<std::int64_t>(fees)) - platform;
        put_i64(c.cxx, reward); put_i64(c.cxx, platform); put_i64(c.cxx, budget); put_i64(c.cxx, mn);
    }
    return c;
}

// op 2
inline Case gen_payee_case(Reader& r) {
    Case c;
    const bool wild = r.u8() % 8 == 0;
    // Generated ranges: |mn|, platform <= 2^48.
    std::int64_t mn = static_cast<std::int64_t>(r.upto(std::uint64_t{1} << 48));
    if (wild && r.u8() % 2) mn = -mn;
    std::int64_t platform = mn > 0 ? static_cast<std::int64_t>(r.upto(static_cast<std::uint64_t>(mn))) : 0;
    if (wild) platform = static_cast<std::int64_t>(r.upto(std::uint64_t{1} << 48));
    const bool evo = r.u8() % 4 != 0;
    PayeeCase p = gen_payee(r, true);
    if (!p.shares.empty()) {
        // Shared payees are generated inside the registration rules: operator
        // rate at most 10000, mn >= 0, platform <= mn.
        p.op_reward = std::min<std::uint16_t>(p.op_reward, 10000);
        if (mn < 0) mn = -mn;
        platform = std::min(platform, mn);
    }
    if (p.op_reward > 10000) {
        // An operator rate above the registration cap (up to 65535) is
        // drawn with |mn|, platform < 2^44.
        const std::int64_t cap = std::int64_t{1} << 44;
        mn %= cap;
        platform %= cap;
    }
    c.request.push_back(2);
    put_i64(c.request, mn); put_i64(c.request, platform); c.request.push_back(evo ? 1 : 0);
    put_payee(c.request, p);
    std::vector<pay::CTxOut> vout;
    std::optional<pay::DmnPayee> d;
    if (p.present) d = to_dmn(p);
    pay::GetBlockTxOutsForPayee(d ? &*d : nullptr, mn, platform, evo, vout);
    put_le(c.cxx, vout.size(), 4);
    for (const auto& o : vout) {
        put_script(c.cxx, o.scriptPubKey); put_i64(c.cxx, o.nValue);
        if (o.nValue <= 0) ++stats().payee_invalid_outputs;
    }
    ++(p.present ? (p.shares.empty() ? stats().payee_list : stats().payee_shared) : stats().payee_none);
    return c;
}

// op 7: the payee match. `expected` is a payee's real output list (or a few
// random outputs); `actual` is drawn from it: kept, dropped, duplicated,
// shuffled and with foreign outputs mixed in, so both a match and every way of
// missing one occur, with and without strict multiplicity.
inline Case gen_match_case(Reader& r) {
    Case c;
    std::vector<pay::CTxOut> expected;
    if (r.u8() % 4 != 0) {
        PayeeCase p = gen_payee(r, true);
        // As in op 2: a shared payee stays inside the registration rules
        // (operator rate at most 10000), so the split total is not negative.
        if (!p.shares.empty()) p.op_reward = std::min<std::uint16_t>(p.op_reward, 10000);
        std::optional<pay::DmnPayee> d;
        if (p.present) d = to_dmn(p);
        const std::int64_t mn = static_cast<std::int64_t>(r.upto(std::uint64_t{1} << 44));
        const std::int64_t platform = static_cast<std::int64_t>(r.upto(static_cast<std::uint64_t>(mn)));
        pay::GetBlockTxOutsForPayee(d ? &*d : nullptr, mn, platform, r.u8() % 4 != 0, expected);
    } else {
        const int n = r.u8() % 6;
        for (int i = 0; i < n; ++i) expected.emplace_back(static_cast<std::int64_t>(r.le(2)) - 100, gen_script(r));
    }
    std::vector<pay::CTxOut> actual;
    for (const auto& e : expected) {
        switch (r.u8() % 6) {
            case 0: break;                                              // dropped
            case 1: actual.push_back(e); actual.push_back(e); break;    // duplicated
            case 2: actual.emplace_back(e.nValue + 1, e.scriptPubKey); break;   // value off by one
            default: actual.push_back(e); break;
        }
    }
    const int extra = r.u8() % 4;
    for (int i = 0; i < extra; ++i) {
        if (!expected.empty() && r.u8() % 2) actual.push_back(expected[r.u8() % expected.size()]);
        else actual.emplace_back(static_cast<std::int64_t>(r.le(3)), gen_script(r));
    }
    for (std::size_t i = actual.size(); i > 1; --i) std::swap(actual[i - 1], actual[r.u8() % i]);
    const bool strict = r.u8() % 2 != 0;
    c.request.push_back(7);
    c.request.push_back(strict ? 1 : 0);
    put_le(c.request, expected.size(), 2);
    for (const auto& o : expected) { put_script(c.request, o.scriptPubKey); put_i64(c.request, o.nValue); }
    put_le(c.request, actual.size(), 2);
    for (const auto& o : actual) { put_script(c.request, o.scriptPubKey); put_i64(c.request, o.nValue); }
    const int idx = pay::FindUnmatchedMasternodePayment(expected, actual, strict);
    c.cxx.push_back(idx < 0 ? 0 : 1);
    put_le(c.cxx, idx < 0 ? 0 : static_cast<std::uint64_t>(idx), 4);
    if (strict) ++stats().match_strict;
    if (idx >= 0) ++stats().match_found;
    return c;
}

// op 8: the payee of a masternode state, through the production state type.
// Versions 1-3 mostly, any u16 one case in eight; the v24 block filled at every
// version (a v1/v2 state ignores its payout list: GetOwnerPayouts).
inline Case gen_state_case(Reader& r) {
    Case c;
    ::dash::coin::MNState st;
    const bool wild = r.u8() % 8 == 0;
    st.nVersion = static_cast<std::uint16_t>(wild ? r.le(2) : 1 + r.u8() % 3);
    const Script payout = r.u8() % 8 == 0 ? Script{} : gen_script(r);
    st.scriptPayout = ops(payout);
    st.nOperatorReward = static_cast<std::uint16_t>(wild ? r.le(2) : r.upto(10000));
    const Script op_script = r.u8() % 4 == 0 ? Script{} : gen_script(r);
    st.scriptOperatorPayout = ops(op_script);
    PayeeCase p = gen_payee(r, true);   // its list / shares become the v24 block
    for (const auto& [s, rw] : p.owners) {
        ::dash::coin::vendor::MasternodePayoutShare o;
        o.scriptPayout = ops(s);
        o.reward = rw;
        st.v24.payouts.push_back(o);
    }
    for (const auto& [a, refund, reward] : p.shares) {
        ::dash::coin::vendor::CCollateralShare cs;
        cs.amount = a;
        cs.scriptRefund = ops(refund);
        cs.scriptReward = ops(reward);
        st.v24.shares.push_back(cs);
    }
    c.request.push_back(8);
    put_le(c.request, st.nVersion, 2);
    put_script(c.request, payout);
    put_le(c.request, st.nOperatorReward, 2);
    put_script(c.request, op_script);
    c.request.push_back(static_cast<std::uint8_t>(p.owners.size()));
    for (const auto& [s, rw] : p.owners) { put_script(c.request, s); put_le(c.request, rw, 2); }
    c.request.push_back(static_cast<std::uint8_t>(p.shares.size()));
    for (const auto& [a, refund, reward] : p.shares) { put_i64(c.request, a); put_script(c.request, refund); put_script(c.request, reward); }
    const pay::DmnPayee d = pay::dmn_payee_of(st);
    put_le(c.cxx, d.nOperatorReward, 2);
    put_script(c.cxx, d.scriptOperatorPayout);
    c.cxx.push_back(static_cast<std::uint8_t>(d.shares.size()));
    for (const auto& cs : d.shares) {
        put_i64(c.cxx, cs.amount); put_script(c.cxx, cs.scriptRefund.m_data); put_script(c.cxx, cs.scriptReward.m_data);
    }
    c.cxx.push_back(static_cast<std::uint8_t>(d.owner_payouts.size()));
    for (const auto& o : d.owner_payouts) { put_script(c.cxx, o.scriptPayout.m_data); put_le(c.cxx, o.reward, 2); }
    if (st.nVersion >= 3) ++stats().state_v3;
    if (!d.shares.empty()) ++stats().state_shared;
    return c;
}

// A weight below 2^bits, biased toward zero, one and limb edges.
inline U320 gen_weight(Reader& r, int top_limbs) {
    U320 w;
    switch (r.u8() % 6) {
        case 0: break;
        case 1: w.v[0] = 1; break;
        case 2: w.v[0] = r.le(2); break;
        case 3: w.v[0] = r.le(8); break;
        default:
            for (int i = 0; i < top_limbs; ++i) w.v[i] = r.le(8);
            break;
    }
    return w;
}
inline U320 add320(const U320& a, const U320& b) {
    U320 s; unsigned __int128 carry = 0;
    for (int i = 0; i < 5; ++i) {
        const unsigned __int128 t = static_cast<unsigned __int128>(a.v[i]) + b.v[i] + carry;
        s.v[i] = static_cast<std::uint64_t>(t); carry = t >> 64;
    }
    return s;
}

// op 3
inline Case gen_amounts(Reader& r) {
    Case c;
    const std::uint64_t wp = r.upto(~std::uint64_t{0});
    const int n = r.u8() % 25;
    const int limbs = 1 + r.u8() % 4;      // weights below 2^(64*limbs) <= 2^256
    std::vector<std::pair<Script, U320>> entries;
    U320 sum;
    for (int i = 0; i < n; ++i) {
        U320 w = gen_weight(r, limbs);
        entries.emplace_back(gen_script(r), w);
        sum = add320(sum, w);
    }
    U320 T = sum;
    if (r.u8() % 2) T = add320(T, gen_weight(r, limbs));   // donation weight on top
    const Script don = r.u8() % 4 ? Script(::dash::DONATION_SCRIPT.begin(), ::dash::DONATION_SCRIPT.end())
                                  : gen_script(r);
    c.request.push_back(3);
    put_le(c.request, wp, 8); put_u320(c.request, T); put_script(c.request, don);
    put_le(c.request, entries.size(), 2);
    for (const auto& [s, w] : entries) { put_script(c.request, s); put_u320(c.request, w); }

    std::map<Script, uint288> weights;
    for (const auto& [s, w] : entries) weights[s] += to_uint288(w);
    try {
        const auto a = ::dash::compute_v36_amounts(weights, to_uint288(T), wp, don);
        std::vector<std::pair<Script, std::uint64_t>> miners(a.amounts.begin(), a.amounts.end());
        put_outputs(c.cxx, miners);
        put_le(c.cxx, a.donation_amount, 8);
        if (a.remainder == 1 && a.pplns_sum + 1 == wp) ++stats().amounts_moved;
        if (to_uint288(T).IsNull()) ++stats().amounts_zero_total;
        if (weights.count(don)) ++stats().amounts_donkey;
        stats().max_miners = std::max<unsigned long>(stats().max_miners, miners.size());
    } catch (const std::exception&) {
        ++stats().cxx_throw;
        c.cxx = Bytes{0xEE};   // never a valid reply: a throw inside the ranges is reported as a mismatch
    }
    return c;
}

// Outputs of a serialized generation transaction, without the final commitment output.
inline std::optional<std::vector<std::pair<Script, std::uint64_t>>> gentx_outputs(const std::vector<unsigned char>& b) {
    std::size_t at = 0;
    auto need = [&](std::size_t k) { return at + k <= b.size(); };
    auto le = [&](int len) { std::uint64_t x = 0; for (int i = 0; i < len; ++i) x |= std::uint64_t(b[at + i]) << (8 * i); at += len; return x; };
    auto csize = [&]() -> std::optional<std::uint64_t> {
        if (!need(1)) return std::nullopt;
        const std::uint8_t f = b[at++];
        if (f < 253) return f;
        const int len = f == 253 ? 2 : f == 254 ? 4 : 8;
        if (!need(len)) return std::nullopt;
        return le(len);
    };
    if (!need(4)) return std::nullopt;
    at += 4;                                             // version, type
    auto nin = csize(); if (!nin || *nin != 1 || !need(36)) return std::nullopt;
    at += 36;
    auto sl = csize(); if (!sl || !need(*sl + 4)) return std::nullopt;
    at += *sl + 4;
    auto nout = csize(); if (!nout || *nout == 0) return std::nullopt;
    std::vector<std::pair<Script, std::uint64_t>> outs;
    for (std::uint64_t i = 0; i < *nout; ++i) {
        if (!need(8)) return std::nullopt;
        const std::uint64_t v = le(8);
        auto len = csize(); if (!len || !need(*len)) return std::nullopt;
        Script s(b.begin() + at, b.begin() + at + *len);
        at += *len;
        outs.emplace_back(std::move(s), v);
    }
    outs.pop_back();                                     // the commitment output
    return outs;
}

// op 4
inline Case gen_block(Reader& r) {
    Case c;
    const std::uint32_t mnrr = gen_mnrr(r);
    const std::uint32_t h = gen_height(r, 1);
    const std::uint64_t fees = r.upto(FEES_MAX);
    const PayeeCase p = gen_payee(r, false);
    std::vector<std::pair<Script, std::uint64_t>> sb;
    if (r.u8() % 4 == 0) {
        const int ns = 1 + r.u8() % 5;
        for (int i = 0; i < ns; ++i)
            sb.emplace_back(gen_script(r), 1 + r.upto((std::uint64_t{1} << 40) - 1));
    }
    const Script don(::dash::DONATION_SCRIPT.begin(), ::dash::DONATION_SCRIPT.end());
    const int n = r.u8() % 25;
    std::vector<std::pair<Script, std::uint64_t>> entries;
    std::uint64_t wsum = 0;
    for (int i = 0; i < n; ++i) {
        const std::uint64_t w = r.upto(std::uint64_t{1} << 58);
        entries.emplace_back(gen_script(r), w);
        wsum += w;
    }
    std::uint64_t T = wsum;
    if (r.u8() % 2) T += r.upto(std::uint64_t{1} << 58);

    c.request.push_back(4);
    put_le(c.request, h, 4); put_le(c.request, mnrr, 4); put_le(c.request, fees, 8);
    put_payee(c.request, p);
    put_le(c.request, sb.size(), 2);
    for (const auto& [s, a] : sb) { put_script(c.request, s); put_le(c.request, a, 8); }
    put_script(c.request, don);
    put_le(c.request, T, 8);
    put_le(c.request, entries.size(), 2);
    for (const auto& [s, w] : entries) { put_script(c.request, s); put_le(c.request, w, 8); }

    // embedded_gbt.hpp value lines (:820, :1335-1340)
    const std::int64_t reward = ::dash::coin::compute_dash_block_reward_post_v20(h);
    const std::int64_t block_value = reward + static_cast<std::int64_t>(fees);
    const std::int64_t platform_reward =
        ::dash::coin::compute_dash_platform_reward_post_v20_mn_rr(h, static_cast<int>(mnrr));
    const std::int64_t mn_payment = ::dash::coin::compute_dash_mn_payment_post_v20(block_value) - platform_reward;
    std::uint64_t coinbase_value = static_cast<std::uint64_t>(block_value);
    // masternode payee outputs (:1543-1562)
    std::vector<::dash::coin::PackedPayment> packed;
    {
        std::optional<pay::DmnPayee> d;
        if (p.present) d = to_dmn(p);
        std::vector<pay::CTxOut> vout;
        pay::GetBlockTxOutsForPayee(d ? &*d : nullptr, mn_payment + platform_reward, platform_reward,
                                    platform_reward > 0, vout);
        for (const auto& out : vout) {
            if (out.nValue <= 0) continue;
            ::dash::coin::PackedPayment pp;
            pp.payee = payee_token(out.scriptPubKey);
            pp.amount = static_cast<std::uint64_t>(out.nValue);
            packed.push_back(std::move(pp));
        }
    }
    // treasury outputs (:1574-1600)
    if (!sb.empty()) {
        std::int64_t superblock_total = 0;
        for (const auto& [s, a] : sb) {
            ::dash::coin::PackedPayment pp;
            pp.payee = payee_token(s);
            pp.amount = a;
            packed.push_back(std::move(pp));
            superblock_total += static_cast<std::int64_t>(a);
        }
        coinbase_value += static_cast<std::uint64_t>(superblock_total);
        ++stats().block_superblock;
    }
    const auto& params = v36_params();
    put_le(c.cxx, coinbase_value, 8);
    {   // the packed payments as the coinbase decodes them
        std::vector<std::pair<Script, std::uint64_t>> dec;
        for (const auto& pp : packed)
            dec.emplace_back(::dash::decode_payee_script(pp.payee, params.address_version,
                                                         params.address_p2sh_version), pp.amount);
        put_outputs(c.cxx, dec);
        stats().block_payments += dec.size();
    }
    // stratum coinbase (compute_dash_payouts, v36 arm)
    try {
        std::map<Script, std::uint64_t> w64;
        for (const auto& [s, w] : entries) w64[s] += w;
        const auto outs = ::dash::coinbase::compute_dash_payouts(coinbase_value, packed, uint160(), w64, T, params);
        std::vector<std::pair<Script, std::uint64_t>> v;
        for (const auto& o : outs) v.emplace_back(o.script, o.amount);
        put_outputs(c.cxx, v);
        stats().block_outputs += v.size();
    } catch (const std::exception&) {
        ++stats().cxx_throw;
        c.cxx.push_back(0xEE);
        return c;
    }
    // the share's generation tx (build_v36_gentx)
    try {
        std::vector<::dash::PackedPayment> share_pays;
        for (const auto& pp : packed) {
            ::dash::PackedPayment q;
            q.m_payee = pp.payee;
            q.m_amount = pp.amount;
            share_pays.push_back(std::move(q));
        }
        ::dash::CumulativeWeights cw;
        for (const auto& [s, w] : entries) cw.weights[s] += uint288(w);
        cw.total_weight = uint288(T);
        const auto g = ::dash::build_v36_gentx({0x03, 0x01, 0x02, 0x03}, {}, coinbase_value, share_pays, cw,
                                               uint256::ZERO, 0, params);
        auto outs = gentx_outputs(g.bytes);
        if (!outs) { c.cxx.push_back(0xEF); return c; }
        c.cxx.push_back(1);
        put_outputs(c.cxx, *outs);
        ++stats().block_gentx_ok;
    } catch (const std::invalid_argument&) {   // payment total over 64 bits
        c.cxx.push_back(0);
        put_outputs(c.cxx, {});
    } catch (const std::exception&) {
        ++stats().cxx_throw;
        c.cxx.push_back(0xEE);
    }
    return c;
}

// op 5
inline Case gen_credit(Reader& r) {
    Case c;
    std::int64_t prev = static_cast<std::int64_t>(r.upto(std::uint64_t{1} << 50));
    if (r.u8() % 4 == 0) prev = -prev;
    const std::uint32_t mnrr = gen_mnrr(r);
    const std::uint32_t h = gen_height(r, 1);
    const int n = r.u8() % 5;
    std::vector<std::uint64_t> locks;
    for (int i = 0; i < n; ++i) locks.push_back(r.upto(std::uint64_t{1} << 40));
    const std::uint64_t unlocks = r.upto(std::uint64_t{1} << 40);
    c.request.push_back(5);
    put_i64(c.request, prev); put_le(c.request, h, 4); put_le(c.request, mnrr, 4);
    put_le(c.request, locks.size(), 2);
    for (auto l : locks) put_le(c.request, l, 8);
    put_le(c.request, unlocks, 8);
    const std::int64_t platform_reward =
        ::dash::coin::compute_dash_platform_reward_post_v20_mn_rr(h, static_cast<int>(mnrr));
    std::int64_t asset_lock_accrual = 0;
    for (auto l : locks) asset_lock_accrual += static_cast<std::int64_t>(l);
    const std::int64_t asset_unlock_deduction = static_cast<std::int64_t>(unlocks);
    const std::int64_t accrued_credit_pool = prev + platform_reward + asset_lock_accrual - asset_unlock_deduction;
    put_i64(c.cxx, accrued_credit_pool);
    return c;
}

inline Case generate(const Bytes& raw) {
    Reader r{raw.data(), raw.size()};
    switch (r.u8() % 14) {
        case 12: ++stats().op[7]; return gen_match_case(r);
        case 13: ++stats().op[8]; return gen_state_case(r);
        case 0: ++stats().op[1]; return gen_subsidy(r, false);
        case 1: ++stats().op[6]; return gen_subsidy(r, true);
        case 2: case 3: ++stats().op[2]; return gen_payee_case(r);
        case 4: case 5: case 6: ++stats().op[3]; return gen_amounts(r);
        case 7: ++stats().op[5]; return gen_credit(r);
        default: ++stats().op[4]; return gen_block(r);
    }
}

inline Bytes ask_lean(const Bytes& request) {
    lean_object* in = lean_alloc_sarray(1, request.size(), request.size());
    if (!request.empty()) std::memcpy(lean_sarray_cptr(in), request.data(), request.size());
    lean_object* out = dash_coinbase_oracle(in);   // takes ownership of `in`
    const std::size_t m = lean_sarray_size(out);
    Bytes reply(m);
    if (m) std::memcpy(reply.data(), lean_sarray_cptr(out), m);
    lean_dec_ref(out);
    return reply;
}

inline void dump(FILE* f, const char* tag, const Bytes& b) {
    std::fprintf(f, "  %s (%zu bytes): ", tag, b.size());
    for (std::uint8_t x : b) std::fprintf(f, "%02x", x);
    std::fprintf(f, "\n");
}

}  // namespace dashfuzz

namespace binding {

using State = dashfuzz::Bytes;   // the last reply

struct Op {
    dashfuzz::Bytes raw;                          // the chunk of fuzz input the case is made from
    mutable std::optional<dashfuzz::Case> c;      // generated once, read by both sides
    const dashfuzz::Case& get() const {
        if (!c) c = dashfuzz::generate(raw);
        return *c;
    }
};

inline State initial_state(FuzzedDataProvider&) { return {}; }

inline Op make_op(FuzzedDataProvider& in, const State&) {
    const std::size_t n = in.ConsumeIntegralInRange<std::size_t>(0, 1024);
    return Op{in.ConsumeBytes<std::uint8_t>(n), std::nullopt};
}

inline State oracle_step(const State&, const Op& op) { return dashfuzz::ask_lean(op.get().request); }

inline State impl_step(const State&, const Op& op) { return op.get().cxx; }

inline bool same(const State& x, const State& y) { return x == y; }

inline void print_state(FILE* f, const char* tag, const State& s) { dashfuzz::dump(f, tag, s); }

inline void print_op(FILE* f, const Op& op) { dashfuzz::dump(f, "request", op.get().request); }

// Runs under LSan's ScopedDisabler in LLVMFuzzerInitialize: one request per op
// with zero and with maximal fields, so the Lean runtime's lazily built
// constants and big-number paths are created before fuzzing starts. Also
// builds the static params once.
inline void warm_up() {
    (void)dashfuzz::v36_params();
    for (std::uint8_t op = 1; op <= 8; ++op)
        for (std::uint8_t fill : {std::uint8_t{0}, std::uint8_t{0xff}}) {
            dashfuzz::Bytes req(64, fill);
            req[0] = op;
            (void)dashfuzz::ask_lean(req);
        }
    for (std::uint8_t seed = 0; seed < 14; ++seed) {   // every generator once
        dashfuzz::Bytes raw(256, 0xff);
        raw[0] = seed;
        (void)dashfuzz::ask_lean(dashfuzz::generate(raw).request);
    }
    std::atexit(dashfuzz::print_stats);
}

}  // namespace binding
