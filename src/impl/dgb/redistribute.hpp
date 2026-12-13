// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Redistribute V2: advanced redistribution policy for shares from miners
// with empty/invalid/broken stratum credentials.
//
// V1 modes (4):
//   pplns  : distribute by PPLNS weight proportionally (default)
//   fee    : 100% to node operator
//   boost  : give to active stratum miners with ZERO PPLNS shares
//   donate : 100% to donation script
//
// V2 enhancements:
//   Graduated boost  : weight by uptime × pseudoshares × difficulty
//   Hybrid mode      : --redistribute boost:70,donate:20,fee:10
//   Threshold boost  : boost "unlucky" miners with < 10% expected PPLNS weight
//   Explicit opt-in  : miners signal via stratum password "boost:true"
//
// Consensus-safe: only affects pubkey_hash stamped into shares on this node.
//
// C++ implementation of the p2pool-v36 work.py --redistribute design (ref commit de76224a) + FUTURE.md V2 spec.

#include "config_pool.hpp"
#include "share_tracker.hpp"
#include "share_check.hpp"
#include "coin/get_height_and_last_endpoints.hpp"

#include <core/log.hpp>
#include <core/target_utils.hpp>
#include <core/address_utils.hpp>
#include <core/hash.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <numeric>
#include <optional>
#include <type_traits>
#include <span>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace dgb
{

enum class RedistributeMode
{
    PPLNS,   // distribute by PPLNS weight proportionally (default)
    FEE,     // 100% to node operator
    BOOST,   // give to active miners with zero/low PPLNS shares
    DONATE   // 100% to donation script
};

// A spec token without its surrounding blanks (" boost:70" is boost).
inline std::string redistribute_trim(const std::string& s)
{
    const auto first = s.find_first_not_of(" \t");
    if (first == std::string::npos)
        return {};
    const auto last = s.find_last_not_of(" \t");
    return s.substr(first, last - first + 1);
}

inline RedistributeMode parse_single_mode(const std::string& s)
{
    if (s == "fee")    return RedistributeMode::FEE;
    if (s == "boost")  return RedistributeMode::BOOST;
    if (s == "donate") return RedistributeMode::DONATE;
    return RedistributeMode::PPLNS;
}

inline const char* redistribute_mode_str(RedistributeMode m)
{
    switch (m)
    {
    case RedistributeMode::FEE:    return "fee";
    case RedistributeMode::BOOST:  return "boost";
    case RedistributeMode::DONATE: return "donate";
    default:                       return "pplns";
    }
}

// --- V2: Hybrid mode weight entry ---
struct HybridWeight
{
    RedistributeMode mode;
    uint32_t weight;
};

// Parse hybrid mode string: "boost:70,donate:20,fee:10" or single "boost"
inline std::vector<HybridWeight> parse_redistribute_spec(const std::string& spec)
{
    std::vector<HybridWeight> result;
    if (spec.empty())
    {
        result.push_back({RedistributeMode::PPLNS, 100});
        return result;
    }

    // Check for hybrid format (contains ':')
    if (spec.find(':') != std::string::npos)
    {
        std::istringstream ss(spec);
        std::string token;
        while (std::getline(ss, token, ','))
        {
            auto colon = token.find(':');
            if (colon != std::string::npos)
            {
                auto mode_str = redistribute_trim(token.substr(0, colon));
                auto weight_str = redistribute_trim(token.substr(colon + 1));
                auto mode = parse_single_mode(mode_str);
                uint32_t w = 0;
                try { w = static_cast<uint32_t>(std::stoul(weight_str)); } catch (...) {}
                if (w > 0)
                    result.push_back({mode, w});
            }
        }
    }

    // Single mode fallback
    if (result.empty())
        result.push_back({parse_single_mode(redistribute_trim(spec)), 100});

    return result;
}

// A spec naming "split" (alone or as a hybrid term): --redistribute split,
// the default on DGB as on LTC and DASH (half the share's weight to the node
// owner, half to the donation). It is decided when the job is built
// (DGBWorkSource::decide_job_payout, armed by main_dgb with the node owner's
// script), not by a Redistributor; it is never read as pplns
// (parse_single_mode's fallback for an unknown mode).
inline bool spec_names_split(const std::string& spec)
{
    std::istringstream ss(spec);
    std::string token;
    while (std::getline(ss, token, ',')) {
        if (redistribute_trim(token.substr(0, token.find(':'))) == "split")
            return true;
    }
    return false;
}

// A spec without the terms that pay the node owner (the policy a node with
// no usable owner falls back to, #2347): split and fee dropped, the other
// hybrid terms kept, trimmed ("split:50, boost:50" -> "boost:50";
// "split:50,fee:50" -> "pplns"), else "pplns". A fee term would pick the
// owner's identity, which such a node does not have.
inline std::string spec_without_split(const std::string& spec)
{
    std::istringstream ss(spec);
    std::string token, out;
    while (std::getline(ss, token, ',')) {
        token = redistribute_trim(token);
        const std::string mode = redistribute_trim(token.substr(0, token.find(':')));
        if (mode.empty() || mode == "split" || mode == "fee")
            continue;
        out += (out.empty() ? "" : ",") + token;
    }
    return out.empty() ? std::string("pplns") : out;
}

// Whether --redistribute SPEC binds a Redistributor: a spec is given, and it
// does not name split (spec_names_split).
inline bool binds_redistributor(const std::string& spec)
{
    return !spec.empty() && !spec_names_split(spec);
}

// Backward-compatible: returns the primary mode (first/only entry)
inline RedistributeMode parse_redistribute_mode(const std::string& spec)
{
    auto weights = parse_redistribute_spec(spec);
    return weights.empty() ? RedistributeMode::PPLNS : weights[0].mode;
}

// Format hybrid weights for display
inline std::string format_hybrid_weights(const std::vector<HybridWeight>& weights)
{
    if (weights.size() == 1)
        return redistribute_mode_str(weights[0].mode);
    std::ostringstream oss;
    for (size_t i = 0; i < weights.size(); ++i) {
        if (i > 0) oss << ",";
        oss << redistribute_mode_str(weights[i].mode) << ":" << weights[i].weight;
    }
    return oss.str();
}

struct RedistributeResult
{
    uint160 pubkey_hash;
    uint8_t pubkey_type = 0; // 0=P2PKH, 1=P2WPKH, 2=P2SH
};

// The pick of a payout script a DGB share carries, by its shape (python's
// _get_pplns_entries reads the type from the address, get_pubkey_type):
// 76a914<h>88ac is P2PKH (0), 0014<h> is P2WPKH (1), a914<h>87 is P2SH (2),
// <h> the script's own 20 bytes. Any other script (P2WSH, a v1 program, an
// unverified share's mangle), or an all-zero <h> (never paid:
// redistribute_script_of), is no pick.
inline std::optional<RedistributeResult> redistribute_pick_of(const std::vector<unsigned char>& s)
{
    RedistributeResult r;
    if (s.size() == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac) {
        std::memcpy(r.pubkey_hash.data(), s.data() + 3, 20);
        r.pubkey_type = 0;
    } else if (s.size() == 22 && s[0] == 0x00 && s[1] == 0x14) {
        std::memcpy(r.pubkey_hash.data(), s.data() + 2, 20);
        r.pubkey_type = 1;
    } else if (s.size() == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87) {
        std::memcpy(r.pubkey_hash.data(), s.data() + 2, 20);
        r.pubkey_type = 2;
    } else {
        return std::nullopt;
    }
    if (r.pubkey_hash.IsNull())
        return std::nullopt;
    return r;
}

// The script a pick pays: P2PKH, P2WPKH or P2SH of its 20 bytes (the raw
// storage order, .data(); never GetHex(), which is byte-reversed), the
// inverse of redistribute_pick_of. A null hash or another type: none (the
// empty script, never a burn output).
inline std::vector<unsigned char> redistribute_script_of(const RedistributeResult& r)
{
    if (r.pubkey_hash.IsNull())
        return {};
    const unsigned char* h = r.pubkey_hash.data();
    std::vector<unsigned char> s;
    switch (r.pubkey_type) {
    case 0:
        s = {0x76, 0xa9, 0x14};
        s.insert(s.end(), h, h + 20);
        s.push_back(0x88);
        s.push_back(0xac);
        break;
    case 1:
        s = {0x00, 0x14};
        s.insert(s.end(), h, h + 20);
        break;
    case 2:
        s = {0xa9, 0x14};
        s.insert(s.end(), h, h + 20);
        s.push_back(0x87);
        break;
    default:
        break;
    }
    return s;
}

// --- V2: Graduated boost entry with scoring ---
struct GraduatedMinerInfo
{
    uint160 pubkey_hash;
    uint8_t pubkey_type = 0;
    double  uptime_hours = 0;        // connection duration (capped at 24)
    uint64_t pseudoshares = 0;        // accepted pseudoshare count
    double  difficulty = 0;           // current stratum difficulty
    bool    opt_in_boost = false;     // explicit opt-in via password
};

// --- V2: Stratum password options ---
struct StratumPasswordOpts
{
    bool boost = false;       // boost:true
    double min_diff = 0;      // d=N
};

inline StratumPasswordOpts parse_stratum_password(const std::string& password)
{
    StratumPasswordOpts opts;
    if (password.empty()) return opts;

    std::istringstream ss(password);
    std::string token;
    while (std::getline(ss, token, ','))
    {
        auto eq = token.find(':');
        if (eq == std::string::npos) eq = token.find('=');
        if (eq == std::string::npos) continue;

        auto key = token.substr(0, eq);
        auto val = token.substr(eq + 1);

        if (key == "boost")
            opts.boost = (val == "true" || val == "1" || val == "yes");
        else if (key == "d")
            try { opts.min_diff = std::stod(val); } catch (...) {}
    }
    return opts;
}

// Not thread-safe: rng_, the PPLNS cache and the donation identity are
// unguarded. Every caller (main_dgb's job-build pick, on the stratum
// server's io_context thread) must stay on one thread; a pick from another
// thread needs a lock here first.
class Redistributor
{
public:
    Redistributor() = default;

    // V1: single mode
    void set_mode(RedistributeMode mode)
    {
        hybrid_weights_.clear();
        hybrid_weights_.push_back({mode, 100});
    }
    RedistributeMode mode() const
    {
        return hybrid_weights_.empty() ? RedistributeMode::PPLNS : hybrid_weights_[0].mode;
    }

    // V2: hybrid mode
    void set_hybrid_weights(const std::vector<HybridWeight>& weights)
    {
        hybrid_weights_ = weights;
    }
    const std::vector<HybridWeight>& hybrid_weights() const { return hybrid_weights_; }

    // V2: threshold ratio (default 0.1 = 10% of expected weight)
    void set_threshold_ratio(double ratio) { threshold_ratio_ = ratio; }

    // Set the node operator's payout identity (for "fee" mode)
    void set_operator_identity(const uint160& hash, uint8_t type)
    {
        operator_hash_ = hash;
        operator_type_ = type;
    }

    // Set the donation script identity (for "donate" mode)
    void set_donation_identity(const uint160& hash, uint8_t type)
    {
        donation_hash_ = hash;
        donation_type_ = type;
    }

    // Pick a (pubkey_hash, pubkey_type) for shares from unnamed/broken miners.
    RedistributeResult pick(ShareTracker& tracker, const uint256& best_share_hash)
    {
        if (hybrid_weights_.empty())
            return {operator_hash_, operator_type_};

        // V2: Hybrid mode — roll random, pick mode by weight
        RedistributeMode selected_mode;
        if (hybrid_weights_.size() == 1)
        {
            selected_mode = hybrid_weights_[0].mode;
        }
        else
        {
            uint32_t total_weight = 0;
            for (auto& hw : hybrid_weights_) total_weight += hw.weight;
            std::uniform_int_distribution<uint32_t> dist(0, total_weight - 1);
            uint32_t r = dist(rng_);
            uint32_t cumul = 0;
            selected_mode = hybrid_weights_.back().mode;
            for (auto& hw : hybrid_weights_)
            {
                cumul += hw.weight;
                if (r < cumul) { selected_mode = hw.mode; break; }
            }
        }

        // The rolled term's pick, as LTC's: none (fee without the
        // operator's identity, pplns or boost on an empty window without it)
        // is the donation's (redistribute_payout_script), never another
        // term's.
        return pick_for_mode(selected_mode, tracker, best_share_hash);
    }

    bool has_operator_identity() const { return !operator_hash_.IsNull(); }
    // Whether a term can ever pay someone besides the donation: fee with the
    // operator's identity, or pplns / boost (the PPLNS window's addresses
    // once it has shares).
    bool pays_besides_donation() const
    {
        for (const auto& hw : hybrid_weights_)
            if ((hw.mode == RedistributeMode::FEE && !operator_hash_.IsNull())
                || hw.mode == RedistributeMode::PPLNS || hw.mode == RedistributeMode::BOOST)
                return true;
        return false;
    }
    // Whether some term picks the PPLNS window (pplns, boost).
    bool picks_the_window() const
    {
        for (const auto& hw : hybrid_weights_)
            if (hw.mode == RedistributeMode::PPLNS || hw.mode == RedistributeMode::BOOST)
                return true;
        return false;
    }

    // Register a callback that returns connected miner stats (V2 graduated).
    using graduated_miners_fn = std::function<std::vector<GraduatedMinerInfo>()>;
    void set_graduated_miners_fn(graduated_miners_fn fn) { graduated_miners_fn_ = std::move(fn); }

    // V1 compat: register simple connected miners callback
    using connected_miners_fn = std::function<std::vector<RedistributeResult>()>;
    void set_connected_miners_fn(connected_miners_fn fn) { connected_miners_fn_ = std::move(fn); }

    // V2: pool hashrate callback (for threshold boost)
    using pool_hashrate_fn = std::function<double()>;
    void set_pool_hashrate_fn(pool_hashrate_fn fn) { pool_hashrate_fn_ = std::move(fn); }

private:
    std::vector<HybridWeight> hybrid_weights_ = {{RedistributeMode::PPLNS, 100}};
    double threshold_ratio_ = 0.1; // 10% of expected weight
    uint160 operator_hash_;
    uint8_t operator_type_ = 0;
    uint160 donation_hash_;
    uint8_t donation_type_ = 2; // P2SH for combined donation
    std::mt19937 rng_{std::random_device{}()};

    // PPLNS cache
    struct PplnsEntry { std::vector<unsigned char> script; uint160 hash; uint8_t type; uint64_t weight; };
    std::vector<PplnsEntry> pplns_cache_;
    int64_t pplns_cache_ts_ = 0;

    graduated_miners_fn graduated_miners_fn_;
    connected_miners_fn connected_miners_fn_;
    pool_hashrate_fn pool_hashrate_fn_;

    RedistributeResult pick_for_mode(RedistributeMode mode, ShareTracker& tracker, const uint256& best)
    {
        switch (mode)
        {
        case RedistributeMode::FEE:
            return {operator_hash_, operator_type_};

        case RedistributeMode::DONATE:
            return {donation_hash_, donation_type_};

        case RedistributeMode::BOOST:
            return pick_boost(tracker, best);

        case RedistributeMode::PPLNS:
        default:
            return pick_pplns(tracker, best);
        }
    }

    // V2: graduated boost with threshold support
    RedistributeResult pick_boost(ShareTracker& tracker, const uint256& best)
    {
        // Try V2 graduated boost first
        if (graduated_miners_fn_)
        {
            auto miners = graduated_miners_fn_();
            refresh_pplns_cache(tracker, best);

            // Build PPLNS address set + weight map
            std::set<uint160> pplns_addrs;
            std::map<uint160, uint64_t> pplns_weight_map;
            uint64_t total_pplns_weight = 0;
            for (auto& e : pplns_cache_)
            {
                pplns_addrs.insert(e.hash);
                pplns_weight_map[e.hash] = e.weight;
                total_pplns_weight += e.weight;
            }

            // Score each miner
            struct ScoredMiner { RedistributeResult result; double score; };
            std::vector<ScoredMiner> candidates;

            for (auto& m : miners)
            {
                bool is_zero_share = (pplns_addrs.find(m.pubkey_hash) == pplns_addrs.end());
                bool is_threshold_eligible = false;

                // V2: threshold boost — check luck ratio
                if (!is_zero_share && total_pplns_weight > 0 && m.difficulty > 0)
                {
                    double actual_weight = static_cast<double>(pplns_weight_map[m.pubkey_hash]);
                    double actual_ratio = actual_weight / static_cast<double>(total_pplns_weight);

                    // Estimate expected ratio from miner's hashrate
                    double pool_hr = pool_hashrate_fn_ ? pool_hashrate_fn_() : 0;
                    if (pool_hr > 0)
                    {
                        double miner_hr = m.pseudoshares * m.difficulty / std::max(m.uptime_hours * 3600.0, 1.0);
                        double expected_ratio = miner_hr / pool_hr;
                        double luck_ratio = (expected_ratio > 0) ? (actual_ratio / expected_ratio) : 1.0;
                        is_threshold_eligible = (luck_ratio < threshold_ratio_);
                    }
                }

                // Eligible: zero-share miners, threshold-eligible miners, or opt-in miners
                if (!m.pubkey_hash.IsNull() && (is_zero_share || is_threshold_eligible || m.opt_in_boost))
                {
                    // V2: graduated score = uptime × pseudoshares × difficulty
                    double uptime_w = std::min(m.uptime_hours, 24.0);
                    double pseudo_w = static_cast<double>(m.pseudoshares + 1);
                    double diff_w = std::max(m.difficulty, 0.001);
                    double score = uptime_w * pseudo_w * diff_w;

                    // Threshold-eligible miners get inverse-luck bonus
                    if (is_threshold_eligible && total_pplns_weight > 0)
                    {
                        double actual = static_cast<double>(pplns_weight_map[m.pubkey_hash]);
                        double ratio = actual / static_cast<double>(total_pplns_weight);
                        score *= 1.0 / std::max(ratio, 0.001); // unluckier = higher score
                    }

                    if (score > 0)
                        candidates.push_back({{m.pubkey_hash, m.pubkey_type}, score});
                }
            }

            if (!candidates.empty())
            {
                // Weighted random selection by score
                double total_score = 0;
                for (auto& c : candidates) total_score += c.score;
                std::uniform_real_distribution<double> dist(0, total_score);
                double r = dist(rng_);
                double cumul = 0;
                for (auto& c : candidates)
                {
                    cumul += c.score;
                    if (r < cumul)
                        return c.result;
                }
                return candidates.back().result;
            }
        }

        // V1 fallback: simple zero-share boost
        if (connected_miners_fn_)
        {
            auto connected = connected_miners_fn_();
            refresh_pplns_cache(tracker, best);
            std::set<uint160> pplns_addrs;
            for (auto& e : pplns_cache_) pplns_addrs.insert(e.hash);

            std::vector<RedistributeResult> zero_miners;
            for (auto& m : connected)
            {
                if (!m.pubkey_hash.IsNull() && pplns_addrs.find(m.pubkey_hash) == pplns_addrs.end())
                    zero_miners.push_back(m);
            }
            if (!zero_miners.empty())
            {
                std::uniform_int_distribution<size_t> dist(0, zero_miners.size() - 1);
                return zero_miners[dist(rng_)];
            }
        }

        // Final fallback: PPLNS
        return pick_pplns(tracker, best);
    }

    RedistributeResult pick_pplns(ShareTracker& tracker, const uint256& best)
    {
        refresh_pplns_cache(tracker, best);

        if (pplns_cache_.empty())
            return {operator_hash_, operator_type_};

        uint64_t total = 0;
        for (auto& e : pplns_cache_) total += e.weight;
        if (total == 0)
            return {operator_hash_, operator_type_};

        std::uniform_int_distribution<uint64_t> dist(0, total - 1);
        uint64_t r = dist(rng_);
        uint64_t cumulative = 0;
        for (auto& e : pplns_cache_)
        {
            cumulative += e.weight;
            if (r < cumulative)
                return {e.hash, e.type};
        }
        return {pplns_cache_.back().hash, pplns_cache_.back().type};
    }

    void refresh_pplns_cache(ShareTracker& tracker, const uint256& best)
    {
        auto now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        if (now - pplns_cache_ts_ < 30 && !pplns_cache_.empty())
            return;

        pplns_cache_.clear();
        pplns_cache_ts_ = now;

        if (best.IsNull())
            return;

        auto [height, last] = tracker.chain.get_height_and_last(best);
        int32_t depth = dgb::pplns_window_depth(height, static_cast<int32_t>(PoolConfig::real_chain_length()));
        if (!dgb::pplns_window_active(depth))
            return;

        struct AccumEntry { std::vector<unsigned char> script; uint160 hash; uint8_t type; uint64_t weight; };
        std::map<std::vector<unsigned char>, AccumEntry> addr_work;
        auto chain_view = tracker.chain.get_chain(best, depth);
        for (auto [hash, data] : chain_view)
        {
            std::vector<unsigned char> script;
            uint160 pk_hash;
            uint8_t pk_type = 0;
            uint64_t work = 0;
            bool payable = true;
            data.share.invoke([&](auto* obj) {
                script = get_share_script(obj);
                auto target = chain::bits_to_target(obj->m_bits);
                auto att = chain::target_to_average_attempts(target);
                work = att.GetLow64();
                if constexpr (requires { obj->m_pubkey_type; }) {
                    pk_hash = obj->m_pubkey_hash;
                    pk_type = obj->m_pubkey_type;
                } else if constexpr (requires { obj->m_pubkey_hash; }) {
                    pk_hash = obj->m_pubkey_hash;
                    pk_type = 0;
                } else {
                    // V34/V35: the address string's script (get_share_script),
                    // its type by its shape, so a pick pays the recipient's
                    // own script (a P2SH as P2SH, a P2WPKH as P2WPKH), as
                    // python's _get_pplns_entries. Another shape: skipped.
                    if (auto p = redistribute_pick_of(script)) {
                        pk_hash = p->pubkey_hash;
                        pk_type = p->pubkey_type;
                    } else {
                        payable = false;
                    }
                }
            });
            // A null hash or a type with no script (V36 m_pubkey_type > 2)
            // is no pick either: redistribute_script_of pays neither.
            if (!payable || pk_hash.IsNull() || pk_type > 2)
                continue;
            auto& entry = addr_work[script];
            entry.script = script;
            entry.hash = pk_hash;
            entry.type = pk_type;
            entry.weight += work;
        }

        pplns_cache_.reserve(addr_work.size());
        for (auto& [_, e] : addr_work)
            pplns_cache_.push_back({e.script, e.hash, e.type, e.weight});
    }
};

// Configure the FEE-mode operator payout identity from a node-owner address.
// This is the DGB analogue of main_ltc.cpp's operator-identity wiring
// (set_operator_identity fed by get_node_fee_hash160): DGB has no
// MiningInterface bridge, so the operator's payout address is classified
// against DGB's OWN registry-sourced acceptance (`acc`, from
// dgb::address_acceptance(testnet, regtest)) via core::classify_address_for_coin.
//
// Issue #1312: the chain-agnostic core::address_to_hash160 used before has no
// DGB P2SH byte (mainnet 0x3f 'S', testnet 0x8c) in its P2SH whitelist, so an
// S-address was typed P2PKH and the fee arm paid 76a914<h160>88ac -- a script
// nobody holds the key for (fee burn). It also accepted any OTHER coin's
// address. The type is now read from the classified scriptPubKey SHAPE, never
// from a version-byte whitelist.
//
// Returns true iff the address is an own-coin P2PKH, P2SH or P2WPKH (dgb1q,
// 20-byte) address and the identity was set (types 0, 2, 1: paid back as the
// same script, redistribute_script_of); on empty / foreign-coin /
// undecodable input, or a P2WSH / P2TR address (no 20-byte form), it returns
// false and leaves the operator identity NULL (fail-safe: --redistribute fee
// then yields an empty script, never a burn output to the all-zero hash).
//
// CONSENSUS-SAFE: only selects the pubkey_hash this node stamps onto shares it
// mints from broken-credential submissions; it touches nothing on the
// sharechain (validation / codec / PPLNS unchanged).
inline bool set_operator_identity_from_address(Redistributor& redistributor,
                                               const std::string& address,
                                               const core::CoinAddressAcceptance& acc)
{
    if (address.empty())
        return false;
    std::vector<unsigned char> script;
    if (core::classify_address_for_coin(address, acc, script) != core::AddressCoinMatch::Own)
        return false;  // foreign-coin / undecodable: never arm a misdirected identity
    // Script shape -> type (redistribute_pick_of: 0 P2PKH, 1 P2WPKH, 2 P2SH),
    // paid back as the same script by the fallback closure in main_dgb.cpp
    // (redistribute_script_of).
    const auto pick = redistribute_pick_of(script);
    if (!pick)
        return false;  // a P2WSH / P2TR program: not representable here
    redistributor.set_operator_identity(pick->pubkey_hash, pick->pubkey_type);
    return true;
}

// The donation's pick for a share of `share_version`, the script python
// p2pool-dgb pays the donation weight to (PoolConfig::get_donation_script):
//   V35 and before: DONATION_SCRIPT, the forrestv P2PK (4104ffd0...ac,
//     p2pool-dgb-scrypt data.py DONATION_SCRIPT). A payout to its key's P2PKH
//     address (donation_script_to_address) is merged into that output
//     (generate_transaction: amounts[donation_address] -> DONATION_SCRIPT;
//     pplns_payout_split.hpp), so the pick is that P2PKH: hash160 of the
//     pubkey, type 0.
//   V36: COMBINED_DONATION_SCRIPT, the P2SH 1-of-2 (a914 8c62..85 87): its
//     hash, type 2.
inline RedistributeResult donation_pick_for(int64_t share_version)
{
    const std::vector<unsigned char> ds = PoolConfig::get_donation_script(share_version);
    if (auto p2sh = redistribute_pick_of(ds))
        return *p2sh;
    RedistributeResult r;
    if (ds.size() >= 3 && ds.back() == 0xac && ds[0] == ds.size() - 2) {
        CHash160()
            .Write(std::span<const unsigned char>(ds.data() + 1, ds.size() - 2))
            .Finalize(std::span<unsigned char>(r.pubkey_hash.data(), 20));
        r.pubkey_type = 0;
    }
    return r;
}

// The payout script of a job with no payout under a --redistribute policy,
// as LTC's (main_ltc.cpp pick_locked): the policy's pick, paid as its own
// script type; no pick (no operator identity, nothing in the window) or a
// type a share cannot carry: the donation (donation_pick_for the version of
// the share at `best`, else V35's), never the zero key. A donate term pays
// the same donation. The tracker must be read-guarded by the caller.
inline std::vector<unsigned char> redistribute_payout_script(Redistributor& redistributor, ShareTracker& tracker,
                                                             const uint256& best)
{
    int64_t version = 35;
    if (!best.IsNull() && tracker.chain.contains(best))
        tracker.chain.get_share(best).invoke(
            [&](auto* obj) { version = static_cast<int64_t>(std::remove_pointer_t<decltype(obj)>::version); });
    const RedistributeResult donation = donation_pick_for(version);
    redistributor.set_donation_identity(donation.pubkey_hash, donation.pubkey_type);
    RedistributeResult r = redistributor.pick(tracker, best);
    if (r.pubkey_hash.IsNull() || r.pubkey_type > 2)
        r = donation;
    return redistribute_script_of(r);
}

} // namespace dgb