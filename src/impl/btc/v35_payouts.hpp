// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The payouts of a V34/V35 generation transaction, as the reference
// implementation builds them (jtoomim/p2pool@ece15b03f data.py
// generate_transaction):
//   amounts[a] = subsidy * (199 * weight[a]) // (200 * total_weight)  (:259)
//       a = the share's address string (WeightsSkipList.get_delta, :673)
//   amounts[finder] += subsidy // 200, finder = the share's own string (:264-269)
//   amounts[donation_address] += subsidy - sum(amounts)                (:271-274)
//   dests = sorted(amounts, key=(a == donation_address, amounts[a], a))[-4000:]
//                                                                      (:285-286)
//   outputs: (address_to_script2(a), amounts[a]) for each dest with a nonzero
//            amount other than the donation, in that order; then the
//            donation output (DONATION_SCRIPT, amounts[donation_address])
//                                                                      (:334-337)
// So at most 3999 payouts precede the donation, equal amounts are ordered by
// the address string's bytes, and each string is its own output.
//
// Keys: v35_weight_key(string) for V34/V35 shares; any other key is a script,
// read as its canonical address (v35_script_to_address), the string the
// reference derives from such a share's pubkey_hash.
//
// padding_bugfix: the reference prints bech32 programs with '{:040x}' once its
// process-wide flag is set (load_share of a type >= 35 share, data.py:50-53;
// think() while the best share is V35, data.py:853), else '{:x}'. Here it is
// the version of the share whose generation transaction is built: true for
// V35, false for V34.
// ---------------------------------------------------------------------------

#include <impl/btc/v35_address.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace btc {

inline constexpr std::size_t V35_MAX_DESTS = 4000;   // [-4000:], the donation one of them

struct V35Payouts {
    // (script, amount) in coinbase order; the donation output follows them.
    std::vector<std::pair<std::vector<unsigned char>, uint64_t>> payouts;
    // The address string of each payout, in the same order.
    std::vector<std::string> payout_addresses;
    uint64_t donation_amount{0};
};

/// The canonical key of a weight-map key: tagged keys as they are, a script
/// as the tagged key of its canonical address (itself when it has none).
inline std::vector<unsigned char> v35_canonical_key(const std::vector<unsigned char>& k, const V35AddressNet& net)
{
    if (k.empty() || is_v35_weight_key(k))
        return k;
    const std::string a = v35_script_to_address(k, net);
    return a.empty() ? k : v35_weight_key(a);
}

/// Throws std::invalid_argument where the reference raises (a payout string
/// with no script, payouts above the subsidy): the share is invalid.
inline V35Payouts v35_payouts(const std::map<std::vector<unsigned char>, uint288>& weights,
                              const uint288& total_weight,
                              uint64_t subsidy,
                              const std::vector<unsigned char>& finder_key,
                              const V35AddressNet& net,
                              const std::string& donation_address,
                              bool padding_bugfix = true)
{
    std::map<std::vector<unsigned char>, uint288> keyed;
    for (const auto& [k, w] : weights)
        keyed[v35_canonical_key(k, net)] += w;

    std::map<std::vector<unsigned char>, uint64_t> amounts;
    if (!keyed.empty()) {
        if (total_weight.IsNull())
            throw std::invalid_argument("V35 payouts: zero total weight");
        const uint288 den = total_weight * 200;
        for (const auto& [k, w] : keyed)
            amounts[k] = (uint288(subsidy) * (w * 199) / den).GetLow64();
    }
    amounts[v35_canonical_key(finder_key, net)] += subsidy / 200;

    const std::vector<unsigned char> donation_key = v35_weight_key(donation_address);
    uint64_t others = 0;
    for (const auto& [k, a] : amounts)
        if (k != donation_key)
            others += a;
    if (others > subsidy)
        throw std::invalid_argument("V35 payouts: payouts exceed the subsidy");

    V35Payouts out;
    out.donation_amount = subsidy - others;

    std::vector<std::pair<std::vector<unsigned char>, uint64_t>> dests;
    dests.reserve(amounts.size());
    for (const auto& [k, a] : amounts)
        if (k != donation_key && a > 0)
            dests.emplace_back(k, a);
    std::sort(dests.begin(), dests.end(), [](const auto& x, const auto& y) {
        if (x.second != y.second) return x.second < y.second;
        return x.first < y.first;   // the tag, then the string's bytes
    });
    if (dests.size() > V35_MAX_DESTS - 1)
        dests.erase(dests.begin(), dests.end() - static_cast<std::ptrdiff_t>(V35_MAX_DESTS - 1));

    out.payouts.reserve(dests.size());
    out.payout_addresses.reserve(dests.size());
    for (auto& [k, a] : dests) {
        if (is_v35_weight_key(k)) {
            const std::string addr = v35_key_address(k);
            auto script = v35_address_to_script(addr, net, padding_bugfix);
            if (!script)
                throw std::invalid_argument("V35 payouts: address is not payable on this network");
            out.payouts.emplace_back(std::move(*script), a);
            out.payout_addresses.push_back(addr);
        } else {
            out.payouts.emplace_back(k, a);
            out.payout_addresses.emplace_back();
        }
    }
    return out;
}

} // namespace btc
