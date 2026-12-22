// src/core/author_fee.hpp
//
// Single source of truth for the built-in author/dev donation policy shared by
// every coin lane: 0.5%, and on BTC, BCH and DGB 0.1% for a share below V36
// (default_author_fee_pct). The percent → u16 conversion is the p2pool oracle
// math perfect_round(65535 * pct / 100), hoisted here so DASH / LTC / BTC /
// DGB / BCH / BIP110 all share ONE formula and one constant instead of
// scattered hardcoded literals.
#ifndef C2POOL_CORE_AUTHOR_FEE_HPP
#define C2POOL_CORE_AUTHOR_FEE_HPP

#include <cmath>
#include <cstdint>
#include <optional>

namespace core {

// Built-in author/dev donation default, in percent. 0.5% → u16 328.
constexpr double kAuthorFeeDefaultPct = 0.5;

// round(65535 * pct / 100), clamped to the u16 field — the oracle's
// math.perfect_round(65535*donation_percentage/100) (p2pool work.py).
inline uint16_t donation_percent_to_u16(double pct)
{
    if (pct <= 0.0)   return 0;
    if (pct >= 100.0) return 65535;
    const double v = 65535.0 * pct / 100.0;
    const uint64_t r = static_cast<uint64_t>(v + 0.5);
    return r > 65535 ? 65535 : static_cast<uint16_t>(r);
}

// The donation of a share minted for work the node cannot attribute to a
// payout address (--redistribute split): the share pays the node owner, and
// PPLNS gives (65535 - donation)/65535 of its weight to the owner and
// donation/65535 to the donation script, on the parent chain and on every
// merged chain. 32768 of 65535: half (the field is out of 65535, an odd
// number: 32768 to the donation, 32767 to the owner). It replaces the node's
// --give-author donation on such a share, it is not added to it.
constexpr uint16_t kSplitShareDonation = 32768;

// The built-in donation of a share below V36, in percent: 0.1% → u16 66.
// Such a share pays its donation to the upstream author's own key
// (core::donation::get_donation_script); BTC, BCH and DGB mint them.
constexpr double kAuthorFeePreV36DefaultPct = 0.1;

// The first share version whose built-in donation is kAuthorFeeDefaultPct:
// the version from which get_donation_script pays the combined script.
constexpr int64_t kAuthorFeeDefaultFromVersion = 36;

// The built-in donation of a share of `share_version` (BTC, BCH, DGB with no
// --give-author): kAuthorFeePreV36DefaultPct below V36, kAuthorFeeDefaultPct
// from V36 on. The network's vote moves the version a node mints, so the
// donation moves with it, from the first V36 share. DASH, LTC (and the DOGE
// merged on it) and BIP110 use kAuthorFeeDefaultPct for every share.
inline double default_author_fee_pct(int64_t share_version)
{
    return share_version >= kAuthorFeeDefaultFromVersion ? kAuthorFeeDefaultPct
                                                         : kAuthorFeePreV36DefaultPct;
}

// The author donation of a share of `share_version`, in percent: the one the
// operator set (--give-author, money.give_author_pct) for every version, else
// default_author_fee_pct(share_version).
inline double author_fee_pct(const std::optional<double>& give_author_pct, int64_t share_version)
{
    return give_author_pct ? *give_author_pct : default_author_fee_pct(share_version);
}

// author_fee_pct as the share's u16 donation field.
inline uint16_t author_fee_u16(const std::optional<double>& give_author_pct, int64_t share_version)
{
    return donation_percent_to_u16(author_fee_pct(give_author_pct, share_version));
}

// The donation of a share minted from a job: the job's own when its payout
// decision set one (a split job, kSplitShareDonation), else --give-author's,
// round(65535 * pct / 100) as the LTC lane computes it. The job's ref_hash
// and the share minted from the job both take it from here: they must agree
// (the ref_hash commits to the share's donation).
inline uint16_t job_share_donation(const std::optional<uint16_t>& job_donation, double give_author_pct)
{
    return job_donation ? *job_donation
                        : static_cast<uint16_t>(std::round(65535.0 * give_author_pct / 100.0));
}

// job_share_donation where the node's donation follows the share version
// (DGB): the job's own, else author_fee_u16(give_author_pct, share_version).
// The job's ref_hash and its share both pass the version the job mints.
inline uint16_t job_share_donation(const std::optional<uint16_t>& job_donation,
                                   const std::optional<double>& give_author_pct, int64_t share_version)
{
    return job_donation ? *job_donation : author_fee_u16(give_author_pct, share_version);
}

// job_share_donation as a percent: what the job's share target (the dust cap
// on the miner's expected payout) is sized with.
inline double job_share_donation_pct(const std::optional<uint16_t>& job_donation, double give_author_pct)
{
    return job_donation ? *job_donation * 100.0 / 65535.0 : give_author_pct;
}

} // namespace core

#endif // C2POOL_CORE_AUTHOR_FEE_HPP
