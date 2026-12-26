// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/pathb_header_rules.hpp
// Path B: the header fields and the size verdict of a receipt body, the
// carrier's own body included [consensus].
//
//   S2.3 #9 (every receipt) and S1.3 #7 (carriers), one rule set, STRIKE:
//     major == hf_version(h)                    (hf_version_for_height on the lane's network)
//     vote(minor) >= hf_version(h)              (vote(m) = m, minor 0 counts as 1; E-48)
//     timestamp >= median60(P_r branch)         (pathb_branch.hpp timestamp_median_for_child;
//                                                no median below 60 blocks: the rule does not apply; a row of the 60
//                                                not held: asked after the PoW with the median that came with the
//                                                seed, time_rule_after_hash)
//     n_tx <= floor(2 Z(P_r) / w_min); D == floor(log2(n_tx + 1 + X(hf)))
//     body length <= RECEIPT_CAP(hf, P_r)
//   The floor reading (operator ruling): where the node holds P_r verified on its branch without its weight state,
//   Z and Z_lt read Monero's floor min_block_weight(hf of a child of P_r), a lower bound of both medians; a receipt
//   inside the floor's size bounds passes, one outside them is SizeUndecided: DEFER (MissingWeights), never STRIKE
//   or BAN; the exact weights decide it. Only these two size rules read the floor.
//   No clock input: a timestamp ahead of local time is not judged here (the
//   future bound is relay policy P-29).
//
//   S2.3 #1a / #1b / #2 and the frame (K18):
//     a body longer than the receipt I/O buffer (P-10) or a frame longer than
//     the frame I/O buffer (P-11): DROP (no verdict, no token);
//     any other codec refusal: STRIKE (#2: p <= 10000, give_author_bp <= 10000,
//     p + give_author_bp <= 10000 [consensus]; #1b: the rest);
//     a frame above FRAME_CAP at the largest receipt cap among its bodies: STRIKE.
//   admit_codec_then_resolve: #1a / #1b / #2 strictly before #3 / #5 / #15 seed
//     (DEFER + fetch, or BAN the server) and before RandomX.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

#include "pathb_caps.hpp"               // receipt_size_rules, within_receipt_cap
#include "pathb_receipt_admission.hpp"  // AdmitVerdict, Resolve, admit_resolution
#include "pathb_wire_v3.hpp"            // HashingBlob, ReceiptBodyV3, WireError

namespace c2pool::xmr::pathb {

enum class HeaderFault : std::uint8_t {
    None,
    MajorVersion,          // major != hf_version(h)
    MinorVote,             // vote(minor) < hf_version(h), minor 0 counting as 1
    TimestampBelowMedian,  // timestamp < median60(P_r branch)
    TxCount,               // n_tx above floor(2 Z(P_r) / w_min), or no miner tx
    Depth,                 // D != floor(log2(n_tx + 1 + X(hf)))
    OverCap,               // body length above RECEIPT_CAP(hf, P_r)
    SizeUndecided,         // the floor reading: n_tx or the length above the floor's bounds (DEFER, MissingWeights)
};

// Monero's block vote: the minor version, 0 counting as 1.
inline constexpr std::uint64_t block_vote(std::uint64_t minor) noexcept { return minor == 0 ? 1 : minor; }

// The header rules. `hf`: the version Monero requires at the receipt's
// height; `median60`: empty when the branch is below 60 blocks.
inline constexpr HeaderFault header_rules(const HashingBlob& b, std::uint8_t hf,
                                          std::optional<std::uint64_t> median60) noexcept {
    if (b.major != hf) return HeaderFault::MajorVersion;
    if (block_vote(b.minor) < hf) return HeaderFault::MinorVote;
    if (median60.has_value() && b.timestamp < *median60) return HeaderFault::TimestampBelowMedian;
    return HeaderFault::None;
}

// Chain data of the receipt's own P_r branch.
struct HeaderInputs {
    std::uint8_t hf = 0;                    // hf_version(h(r))
    std::optional<std::uint64_t> median60;  // timestamp_median_for_child(P_r)
    std::uint64_t z = 0;                    // Z(P_r): the n_tx rule
    std::uint64_t z_lt = 0;                 // Z_lt(P_r): RECEIPT_CAP
    bool floor = false;                     // z and z_lt are Monero's floor (lower bounds), not P_r's exact values
};

// What the walk down P_r's branch answers: the RandomX seed, and the median of the times of the 60 Monero blocks ending
// at P_r where the walk read all of them. Both come from one walk over the rows: a walk that had to stop keeps the times it
// has, and goes on from the row it stopped at. Made with both parts named, and never read as a bare id: a caller that
// wants the seed alone writes so.
struct SeedAnswer {
    SeedAnswer(const Hash32& seed, std::optional<std::uint64_t> median) : id(seed), median60(median) {}
    Hash32 id;
    std::optional<std::uint64_t> median60;
};
inline std::optional<Hash32> seed_id(const std::optional<SeedAnswer>& a) {
    if (!a) return std::nullopt;
    return a->id;
}
// The time rule for a header whose own row had no median (header_rules judged it without one): the same bound, with the
// median that came with the seed. Asked once the PoW has passed. None: the time passes, or neither read has a median (P_r
// below height 59, or a row that nobody holds under a seed that is known): the rule is not applied. `judged` counts the
// headers whose time was judged here.
inline HeaderFault time_rule_after_hash(const HashingBlob& b, const HeaderInputs& in, const SeedAnswer& s,
                                        std::uint64_t* judged) {
    if (in.median60 || !s.median60) return HeaderFault::None;
    if (judged != nullptr) ++*judged;
    if (b.timestamp < *s.median60) return HeaderFault::TimestampBelowMedian;
    return HeaderFault::None;
}

// The floor reading (operator ruling): Monero floors the effective median at min_block_weight(hf) of the child's
// version and the long-term median at ZONE_V5; for hf 5..16 both equal the lane's zone(hf).
inline constexpr bool floor_matches_zone(std::uint8_t lo, std::uint8_t hi) noexcept {
    for (std::uint8_t hf = lo; hf <= hi; ++hf)
        if (::c2pool::xmr::native::min_block_weight(hf) != zone(hf)
            || ::c2pool::xmr::native::min_block_weight(hf) != CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5)
            return false;
    return true;
}
static_assert(floor_matches_zone(5, 16), "the floor reading: min_block_weight(hf) == zone(hf) == ZONE_V5 for hf 5..16");
// FORK-FUSE: hf 17 (zone(17) = ZONE_V17, min_block_weight(17) = ZONE_V5) stays unimplemented until the two are aligned.
static_assert(::c2pool::xmr::native::MAX_IMPLEMENTED_HF_VERSION < HF_VERSION_FCMP_PLUS_PLUS
                      || floor_matches_zone(HF_VERSION_FCMP_PLUS_PLUS, HF_VERSION_FCMP_PLUS_PLUS),
              "the floor reading: align min_block_weight and zone() at hf 17 before it is implemented");

// The header inputs of a P_r held verified without its weight state, for a child of version `hf`: Z = Z_lt = the
// floor; nullopt at a version FORK-FUSE refuses (hf >= 17) or below the V5 zone.
inline constexpr std::optional<HeaderInputs> header_inputs_floor(std::uint8_t hf, std::optional<std::uint64_t> median60) noexcept {
    if (hf < 5 || hf > ::c2pool::xmr::native::MAX_IMPLEMENTED_HF_VERSION) return std::nullopt;
    const std::uint64_t f = ::c2pool::xmr::native::min_block_weight(hf);
    return HeaderInputs{hf, median60, f, f, true};
}

// #9 / #7: the header rules, then the size rules, then the consensus cap.
// `body_bytes` is the length of the body as received.
inline HeaderFault header_fields(const ReceiptBodyV3& r, std::uint64_t body_bytes, const HeaderInputs& in) {
    if (const HeaderFault f = header_rules(r.blob, in.hf, in.median60); f != HeaderFault::None) return f;
    switch (receipt_size_rules(in.hf, in.z, r.blob.tx_count, r.branch.size())) {
        case SizeRule::Ok: break;
        case SizeRule::TxCount:  // on the floor: no miner tx is exact; n_tx above the floor's bound waits for Z(P_r)
            return in.floor && r.blob.tx_count >= kMinerTxCount ? HeaderFault::SizeUndecided : HeaderFault::TxCount;
        case SizeRule::Depth: return HeaderFault::Depth;  // reads no Z
    }
    if (!within_receipt_cap(in.hf, in.z_lt, body_bytes)) return in.floor ? HeaderFault::SizeUndecided : HeaderFault::OverCap;
    return HeaderFault::None;
}

// The verdict of #9 / #7: none when the row passes, DEFER when the floor leaves a size rule undecided, else STRIKE.
inline constexpr std::optional<AdmitVerdict> header_fields_verdict(HeaderFault f) noexcept {
    if (f == HeaderFault::None) return std::nullopt;
    if (f == HeaderFault::SizeUndecided) return AdmitVerdict::Defer;
    return AdmitVerdict::Strike;
}

// The S2.3 row of a codec outcome.
enum class WireRow : std::uint8_t {
    Decoded,  // no refusal
    Row1a,    // longer than the I/O buffer: DROP
    Row1b,    // parse, version, length, kinds, points, owner_ref iff p > 0: STRIKE
    Row2,     // p, give_author_bp <= 10000 and p + give_author_bp <= 10000: STRIKE
};

inline constexpr WireRow wire_row(WireError e) noexcept {
    switch (e) {
        case WireError::None: return WireRow::Decoded;
        case WireError::FeeRateRange:
        case WireError::GiveAuthorRange:
        case WireError::ShareSum: return WireRow::Row2;
        default: return wire_drop_without_verdict(e) ? WireRow::Row1a : WireRow::Row1b;
    }
}

// #1a / #1b / #2: the codec outcome. None when the body decoded.
inline constexpr std::optional<AdmitVerdict> wire_verdict(WireError e) noexcept {
    if (e == WireError::None) return std::nullopt;
    if (wire_drop_without_verdict(e)) return AdmitVerdict::Drop;
    return AdmitVerdict::Strike;
}

// One received body in S2.3 order: the codec (#1a DROP; #1b / #2 STRIKE), then
// the resolution (#3 / #5 / #15 seed: DEFER, or BAN the server). The resolver
// runs only for a body that decoded: a #1b / #2 refusal costs no fetch and no
// RandomX. verdict empty: the body continues at #4.
struct CodecHead {
    WireError error = WireError::None;
    bool resolved = false;                // the resolver ran
    std::optional<AdmitVerdict> verdict;  // empty: continue at #4
};

template <class ResolveFn>
inline CodecHead admit_codec_then_resolve(const std::uint8_t* data, std::size_t n, const ReceiptLimits& lim,
                                          ReceiptBodyV3& body, ResolveFn&& resolve) {
    CodecHead h;
    h.error = decode_receipt_body_v3(data, n, lim, body);
    h.verdict = wire_verdict(h.error);  // #1a / #1b / #2
    if (h.verdict) return h;
    h.resolved = true;
    const Resolve r = resolve(static_cast<const ReceiptBodyV3&>(body));
    if (r != Resolve::Ready) h.verdict = admit_resolution(r);  // #3 / #5 / #15 seed
    return h;
}

// The frame length against the frame I/O buffer (before parsing) and FRAME_CAP.
inline constexpr std::optional<AdmitVerdict> frame_size_verdict(std::uint64_t frame_bytes,
                                                                std::uint64_t frame_buffer_bytes,
                                                                std::uint64_t frame_cap_bytes) noexcept {
    if (frame_bytes > frame_buffer_bytes) return AdmitVerdict::Drop;
    if (frame_bytes > frame_cap_bytes) return AdmitVerdict::Strike;
    return std::nullopt;
}

}  // namespace c2pool::xmr::pathb
