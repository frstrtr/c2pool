// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Dash chain-relative share admission seam.
//
// THE PROBLEM THIS CLOSES: dash::verify_version_transition (share_check.hpp) is
// the chain-relative share-type rule, fully KAT-proven in isolation — but
// before this header it had ZERO src/ consumers (the only callers lived in
// test/test_dash_conformance.cpp). btc/dgb carry this coupling LIVE: dgb's
// src/impl/dgb/node.cpp runs share_init_verify() in a parallel phase and then
// applies the chain-relative gates serially as each share is admitted to the
// tracker. Dash had no accept orchestrator at all, so the gate was dead in
// prod. This header is the FIRST src/ consumer: the single, named seam the S8
// dash node run-loop / launcher --run share-receive path calls per incoming
// share. The rule (the parent must be the same share type; desired_version is
// not read) is pinned by the DashConformanceVersionWiring
// wired-path KATs; this seam locks the WIRING boundary the node accept path
// consumes.
//
// Oracle: ref/p2pool-dash/p2pool/data.py — Share.__init__() (step 1, structural
// + PoW) followed by tracker admission running Share.check() (step 2, the
// chain-relative share-type rule).

#include "share.hpp"
#include "share_check.hpp"   // share_init_verify (step 1) + verify_version_transition (step 2)

#include <core/coin_params.hpp>
#include <core/uint256.hpp>

namespace dash
{

// admit_chain_relative — STEP 2 ONLY: the chain-relative share-type rule,
// decoupled from the CPU-bound structural verify. This is the seam the
// node accept path runs AFTER share_init_verify has been computed (typically in
// a parallel scrypt/X11 phase off the io_context — the dgb node.cpp pattern),
// so the chain admission never re-runs PoW. Throws std::invalid_argument on a
// share whose parent has another share type; returns normally when the share
// is admitted.
//
// Extension point: additional chain-relative admission gates (timestamp
// monotonicity, abswork progression, far_share_hash anchoring) compose HERE as
// they are conformance-proven, keeping the node accept path a single call.
// Both live share types (DashShare, DashV36Share); verify_version_transition
// overload-resolves on the share type.
template <typename ShareT, typename ChainT>
    requires is_live_share<ShareT>
inline void admit_chain_relative(const ShareT& share, ChainT& chain,
                                 uint64_t chain_length)
{
    verify_version_transition(share, chain, chain_length);
}

// admit_share — the canonical per-incoming-share admission a Dash node runs in
// its accept path, composing BOTH steps in oracle order:
//   step 0  check_share_type_admitted(...) the one wire type this chain speaks
//   step 1  share_init_verify(...)        structural + X11 PoW, coin-param-relative
//   step 2  admit_chain_relative(...)      share-type rule, chain-relative
// Returns the verified share hash (the value share_init_verify computes); throws
// std::invalid_argument on any rejected share. Use this single-call form on the
// serial accept path; use share_init_verify + admit_chain_relative separately
// when the structural verify is hoisted into a parallel phase.
template <typename ShareT, typename ChainT>
    requires is_live_share<ShareT>
inline uint256 admit_share(const ShareT& share, ChainT& chain,
                           const core::CoinParams& params, uint64_t chain_length,
                           bool check_pow = true)
{
    check_share_type_admitted(ShareT::version, params);
    uint256 hash = share_init_verify(share, params, check_pow);
    admit_chain_relative(share, chain, chain_length);
    return hash;
}

} // namespace dash