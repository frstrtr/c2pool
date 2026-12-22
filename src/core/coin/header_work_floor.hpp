// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// core::coin::header_work_floor -- how much total work a chain of headers from
// a coin peer needs before a header chain stores it. Matches Bitcoin Core
// 52562c954, net_processing.cpp:2881-2889 and :3014-3022:
//
//   the tip's total work less min(144 * the tip block's work, that total work),
//   and at least the minimum chain work (chainparams nMinimumChainWork).
//
// Two parts:
//   header_work_floor()  the total work a chain needs;
//   HeaderBatchWork      the rule over one headers message.
//
// A refused header is ignored; the peer is not penalised for it. A proof of
// work that misses its nBits is misbehaviour (bad_proof()).
//
// A header chain asks it beside its own rules (nBits, times, proof of work),
// for a headers message, a compact block and a block.
// ---------------------------------------------------------------------------

#include <core/uint256.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace core
{
namespace coin
{

/// Core's buffer: blocks of work a chain may be behind the tip.
inline constexpr uint32_t HEADER_WORK_BUFFER_BLOCKS = 144;

/// The total work a chain of headers needs to be stored.
///   tip_work        total work of the best chain
///   tip_proof       work of its tip block
///   min_chain_work  total work a synced chain is known to have (Core
///                   nMinimumChainWork), counted from the same root as
///                   tip_work; 0 for a chain rooted at a recent checkpoint
/// 0 (no floor) while tip_work is below min_chain_work.
/// A network that allows minimum-difficulty blocks has no floor: its caller gives
/// HeaderBatchWork a floor of 0 and does not ask this function (min_chain_work 0
/// still gives the tip's work less the buffer).
inline uint256 header_work_floor(const uint256& tip_work, const uint256& tip_proof,
                                 const uint256& min_chain_work,
                                 uint32_t buffer_blocks = HEADER_WORK_BUFFER_BLOCKS)
{
    if (tip_work < min_chain_work)
        return uint256::ZERO;
    uint256 buffer = tip_proof;
    buffer *= buffer_blocks;
    uint256 floor = uint256::ZERO;
    if (tip_work > buffer) {
        floor = tip_work;
        floor -= buffer;
    }
    return floor < min_chain_work ? min_chain_work : floor;
}

/// The rule over one headers message. Ask allows() for the headers in order,
/// each one that is not stored yet and whose parent is. When it refuses a
/// header, the headers on top of it have no stored parent.
///
/// `headers` must outlive the object and not change. Header needs
/// m_previous_block.
template <typename Headers>
class HeaderBatchWork
{
public:
    HeaderBatchWork(const Headers& headers, const uint256& floor)
        : m_headers(headers), m_floor(floor)
    {
    }
    HeaderBatchWork(const Headers&&, const uint256&) = delete;   // would dangle

    /// May headers[i] be stored?
    ///   parent_work  total work of its stored parent
    ///   hash_of      header -> block hash (what m_previous_block names)
    ///   proof_of     header -> work its nBits claim (0 for invalid nBits)
    ///   pow_ok       index k -> headers[k]'s proof of work meets its nBits
    /// True when the parent already has the work, or when the headers linked
    /// from headers[i] on reach it. pow_ok runs only when the claimed work is
    /// enough: on the headers that claim the most first, until the proven work
    /// is enough. The caller still checks every header it stores.
    template <typename HashOf, typename ProofOf, typename PowOk>
    bool allows(std::size_t i, const uint256& parent_work, HashOf&& hash_of, ProofOf&& proof_of, PowOk&& pow_ok)
    {
        if (i < m_allowed_end || parent_work >= m_floor)
            return true;
        uint256 work = parent_work;
        std::vector<std::pair<uint256, std::size_t>> claims;
        std::size_t end = i;
        do {
            claims.emplace_back(proof_of(m_headers[end]), end);
            work += claims.back().first;
            ++end;
        } while (work < m_floor && end < m_headers.size()
                 && m_headers[end].m_previous_block == hash_of(m_headers[end - 1]));
        if (work < m_floor) {
            ++m_refused;
            return false;
        }
        std::stable_sort(claims.begin(), claims.end(),
                         [](const auto& a, const auto& b) { return a.first > b.first; });
        work = parent_work;
        for (const auto& [proof, k] : claims) {
            if (work >= m_floor)
                break;
            if (!pow_ok(k)) {
                ++m_refused;
                ++m_bad_proof;
                return false;
            }
            work += proof;
        }
        m_allowed_end = end;
        return true;
    }

    /// Chains refused so far (each counts once, at its first header).
    std::size_t refused() const { return m_refused; }

    /// Those of them refused because pow_ok said no. Misbehaviour only when the
    /// peer supplied that proof of work.
    std::size_t bad_proof() const { return m_bad_proof; }

private:
    const Headers& m_headers;
    const uint256  m_floor;
    std::size_t    m_allowed_end{0};
    std::size_t    m_refused{0};
    std::size_t    m_bad_proof{0};
};

} // namespace coin
} // namespace core
