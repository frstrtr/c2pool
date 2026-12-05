// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// dgb::coin::ParentRules -- the network's rules for a block on each of the
// newest headers, and the share-chain found-block hook behind them.
//
// A share whose Scrypt hash meets its own header's bits fires the tracker's
// found-block hook, which rebuilds the block, relays it to the coin peer,
// submits it and records it. The bits are the share's own: nothing on the
// sharechain checks them against the coin network's. check_found_block
// dispatches such a share only when its header is one the network can accept
// after its parent:
//   - the header names the Scrypt algo;
//   - the parent is a known recent header: of the header chain, or of a fork
//     branch it holds aside;
//   - the bits are the network's Scrypt bits after that parent (MultiShield V4);
//   - the time is after the parent's median time past (when it is known).
// A block our own stratum miners won is always dispatched: it was already
// relayed (stratum_won_block.hpp) and must be recorded, also when the tip
// changed under it.
//
// The header chain belongs to the io thread and the hook fires on the thread
// that verified the share, so the io thread publishes the rules (publish) and
// the hook reads the published copy (check). A published parent stays known
// after a tip switch, until KEEP newer ones are published.
// ---------------------------------------------------------------------------

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>

#include <core/log.hpp>
#include <core/uint256.hpp>

#include "block.hpp"            // SmallBlockHeaderType
#include "dgb_block_algo.hpp"   // is_scrypt_header
#include "header_chain.hpp"     // c2pool::dgb::HeaderChain
#include "header_ingest.hpp"    // c2pool::dgb::ForkBuffer

namespace dgb
{
namespace coin
{

class ParentRules
{
public:
    // The newest headers published of the chain, and of the fork branch.
    static constexpr std::size_t DEPTH = 7;
    // Parents kept, the newest published last.
    static constexpr std::size_t KEEP = 32;
    // Our own won blocks kept.
    static constexpr std::size_t MAX_OWN = 64;

    enum class Verdict
    {
        ok,
        no_chain,         // nothing published yet (no header feed)
        not_scrypt,       // the header names another algo
        unknown_parent,   // the parent is not a known recent header, or its bits are not known yet
        wrong_bits,       // not the network's Scrypt bits after the parent
        too_old,          // not after the parent's median time past
    };

    // io thread, after each change of the header chain (`fork`: the branch the
    // header ingest holds aside; empty when there is none).
    void publish(const c2pool::dgb::HeaderChain& chain, const c2pool::dgb::ForkBuffer& fork = {})
    {
        std::vector<c2pool::dgb::ScryptRules> fresh;
        for (std::size_t back = std::min(DEPTH, chain.size()); back-- > 0;)
            fresh.push_back(chain.scrypt_rules_on(chain.size() - 1 - back));
        if (!fork.headers.empty())
            if (const auto at = chain.find_index(fork.parent)) {
                const auto& fh = fork.headers;
                for (std::size_t n = fh.size() - std::min(DEPTH, fh.size()) + 1; n <= fh.size(); ++n)
                    fresh.push_back(chain.scrypt_rules_on(
                        *at, std::vector<c2pool::dgb::HeaderSample>(fh.begin(), fh.begin() + n)));
            }
        std::lock_guard<std::mutex> l(m_mutex);
        for (auto& r : fresh) {
            std::erase_if(m_rules, [&](const auto& k) { return k.parent == r.parent; });
            m_rules.push_back(std::move(r));
        }
        if (m_rules.size() > KEEP)
            m_rules.erase(m_rules.begin(), m_rules.end() - KEEP);
    }

    // A block our own stratum miners won, before its share can be found.
    void note_own(const uint256& share_hash)
    {
        std::lock_guard<std::mutex> l(m_mutex);
        m_own.push_back(share_hash);
        if (m_own.size() > MAX_OWN)
            m_own.pop_front();
    }
    bool is_own(const uint256& share_hash) const
    {
        std::lock_guard<std::mutex> l(m_mutex);
        return std::find(m_own.begin(), m_own.end(), share_hash) != m_own.end();
    }

    Verdict check(const SmallBlockHeaderType& h) const
    {
        uint256 prev_id = h.m_previous_block;
        const auto prev = c2pool::dgb::u256::from_le_bytes(reinterpret_cast<const unsigned char*>(prev_id.begin()));
        std::lock_guard<std::mutex> l(m_mutex);
        if (m_rules.empty())
            return Verdict::no_chain;
        if (!is_scrypt_header(static_cast<int32_t>(h.m_version)))
            return Verdict::not_scrypt;
        for (const auto& r : m_rules) {
            if (!(r.parent == prev))
                continue;
            if (!r.bits)
                return Verdict::unknown_parent;
            if (*r.bits != h.m_bits)
                return Verdict::wrong_bits;
            if (r.median_time && static_cast<int64_t>(h.m_timestamp) <= *r.median_time)
                return Verdict::too_old;
            return Verdict::ok;
        }
        return Verdict::unknown_parent;
    }

private:
    mutable std::mutex m_mutex;
    std::vector<c2pool::dgb::ScryptRules> m_rules;   // the newest published last
    std::deque<uint256> m_own;
};

inline const char* to_string(ParentRules::Verdict v)
{
    switch (v) {
    case ParentRules::Verdict::ok:             return "ok";
    case ParentRules::Verdict::no_chain:       return "no header chain yet";
    case ParentRules::Verdict::not_scrypt:     return "the header does not name the Scrypt algo";
    case ParentRules::Verdict::unknown_parent: return "the parent is not a recent header here";
    case ParentRules::Verdict::wrong_bits:     return "the header's bits are not the network's after its parent";
    case ParentRules::Verdict::too_old:        return "the header's time is not after its parent's median time past";
    }
    return "?";
}

// `on_found` behind the rules: a share whose header fails them is neither
// relayed, submitted nor recorded. Our own won block always passes. With nothing published (no header feed) the
// share is dispatched as before. Refusals are logged: the first 3, then every
// 10th. `header_of` reads the share's header on the hook's thread.
inline std::function<void(const uint256&)>
check_found_block(std::function<void(const uint256&)> on_found, std::shared_ptr<const ParentRules> rules,
                  std::function<std::optional<SmallBlockHeaderType>(const uint256&)> header_of)
{
    auto refused = std::make_shared<std::atomic<uint64_t>>(0);
    std::function<void(const uint256&)> hook = [on_found = std::move(on_found), rules = std::move(rules),
                                                header_of = std::move(header_of), refused](const uint256& share_hash) {
        if (rules->is_own(share_hash)) {
            on_found(share_hash);
            return;
        }
        const auto h = header_of(share_hash);
        const auto v = h ? rules->check(*h) : ParentRules::Verdict::unknown_parent;
        if (v == ParentRules::Verdict::ok || v == ParentRules::Verdict::no_chain) {
            on_found(share_hash);
            return;
        }
        const uint64_t n = refused->fetch_add(1) + 1;
        if (n <= 3 || n % 10 == 0)
            LOG_WARNING << "[DGB-POOL-BLOCK] share " << share_hash.GetHex().substr(0, 16)
                        << " meets its own header bits but is not a network block: " << to_string(v)
                        << " -- not relayed (refusal " << n << ")";
    };
    return hook;
}

} // namespace coin
} // namespace dgb
