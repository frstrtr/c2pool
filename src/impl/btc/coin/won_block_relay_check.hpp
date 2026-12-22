// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The last check on a rebuilt won block before it is relayed to the Bitcoin
// network. A BTC share hash is the SHA256d of its block header. The rebuilt
// header must hash to the share it was rebuilt from (the header the share's
// proof of work covers), carry the bits the network requires on its parent,
// meet the target of those bits, and carry a time after the median time past
// of its parent.

#include <atomic>
#include <memory>
#include <cstdint>
#include <functional>
#include <iomanip>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>

namespace btc
{
namespace coin
{

/// Returns "" when the block may be relayed, else why it may not.
/// `block`: the serialized block (80-byte header first). `share_hash`: the
/// share the block was rebuilt from. `expected_bits`: the network's bits for
/// a block on the header's previous block (nullopt: unknown).
inline std::string won_block_relay_check(std::span<const unsigned char> block,
                                         const uint256& share_hash,
                                         std::optional<uint32_t> expected_bits)
{
    auto hex32 = [](uint32_t v) {
        std::ostringstream os;
        os << "0x" << std::hex << std::setw(8) << std::setfill('0') << v;
        return os.str();
    };
    if (block.size() < 80)
        return "block shorter than its 80-byte header";
    if (!expected_bits)
        return "the network's bits for its parent are unknown";
    const uint32_t bits = static_cast<uint32_t>(block[72])
                        | (static_cast<uint32_t>(block[73]) << 8)
                        | (static_cast<uint32_t>(block[74]) << 16)
                        | (static_cast<uint32_t>(block[75]) << 24);
    if (bits != *expected_bits)
        return "header bits " + hex32(bits) + " are not the network's " + hex32(*expected_bits);
    const uint256 hash = Hash(block.first(80));
    if (hash != share_hash)
        return "header hash " + hash.GetHex().substr(0, 16) + " is not the share hash "
             + share_hash.GetHex().substr(0, 16);
    const uint256 target = chain::bits_to_target(*expected_bits);
    if (target.IsNull() || !(hash <= target))
        return "header hash " + hash.GetHex().substr(0, 16) + " does not meet the target of "
             + hex32(*expected_bits);
    return {};
}

/// The median-time-past rule for a block about to be relayed: a header time at
/// or before the median time past of its parent (Core
/// ContextualCheckBlockHeader, "time-too-old") refuses the relay. A median
/// that is unknown here (nullopt: the 11-header window at and below the parent
/// is not held, as after a cold start or a checkpoint, or is not one linked
/// run, or the parent is not known to the header chain here) does not refuse:
/// the block is relayed and that is logged,
/// throttled (the first 3, then every 10th). Only the relay of the block is
/// gated: the share itself is not touched. Returns "" when the block may be
/// relayed.
inline std::string won_block_time_check(std::span<const unsigned char> block,
                                        std::optional<int64_t> parent_median_time)
{
    if (block.size() < 80)
        return "block shorter than its 80-byte header";
    if (!parent_median_time) {
        static std::atomic<uint64_t> unknown{0};
        const uint64_t n = ++unknown;
        if (n <= 3 || n % 10 == 0)
            LOG_WARNING << "[EMB-BTC] won block relayed without the median-time-past check: the"
                           " median time past of its parent is unknown here (its 11-header"
                           " window is not held or not linked, or the parent is not known"
                           " here) (#" << n << ")";
        return {};
    }
    const int64_t time = static_cast<int64_t>(static_cast<uint32_t>(block[68])
                                              | (static_cast<uint32_t>(block[69]) << 8)
                                              | (static_cast<uint32_t>(block[70]) << 16)
                                              | (static_cast<uint32_t>(block[71]) << 24));
    if (time <= *parent_median_time)
        return "header time " + std::to_string(time) + " is not after the median time past "
             + std::to_string(*parent_median_time) + " of its parent";
    return {};
}

/// Wrap a won-block reconstructor so a rebuilt block that fails `check` (a
/// won_block_relay_check / won_block_time_check binding) is dropped before
/// either sink: the wrapper returns nullopt and logs why. `check` returns "" to
/// pass. The refusal log is throttled like the found-block refusal log (the
/// first 3, then every 10th, each with its refusal number).
template <typename Reconstructor>
Reconstructor with_relay_check(
    Reconstructor inner,
    std::function<std::string(const uint256&, const std::vector<unsigned char>&)> check)
{
    auto refusals = std::make_shared<std::atomic<uint64_t>>(0);
    return [inner = std::move(inner), check = std::move(check), refusals](const uint256& share_hash)
        -> decltype(inner(share_hash)) {
        auto blk = inner(share_hash);
        if (!blk)
            return blk;
        const std::string why = check ? check(share_hash, blk->first)
                                      : std::string("no relay check bound");
        if (why.empty())
            return blk;
        const uint64_t n = ++*refusals;
        if (n <= 3 || n % 10 == 0)
            LOG_ERROR << "[EMB-BTC] won-block " << share_hash.GetHex().substr(0, 16)
                      << " REFUSED before relay -- " << why
                      << " -- block NOT relayed down either path, NOT recorded (refusal #" << n << ")";
        return std::nullopt;
    };
}

} // namespace coin
} // namespace btc
