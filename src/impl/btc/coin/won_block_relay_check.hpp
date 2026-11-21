// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The last check on a rebuilt won block before it is relayed to the Bitcoin
// network. A BTC share hash is the SHA256d of its block header. The rebuilt
// header must hash to the share it was rebuilt from (the header the share's
// proof of work covers), carry the bits the network requires on its parent,
// and meet the target of those bits.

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

/// Wrap a won-block reconstructor so a rebuilt block that fails `check` (a
/// won_block_relay_check binding) is dropped before either sink: the wrapper
/// returns nullopt and logs why. `check` returns "" to pass.
template <typename Reconstructor>
Reconstructor with_relay_check(
    Reconstructor inner,
    std::function<std::string(const uint256&, const std::vector<unsigned char>&)> check)
{
    return [inner = std::move(inner), check = std::move(check)](const uint256& share_hash)
        -> decltype(inner(share_hash)) {
        auto blk = inner(share_hash);
        if (!blk)
            return blk;
        const std::string why = check ? check(share_hash, blk->first)
                                      : std::string("no relay check bound");
        if (why.empty())
            return blk;
        LOG_ERROR << "[EMB-BTC] won-block " << share_hash.GetHex().substr(0, 16)
                  << " REFUSED before relay -- " << why
                  << " -- block NOT relayed down either path, NOT recorded";
        return std::nullopt;
    };
}

} // namespace coin
} // namespace btc
