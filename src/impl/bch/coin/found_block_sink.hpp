// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// The won-block sink of the share-chain found-block hook, behind the network's
// rules. A share whose hash meets its own header's bits fires the hook, and
// nothing on the sharechain checks those bits against the coin network's. So a
// rebuilt block goes to the broadcaster only when the header chain would accept
// it after its parent (HeaderChain::found_block_refusal). A header chain that is
// not synced refuses nothing: it is not fed, or still in its first sync.
// A won block of our own stratum miners has its own path and does not pass here.

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <core/log.hpp>
#include <core/pack.hpp>

#include "block.hpp"
#include "header_chain.hpp"

namespace bch::coin
{

using FoundBlockSink = std::function<void(const std::vector<unsigned char>&, const std::string&)>;

inline FoundBlockSink make_found_block_sink(HeaderChain& chain, FoundBlockSink broadcast)
{
    auto refused = std::make_shared<std::atomic<uint64_t>>(0);
    FoundBlockSink sink = [&chain, broadcast = std::move(broadcast), refused](
                              const std::vector<unsigned char>& block_bytes, const std::string& block_hex) {
        if (chain.is_synced()) {
            std::string why = "it has no header";
            if (block_bytes.size() >= 80) {
                BlockHeaderType header;
                PackStream ps(std::vector<unsigned char>(block_bytes.begin(), block_bytes.begin() + 80));
                ps >> header;
                why = chain.found_block_refusal(header);
            }
            if (!why.empty()) {
                const uint64_t n = refused->fetch_add(1) + 1;
                if (n <= 3 || n % 10 == 0)
                    LOG_WARNING << "[BCH-POOL] a share's block is not a network block: " << why
                                << " -- not relayed (refusal " << n << ")";
                return;
            }
        }
        broadcast(block_bytes, block_hex);
    };
    return sink;
}

} // namespace bch::coin
