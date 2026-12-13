// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Found-block verdict for a parent (LTC) block in RPC mode
/// (--no-embedded-ltc). The node has no embedded header chain then, so the
/// verdict (ltc::coin::found_block::parent_verdict, the same rule as the
/// embedded node's) reads litecoind's best chain instead: getblockcount for
/// the tip, getblockhash for the block at a height, getblockheader for a
/// known block's height (on any branch) and whether it is on the best chain.
/// A call that fails (daemon down, -5 "Block not found", -8 "Block height out
/// of range") reads as "not known".
/// When the daemon cannot tell, the verdict stays pending (0). It is never
/// confirmed just because the daemon answered.
///
/// TELEMETRY ONLY, like every found-block verdict: it never gates a submit,
/// a relay or a payout.
///
/// The calls go in as functions so the KAT
/// (src/impl/ltc/test/found_block_rpc_view_test.cpp) can stand in for
/// litecoind; main_ltc.cpp binds them to NodeRPC.

#include <core/uint256.hpp>
#include <impl/ltc/coin/found_block_verify.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <optional>

namespace ltc {
namespace coin {
namespace found_block {

/// The daemon calls a verdict needs, each returning the JSON-RPC result (or
/// throwing on an RPC/transport error).
struct RpcLookups {
    std::function<nlohmann::json()> getblockcount;
    std::function<nlohmann::json(uint32_t)> getblockhash;
    std::function<nlohmann::json(const uint256&)> getblockheader;
};

/// A ChainView over the daemon's best chain. The tip is read once per view,
/// so one verdict sees one tip.
inline ChainView rpc_chain_view(RpcLookups rpc)
{
    auto calls = std::make_shared<RpcLookups>(std::move(rpc));
    auto tip = std::make_shared<std::optional<std::optional<uint32_t>>>();
    auto read_tip = [calls, tip]() -> std::optional<uint32_t> {
        if (!tip->has_value()) {
            std::optional<uint32_t> t;
            try {
                const auto r = calls->getblockcount();
                if (r.is_number_integer() && r.get<int64_t>() >= 0)
                    t = static_cast<uint32_t>(r.get<int64_t>());
            } catch (...) {}
            *tip = t;
        }
        return **tip;
    };
    ChainView v;
    v.height_of = [calls](const uint256& h) -> std::optional<uint32_t> {
        try {
            const auto r = calls->getblockheader(h);
            if (r.is_object() && r.contains("height") && r["height"].is_number_integer()
                && r["height"].get<int64_t>() >= 0)
                return static_cast<uint32_t>(r["height"].get<int64_t>());
        } catch (...) {}
        return std::nullopt;
    };
    v.hash_at = [calls](uint32_t height) -> std::optional<uint256> {
        try {
            const auto r = calls->getblockhash(height);
            if (r.is_string()) {
                uint256 h;
                h.SetHex(r.get<std::string>());
                return h;
            }
        } catch (...) {}
        return std::nullopt;
    };
    v.tip_height = [read_tip]() { return read_tip().value_or(0); };
    v.has_tip = [read_tip]() { return read_tip().has_value(); };
    return v;
}

/// >0 confirmed (confirmations), <0 orphaned, 0 pending.
///
/// litecoind's own answer for the block comes first (getblockheader). When
/// it knows the hash, its height and its best-chain flag decide, not the
/// record's height (in RPC mode a record can hold the template's height,
/// one above the block's):
///   - on the best chain (confirmations >= 1): confirmed at kDepth
///     confirmations, pending before; never orphaned;
///   - off the best chain (confirmations < 0): orphaned once the best chain
///     is kDepth deep from its height, pending before.
/// Only when the daemon does not know the hash (the block never reached it,
/// or the call failed) is the record's height used, by parent_verdict.
inline int rpc_parent_verdict(RpcLookups rpc, const uint256& hash,
                              std::optional<uint32_t> found_height)
{
    std::optional<uint32_t> daemon_height;
    std::optional<int64_t> confirmations;
    try {
        const auto r = rpc.getblockheader(hash);
        if (r.is_object() && r.contains("height") && r["height"].is_number_integer()
            && r["height"].get<int64_t>() >= 0) {
            daemon_height = static_cast<uint32_t>(r["height"].get<int64_t>());
            if (r.contains("confirmations") && r["confirmations"].is_number_integer())
                confirmations = r["confirmations"].get<int64_t>();
        }
    } catch (...) {}
    if (daemon_height && confirmations) {
        if (*confirmations >= 1)
            return *confirmations >= kDepth
                ? static_cast<int>(std::min<int64_t>(*confirmations, std::numeric_limits<int>::max()))
                : 0;
        if (*confirmations == 0)
            return 0;
        const auto view = rpc_chain_view(std::move(rpc));
        if (!view.has_tip())
            return 0;
        const uint32_t tip = view.tip_height();
        if (tip < *daemon_height)
            return 0;
        return tip - *daemon_height + 1 >= kDepth ? -1 : 0;
    }
    return parent_verdict(rpc_chain_view(std::move(rpc)), hash,
                          daemon_height ? daemon_height : found_height);
}

} // namespace found_block
} // namespace coin
} // namespace ltc
