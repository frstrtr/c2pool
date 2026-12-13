// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// Turns on the node's /api/explorer surface (http_session.cpp: direct local
// requests only, 404 while off) and installs its answers (explorer_api.hpp). main_dgb.cpp
// calls it when the explorer is on (web.explorer, --explorer/--no-explorer);
// the explorer KAT calls the same function on a test web server.
//
// The references must outlive the web server's requests: main_dgb's are
// run_node-scope objects. The answers run on the io thread (thread_safe_wrap
// posts there once the web server has its io_context).
// ---------------------------------------------------------------------------

#include <core/web_server.hpp>

#include <impl/dgb/coin/explorer_api.hpp>

#include <algorithm>
#include <string>

namespace dgb::coin
{

inline void wire_explorer(core::MiningInterface& mi, const c2pool::dgb::HeaderChain& chain,
                          const ExplorerBlockRing& ring, const Mempool& mempool, const ExplorerNet& net)
{
    const auto* hc = &chain;
    const auto* kept = &ring;
    const auto* mp = &mempool;
    const nlohmann::json unknown_chain = {{"error", "Unknown chain or chain not enabled"}};

    mi.set_explorer_enabled(true);
    mi.set_explorer_chaininfo_fn([hc, kept, net, unknown_chain](const std::string& c) -> nlohmann::json {
        if (!explorer_chain_ok(c))
            return unknown_chain;
        return explorer_getblockchaininfo(*hc, net, *kept);
    });
    mi.set_explorer_blockhash_fn([hc](uint32_t height, const std::string& c) -> std::string {
        if (!explorer_chain_ok(c))
            return {};
        return explorer_getblockhash(*hc, height);
    });
    mi.set_explorer_getblock_fn([hc, kept, net, unknown_chain](const std::string& hash, const std::string& c) -> nlohmann::json {
        if (!explorer_chain_ok(c))
            return unknown_chain;
        return explorer_getblock(*hc, *kept, hash, net);
    });
    mi.set_explorer_mempoolinfo_fn([mp, unknown_chain](const std::string& c) -> nlohmann::json {
        if (!explorer_chain_ok(c))
            return unknown_chain;
        return explorer_getmempoolinfo(*mp);
    });
    mi.set_explorer_rawmempool_fn([mp, unknown_chain](const std::string& c, bool verbose, uint32_t limit) -> nlohmann::json {
        if (!explorer_chain_ok(c))
            return unknown_chain;
        return explorer_getrawmempool(*mp, verbose, limit);
    });
    mi.set_explorer_mempoolentry_fn([mp, net, unknown_chain](const std::string& txid, const std::string& c) -> nlohmann::json {
        if (!explorer_chain_ok(c))
            return unknown_chain;
        return explorer_getmempoolentry(*mp, txid, net);
    });
}

} // namespace dgb::coin
