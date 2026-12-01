// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The stratum won-block arm (the submit function main_dgb gives
// DGBWorkSource): the block goes to the coin P2P peer(s) and to digibyted's
// submitblock at once, neither waiting on the other. The P2P relay is handed
// to the coin P2P thread (post_p2p); submitblock, which blocks for as long as
// the daemon takes, runs on its own thread (post_rpc). The caller returns at
// once, so the merged (DOGE) check that follows it in the work source is not
// held either. The sharechain arm (block_broadcast.hpp) relays first and
// submits from the compute thread.

#include <exception>
#include <functional>
#include <string>
#include <utility>
#include <vector>

#include <btclibs/span.h>
#include <btclibs/util/strencodings.h>
#include <core/log.hpp>

namespace dgb
{
namespace coin
{

struct StratumWonBlock
{
    /// Hand the block to the coin P2P thread; false = no P2P sink.
    std::function<bool(const std::vector<unsigned char>&)> post_p2p;
    /// Run a job on the submitblock thread; false = none.
    std::function<bool(std::function<void()>)> post_rpc;
    /// submitblock (blocking), run by the job post_rpc was given.
    std::function<bool(const std::string& block_hex)> rpc_submit;
    /// The submitblock result, on the submitblock thread (optional).
    std::function<void(bool ok)> on_rpc_done;
};

struct StratumWonBlockSent
{
    bool p2p = false;   // the relay was handed to the P2P thread
    bool rpc = false;   // the submitblock job was started
    bool any() const { return p2p || rpc; }
};

inline StratumWonBlockSent send_stratum_won_block(const StratumWonBlock& d,
                                                  const std::vector<unsigned char>& block_bytes)
{
    StratumWonBlockSent r;
    if (d.post_p2p) {
        try {
            r.p2p = d.post_p2p(block_bytes);
        } catch (const std::exception& e) {
            LOG_ERROR << "[DGB-STRATUM-BLOCK] P2P relay post threw: " << e.what();
        }
    }
    if (d.post_rpc && d.rpc_submit) {
        auto job = [hex = HexStr(Span<const unsigned char>(block_bytes.data(), block_bytes.size())),
                    submit = d.rpc_submit, done = d.on_rpc_done]() {
            bool ok = false;
            try {
                ok = submit(hex);
            } catch (const std::exception& e) {
                LOG_ERROR << "[DGB-STRATUM-BLOCK] submitblock threw: " << e.what();
            }
            if (done)
                done(ok);
        };
        try {
            r.rpc = d.post_rpc(std::move(job));
        } catch (const std::exception& e) {
            LOG_ERROR << "[DGB-STRATUM-BLOCK] submitblock post threw: " << e.what();
        }
    }
    return r;
}

} // namespace coin
} // namespace dgb
