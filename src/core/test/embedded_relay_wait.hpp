// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// A block taken on an embedded node (MiningInterface::submit_block with no
// daemon RPC) is relayed on a detached thread that logs after the relay
// (core/web_server.cpp). A test process that exits while that thread logs
// aborts in boost.log's thread-local storage. So a test that takes a block on
// an embedded node waits for the thread before it ends.
//
// The thread's callable holds a copy of the relay callback, and with it the
// token below, until after its last log line: once the MiningInterface's own
// copy is dropped, the token is free exactly when the thread is done.
// ---------------------------------------------------------------------------

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <thread>

namespace c2pool_test {

struct EmbeddedRelayToken {
    /// Blocks relayed; the shared count is the token.
    std::shared_ptr<std::atomic<int>> relays = std::make_shared<std::atomic<int>>(0);

    /// The relay callback for MiningInterface::set_on_block_relay.
    std::function<void(const std::string&)> callback() const
    {
        return [n = relays](const std::string&) { ++*n; };
    }

    /// After the MiningInterface's copy is dropped (set_on_block_relay(nullptr)
    /// or the interface destroyed): true once this holds the only reference,
    /// false if the relay thread still holds it after `limit`.
    bool wait_released(std::chrono::milliseconds limit = std::chrono::seconds(5)) const
    {
        const auto until = std::chrono::steady_clock::now() + limit;
        while (relays.use_count() > 1) {
            if (std::chrono::steady_clock::now() >= until)
                return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return true;
    }
};

} // namespace c2pool_test
