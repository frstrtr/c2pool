// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// For the LTC think-pipeline tests (share_test): a real ltc::NodeImpl with a
// test-owned io_context standing in for the io thread. run_think() and
// clean_tracker() post their compute phase to the compute thread, which posts
// the IO-phase epilogue to that io_context; settle() runs it until the
// pipeline is idle.

#include <gtest/gtest.h>

#include <boost/asio/io_context.hpp>

#include <chrono>
#include <cstddef>
#include <thread>

namespace ltc_test {

// Run the io_context until no cycle is in flight and nothing is left to run
// for a while: every compute phase has posted its epilogue, every epilogue
// ran, and every think an epilogue posted ran too. `Node` is a test subclass
// of ltc::NodeImpl that exposes m_think_running and m_clean_running.
template <typename Node>
::testing::AssertionResult settle(Node& node, boost::asio::io_context& ioc)
{
    using namespace std::chrono;
    const auto deadline = steady_clock::now() + seconds(60);
    int quiet = 0;
    while (steady_clock::now() < deadline) {
        ioc.restart();
        const std::size_t ran = ioc.poll();
        if (ran == 0 && !node.m_think_running.load() && !node.m_clean_running.load()) {
            if (++quiet >= 40)
                return ::testing::AssertionSuccess();
        } else {
            quiet = 0;
        }
        std::this_thread::sleep_for(milliseconds(5));
    }
    return ::testing::AssertionFailure() << "think/clean pipeline did not go idle in 60 s";
}

} // namespace ltc_test
