// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// For the BCH think-pipeline tests (bch_embedded_block_broadcast_test): a real
// bch::NodeImpl with a test-owned io_context standing in for the io thread.
// run_think() and clean_tracker() post their compute phase to the compute
// thread, which posts the IO-phase epilogue to that io_context; settle() runs
// it until the pipeline is idle. Port of src/impl/ltc/test/
// think_pipeline_settle.hpp (no GTest in the bch test tree: it returns bool).

#include <boost/asio/io_context.hpp>

#include <chrono>
#include <cstddef>
#include <thread>

namespace bch_test {

// Run the io_context until no cycle is in flight and nothing is left to run
// for a while: every compute phase has posted its epilogue, every epilogue
// ran, and every think an epilogue posted ran too. `Node` is a test subclass
// of bch::NodeImpl with think_running() and clean_running(). False: the
// pipeline did not go idle in 60 s. A handler that throws out of the
// io_context throws out of settle().
template <typename Node>
bool settle(Node& node, boost::asio::io_context& ioc)
{
    using namespace std::chrono;
    const auto deadline = steady_clock::now() + seconds(60);
    int quiet = 0;
    while (steady_clock::now() < deadline) {
        ioc.restart();
        const std::size_t ran = ioc.poll();
        if (ran == 0 && !node.think_running() && !node.clean_running()) {
            if (++quiet >= 40)
                return true;
        } else {
            quiet = 0;
        }
        std::this_thread::sleep_for(milliseconds(5));
    }
    return false;
}

} // namespace bch_test
