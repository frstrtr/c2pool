// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The DGB sharechain node dials an address again after a dial that ended
// without a socket (dgb::NodeImpl::connect_failed; issue #1837; rides
// dgb_share_test). A real dgb::Node on an io_context that is never run, so
// no dial reaches the network: admin_dial_peer marks the address as being
// dialed (m_pending_outbound, the same set try_connect_peers skips on), and
// connect_failed is what the Factory calls for a refused, timed-out or
// unroutable dial.
//   - after a failed dial the address is dialed again (not "dial already
//     pending");
//   - a failed dial of one address leaves another address's dial pending;
//   - a second failure report for the same address changes nothing.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/dgb/node.hpp>

#include <core/filesystem.hpp>
#include <core/netaddress.hpp>

#include <boost/asio.hpp>

#include <filesystem>
#include <memory>
#include <string>
#include <system_error>
#include <unistd.h>

namespace {

class DgbSharechainRedial : public ::testing::Test
{
protected:
    void SetUp() override
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-1837-dgb-redial-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
        core::filesystem::set_data_dir(m_dir);
        m_config = std::make_unique<dgb::Config>("dgb_1837_test");
        m_config->m_testnet = false;
        m_config->pool()->m_bootstrap_addrs.clear();
        m_node = std::make_unique<dgb::Node>(&m_ioc, m_config.get());
    }
    void TearDown() override
    {
        m_node.reset();
        m_config.reset();
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }

    // The note admin_dial_peer returns; empty when it dialed.
    std::string dial(const std::string& host, uint16_t port)
    {
        const auto r = m_node->admin_dial_peer(host, port);
        EXPECT_TRUE(r.value("ok", false)) << r.dump();
        return r.value("note", std::string());
    }

    boost::asio::io_context m_ioc;
    std::unique_ptr<dgb::Config> m_config;
    std::unique_ptr<dgb::Node> m_node;

private:
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
};

} // namespace

// A dial that failed without a socket: the address is dialed again.
TEST_F(DgbSharechainRedial, AFailedDialIsDialedAgain)
{
    const NetService peer("127.0.0.1", 5024);
    EXPECT_EQ(dial("127.0.0.1", 5024), "") << "the first dial did not go out";
    EXPECT_EQ(dial("127.0.0.1", 5024), "dial already pending");

    m_node->connect_failed(peer);
    EXPECT_EQ(dial("127.0.0.1", 5024), "")
        << "after a failed dial the address stays marked as being dialed: never dialed again";
}

// A failure report for one address leaves the other address's dial
// pending; a second report for the same address changes nothing.
TEST_F(DgbSharechainRedial, AFailedDialClearsOnlyItsOwnAddress)
{
    const NetService a("127.0.0.1", 5024);
    EXPECT_EQ(dial("127.0.0.1", 5024), "");
    EXPECT_EQ(dial("127.0.0.2", 5024), "");

    m_node->connect_failed(a);
    m_node->connect_failed(a);
    EXPECT_EQ(dial("127.0.0.2", 5024), "dial already pending")
        << "a failed dial of another address cleared this one";
    EXPECT_EQ(dial("127.0.0.1", 5024), "");
    EXPECT_EQ(dial("127.0.0.1", 5024), "dial already pending");
}
