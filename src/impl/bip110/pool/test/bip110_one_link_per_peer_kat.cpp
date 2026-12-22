// SPDX-License-Identifier: AGPL-3.0-or-later
//
// One link per peer node on bip110: the shared node-level KATs
// (src/pool/test/one_link_per_peer_kat.hpp) through the REAL bip110::pool::Node, plus
// the dial-loop wiring and the kernel timeout text.
//
// FOLDED into the EXISTING allowlisted bip110_peer_info_snapshot_kat target (invoked from its main()).

#include "../node.hpp"
#include "../config_pool.hpp"

#include <pool/node.hpp>
#include <pool/test/one_link_per_peer_kat.hpp>

#include <exception>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>

namespace {

struct Link
{
    using Node    = bip110::pool::Node;
    using Impl    = bip110::pool::NodeImpl;
    using Proto   = bip110::pool::Actual;
    using Config  = bip110::pool::Config;
    using Version = bip110::pool::message_version;
    using Addrme  = bip110::pool::message_addrme;
    static uint32_t version() { return bip110::pool::PoolConfig::ADVERTISED_PROTOCOL_VERSION; }
    static uint16_t p2p_port() { return bip110::pool::PoolConfig::P2P_PORT; }
    static const char* name() { return "bip110"; }
    static std::unique_ptr<Config> make_config()
    {
        auto c = std::make_unique<Config>();
        c->pool()->m_bootstrap_addrs.clear();
        return c;
    }
};

std::string slurp(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

} // namespace

int run_bip110_one_link_per_peer_checks()
{
    int failures = 0;
    auto report = [&](const pool::link::kat::Report& r) {
        for (const auto& f : r.failures) {
            std::cerr << "  FAIL: " << f << "\n";
            ++failures;
        }
    };
    try {
        const auto r = pool::link::kat::run<Link>();
        report(r);
        if (r.checks < 40) {
            std::cerr << "  FAIL: bip110: only " << r.checks << " one-link checks ran\n";
            ++failures;
        }
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: bip110: one-link KAT threw: " << e.what() << "\n";
        ++failures;
    }
    report(pool::link::kat::check_dial_loop_source("bip110", slurp(BIP110_POOL_NODE_SRC)));
    if (pool::parse_net_error(boost::asio::error::timed_out) != pool::link::TIMED_OUT_TEXT) {
        std::cerr << "  FAIL: bip110: timed_out is not rendered as the fixed text\n";
        ++failures;
    }
    std::cout << "one_link_per_peer (bip110): " << (failures == 0 ? "PASS" : "FAIL") << "\n";
    return failures;
}
