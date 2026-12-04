// SPDX-License-Identifier: AGPL-3.0-or-later
//
// One link per peer node on bch: the shared node-level KATs
// (src/pool/test/one_link_per_peer_kat.hpp) through the REAL bch::Node, plus
// the dial-loop wiring and the kernel timeout text.
//
// FOLDED into the EXISTING allowlisted bch_embedded_block_broadcast_test target (invoked from its main()).

#include <impl/bch/node.hpp>
#include <impl/bch/messages.hpp>
#include <impl/bch/config.hpp>

#include <pool/node.hpp>
#include <pool/test/one_link_per_peer_kat.hpp>

#include <chrono>
#include <exception>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>

namespace {

struct Link
{
    using Node    = bch::Node;
    using Impl    = bch::NodeImpl;
    using Proto   = bch::Legacy;
    using Config  = bch::Config;
    using Version = bch::message_version;
    using Addrme  = bch::message_addrme;
    static uint32_t version() { return bch::PoolConfig::ADVERTISED_PROTOCOL_VERSION; }
    static uint16_t p2p_port() { return bch::PoolConfig::P2P_PORT; }
    static const char* name() { return "bch"; }
    static std::unique_ptr<Config> make_config()
    {
        auto c = std::make_unique<Config>("bch_onelink_test");
        c->m_testnet = false;
        c->pool()->m_bootstrap_addrs.clear();
        return c;
    }
};

// The pin map (live endpoint -> pin), protected in bch::NodeImpl.
struct PinPeek : bch::NodeImpl
{
    static bool maps(const bch::NodeImpl& n, const NetService& live)
    {
        return (n.*(&PinPeek::m_pin_live)).contains(live);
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

int run_one_link_per_peer_checks()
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
            std::cerr << "  FAIL: bch: only " << r.checks << " one-link checks ran\n";
            ++failures;
        }
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: bch: one-link KAT threw: " << e.what() << "\n";
        ++failures;
    }
    // A pin whose name lands on an endpoint we already hold a link on is
    // served by that link while it lives (maintain_pinned_peers skips it).
    // When the link ends, the map entry goes and the pin is due again on its
    // redial clock (1 s x e), not pending and not served.
    try {
        using namespace pool::link::kat;
        Rig<Link> rig;
        rig.node().set_nonce(kLow);
        const NetService pin{std::string("seed.link-kat.test"), kAdvertisedPort};
        rig.node().add_pinned_peer(pin);
        auto [live, live_ok] = rig.link(kHigh, kRule, /*outbound=*/true);
        rig.open(/*outbound=*/true, /*again=*/true, pin);
        if (!live_ok || rig.node().peer_at(live->addr()) != live) {
            std::cerr << "  FAIL: bch: pin on a live endpoint: the live link is not kept\n";
            ++failures;
        }
        if (!rig.node().pin_connected(pin)) {
            std::cerr << "  FAIL: bch: pin on a live endpoint: the pin is not served by the live link\n";
            ++failures;
        }
        if (!PinPeek::maps(rig.node(), live->addr())) {
            std::cerr << "  FAIL: bch: pin on a live endpoint: the endpoint is not mapped to the pin\n";
            ++failures;
        }
        const NetService endpoint = live->addr();
        rig.node().close_connection(endpoint);
        const auto now = std::chrono::steady_clock::now();
        if (rig.node().pin_connected(pin)) {
            std::cerr << "  FAIL: bch: pin on a live endpoint: the pin stays served after the link ends\n";
            ++failures;
        }
        if (PinPeek::maps(rig.node(), endpoint)) {
            std::cerr << "  FAIL: bch: pin on a live endpoint: the map entry outlives the link\n";
            ++failures;
        }
        const double due = rig.node().pin_seconds_until_redial(pin, now);
        if (rig.node().is_pending(pin) || due <= 0.0
            || due > bch::NodeImpl::PIN_INITIAL_DELAY_S * bch::NodeImpl::PIN_DELAY_FACTOR + 0.5) {
            std::cerr << "  FAIL: bch: pin on a live endpoint: after the link ends the pin is not due on its"
                         " redial clock (due in " << due << " s)\n";
            ++failures;
        }
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: bch: pin KAT threw: " << e.what() << "\n";
        ++failures;
    }
    report(pool::link::kat::check_dial_loop_source("bch", slurp(BCH_NODE_SRC)));
    if (pool::parse_net_error(boost::asio::error::timed_out) != pool::link::TIMED_OUT_TEXT) {
        std::cerr << "  FAIL: bch: timed_out is not rendered as the fixed text\n";
        ++failures;
    }
    std::cout << "one_link_per_peer (bch): " << (failures == 0 ? "PASS" : "FAIL") << "\n";
    return failures;
}
