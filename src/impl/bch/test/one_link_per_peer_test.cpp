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
#include <vector>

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

// The pin map (live endpoint -> each pin it serves), protected in bch::NodeImpl.
struct PinPeek : bch::NodeImpl
{
    static bool maps(const bch::NodeImpl& n, const NetService& live)
    {
        return (n.*(&PinPeek::m_pin_live)).contains(live);
    }
    static bool serves(const bch::NodeImpl& n, const NetService& live, const NetService& pin)
    {
        auto [b, e] = (n.*(&PinPeek::m_pin_live)).equal_range(live);
        for (auto it = b; it != e; ++it)
            if (it->second == pin)
                return true;
        return false;
    }
};

// A node whose outbound dials are only recorded and marked pending.
struct DialNode : bch::Node
{
    DialNode(boost::asio::io_context* ctx, bch::Config* cfg)
        : bch::NodeImpl(ctx, cfg), bch::Node(ctx, cfg) {}

    std::vector<NetService> dials;

protected:
    void begin_outbound_dial(const NetService& a) override
    {
        dials.push_back(a);
        m_pending_outbound.insert(a);
    }
};

struct DialLink : Link
{
    using Node = DialNode;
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
    // served by that link while it lives (maintain_pinned_peers skips it),
    // and its delay is reset: it failed three dials first (delay e^3). When
    // the link ends, the map entry goes and the pin is due again on its first
    // step (1 s x e), not pending and not served.
    try {
        using namespace pool::link::kat;
        Rig<Link> rig;
        rig.node().set_nonce(kLow);
        const NetService pin{std::string("seed.link-kat.test"), kAdvertisedPort};
        rig.node().add_pinned_peer(pin);
        for (int k = 0; k < 3; ++k)
            rig.node().connect_failed(pin);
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
    // A pin's dial refused for a live link of the same node, or a pin's link
    // closed for a newer one, leaves the pin served by the link that stays:
    // the pin is connected while it lives, and due on its first step (1 s x e)
    // when it ends, not on a grown delay. Peer with the rule and the lower
    // nonce; the kept link is the one it dialed. In the refused case the pin
    // has failed three dials first, so only serve_pin's reset brings its
    // delay back to 1 s.
    for (bool pin_dial_first : {false, true}) {
        const std::string tag = pin_dial_first ? " (pin link closed for a newer one)"
                                               : " (pin dial refused)";
        auto fail = [&](const std::string& what) {
            std::cerr << "  FAIL: bch: pin and duplicate" << tag << ": " << what << "\n";
            ++failures;
        };
        try {
            using namespace pool::link::kat;
            Rig<Link> rig;
            rig.node().set_nonce(kHigh);
            const NetService pin{std::string("seed.link-kat.test"), kAdvertisedPort};
            rig.node().add_pinned_peer(pin);
            Rig<Link>::peer_ptr kept;
            if (pin_dial_first) {
                auto pin_link = rig.open(/*outbound=*/true, /*again=*/false, pin);
                if (!rig.version(pin_link, kLow, kRule))
                    fail("the pin's first link is refused");
                auto [in, in_ok] = rig.link(kLow, kRule, /*outbound=*/false);
                if (!in_ok || rig.node().peer_at(pin_link->addr()))
                    fail("the newer link of the lower nonce does not replace the pin's link");
                kept = in;
            } else {
                for (int k = 0; k < 3; ++k)
                    rig.node().connect_failed(pin);
                auto [in, in_ok] = rig.link(kLow, kRule, /*outbound=*/false);
                auto pin_dial = rig.open(/*outbound=*/true, /*again=*/false, pin);
                if (!in_ok || rig.version(pin_dial, kLow, kRule))
                    fail("the pin dial is not refused for the lower nonce's link");
                kept = in;
            }
            if (rig.node().link_of(kLow) != std::optional<NetService>{kept->addr()})
                fail("the lower nonce's link is not the node's link");
            if (!rig.node().pin_connected(pin))
                fail("the pin is not served by the link that stays");
            if (!PinPeek::maps(rig.node(), kept->addr()))
                fail("the kept link is not mapped to the pin");
            const NetService endpoint = kept->addr();
            rig.node().close_connection(endpoint);
            const auto now = std::chrono::steady_clock::now();
            if (rig.node().pin_connected(pin))
                fail("the pin stays served after the kept link ends");
            if (PinPeek::maps(rig.node(), endpoint))
                fail("the map entry outlives the kept link");
            const double due = rig.node().pin_seconds_until_redial(pin, now);
            if (due <= 0.0 || due > bch::NodeImpl::PIN_INITIAL_DELAY_S * bch::NodeImpl::PIN_DELAY_FACTOR + 0.5)
                fail("after the kept link ends the pin is not due on its first step (due in "
                     + std::to_string(due) + " s)");
        } catch (const std::exception& e) {
            fail(std::string("threw: ") + e.what());
        }
    }
    // Two pins for one node, one link serves both:
    //  - refused: both pin dials are refused for the node's inbound link
    //    (rule, lower nonce), and that link serves both pins;
    //  - replaced: the pins land on two endpoints of the node, both our dials;
    //    the second link replaces the first (same direction, rule) and serves
    //    both pins, so the first pin is not dialed again to take the link
    //    back (no swap loop).
    // Neither pin is dialed while the link lives; when it ends, both are due
    // on their first step.
    for (bool replaced : {false, true}) {
        const std::string tag = replaced ? " (replaced)" : " (refused)";
        auto fail = [&](const std::string& what) {
            std::cerr << "  FAIL: bch: two pins for one node" << tag << ": " << what << "\n";
            ++failures;
        };
        try {
            using namespace pool::link::kat;
            Rig<Link> rig;
            rig.node().set_nonce(kHigh);
            const NetService pin1{std::string("seed.link-kat.test"), kAdvertisedPort};
            const NetService pin2{std::string("seed2.link-kat.test"), kAdvertisedPort};
            rig.node().add_pinned_peer(pin1);
            rig.node().add_pinned_peer(pin2);
            Rig<Link>::peer_ptr kept;
            if (replaced) {
                auto l1 = rig.open(/*outbound=*/true, /*again=*/false, pin1);
                auto l2 = rig.open(/*outbound=*/true, /*again=*/false, pin2);
                const bool ok1 = rig.version(l1, kLow, kRule);
                const bool ok2 = rig.version(l2, kLow, kRule);
                if (!ok1 || !ok2 || rig.node().peer_at(l1->addr()))
                    fail("the second link does not replace the first");
                kept = l2;
            } else {
                auto [in, in_ok] = rig.link(kLow, kRule, /*outbound=*/false);
                auto dial1 = rig.open(/*outbound=*/true, /*again=*/false, pin1);
                const bool ok1 = rig.version(dial1, kLow, kRule);
                auto dial2 = rig.open(/*outbound=*/true, /*again=*/false, pin2);
                const bool ok2 = rig.version(dial2, kLow, kRule);
                if (!in_ok || ok1 || ok2)
                    fail("the pin dials are not refused for the lower nonce's link");
                kept = in;
            }
            if (!rig.node().pin_connected(pin1) || !rig.node().pin_connected(pin2))
                fail("the link that stays does not serve both pins");
            if (!PinPeek::serves(rig.node(), kept->addr(), pin1) || !PinPeek::serves(rig.node(), kept->addr(), pin2))
                fail("the kept link is not mapped to both pins");
            const NetService endpoint = kept->addr();
            rig.node().close_connection(endpoint);
            const auto now = std::chrono::steady_clock::now();
            if (rig.node().pin_connected(pin1) || rig.node().pin_connected(pin2))
                fail("a pin stays served after the link ends");
            for (const auto& pin : {pin1, pin2}) {
                const double due = rig.node().pin_seconds_until_redial(pin, now);
                if (due <= 0.0 || due > bch::NodeImpl::PIN_INITIAL_DELAY_S * bch::NodeImpl::PIN_DELAY_FACTOR + 0.5)
                    fail(pin.to_string() + " is not due on its first step after the link ends (due in "
                         + std::to_string(due) + " s)");
            }
        } catch (const std::exception& e) {
            fail(std::string("threw: ") + e.what());
        }
    }
    // A pin whose address is recorded against a node with a live link is not
    // dialed while the record stands, but once per PIN_MAX_DELAY_S (the record
    // can name the wrong node). It is dialed at once when the link ends: the
    // early-end backoff does not apply to a pin.
    try {
        using namespace pool::link::kat;
        auto expect = [&](bool ok, const char* what) {
            if (!ok) {
                std::cerr << "  FAIL: bch: held pin: " << what << "\n";
                ++failures;
            }
        };
        Rig<DialLink> rig;
        auto& node = rig.node();
        auto [in, in_ok] = rig.link(kHigh, kRule, /*outbound=*/false);
        const NetService pin{in->addr().address(), kAdvertisedPort};
        node.add_pinned_peer(pin);
        node.addrme(in, kAdvertisedPort);
        const auto t0 = std::chrono::steady_clock::now();
        const auto at = [&](int s) { return t0 + std::chrono::seconds(s); };
        expect(in_ok && node.maintain_pinned_peers(at(0)) == 0, "dialed while its node has a link");
        expect(node.maintain_pinned_peers(at(3599)) == 0, "dialed within the hour");
        expect(node.maintain_pinned_peers(at(3601)) == 1 && node.dials == std::vector<NetService>{pin},
               "not dialed once the hour is over");
        node.connect_failed(pin);
        expect(node.maintain_pinned_peers(at(3700)) == 0, "the hour does not start again after a dial");
        expect(node.maintain_pinned_peers(at(7301)) == 1, "not dialed after the second hour");
        node.connect_failed(pin);
        node.close_connection(in->addr());
        expect(node.maintain_pinned_peers(at(7400)) == 1, "not dialed when the link ends");
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: bch: held pin KAT threw: " << e.what() << "\n";
        ++failures;
    }
    // A pin of a p2pool node whose link ended unanswered waits out the hold.
    try {
        using namespace pool::link::kat;
        Rig<DialLink> rig;
        auto& node = rig.node();
        auto [in, in_ok] = rig.link(kHigh, kPython, /*outbound=*/false);
        const NetService pin{in->addr().address(), kAdvertisedPort};
        node.add_pinned_peer(pin);
        node.addrme(in, kAdvertisedPort);
        node.error(std::string(pool::link::TIMED_OUT_TEXT), in->addr());
        if (!in_ok || node.link_of(kHigh) || node.maintain_pinned_peers(std::chrono::steady_clock::now()) != 0) {
            std::cerr << "  FAIL: bch: held pin: dialed while p2pool still holds the old link\n";
            ++failures;
        }
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: bch: p2pool-held pin KAT threw: " << e.what() << "\n";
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
