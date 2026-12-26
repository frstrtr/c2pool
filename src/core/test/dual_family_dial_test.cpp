// #965 Phase-3: outbound dial across address families (core/dial.hpp, wired in
// core::Factory's Client, core/factory.hpp).
//
// REAL types throughout: real boost::asio sockets/acceptors on loopback, the
// real tcp::resolver, the real core::dial_endpoints / order_dial_endpoints, and
// -- for the wiring cases -- a real core::Factory<core::Client> dialling
// "localhost". No mock resolver, no mock socket.
//
// Which cases FAIL without the fix (pre-#965-Ph3 Client = range async_connect
// over the resolver's order, no deadline, no memory of what worked):
//   * Blackholed v6 -> v4 fallback: the pre-fix range connect is still stuck on
//     the AAAA attempt when this test's deadline expires. The test RUNS that
//     pre-fix path as a control and asserts it is still pending, so the
//     blackhole is proven real and the green case cannot pass vacuously.
//   * Prior-success reorder through Factory<Client>: pre-fix the dial follows
//     the resolver (::1 ahead of 127.0.0.1 under RFC 6724), so the v6 listener
//     takes the connection the test requires to land on v4.
//   * Success writes the family memo through Factory<Client>: no memo pre-fix.
//   * Connect deadline on every attempt (single-family lists, and the last
//     attempt of a mixed list): the pre-deadline dial stays stuck on a
//     blackholed endpoint; the same legacy-still-pending control is run.
//   * Stale deadline: an attempt's expired wait that runs after its connect
//     completion must not close the reported socket or abort the next attempt.
// The remaining cases PIN behaviour that must not change (A-only / AAAA-only
// hosts, refused-v6 fallback, which plain asio already did) -- they are
// preservation guards, not red-without-fix tests, and are labelled as such.
//
// v6-dependent cases GTEST_SKIP on a runner with no IPv6 loopback (same policy
// as listener_family_test.cpp). Folded into the EXISTING allowlisted core_test
// target -- never a new add_executable (the #769 "Not Run" trap).

#include <gtest/gtest.h>

#include <core/dial.hpp>
#include <core/factory.hpp>
#include <core/inetwork.hpp>
#include <core/netaddress.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <source_location>
#include <string>
#include <vector>

namespace {

using boost::asio::ip::tcp;
using boost::asio::ip::make_address;
using core::DialFamily;

tcp::endpoint ep(const char* ip, unsigned short port = 9999)
{
    return tcp::endpoint(make_address(ip), port);
}

// Bind a listener on `ip`:`port` (0 = ephemeral). nullopt when the family is
// unavailable on this host.
std::unique_ptr<tcp::acceptor> try_listen(boost::asio::io_context& ioc, const char* ip,
                                          unsigned short port = 0, int backlog = 16)
{
    boost::system::error_code ec;
    auto addr = make_address(ip, ec);
    if (ec) return nullptr;
    auto acc = std::make_unique<tcp::acceptor>(ioc);
    tcp::endpoint where(addr, port);
    acc->open(where.protocol(), ec);
    if (ec) return nullptr;
    if (addr.is_v6())
        acc->set_option(boost::asio::ip::v6_only(true), ec);
    acc->bind(where, ec);
    if (ec) return nullptr;
    acc->listen(backlog, ec);
    if (ec) return nullptr;
    return acc;
}

unsigned short port_of(const tcp::acceptor& a) { return a.local_endpoint().port(); }

// A port on `ip` with nothing listening (bind, read the port, close).
std::optional<unsigned short> closed_port(boost::asio::io_context& ioc, const char* ip)
{
    auto acc = try_listen(ioc, ip);
    if (!acc) return std::nullopt;
    auto p = port_of(*acc);
    acc->close();
    return p;
}

std::optional<unsigned short> closed_v6_port(boost::asio::io_context& ioc)
{
    return closed_port(ioc, "::1");
}

struct DialResult
{
    bool done = false;
    boost::system::error_code ec;
    tcp::endpoint ep;
};

// Run `ioc` until `r.done` or `limit` elapses. Returns elapsed time.
std::chrono::milliseconds run_until(boost::asio::io_context& ioc, const DialResult& r,
                                    std::chrono::milliseconds limit)
{
    const auto t0 = std::chrono::steady_clock::now();
    ioc.restart();
    while (!r.done && std::chrono::steady_clock::now() - t0 < limit)
        ioc.run_for(std::chrono::milliseconds(20));
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0);
}

// A listener on `ip` whose accept queue is full: further SYNs are dropped
// (Linux, tcp_abort_on_overflow=0), so a connect to it hangs in retransmits.
struct Blackhole
{
    std::unique_ptr<tcp::acceptor> acc;
    std::vector<std::unique_ptr<tcp::socket>> fillers;
    tcp::endpoint ep;
};

std::optional<Blackhole> make_blackhole(boost::asio::io_context& ioc, const char* ip)
{
    Blackhole b;
    b.acc = try_listen(ioc, ip, 0, /*backlog=*/0);
    if (!b.acc) return std::nullopt;
    b.ep = tcp::endpoint(make_address(ip), port_of(*b.acc));
    for (int i = 0; i < 4; ++i)
    {
        b.fillers.push_back(std::make_unique<tcp::socket>(ioc));
        b.fillers.back()->async_connect(b.ep, [](const boost::system::error_code&) {});
    }
    ioc.run_for(std::chrono::milliseconds(300));
    return b;
}

// CONTROL -- the pre-deadline path: range async_connect (no timer) over `eps`.
// True when it is still pending after 2 s, i.e. the blackhole is real here.
bool legacy_dial_still_pending(boost::asio::io_context& ioc, std::vector<tcp::endpoint> eps,
                               std::string& why)
{
    tcp::socket legacy(ioc);
    DialResult lr;
    boost::asio::async_connect(legacy, std::move(eps),
        [&](const boost::system::error_code& ec, tcp::endpoint e) { lr = {true, ec, e}; });
    run_until(ioc, lr, std::chrono::seconds(2));
    const bool pending = !lr.done;  // read before close(): the abort completes it
    if (!pending)
        why = "accept-queue blackhole not reproducible here (legacy dial completed: "
              + lr.ec.message() + ")";
    boost::system::error_code ig;
    legacy.close(ig);
    ioc.restart();
    ioc.poll();
    return pending;
}

// ── ordering (pure) ──────────────────────────────────────────────────────────

// Preservation: an A-only host's list must come back byte-identical, whatever
// the memo says -- this is the "v4-only hosts: nothing changes" guarantee.
TEST(DualFamilyDial, AOnlyHostOrderIsUnchanged)
{
    std::vector<tcp::endpoint> in{ep("203.0.113.7"), ep("198.51.100.1"), ep("192.0.2.9")};
    EXPECT_FALSE(core::is_mixed_family(in));
    EXPECT_EQ(core::order_dial_endpoints(in, std::nullopt), in);
    EXPECT_EQ(core::order_dial_endpoints(in, DialFamily::V6), in);
}

TEST(DualFamilyDial, AaaaOnlyHostOrderIsUnchanged)
{
    std::vector<tcp::endpoint> in{ep("2001:db8::2"), ep("2001:db8::1")};
    EXPECT_FALSE(core::is_mixed_family(in));
    EXPECT_EQ(core::order_dial_endpoints(in, DialFamily::V4), in);
}

TEST(DualFamilyDial, V4MappedCountsAsV4)
{
    std::vector<tcp::endpoint> in{ep("::ffff:203.0.113.7"), ep("203.0.113.8")};
    EXPECT_FALSE(core::is_mixed_family(in));
    EXPECT_EQ(core::dial_family_of(make_address("::ffff:203.0.113.7")), DialFamily::V4);
}

TEST(DualFamilyDial, MixedInterleavesLedByResolverFirstFamily)
{
    std::vector<tcp::endpoint> in{ep("2001:db8::1"), ep("2001:db8::2"), ep("203.0.113.7")};
    std::vector<tcp::endpoint> want{ep("2001:db8::1"), ep("203.0.113.7"), ep("2001:db8::2")};
    EXPECT_TRUE(core::is_mixed_family(in));
    EXPECT_EQ(core::order_dial_endpoints(in, std::nullopt), want);
}

TEST(DualFamilyDial, MixedLedByPriorSuccessFamily)
{
    std::vector<tcp::endpoint> in{ep("2001:db8::1"), ep("2001:db8::2"), ep("203.0.113.7")};
    std::vector<tcp::endpoint> want{ep("203.0.113.7"), ep("2001:db8::1"), ep("2001:db8::2")};
    EXPECT_EQ(core::order_dial_endpoints(in, DialFamily::V4), want);
}

TEST(DualFamilyDial, FamilyMemoSkipsLiteralsAndRecordsNames)
{
    core::clear_dial_families();
    core::record_dial_family("203.0.113.7", DialFamily::V4);
    core::record_dial_family("2001:db8::1", DialFamily::V6);
    EXPECT_FALSE(core::preferred_dial_family("203.0.113.7").has_value());
    EXPECT_FALSE(core::preferred_dial_family("2001:db8::1").has_value());

    core::record_dial_family("seed.example", DialFamily::V6);
    EXPECT_EQ(core::preferred_dial_family("seed.example"), DialFamily::V6);
    core::record_dial_family("seed.example", DialFamily::V4);
    EXPECT_EQ(core::preferred_dial_family("seed.example"), DialFamily::V4);
    core::clear_dial_families();
    EXPECT_FALSE(core::preferred_dial_family("seed.example").has_value());
}

// ── AAAA resolution (real resolver) ──────────────────────────────────────────

// The Client's resolver call is async_resolve(host, port) -- protocol
// unspecified -- so the AAAA answer is in the list it dials, and the ordering
// keeps it. Skips where the host's resolver yields no AAAA for "localhost"
// (AI_ADDRCONFIG with no configured non-loopback v6, or /etc/hosts without ::1).
TEST(DualFamilyDial, ResolverReturnsAaaaAndOrderingKeepsIt)
{
    boost::asio::io_context ioc;
    tcp::resolver res(ioc);
    boost::system::error_code ec;
    auto results = res.resolve("localhost", "9999", ec);
    ASSERT_FALSE(ec) << ec.message();

    std::vector<tcp::endpoint> eps;
    for (const auto& r : results) eps.push_back(r.endpoint());
    bool has_v6 = false, has_v4 = false;
    for (const auto& e : eps)
        (core::dial_family_of(e.address()) == DialFamily::V6 ? has_v6 : has_v4) = true;
    if (!has_v6)
        GTEST_SKIP() << "resolver returned no AAAA for localhost on this host";

    auto ordered = core::order_dial_endpoints(eps, std::nullopt);
    ASSERT_EQ(ordered.size(), eps.size());
    bool kept_v6 = false;
    for (const auto& e : ordered)
        kept_v6 |= core::dial_family_of(e.address()) == DialFamily::V6;
    EXPECT_TRUE(kept_v6);
    if (has_v4)
        EXPECT_NE(core::dial_family_of(ordered[0].address()),
                  core::dial_family_of(ordered[1].address()))
            << "mixed list must alternate families";
}

// ── real dials ───────────────────────────────────────────────────────────────

// Preservation: A-only host connects.
TEST(DualFamilyDial, AOnlyHostConnects)
{
    boost::asio::io_context ioc;
    auto v4 = try_listen(ioc, "127.0.0.1");
    ASSERT_TRUE(v4);
    tcp::socket s(ioc);
    DialResult r;
    core::dial_endpoints(s, {tcp::endpoint(make_address("127.0.0.1"), port_of(*v4))},
                         {.family_fallback = std::chrono::milliseconds(300)}, "kat",
                         [&](const boost::system::error_code& ec, tcp::endpoint e)
                         { r = {true, ec, e}; });
    run_until(ioc, r, std::chrono::seconds(5));
    ASSERT_TRUE(r.done);
    EXPECT_FALSE(r.ec) << r.ec.message();
    EXPECT_TRUE(r.ep.address().is_v4());
}

TEST(DualFamilyDial, AaaaOnlyHostConnects)
{
    boost::asio::io_context ioc;
    auto v6 = try_listen(ioc, "::1");
    if (!v6) GTEST_SKIP() << "no IPv6 loopback on this host";
    tcp::socket s(ioc);
    DialResult r;
    core::dial_endpoints(s, {tcp::endpoint(make_address("::1"), port_of(*v6))},
                         {.family_fallback = std::chrono::milliseconds(300)}, "kat",
                         [&](const boost::system::error_code& ec, tcp::endpoint e)
                         { r = {true, ec, e}; });
    run_until(ioc, r, std::chrono::seconds(5));
    ASSERT_TRUE(r.done);
    EXPECT_FALSE(r.ec) << r.ec.message();
    EXPECT_TRUE(r.ep.address().is_v6());
}

// Preservation: v6 REFUSED -> v4. (Plain asio already did this; pinned so the
// staged path does not lose it.)
TEST(DualFamilyDial, FallsBackToV4WhenV6Refused)
{
    boost::asio::io_context ioc;
    auto dead6 = closed_v6_port(ioc);
    if (!dead6) GTEST_SKIP() << "no IPv6 loopback on this host";
    auto v4 = try_listen(ioc, "127.0.0.1");
    ASSERT_TRUE(v4);

    tcp::socket s(ioc);
    DialResult r;
    core::dial_endpoints(s, {tcp::endpoint(make_address("::1"), *dead6),
                             tcp::endpoint(make_address("127.0.0.1"), port_of(*v4))},
                         {.family_fallback = std::chrono::milliseconds(300)}, "kat",
                         [&](const boost::system::error_code& ec, tcp::endpoint e)
                         { r = {true, ec, e}; });
    run_until(ioc, r, std::chrono::seconds(5));
    ASSERT_TRUE(r.done);
    EXPECT_FALSE(r.ec) << r.ec.message();
    EXPECT_TRUE(r.ep.address().is_v4());
}

// RED without the fix. A v6 listener whose accept queue is full drops further
// SYNs (Linux, tcp_abort_on_overflow=0): the connect hangs in retransmits, the
// same shape as a configured-but-unrouted v6 path. Pre-fix range connect stays
// stuck on it; the staged dial abandons it at the deadline and lands on v4.
TEST(DualFamilyDial, FallsBackToV4WhenV6Blackholed)
{
    boost::asio::io_context ioc;
    auto hole = try_listen(ioc, "::1", 0, /*backlog=*/0);
    if (!hole) GTEST_SKIP() << "no IPv6 loopback on this host";
    auto v4 = try_listen(ioc, "127.0.0.1");
    ASSERT_TRUE(v4);
    const tcp::endpoint hole_ep(make_address("::1"), port_of(*hole));
    const tcp::endpoint live_ep(make_address("127.0.0.1"), port_of(*v4));

    // Fill the accept queue (never accepted).
    std::vector<std::unique_ptr<tcp::socket>> fillers;
    for (int i = 0; i < 4; ++i)
    {
        fillers.push_back(std::make_unique<tcp::socket>(ioc));
        fillers.back()->async_connect(hole_ep, [](const boost::system::error_code&) {});
    }
    ioc.run_for(std::chrono::milliseconds(300));

    // CONTROL -- the pre-fix path, verbatim: range async_connect over the same
    // list. It must still be pending after 2 s, or this host cannot blackhole
    // and the green case below would prove nothing.
    {
        tcp::socket legacy(ioc);
        DialResult lr;
        boost::asio::async_connect(legacy, std::vector<tcp::endpoint>{hole_ep, live_ep},
            [&](const boost::system::error_code& ec, tcp::endpoint e) { lr = {true, ec, e}; });
        run_until(ioc, lr, std::chrono::seconds(2));
        if (lr.done)
            GTEST_SKIP() << "accept-queue blackhole not reproducible here (legacy dial "
                            "completed: " << lr.ec.message() << ")";
        boost::system::error_code ig;
        legacy.close(ig);
        ioc.restart();
        ioc.poll();
    }

    tcp::socket s(ioc);
    DialResult r;
    core::dial_endpoints(s, {hole_ep, live_ep},
                         {.family_fallback = std::chrono::milliseconds(300)}, "kat",
                         [&](const boost::system::error_code& ec, tcp::endpoint e)
                         { r = {true, ec, e}; });
    const auto took = run_until(ioc, r, std::chrono::seconds(5));
    ASSERT_TRUE(r.done) << "staged dial did not fall back to v4 within 5 s";
    EXPECT_FALSE(r.ec) << r.ec.message();
    EXPECT_EQ(r.ep, live_ep);
    EXPECT_LT(took.count(), 2000);
}

// Preservation: a single-family list is dialled in the given order, refused
// endpoints fall through, and the first live one wins.
TEST(DualFamilyDial, AOnlyHostKeepsOrderAndSkipsRefused)
{
    boost::asio::io_context ioc;
    auto a = try_listen(ioc, "127.0.0.1");
    auto b = try_listen(ioc, "127.0.0.1");
    ASSERT_TRUE(a && b);
    auto dead = closed_port(ioc, "127.0.0.1");  // after a/b: cannot reuse their ports
    ASSERT_TRUE(dead);
    const tcp::endpoint live_a(make_address("127.0.0.1"), port_of(*a));
    const tcp::endpoint live_b(make_address("127.0.0.1"), port_of(*b));

    tcp::socket s(ioc);
    DialResult r;
    core::dial_endpoints(s, {tcp::endpoint(make_address("127.0.0.1"), *dead), live_a, live_b},
                         {.family_fallback = std::chrono::milliseconds(300)}, "kat",
                         [&](const boost::system::error_code& ec, tcp::endpoint e)
                         { r = {true, ec, e}; });
    run_until(ioc, r, std::chrono::seconds(5));
    ASSERT_TRUE(r.done);
    EXPECT_FALSE(r.ec) << r.ec.message();
    EXPECT_EQ(r.ep, live_a);
}

// RED without the connect deadline: a single-family (v4-only) list whose only
// endpoint is blackholed completes with timed_out at the deadline instead of
// sitting in SYN retransmits.
TEST(DualFamilyDial, SingleFamilyBlackholedTimesOut)
{
    boost::asio::io_context ioc;
    auto hole = make_blackhole(ioc, "127.0.0.1");
    ASSERT_TRUE(hole);
    std::string why;
    if (!legacy_dial_still_pending(ioc, {hole->ep}, why))
        GTEST_SKIP() << why;

    tcp::socket s(ioc);
    DialResult r;
    core::dial_endpoints(s, {hole->ep}, {.connect = std::chrono::milliseconds(300)}, "kat",
                         [&](const boost::system::error_code& ec, tcp::endpoint e)
                         { r = {true, ec, e}; });
    const auto took = run_until(ioc, r, std::chrono::seconds(5));
    ASSERT_TRUE(r.done) << "single-family dial still pending after 5 s";
    EXPECT_EQ(r.ec, boost::asio::error::timed_out) << r.ec.message();
    EXPECT_EQ(r.ep, tcp::endpoint{});
    EXPECT_LT(took.count(), 2000);
}

// RED without the connect deadline: [blackholed v4, live v4] -- the first
// endpoint is abandoned at the deadline and the second one connects.
TEST(DualFamilyDial, SingleFamilyBlackholedFallsThroughToNext)
{
    boost::asio::io_context ioc;
    auto hole = make_blackhole(ioc, "127.0.0.1");
    ASSERT_TRUE(hole);
    auto v4 = try_listen(ioc, "127.0.0.1");
    ASSERT_TRUE(v4);
    const tcp::endpoint live_ep(make_address("127.0.0.1"), port_of(*v4));
    std::string why;
    if (!legacy_dial_still_pending(ioc, {hole->ep, live_ep}, why))
        GTEST_SKIP() << why;

    tcp::socket s(ioc);
    DialResult r;
    // fallback < connect: a single-family attempt must wait the full connect
    // deadline, never the (mixed-only) family-fallback one.
    core::dial_endpoints(s, {hole->ep, live_ep},
                         {.family_fallback = std::chrono::milliseconds(100),
                          .connect = std::chrono::milliseconds(600)}, "kat",
                         [&](const boost::system::error_code& ec, tcp::endpoint e)
                         { r = {true, ec, e}; });
    const auto took = run_until(ioc, r, std::chrono::seconds(5));
    ASSERT_TRUE(r.done) << "single-family dial did not reach the live endpoint within 5 s";
    EXPECT_FALSE(r.ec) << r.ec.message();
    EXPECT_EQ(r.ep, live_ep);
    EXPECT_GE(took.count(), 550) << "first attempt not given the full connect deadline";
    EXPECT_LT(took.count(), 2000);
}

// RED without a deadline on the last attempt: a mixed list whose LAST attempt
// is blackholed completes with timed_out instead of hanging.
TEST(DualFamilyDial, MixedLastAttemptBlackholedTimesOut)
{
    boost::asio::io_context ioc;
    auto dead6 = closed_v6_port(ioc);
    if (!dead6) GTEST_SKIP() << "no IPv6 loopback on this host";
    auto hole = make_blackhole(ioc, "127.0.0.1");
    ASSERT_TRUE(hole);
    std::string why;
    if (!legacy_dial_still_pending(ioc, {hole->ep}, why))
        GTEST_SKIP() << why;

    tcp::socket s(ioc);
    DialResult r;
    // fallback < connect: the last attempt gets the connect deadline, not the
    // family-fallback one.
    core::dial_endpoints(s, {tcp::endpoint(make_address("::1"), *dead6), hole->ep},
                         {.family_fallback = std::chrono::milliseconds(100),
                          .connect = std::chrono::milliseconds(600)}, "kat",
                         [&](const boost::system::error_code& ec, tcp::endpoint e)
                         { r = {true, ec, e}; });
    const auto took = run_until(ioc, r, std::chrono::seconds(5));
    ASSERT_TRUE(r.done) << "mixed dial still pending on its last attempt after 5 s";
    EXPECT_EQ(r.ec, boost::asio::error::timed_out) << r.ec.message();
    EXPECT_EQ(r.ep, tcp::endpoint{});
    EXPECT_GE(took.count(), 550) << "last attempt not given the full connect deadline";
    EXPECT_LT(took.count(), 2000);
}

// ── stale deadline (its attempt completed first) ─────────────────────────────

using DialHandler = std::function<void(const boost::system::error_code&, tcp::endpoint)>;
using Staged = core::detail::StagedDial<DialHandler>;

// An attempt's expired wait can already be queued when its connect completes;
// it then runs AFTER the completion handler with a success code, and cancel()
// cannot withdraw it. StagedDial::on_deadline is what that wait runs: call it
// at exactly that point. The reported socket must stay open, no second report.
TEST(DualFamilyDial, StaleDeadlineAfterSuccessLeavesSocketOpen)
{
    boost::asio::io_context ioc;
    auto v4 = try_listen(ioc, "127.0.0.1");
    ASSERT_TRUE(v4);
    const tcp::endpoint live_ep(make_address("127.0.0.1"), port_of(*v4));

    tcp::socket s(ioc);
    DialResult r;
    int calls = 0;
    auto dial = std::make_shared<Staged>(s, std::vector<tcp::endpoint>{live_ep},
        core::DialTimeouts{}, "kat",
        DialHandler([&](const boost::system::error_code& ec, tcp::endpoint e)
                    { ++calls; r = {true, ec, e}; }));
    const auto armed = dial->gen;
    dial->attempt();
    run_until(ioc, r, std::chrono::seconds(5));
    ASSERT_TRUE(r.done);
    ASSERT_FALSE(r.ec) << r.ec.message();
    ASSERT_TRUE(s.is_open());

    dial->on_deadline(armed, {});  // the attempt's expired wait, run after its completion
    ioc.restart();
    ioc.poll();
    EXPECT_TRUE(s.is_open()) << "stale deadline closed the reported socket";
    boost::system::error_code rec;
    EXPECT_EQ(s.remote_endpoint(rec), live_ep) << rec.message();
    EXPECT_EQ(calls, 1);
}

// The first attempt's expired wait runs late, while the NEXT attempt is in
// flight: it must not abort that attempt.
TEST(DualFamilyDial, StaleDeadlineDoesNotAbortNextAttempt)
{
    boost::asio::io_context ioc;
    auto v4 = try_listen(ioc, "127.0.0.1");
    ASSERT_TRUE(v4);
    auto dead = closed_port(ioc, "127.0.0.1");  // after v4: cannot reuse its port
    ASSERT_TRUE(dead);
    const tcp::endpoint dead_ep(make_address("127.0.0.1"), *dead);
    const tcp::endpoint live_ep(make_address("127.0.0.1"), port_of(*v4));

    tcp::socket s(ioc);
    DialResult r;
    int calls = 0;
    auto dial = std::make_shared<Staged>(s, std::vector<tcp::endpoint>{dead_ep, live_ep},
        core::DialTimeouts{}, "kat",
        DialHandler([&](const boost::system::error_code& ec, tcp::endpoint e)
                    { ++calls; r = {true, ec, e}; }));
    const auto armed = dial->gen;
    dial->attempt();

    // One handler at a time until the refused first attempt has settled and
    // the second one is in flight.
    const auto t0 = std::chrono::steady_clock::now();
    ioc.restart();
    while (dial->idx == 0 && !r.done
           && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5))
        ioc.run_one_for(std::chrono::milliseconds(20));
    ASSERT_EQ(dial->idx, 1u);
    ASSERT_FALSE(r.done);

    dial->on_deadline(armed, {});  // the first attempt's expired wait, run late
    run_until(ioc, r, std::chrono::seconds(5));
    ASSERT_TRUE(r.done);
    EXPECT_FALSE(r.ec) << r.ec.message();
    EXPECT_EQ(r.ep, live_ep);
    EXPECT_TRUE(s.is_open());
    EXPECT_EQ(calls, 1);
}

// Real reactor: with a zero deadline the expired wait and a loopback connect
// completion are usually ready in the same reactor cycle, completion first.
// Invariant: a socket reported connected is still open once every queued
// handler has run, and each dial reports exactly once.
TEST(DualFamilyDial, ZeroDeadlineReportedSocketStaysOpen)
{
    boost::asio::io_context ioc;
    auto v4 = try_listen(ioc, "127.0.0.1", 0, /*backlog=*/1024);
    ASSERT_TRUE(v4);
    const tcp::endpoint live_ep(make_address("127.0.0.1"), port_of(*v4));

    int connected = 0, timed_out = 0, closed_after_report = 0;
    for (int i = 0; i < 200; ++i)
    {
        tcp::socket s(ioc);
        DialResult r;
        int calls = 0;
        core::dial_endpoints(s, {live_ep},
                             {.connect = std::chrono::steady_clock::duration::zero()}, "kat",
                             [&](const boost::system::error_code& ec, tcp::endpoint e)
                             { ++calls; r = {true, ec, e}; });
        run_until(ioc, r, std::chrono::seconds(5));
        ASSERT_TRUE(r.done);
        ioc.restart();
        ioc.poll();  // let any queued deadline run
        ASSERT_EQ(calls, 1);
        if (!r.ec)
        {
            ++connected;
            if (!s.is_open())
                ++closed_after_report;
        }
        else if (r.ec == boost::asio::error::timed_out)
            ++timed_out;
        else
            ADD_FAILURE() << "unexpected dial error: " << r.ec.message();
    }
    EXPECT_EQ(closed_after_report, 0)
        << closed_after_report << " of " << connected
        << " reported-connected sockets were closed by a stale deadline";
    if (connected == 0)
        GTEST_SKIP() << "no zero-deadline dial connected here (" << timed_out << " timed out)";
}

// The handler, and everything it captures, is released when the dial reports --
// not later, when the cancelled deadline's completion lets go of the dial.
TEST(DualFamilyDial, HandlerReleasedWhenDialReports)
{
    boost::asio::io_context ioc;
    auto v4 = try_listen(ioc, "127.0.0.1");
    ASSERT_TRUE(v4);
    tcp::socket s(ioc);
    DialResult r;
    auto token = std::make_shared<int>(0);
    const std::weak_ptr<int> watch = token;
    core::dial_endpoints(s, {tcp::endpoint(make_address("127.0.0.1"), port_of(*v4))},
                         core::DialTimeouts{}, "kat",
                         [&r, held = std::move(token)](const boost::system::error_code& ec,
                                                       tcp::endpoint e)
                         { (void)held; r = {true, ec, e}; });

    // One handler at a time: stop right after the report, while the cancelled
    // deadline's completion is still queued.
    const auto t0 = std::chrono::steady_clock::now();
    ioc.restart();
    while (!r.done && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5))
        ioc.run_one_for(std::chrono::milliseconds(20));
    ASSERT_TRUE(r.done);
    ASSERT_FALSE(r.ec) << r.ec.message();
    EXPECT_TRUE(watch.expired()) << "the dial still holds its handler after reporting";

    ioc.poll();
    EXPECT_TRUE(watch.expired());
}

// ── wiring through the real core::Factory<core::Client> ──────────────────────

const std::vector<std::byte>& probe_prefix()
{
    static const std::vector<std::byte> p{};
    return p;
}

struct DialProbeNode : public core::ICommunicator,
                       public core::INetwork,
                       public core::Factory<core::Client>
{
    explicit DialProbeNode(boost::asio::io_context* c)
        : core::Factory<core::Client>(c, this, "kat-965ph3") {}

    std::shared_ptr<core::Socket> last;
    int failed = 0;

    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<::RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override { return probe_prefix(); }
    void connected(std::shared_ptr<core::Socket> s) override { last = std::move(s); }
    void disconnect() override {}
    void connect_failed(const ::NetService&) override { ++failed; }
};

// "localhost" listeners on the SAME port in both families, or skip.
struct DualLocalhost
{
    std::unique_ptr<tcp::acceptor> v4, v6;
    unsigned short port = 0;
};

std::optional<DualLocalhost> dual_localhost(boost::asio::io_context& ioc)
{
    {
        tcp::resolver res(ioc);
        boost::system::error_code ec;
        auto results = res.resolve("localhost", "9999", ec);
        if (ec) return std::nullopt;
        bool v4 = false, v6 = false;
        for (const auto& r : results)
            (r.endpoint().address().is_v6() ? v6 : v4) = true;
        if (!(v4 && v6)) return std::nullopt;
    }
    for (int i = 0; i < 20; ++i)
    {
        DualLocalhost d;
        d.v4 = try_listen(ioc, "127.0.0.1");
        if (!d.v4) return std::nullopt;
        d.port = port_of(*d.v4);
        d.v6 = try_listen(ioc, "::1", d.port);
        if (d.v6) return d;
    }
    return std::nullopt;
}

// Which listener the Factory dial landed on.
std::optional<DialFamily> accept_one(boost::asio::io_context& ioc, DualLocalhost& d,
                                     DialProbeNode& node)
{
    std::optional<DialFamily> got;
    tcp::socket a4(ioc), a6(ioc);
    d.v4->async_accept(a4, [&](const boost::system::error_code& ec)
                       { if (!ec && !got) got = DialFamily::V4; });
    d.v6->async_accept(a6, [&](const boost::system::error_code& ec)
                       { if (!ec && !got) got = DialFamily::V6; });
    node.connect(::NetService(std::string("localhost"), std::to_string(d.port)));

    const auto t0 = std::chrono::steady_clock::now();
    ioc.restart();
    while ((!got || !node.last) && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5))
        ioc.run_for(std::chrono::milliseconds(20));
    d.v4->cancel();
    d.v6->cancel();
    ioc.restart();
    ioc.poll();
    return got;
}

// RED without the fix: the memo says v4 worked last time, so the dial must lead
// with 127.0.0.1 even though the resolver lists ::1 first. Run both ways so a
// resolver that happens to list v4 first cannot make it pass by coincidence.
TEST(DualFamilyDial, FactoryClientLeadsWithPriorSuccessFamily)
{
    boost::asio::io_context ioc;
    auto d = dual_localhost(ioc);
    if (!d) GTEST_SKIP() << "localhost does not resolve to both ::1 and 127.0.0.1 here";

    for (DialFamily want : {DialFamily::V4, DialFamily::V6})
    {
        core::clear_dial_families();
        core::record_dial_family("localhost", want);
        auto node = std::make_shared<DialProbeNode>(&ioc);
        node->set_lifetime(node);
        auto got = accept_one(ioc, *d, *node);
        ASSERT_TRUE(got.has_value()) << "no inbound accepted";
        EXPECT_EQ(*got, want) << "led with " << core::dial_family_name(*got)
                              << ", memo said " << core::dial_family_name(want);
        if (node->last) node->last->close();
    }
    core::clear_dial_families();
}

// RED without the fix: a completed mixed-family dial writes the family memo.
TEST(DualFamilyDial, FactoryClientRecordsWinningFamily)
{
    boost::asio::io_context ioc;
    auto d = dual_localhost(ioc);
    if (!d) GTEST_SKIP() << "localhost does not resolve to both ::1 and 127.0.0.1 here";

    core::clear_dial_families();
    auto node = std::make_shared<DialProbeNode>(&ioc);
    node->set_lifetime(node);
    auto got = accept_one(ioc, *d, *node);
    ASSERT_TRUE(got.has_value());
    ASSERT_TRUE(node->last) << "connected() never fired";
    EXPECT_EQ(core::preferred_dial_family("localhost"), got);
    node->last->close();
    core::clear_dial_families();
}

TEST(DualFamilyDial, WireMemoPrefersTheARecord)
{
    auto ep = [](const char* ip) { return tcp::endpoint(boost::asio::ip::make_address(ip), 1); };
    using boost::asio::ip::make_address;
    EXPECT_EQ(core::wire_memo_address({ep("2a00::1"), ep("1.2.3.4")}), make_address("1.2.3.4"));
    EXPECT_EQ(core::wire_memo_address({ep("2a00::1"), ep("2a00::2")}), make_address("2a00::1"));
    EXPECT_FALSE(core::wire_memo_address({}).has_value());
}

// RED without the fix: the resolver hook memoised A records only, so a name
// with nothing but an AAAA record was never advertised. Real resolver, real
// Client; the memo is written before the connect is tried.
TEST(DualFamilyDial, FactoryClientMemoisesAnAaaaOnlyAnswer)
{
    boost::asio::io_context ioc;
    const std::string host = "ip6-localhost";
    {
        tcp::resolver res(ioc);
        boost::system::error_code ec;
        auto results = res.resolve(host, "9999", ec);
        if (ec || results.empty()) GTEST_SKIP() << host << " does not resolve here";
        for (const auto& r : results)
            if (!r.endpoint().address().is_v6())
                GTEST_SKIP() << host << " is not AAAA-only here";
    }
    auto v6 = try_listen(ioc, "::1");
    if (!v6) GTEST_SKIP() << "no ::1 listener here";

    core::clear_resolved_hosts();
    auto node = std::make_shared<DialProbeNode>(&ioc);
    node->set_lifetime(node);
    node->connect(::NetService(host, std::to_string(port_of(*v6))));
    const auto t0 = std::chrono::steady_clock::now();
    while (!node->last && !node->failed
           && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5))
        ioc.run_for(std::chrono::milliseconds(20));
    ASSERT_TRUE(node->last) << "connected() never fired";
    EXPECT_EQ(core::lookup_resolved_host(host), std::optional<std::string>("::1"));
    node->last->close();
    core::clear_resolved_hosts();
}

} // namespace
