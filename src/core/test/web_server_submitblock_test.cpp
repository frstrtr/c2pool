// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>
#include <nlohmann/json.hpp>

#include <core/web_server.hpp>
#include <core/uint256.hpp>
#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>
#include <core/coin/submitblock_result.hpp>
#include <core/target_utils.hpp>
#include <btclibs/util/strencodings.h>
#include <crypto/scrypt.h>

#include "embedded_relay_wait.hpp"

// ---------------------------------------------------------------------------
// KATs for core::MiningInterface::submitblock — the SHARED-CORE HTTP won-block
// submit path (LTC's + NMC's PRIMARY block-submit path; also DASH/BTC/DGB/BCH).
//
// Invariant under test: a prev-hash MISMATCH ("stale") is a RACE, not a loss.
// The handler must FORWARD such a block to the coin daemon (never drop it) and
// return the DAEMON's verdict — accept => success, reject => error. It must NOT
// synthesize a "stale" error and drop the block before the daemon ever sees it.
//
// REWARD-ACCOUNTING invariant (B1): the found-block callback fires EXACTLY ONCE
// per block, with the correct stale_info code, AFTER the daemon verdict — an
// accepted stale/race block must fire 0 (WON), NOT be left recorded only as an
// eager 253 (ORPHAN/pending), or the dashboard under-credits a real paid win.
// ---------------------------------------------------------------------------

namespace {

// Minimal ICoinNode test double: records whether the block reached the daemon
// and lets each test choose the daemon's verdict (accept / reject / RPC throw).
struct MockCoinNode : public core::coin::ICoinNode {
    nlohmann::json work_data;
    bool           accept          = true;   // submit_block_hex return value
    bool           throw_on_submit = false;  // model an RPC transport failure
    int            submit_calls    = 0;
    std::string    last_submitted_hex;

    core::coin::WorkView get_work_view() override {
        core::coin::WorkView v;
        v.m_data = work_data;
        return v;
    }
    bool submit_block_hex(const std::string& block_hex, bool /*ignore_failure*/) override {
        ++submit_calls;
        last_submitted_hex = block_hex;
        if (throw_on_submit) throw std::runtime_error("coin RPC unreachable");
        return accept;
    }
    bool is_embedded() const override { return false; }
    bool has_rpc()     const override { return true; }
};

std::string to_hex(const std::vector<uint8_t>& bytes) {
    static const char* H = "0123456789abcdef";
    std::string s;
    s.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) { s += H[b >> 4]; s += H[b & 0x0f]; }
    return s;
}

// Build an 80-byte block header (160 hex chars) whose prev-hash field (bytes
// 4..35, internal byte order) is exactly `prev32`. Other fields are arbitrary.
std::string make_header_hex(const std::vector<uint8_t>& prev32) {
    std::vector<uint8_t> hdr(80, 0);
    hdr[0] = 0x20;                         // version (LE) — arbitrary non-zero
    std::memcpy(hdr.data() + 4, prev32.data(), 32);
    for (int i = 36; i < 68; ++i) hdr[i] = static_cast<uint8_t>(i);  // merkle
    hdr[72] = 0xff; hdr[73] = 0x00; hdr[74] = 0x00; hdr[75] = 0x1d;  // nbits
    hdr[76] = 0x01;                        // nonce
    return to_hex(hdr);
}

// A MiningInterface primed with a live template whose previousblockhash is a
// known value; also captures every found-block callback fire (stale_info code)
// so tests can assert EXACTLY ONE fire per path with the right code.
struct Fixture {
    core::MiningInterface mi{/*testnet=*/true};
    MockCoinNode          node;
    std::vector<uint8_t>  template_prev32;
    std::vector<int>      fires;   // stale_info codes captured, in order

    Fixture() {
        const std::string prev_hex =
            "00000000000000000000000000000000000000000000000000000000000000ab";
        uint256 pe;
        pe.SetHex(prev_hex);
        template_prev32.assign(pe.data(), pe.data() + 32);

        node.work_data = {
            {"previousblockhash", prev_hex},
            {"height", 100},
            {"bits", "1d00ffff"},
            {"coinbasevalue", 5000000000LL},
            {"transactions", nlohmann::json::array()},
            {"rules", nlohmann::json::array()},
        };
        mi.set_coin_node(&node);
        mi.set_on_block_submitted(
            [this](const std::string&, int stale_info) { fires.push_back(stale_info); });
        mi.refresh_work();  // populates m_cached_template from work_data
    }

    std::string stale_header()  const { return make_header_hex(std::vector<uint8_t>(32, 0x00)); }
    std::string normal_header() const { return make_header_hex(template_prev32); }
};

bool is_error(const nlohmann::json& r) {
    return r.is_object() && r.contains("error");
}

// ---------------- embedded node: proof of work before any side effect ----

// An embedded coin node: no daemon RPC judges the block.
struct EmbeddedCoinNode : MockCoinNode {
    bool is_embedded() const override { return true; }
    bool has_rpc()     const override { return false; }
};

// 1/32 of all headers meet this target.
constexpr const char* kEasyBits = "2007ffff";

struct EmbeddedFixture {
    std::vector<int>          fires;
    std::vector<uint8_t>      parent;
    EmbeddedCoinNode          node;
    c2pool_test::EmbeddedRelayToken relay;
    core::MiningInterface     mi{/*testnet=*/true};

    explicit EmbeddedFixture(const char* bits, bool with_template = true) {
        const std::string prev_hex =
            "00000000000000000000000000000000000000000000000000000000000000ab";
        uint256 pe;
        pe.SetHex(prev_hex);
        parent.assign(pe.data(), pe.data() + 32);
        node.work_data = {
            {"previousblockhash", prev_hex}, {"height", 100}, {"bits", bits},
            {"coinbasevalue", 5000000000LL}, {"transactions", nlohmann::json::array()},
            {"rules", nlohmann::json::array()},
        };
        mi.set_coin_node(&node);
        mi.set_on_block_submitted([this](const std::string&, int s) { fires.push_back(s); });
        // The relay runs on its own detached thread: it holds the counter only.
        mi.set_on_block_relay(relay.callback());
        if (with_template) mi.refresh_work();
    }

    // The relay thread is done before the test ends.
    ~EmbeddedFixture() {
        mi.set_on_block_relay(nullptr);
        EXPECT_TRUE(relay.wait_released());
    }

    std::shared_ptr<std::atomic<int>>& relay_count = relay.relays;
    bool relayed() const {
        for (int i = 0; i < 500 && *relay_count == 0; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        return *relay_count > 0;
    }
};

uint256 scrypt_of(const std::string& header_hex) {
    const auto b = ParseHex(header_hex);
    char out[32];
    scrypt_1024_1_1_256(reinterpret_cast<const char*>(b.data()), out);
    uint256 h;
    std::memcpy(h.begin(), out, 32);
    return h;
}

// A header on `prev32` whose hash lies in (above, upto].
std::string header_between(const std::vector<uint8_t>& prev32, const uint256& above, const uint256& upto) {
    for (uint32_t n = 0; n < 100000; ++n) {
        auto b = ParseHex(make_header_hex(prev32));
        for (int i = 0; i < 4; ++i) b[76 + i] = static_cast<uint8_t>(n >> (8 * i));
        const std::string hex = to_hex(b);
        const uint256 h = scrypt_of(hex);
        if (!(h <= above) && h <= upto) return hex;
    }
    ADD_FAILURE() << "no header found";
    return {};
}

uint256 easy_target(unsigned shift = 0) {
    uint256 t = chain::bits_to_target(0x2007ffff);
    t <<= shift;
    return t;
}

TEST(EmbeddedSubmitBlock, AHeaderBelowTheNetworksWorkHasNoSideEffect) {
    EmbeddedFixture f("1d00ffff");
    EXPECT_TRUE(is_error(f.mi.submitblock(make_header_hex(f.parent))));
    EXPECT_TRUE(f.fires.empty());
    EXPECT_EQ(*f.relay_count, 0);
}

TEST(EmbeddedSubmitBlock, AHeaderOnTheTemplatesParentIsTakenAtItsTarget) {
    EmbeddedFixture f(kEasyBits);
    EXPECT_FALSE(is_error(f.mi.submitblock(header_between(f.parent, uint256(), easy_target()))));
    EXPECT_EQ(f.fires, std::vector<int>{0});
    EXPECT_TRUE(f.relayed());
}

TEST(EmbeddedSubmitBlock, AHeaderOnTheTemplatesParentAboveItsTargetIsRefused) {
    EmbeddedFixture f(kEasyBits);
    EXPECT_TRUE(is_error(f.mi.submitblock(header_between(f.parent, easy_target(), easy_target(2)))));
    EXPECT_TRUE(f.fires.empty());
}

TEST(EmbeddedSubmitBlock, ARaceHeaderIsTakenUpToFourTimesTheTarget) {
    const std::vector<uint8_t> other(32, 0x11);
    EmbeddedFixture f(kEasyBits);
    EXPECT_FALSE(is_error(f.mi.submitblock(header_between(other, easy_target(), easy_target(2)))));
    EXPECT_EQ(f.fires, std::vector<int>{253});
    EXPECT_TRUE(f.relayed());
    uint256 max;
    std::memset(max.begin(), 0xff, 32);
    // easy_target(2) is four targets; three bits up is eight, clear of it.
    EXPECT_TRUE(is_error(f.mi.submitblock(header_between(other, easy_target(3), max))));
    EXPECT_EQ(f.fires.size(), 1u);
}

TEST(EmbeddedSubmitBlock, AHeaderTheCallerHasVerifiedIsNotHashedAgain) {
    EmbeddedFixture f("1d00ffff");
    const std::string h = make_header_hex(f.parent);
    const uint64_t before = core::MiningInterface::header_scrypt_count();
    EXPECT_FALSE(is_error(f.mi.submitblock(h, "", h)));
    EXPECT_EQ(core::MiningInterface::header_scrypt_count(), before);
    EXPECT_EQ(f.fires, std::vector<int>{0});
    // Another header than the verified one is checked.
    EXPECT_TRUE(is_error(f.mi.submitblock(make_header_hex(std::vector<uint8_t>(32, 0x22)), "", h)));
    EXPECT_EQ(f.fires.size(), 1u);
}

TEST(EmbeddedSubmitBlock, ARecordThatThrowsDoesNotStopTheRelay) {
    EmbeddedFixture f("1d00ffff");
    bool recorded = false, relayed_before = false;
    f.mi.set_on_block_submitted([&](const std::string&, int) {
        recorded = true;
        relayed_before = f.relayed();   // waits for the relay thread
        throw std::runtime_error("storage");
    });
    const std::string h = make_header_hex(f.parent);
    EXPECT_FALSE(is_error(f.mi.submitblock(h, "", h)));
    EXPECT_TRUE(recorded);
    EXPECT_TRUE(relayed_before);
}

TEST(EmbeddedSubmitBlock, WithoutATemplateNothingIsTaken) {
    EmbeddedFixture f(kEasyBits, /*with_template=*/false);
    EXPECT_TRUE(is_error(f.mi.submitblock(header_between(f.parent, uint256(), easy_target()))));
    EXPECT_TRUE(f.fires.empty());
}

TEST(EmbeddedSubmitBlock, AHeaderThatIsNotHexIsRefused) {
    EmbeddedFixture f(kEasyBits);
    EXPECT_TRUE(is_error(f.mi.submitblock(std::string(160, 'z'))));
    EXPECT_TRUE(f.fires.empty());
}

// ------------------------------ shutdown: the block relays ----------------
// A block taken on an embedded node is relayed on a thread of its own: P2P
// first, then the RPC submit if configured. At the stop (stop_background, the
// ordered shutdown's) a relay still running ends first, an RPC answer after
// the stop is not logged, and a block taken after it is not relayed.

// Every log record written while it lives.
class RelayLogCapture {
public:
    RelayLogCapture()
    {
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(os_);
        backend->auto_flush(true);
        sink_ = boost::make_shared<Sink>(backend);
        sink_->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(sink_);
    }
    ~RelayLogCapture() { boost::log::core::get()->remove_sink(sink_); }
    size_t count(const std::string& needle)
    {
        std::string t;
        {
            auto backend = sink_->locked_backend();
            t = os_->str();
        }
        size_t n = 0;
        for (auto p = t.find(needle); p != std::string::npos; p = t.find(needle, p + 1)) ++n;
        return n;
    }

private:
    using Sink = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    boost::shared_ptr<std::ostringstream> os_ = boost::make_shared<std::ostringstream>();
    boost::shared_ptr<Sink> sink_;
};

template <typename Pred>
bool within_5s(Pred done)
{
    for (int i = 0; i < 500 && !done(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    return done();
}

TEST(EmbeddedSubmitBlock, ARelayRunningAtTheStopEndsBeforeTheStopReturns) {
    EmbeddedFixture f("1d00ffff");
    struct Seen {
        std::atomic<bool> entered{false}, stopped{false}, ended{false}, after_stop{false};
    };
    const auto seen = std::make_shared<Seen>();
    f.mi.set_on_block_relay([seen](const std::string&) {
        seen->entered = true;
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        if (seen->stopped) seen->after_stop = true;
        seen->ended = true;
    });
    const std::string h = make_header_hex(f.parent);
    EXPECT_FALSE(is_error(f.mi.submitblock(h, "", h)));
    ASSERT_TRUE(within_5s([&] { return seen->entered.load(); }));

    f.mi.stop_background();
    seen->stopped = true;
    EXPECT_TRUE(seen->ended) << "the relay was still running when the stop returned";
    EXPECT_TRUE(within_5s([&] { return seen->ended.load(); }));   // the thread ends before the test
    EXPECT_FALSE(seen->after_stop) << "the relay callback ran after the stop";
}

TEST(EmbeddedSubmitBlock, AnRpcAnswerAfterTheStopIsNotLogged) {
    EmbeddedFixture f("1d00ffff");
    RelayLogCapture logs;
    struct Rpc {
        std::mutex m;
        std::condition_variable cv;
        bool entered = false, answer = false;
        std::atomic<bool> answered{false};
    };
    const auto rpc = std::make_shared<Rpc>();
    f.mi.set_rpc_submit_fallback([rpc](const std::string&) -> std::string {
        std::unique_lock<std::mutex> lk(rpc->m);
        rpc->entered = true;
        rpc->cv.notify_all();
        rpc->cv.wait_for(lk, std::chrono::seconds(10), [&] { return rpc->answer; });
        rpc->answered = true;
        return {};   // accepted
    });
    const std::string h = make_header_hex(f.parent);
    EXPECT_FALSE(is_error(f.mi.submitblock(h, "", h)));
    {
        std::unique_lock<std::mutex> lk(rpc->m);
        ASSERT_TRUE(rpc->cv.wait_for(lk, std::chrono::seconds(5), [&] { return rpc->entered; }));
    }
    // The daemon answers 100 ms after the stop begins: within its wait.
    std::thread daemon([rpc] {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::lock_guard<std::mutex> lk(rpc->m);
        rpc->answer = true;
        rpc->cv.notify_all();
    });
    f.mi.stop_background();
    const size_t at_stop = logs.count("submitblock via RPC");
    daemon.join();
    EXPECT_TRUE(within_5s([&] { return rpc->answered.load(); }));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    EXPECT_EQ(at_stop, 1u) << "an answer within the stop's wait is logged before it returns";
    EXPECT_EQ(logs.count("submitblock via RPC"), at_stop) << "a line was logged after the stop";
}

TEST(EmbeddedSubmitBlock, ABlockTakenAfterTheStopIsNotRelayed) {
    EmbeddedFixture f("1d00ffff");
    f.mi.stop_background();
    const std::string h = make_header_hex(f.parent);
    EXPECT_TRUE(is_error(f.mi.submitblock(h, "", h)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    EXPECT_EQ(*f.relay_count, 0);
    EXPECT_TRUE(f.fires.empty());
}

// The JSON-RPC methods that submit work or change the node answer direct local
// clients only.
TEST(SubmitOverJsonRpc, AnswersDirectLocalClientsOnly) {
    EmbeddedFixture f(kEasyBits);
    const auto call = [&](const char* method, const nlohmann::json& params, bool local) {
        struct Scope {
            explicit Scope(bool v)
            {
                core::MiningInterface::t_direct_local_request = v;
                core::MiningInterface::t_local_admin_request = v;
            }
            ~Scope()
            {
                core::MiningInterface::t_direct_local_request = false;
                core::MiningInterface::t_local_admin_request = false;
            }
        } scope(local);
        return f.mi.HandleRequest(nlohmann::json{{"jsonrpc", "2.0"}, {"id", 1},
                                                 {"method", method}, {"params", params}}.dump());
    };
    const std::vector<std::pair<const char*, nlohmann::json>> methods = {
        {"submitblock", nlohmann::json::array({"00"})},
        {"mining.submit", nlohmann::json::array({"user", "job", "00000000", "00000000", "00000000"})},
        {"submitwork", nlohmann::json::array({"00", "00", "00"})},
        {"setmessageblob", nlohmann::json::array({""})},
        {"getwork", nlohmann::json::array()},
        {"getblocktemplate", nlohmann::json::array()},
        {"getblockcandidate", nlohmann::json::array({nlohmann::json::object()})},
    };
    for (const auto& [method, params] : methods) {
        SCOPED_TRACE(method);
        EXPECT_NE(call(method, params, false).find("direct local clients only"), std::string::npos);
        EXPECT_EQ(call(method, params, true).find("direct local clients only"), std::string::npos);
    }
}

// ------------------------------ B1 / M3: fire accounting ------------------

// stale + accept => forwarded, single 0-fire (WON — the B1 regression case).
TEST(WebServerSubmitBlock, StaleAccept_SingleWonFire)
{
    Fixture f;
    f.node.accept = true;

    auto r = f.mi.submitblock(f.stale_header());

    EXPECT_EQ(f.node.submit_calls, 1) << "race block MUST be forwarded, not dropped";
    EXPECT_FALSE(is_error(r)) << "accepted => success, got: " << r.dump();
    ASSERT_EQ(f.fires.size(), 1u) << "exactly ONE found-block callback must fire";
    EXPECT_EQ(f.fires[0], 0)
        << "an accepted stale/race block is a WON block (0), not ORPHAN (253)";
}

// stale + reject => forwarded, single 253 (ORPHAN) fire, reject returned.
TEST(WebServerSubmitBlock, StaleReject_SingleOrphanFire)
{
    Fixture f;
    f.node.accept = false;

    auto r = f.mi.submitblock(f.stale_header());

    EXPECT_EQ(f.node.submit_calls, 1) << "race block MUST reach the daemon first";
    EXPECT_TRUE(is_error(r)) << "daemon rejected => handler returns the reject";
    EXPECT_EQ(r["error"].get<std::string>().find("stale"), std::string::npos)
        << "reject must reflect the daemon verdict, not a synthetic stale drop";
    ASSERT_EQ(f.fires.size(), 1u) << "exactly ONE found-block callback must fire";
    EXPECT_EQ(f.fires[0], 253) << "a rejected stale/race block records as ORPHAN (253)";
}

// normal + accept => forwarded, single 0 (WON) fire, success.
TEST(WebServerSubmitBlock, NormalAccept_SingleWonFire)
{
    Fixture f;
    f.node.accept = true;

    auto r = f.mi.submitblock(f.normal_header());

    EXPECT_EQ(f.node.submit_calls, 1);
    EXPECT_FALSE(is_error(r)) << "normal accepted block must succeed, got: " << r.dump();
    ASSERT_EQ(f.fires.size(), 1u);
    EXPECT_EQ(f.fires[0], 0);
}

// normal + reject => forwarded, error returned, NO won-fire (matches prior
// telemetry: plain reject recorded nothing; a "false" may be daemon-duplicate).
TEST(WebServerSubmitBlock, NormalReject_ErrorAndNoFire)
{
    Fixture f;
    f.node.accept = false;

    auto r = f.mi.submitblock(f.normal_header());

    EXPECT_EQ(f.node.submit_calls, 1);
    EXPECT_TRUE(is_error(r));
    EXPECT_EQ(f.fires.size(), 0u)
        << "a non-stale reject must not fire a found-block callback (no DOA mis-count)";
}

// RPC throw (transport failure) => single DOA fire: 254 non-stale, 253 stale.
TEST(WebServerSubmitBlock, RpcThrowNonStale_SingleDoaFire)
{
    Fixture f;
    f.node.throw_on_submit = true;

    auto r = f.mi.submitblock(f.normal_header());

    EXPECT_EQ(f.node.submit_calls, 1);
    EXPECT_TRUE(is_error(r));
    ASSERT_EQ(f.fires.size(), 1u);
    EXPECT_EQ(f.fires[0], 254) << "non-stale RPC throw records as DOA (254)";
}

TEST(WebServerSubmitBlock, RpcThrowStale_SingleOrphanFire)
{
    Fixture f;
    f.node.throw_on_submit = true;

    auto r = f.mi.submitblock(f.stale_header());

    EXPECT_EQ(f.node.submit_calls, 1);
    EXPECT_TRUE(is_error(r));
    ASSERT_EQ(f.fires.size(), 1u);
    EXPECT_EQ(f.fires[0], 253) << "stale RPC throw records as ORPHAN (253)";
}

// Guard: a too-short payload is rejected locally, never forwarded, never fires.
TEST(WebServerSubmitBlock, TooShortRejectedLocally)
{
    Fixture f;
    auto r = f.mi.submitblock(std::string("00", 2));
    EXPECT_EQ(f.node.submit_calls, 0) << "malformed short payload must never reach the daemon";
    EXPECT_TRUE(is_error(r));
    EXPECT_EQ(f.fires.size(), 0u);
}

// ------------------------------ M2: duplicate = ACK -----------------------

// The shared classifier used by LTC/BTC/DGB NodeRPC::submit_block_hex: a daemon
// "duplicate"/"inconclusive"/already-have (the dual-path / race outcome) is an
// ACK, so a won block never surfaces as a reject through the web_server seam.
TEST(SubmitblockResult, DuplicateAndInconclusiveAreAck)
{
    using core::coin::submitblock_result_accepted;
    EXPECT_TRUE(submitblock_result_accepted(nlohmann::json()));            // null = accept
    EXPECT_TRUE(submitblock_result_accepted("duplicate"));
    EXPECT_TRUE(submitblock_result_accepted("DUPLICATE"));
    EXPECT_TRUE(submitblock_result_accepted("inconclusive"));
    EXPECT_TRUE(submitblock_result_accepted("duplicate-inconclusive"));
    EXPECT_TRUE(submitblock_result_accepted("already have block"));
    // Genuine rejects stay rejects.
    EXPECT_FALSE(submitblock_result_accepted("duplicate-invalid"));
    EXPECT_FALSE(submitblock_result_accepted("high-hash"));
    EXPECT_FALSE(submitblock_result_accepted("bad-txnmrklroot"));
}


// ------------- #886 BUG 1: recent-won-block dedup, keyed on BLOCK HASH --------
//
// The pre-fix code kept a process-lifetime `static uint256 s_last_*_submitted_prev`,
// assigned BEFORE submitblock ran and keyed on the PREV-hash. That (a) permanently
// retired a prev-hash on an ATTEMPTED submit — so a second, DISTINCT valid block at
// the same prev was silently never submitted — and (b) never recorded the actual
// result. The fix keys on the BLOCK HASH and records ONLY on a successful submit.

uint256 mk_hash(uint32_t seed) {
    uint256 h;                                   // zero-initialised
    std::memcpy(h.data(), &seed, sizeof(seed));  // distinct hash per seed
    return h;
}

// The core regression: two DISTINCT blocks sharing one prev must BOTH be
// submittable. (Prev-hash keying dropped the second; block-hash keying does not.)
TEST(RecentBlockDedup, DistinctBlocksSamePrev_BothSubmittable)
{
    core::MiningInterface mi{/*testnet=*/true};
    uint256 a = mk_hash(1), b = mk_hash(2);      // same prev in reality, different block

    EXPECT_FALSE(mi.already_submitted_block(a));
    mi.mark_block_submitted(a);                  // A submitted successfully
    EXPECT_TRUE(mi.already_submitted_block(a));
    EXPECT_FALSE(mi.already_submitted_block(b))
        << "a DISTINCT block must remain submittable — the #886 BUG 1 regression";
}

// A block whose submit FAILED is never marked, so it stays resubmittable — the
// caller invariant that fixes the "retired-on-attempt, submit then failed" loss.
TEST(RecentBlockDedup, UnmarkedBlockStaysSubmittable)
{
    core::MiningInterface mi{/*testnet=*/true};
    uint256 a = mk_hash(7);
    EXPECT_FALSE(mi.already_submitted_block(a));
    EXPECT_FALSE(mi.already_submitted_block(a)) << "querying must not implicitly record";
}

// Marking is idempotent: a duplicate successful submit does not double-record.
TEST(RecentBlockDedup, MarkIsIdempotent)
{
    core::MiningInterface mi{/*testnet=*/true};
    uint256 a = mk_hash(3);
    mi.mark_block_submitted(a);
    mi.mark_block_submitted(a);
    EXPECT_TRUE(mi.already_submitted_block(a));
}

// The set is bounded (kRecentSubmitCap == 256): oldest entries are evicted, so it
// cannot grow without bound over a long-running process.
TEST(RecentBlockDedup, BoundedFifoEvictsOldest)
{
    core::MiningInterface mi{/*testnet=*/true};
    const uint32_t CAP = 256;                     // mirrors kRecentSubmitCap
    for (uint32_t i = 0; i < CAP + 10; ++i) mi.mark_block_submitted(mk_hash(i));
    EXPECT_FALSE(mi.already_submitted_block(mk_hash(0)))   << "oldest must be evicted";
    EXPECT_FALSE(mi.already_submitted_block(mk_hash(9)))   << "oldest must be evicted";
    EXPECT_TRUE (mi.already_submitted_block(mk_hash(10)));
    EXPECT_TRUE (mi.already_submitted_block(mk_hash(CAP + 9)));
}

// Thread-safety: the pre-fix static was written unsynchronised from many stratum
// session threads. Concurrent mark/query must not race or crash, and bounding
// must still hold. (Run under TSan to catch the data race the static had.)
//
// Which entries survive depends on the interleaving (the FIFO evicts by insertion
// order, and insertion order under concurrency is up to the scheduler), so this
// test asserts only schedule-independent facts (#1853):
//   * all 8 * 200 = 1600 seeds are distinct and outnumber the cap, so after the
//     joins EXACTLY kRecentSubmitCap of them are still reported present: never
//     more (the bound held) and never fewer (no entry was lost or corrupted);
//   * the globally last mark is some thread's final seed (i == 199), and it
//     cannot have been evicted, so at least one such seed is present.
TEST(RecentBlockDedup, ConcurrentMarksAreSafeAndBounded)
{
    core::MiningInterface mi{/*testnet=*/true};
    static constexpr uint32_t CAP        = 256;          // mirrors kRecentSubmitCap (private)
    static constexpr uint32_t kThreads   = 8;
    static constexpr uint32_t kPerThread = 200;
    static_assert(kThreads * kPerThread > CAP, "marks must outnumber the cap");

    std::vector<std::thread> ts;
    for (uint32_t t = 0; t < kThreads; ++t) {
        ts.emplace_back([&mi, t]() {
            for (uint32_t i = 0; i < kPerThread; ++i) {
                uint32_t seed = t * 1000u + i;
                mi.mark_block_submitted(mk_hash(seed));
                (void)mi.already_submitted_block(mk_hash(seed));
            }
        });
    }
    for (auto& th : ts) th.join();

    uint32_t present = 0;
    bool any_final_present = false;
    for (uint32_t t = 0; t < kThreads; ++t) {
        for (uint32_t i = 0; i < kPerThread; ++i) {
            if (mi.already_submitted_block(mk_hash(t * 1000u + i))) {
                ++present;
                if (i == kPerThread - 1) any_final_present = true;
            }
        }
    }
    EXPECT_LE(present, CAP) << "bound violated: more than kRecentSubmitCap entries retained";
    EXPECT_EQ(present, CAP) << "1600 distinct marks > cap: exactly kRecentSubmitCap must remain";
    EXPECT_TRUE(any_final_present) << "the globally last mark can never be evicted";
}

// The coinbase built without a ref_hash: the miner's 8 extranonce bytes, which
// go between coinb1 and coinb2, are the end of the last output.
TEST(GlobalCoinbase, TheExtranonceIsInsideTheLastOutput)
{
    Fixture f;
    f.mi.set_pplns_fn([](const uint256&, const uint256&, uint64_t subsidy, const std::vector<unsigned char>&)
                          -> std::map<std::vector<unsigned char>, double> {
        return {{std::vector<unsigned char>(25, 0x51), static_cast<double>(subsidy)}};
    });
    f.mi.set_best_share_hash_fn([] { return uint256::ZERO; });
    for (const bool segwit : {false, true}) {
        SCOPED_TRACE(segwit ? "segwit" : "no segwit");
        if (segwit) f.node.work_data["rules"] = nlohmann::json::array({"segwit"});
        f.mi.refresh_work();
        const auto [coinb1, coinb2] = f.mi.get_coinbase_parts();
        ASSERT_GT(coinb1.size(), 84u);
        // Version, input count, null prevout and index (82 characters), the scriptSig, the sequence.
        const std::string outputs = coinb1.substr(84 + 2 * std::stoul(coinb1.substr(82, 2), nullptr, 16) + 8);
        // With segwit the 38-byte witness commitment is the first output.
        const size_t before = 2 + 2 * ((segwit ? 8 + 1 + 38 : 0) + 8 + 1 + 25);
        ASSERT_GT(outputs.size(), before);
        EXPECT_EQ(outputs.substr(0, 2), segwit ? "03" : "02") << "the payout, the OP_RETURN, the witness commitment";
        EXPECT_EQ(outputs.substr(before), "0000000000000000" "2a" "6a28" + std::string(64, '0'));
        EXPECT_EQ(coinb2, "00000000");
    }
}

} // namespace
