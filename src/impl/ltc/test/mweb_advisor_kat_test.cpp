// SPDX-License-Identifier: AGPL-3.0-or-later
// The MWEB advisor (src/impl/ltc/coin/mweb_advisor.hpp) and its helper
// process (src/impl/ltc/mweb_check), end to end on Linux: the real helper
// (c2pool-ltc-mweb-check, libmw) on mainnet MWEB blocks, and the test
// helper (mweb_check_test_helper.cpp) for each way a helper can fail.
// Every helper, real or test, runs the production first statements.
//
// No case asserts a tight wall time: waits are on counters with 30 s test
// limits; times are printed. The two bounds left (post() < 5 s while a job
// runs, stop() < 10 s) sit far above the expected time.
#include <gtest/gtest.h>

#include <impl/ltc/coin/block.hpp>
#include <impl/ltc/coin/header_chain.hpp>
#include <impl/ltc/coin/mweb_advisor.hpp>
#include <impl/ltc/coin/mweb_advisor_json.hpp>
#include <impl/ltc/coin/mweb_builder.hpp>
#include <impl/ltc/coin/transaction.hpp>

#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>
#include <btclibs/util/strencodings.h>

#include "ltc_mweb_ext_fixtures.hpp"
#include "ltc_mweb_native_fixtures.hpp"
#include "ltc_mweb_tx_fixtures.hpp"
#include "mweb_block_layout.hpp"
#include "mweb_kernel_block.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <spawn.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

using namespace ltc::coin;
namespace mc = ltc::mweb_check;
namespace fx = ltc_mweb_native_fixture;
namespace xf = ltc_mweb_ext_fixture;
namespace tf = ltc_mweb_tx_fixture;
using ltc_mweb_layout::layout;
using Bytes = std::vector<unsigned char>;
using Clock = std::chrono::steady_clock;
using std::chrono::milliseconds;
using std::chrono::seconds;

// ─── Hooks ──────────────────────────────────────────────────────────────────
// Plain function pointers in the advisor; their state is one global,
// reset by each test's Fixture.

struct HookState {
    std::mutex mu;
    std::vector<int> kill_pids;    // every pid passed to kill
    std::vector<int> wait_pids;    // every pid passed to waitpid
    std::vector<int> reaped;       // pids waitpid returned
    int bad_pid = 0;               // kill/wait calls with pid <= 0
    std::vector<long long> backoffs_ms;
    std::vector<std::string> warnings;
    std::atomic<int> throw_at{0};
    std::atomic<int> throws_left{0};
    std::atomic<bool> fake_clock{false};
    std::atomic<long long> now_ms{0};
    std::function<void()> in_post;
    // before_pop: the I/O thread waits here while hold is set.
    std::mutex pop_mu;
    std::condition_variable pop_cv;
    bool hold = false;
    bool hold_next = false;   // the next entry sets hold itself
    int at_pop = 0;           // times the I/O thread reached before_pop
    int park_timeouts = 0;    // parks that ended on their bound
};

HookState* g = nullptr;

int kill_hook(int pid, int sig)
{
    std::lock_guard<std::mutex> lk(g->mu);
    g->kill_pids.push_back(pid);
    if (pid <= 0) {
        ++g->bad_pid;   // never signalled: a mutant cannot reach a real group
        errno = EINVAL;
        return -1;
    }
    return ::kill(pid, sig);
}

int wait_hook(int pid, int* status, int options)
{
    {
        std::lock_guard<std::mutex> lk(g->mu);
        g->wait_pids.push_back(pid);
        if (pid <= 0) {
            ++g->bad_pid;
            errno = ECHILD;
            return -1;
        }
    }
    const int rc = static_cast<int>(::waitpid(pid, status, options));
    const int saved = errno;
    if (rc == pid) {
        std::lock_guard<std::mutex> lk(g->mu);
        g->reaped.push_back(pid);
    }
    errno = saved;
    return rc;
}

void throw_hook(int point)
{
    if (point == MwebAdvisor::kInPost && g->in_post) g->in_post();
    if (g->throw_at.load() == point && g->throws_left.fetch_sub(1) > 0)
        throw std::runtime_error("injected at point " + std::to_string(point));
}

Clock::time_point now_hook()
{
    if (g->fake_clock.load()) return Clock::time_point(milliseconds(g->now_ms.load()));
    return Clock::now();
}

void backoff_hook(milliseconds ms)
{
    std::lock_guard<std::mutex> lk(g->mu);
    g->backoffs_ms.push_back(ms.count());
}

void warning_hook(const std::string& line)
{
    std::lock_guard<std::mutex> lk(g->mu);
    g->warnings.push_back(line);
}

void before_pop_hook()
{
    std::unique_lock<std::mutex> lk(g->pop_mu);
    if (g->hold_next) {
        g->hold = true;
        g->hold_next = false;
    }
    ++g->at_pop;
    g->pop_cv.notify_all();
    // Bounded: a failed assertion in a test that parks the thread ends
    // the test body before TearDown can release it.
    if (!g->pop_cv.wait_for(lk, seconds(60), [] { return !g->hold; })) {
        g->hold = false;
        ++g->park_timeouts;
    }
}

template <class P>
bool wait_for(P pred, milliseconds limit = milliseconds(30'000))
{
    const auto end = Clock::now() + limit;
    while (!pred()) {
        if (Clock::now() > end) return false;
        std::this_thread::sleep_for(milliseconds(5));
    }
    return true;
}

// ─── Paths ──────────────────────────────────────────────────────────────────

std::filesystem::path scratch()
{
    static const std::filesystem::path p = [] {
        auto d = std::filesystem::temp_directory_path()
               / ("ltc_mweb_advisor_kat_" + std::to_string(::getpid()));
        std::filesystem::remove_all(d);
        std::filesystem::create_directories(d);
        return d;
    }();
    return p;
}

std::string real_helper()
{
    return LTC_MWEB_CHECK_BIN;
}

// The test helper under the name that selects its kind.
std::string test_helper(const std::string& kind)
{
    const auto link = scratch() / ("kind-" + kind);
    std::error_code ec;
    if (!std::filesystem::is_symlink(link, ec))
        std::filesystem::create_symlink(LTC_MWEB_CHECK_TEST_HELPER, link);
    return link.string();
}

int saved_dir_n = 0;

MwebAdvisor::Config config(const std::string& helper)
{
    MwebAdvisor::Config c;
    c.helper_path = helper;
    c.saved_dir = (scratch() / ("saved-" + std::to_string(++saved_dir_n))).string();
    c.backoff = {milliseconds(100), milliseconds(200), milliseconds(400)};
    c.hooks.kill_fn = &kill_hook;
    c.hooks.wait_fn = &wait_hook;
    c.hooks.throw_point = &throw_hook;
    c.hooks.now = &now_hook;
    c.hooks.on_backoff = &backoff_hook;
    c.hooks.on_warning = &warning_hook;
    c.hooks.before_pop = &before_pop_hook;
    return c;
}

// ─── Fixture blocks ─────────────────────────────────────────────────────────

struct Fx {
    uint32_t height;
    const char* header_hex;
    const char* hogex_hex;
    const char* mweb_hex;
};

std::vector<Fx> fixtures()
{
    std::vector<Fx> v;
    for (const auto& b : fx::kBlocks) v.push_back({b.height, b.header_hex, b.hogex_hex, b.mweb_hex});
    v.push_back({xf::kHeight3200601, xf::kHeader3200601Hex, tf::kBlock3200601HogexHex,
                 tf::kBlock3200601MwebRawHex});
    v.push_back({xf::kHeight3200603, xf::kHeader3200603Hex, tf::kBlock3200603HogexHex,
                 tf::kBlock3200603MwebRawHex});
    v.push_back({xf::kHeight3200604, xf::kHeader3200604Hex, tf::kBlock3200604HogexHex,
                 tf::kBlock3200604MwebRawHex});
    return v;
}

Fx fixture(uint32_t height)
{
    for (const auto& f : fixtures())
        if (f.height == height) return f;
    throw std::runtime_error("no fixture at " + std::to_string(height));
}

MutableTransaction tx_from_hex(const char* hex)
{
    auto b = ParseHex(hex);
    PackStream ps(b);
    MutableTransaction tx;
    ps >> TX_WITH_WITNESS(tx);
    return tx;
}

// A block update() takes: the fixture header, a stand-in coinbase, the
// HogEx last, and the mw::Block bytes. `nonce_delta` makes a sibling: the
// same MWEB data under another block hash.
BlockType block_of(const Fx& f, uint32_t nonce_delta = 0)
{
    BlockType b;
    auto hb = ParseHex(f.header_hex);
    PackStream ps(hb);
    ps >> static_cast<BlockHeaderType&>(b);
    b.m_nonce += nonce_delta;
    MutableTransaction cb;
    cb.version = 1;
    TxIn in;
    in.prevout.hash.SetNull();
    in.prevout.index = 0xffffffff;
    in.sequence = 0xffffffff;
    in.scriptSig.m_data = {0x03, 0x01, 0x02, 0x03};
    cb.vin.push_back(in);
    TxOut out;
    out.value = 1;
    out.scriptPubKey.m_data = {0x51};
    cb.vout.push_back(out);
    MutableTransaction hogex = tx_from_hex(f.hogex_hex);
    hogex.m_hogEx = true;
    b.m_txs = {cb, hogex};
    b.m_mweb_raw = ParseHex(f.mweb_hex);
    return b;
}

uint256 block_hash(const BlockType& b)
{
    return Hash(pack(static_cast<const BlockHeaderType&>(b)).get_span());
}

struct Copy {
    MwebPost post;
    Bytes raw;
};

// A direct post, as update() makes it (no parent offset).
Copy copy_of(const Fx& f, uint32_t nonce_delta = 0)
{
    const BlockType b = block_of(f, nonce_delta);
    Copy c;
    c.post.block_hash = to_mweb_hash(block_hash(b));
    c.post.height = f.height;
    const auto& script = b.m_txs.back().vout.at(0).scriptPubKey.m_data;
    EXPECT_EQ(script.size(), 34u);
    std::memcpy(c.post.expected_header_hash.data(), script.data() + 2, 32);
    c.raw = b.m_mweb_raw;
    return c;
}

std::array<uint8_t, 32> kernel_offset_of(const Fx& f)
{
    MWEBState st;
    EXPECT_TRUE(MWEBBuilder::extract_mweb_header_from_raw(ParseHex(f.mweb_hex), st));
    return st.prev_header.kernel_offset;
}

// A made-up copy under its own hash: test helpers do not parse it.
Copy junk_copy(uint8_t tag, size_t size = 64)
{
    Copy c;
    c.post.block_hash.fill(0);
    c.post.block_hash[0] = tag;
    c.post.block_hash[31] = 0xee;
    c.post.height = 1000u + tag;
    c.raw.assign(size, tag);
    return c;
}

MwebAdviceTag tag_from(const char* peer, MwebSource s = MwebSource::Normal)
{
    return MwebAdviceTag{s, peer};
}

// Copies whose check gave a result (any verdict, binding or failure).
uint64_t results(const MwebAdvisorStats& s)
{
    return s.copies_ok + s.copies_bad_rule + s.copies_bad_parse + s.copies_bad_crypto
         + s.copies_fault + s.binding_mismatch + s.timeout + s.helper_died + s.reply_bad;
}

uint64_t not_checked(const MwebAdvisorStats& s)
{
    uint64_t n = 0;
    for (const auto& p : s.per_source) n += p.not_checked;
    return n;
}

bool wait_results(const MwebAdvisor& a, uint64_t n, milliseconds limit = milliseconds(30'000))
{
    return wait_for([&] { return results(a.snapshot()) >= n; }, limit);
}

int open_fd_count()
{
    int n = 0;
    if (DIR* d = ::opendir("/proc/self/fd")) {
        while (::readdir(d) != nullptr) ++n;
        ::closedir(d);
    }
    return n - 3;   // ".", ".." and the directory's own fd
}

bool pid_alive(int pid)
{
    return pid > 0 && ::kill(pid, 0) == 0;
}

std::string read_file(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

class MwebAdvisorKat : public ::testing::Test {
protected:
    void SetUp() override
    {
        state = std::make_unique<HookState>();
        g = state.get();
    }
    void TearDown() override
    {
        {
            std::lock_guard<std::mutex> lk(g->pop_mu);
            g->hold_next = false;
            EXPECT_EQ(g->park_timeouts, 0);
        }
        release_pop();
    }
    void hold_pop()
    {
        std::lock_guard<std::mutex> lk(g->pop_mu);
        g->hold = true;
    }
    void release_pop()
    {
        {
            std::lock_guard<std::mutex> lk(g->pop_mu);
            g->hold = false;
        }
        g->pop_cv.notify_all();
    }
    // Lets the I/O thread take one job; it parks again at its next pop.
    void release_one()
    {
        {
            std::lock_guard<std::mutex> lk(g->pop_mu);
            g->hold_next = true;
            g->hold = false;
        }
        g->pop_cv.notify_all();
    }
    // Waits until the I/O thread sits in before_pop for the n-th time.
    bool at_pop(int n)
    {
        std::unique_lock<std::mutex> lk(g->pop_mu);
        return g->pop_cv.wait_for(lk, seconds(30), [&] { return g->at_pop >= n; });
    }
    std::vector<std::string> warnings()
    {
        std::lock_guard<std::mutex> lk(g->mu);
        return g->warnings;
    }
    std::unique_ptr<HookState> state;
};

} // namespace

// ─── Verdict and binding ────────────────────────────────────────────────────

// K1: every fixture MWEB block is Ok through the real helper.
TEST_F(MwebAdvisorKat, K1_FixtureBlocksAreOk)
{
    MwebAdvisor a(config(real_helper()));
    ASSERT_TRUE(a.available()) << a.snapshot().disabled_reason;
    uint64_t n = 0;
    for (const auto& f : fixtures()) {
        SCOPED_TRACE(f.height);
        const Copy c = copy_of(f);
        a.post(c.post, tag_from("peer-a"), c.raw);
        ASSERT_TRUE(wait_results(a, ++n));
        const auto s = a.snapshot();
        EXPECT_EQ(s.copies_ok, n) << s.last_not_ok_copy.verdict << " " << s.last_not_ok_copy.message;
    }
    const auto s = a.snapshot();
    EXPECT_EQ(s.copies_sums_skipped, n);
    EXPECT_EQ(s.exit_late, 0u);
    EXPECT_EQ(s.start_failed, 0u);
    EXPECT_EQ(s.io_error, 0u);
    std::printf("[K1] %llu fixtures Ok; spawn_ms_max %llu, max_ms %llu, vm_peak_kb_max %llu, "
                "rss_hwm_kb_max %llu\n",
                (unsigned long long)n, (unsigned long long)s.spawn_ms_max,
                (unsigned long long)s.max_ms, (unsigned long long)s.vm_peak_kb_max,
                (unsigned long long)s.rss_hwm_kb_max);
}

// K2: kernel sums against the parent's offset, sent directly.
TEST_F(MwebAdvisorKat, K2_SumsAgainstTheParentOffset)
{
    const std::pair<uint32_t, uint32_t> pairs[] = {
        {3200572, 3200571}, {3200601, 3200600}, {3200603, 3200602}, {3200604, 3200603}};
    for (const auto& [h, parent] : pairs) {
        SCOPED_TRACE(h);
        const auto off = kernel_offset_of(fixture(parent));
        EXPECT_NE(off, (std::array<uint8_t, 32>{})) << "a zero parent offset proves nothing";
        MwebAdvisor a(config(real_helper()));
        Copy c = copy_of(fixture(h));
        c.post.has_prev_offset = true;
        c.post.prev_kernel_offset = off;
        a.post(c.post, tag_from("peer-a"), c.raw);
        ASSERT_TRUE(wait_results(a, 1));
        EXPECT_EQ(a.snapshot().copies_sums_ok, 1u);
    }
    // The gap leg's offsets differ: h-1 and h-2 of 3200604.
    EXPECT_NE(kernel_offset_of(fixture(3200603)), kernel_offset_of(fixture(3200602)));

    // A wrong parent offset: sums_bad, and the copy is not ok.
    MwebAdvisor a(config(real_helper()));
    Copy c = copy_of(fixture(3200603));
    c.post.has_prev_offset = true;
    c.post.prev_kernel_offset = kernel_offset_of(fixture(3200571));
    a.post(c.post, tag_from("peer-a"), c.raw);
    ASSERT_TRUE(wait_results(a, 1));
    const auto s = a.snapshot();
    EXPECT_EQ(s.copies_sums_bad, 1u);
    EXPECT_EQ(s.copies_sums_ok, 0u);
    EXPECT_EQ(s.last_not_ok_copy.verdict, "sums_bad");
}

namespace {

// update() through a tracker with the advisor; waits for `n` results.
struct Tracked {
    explicit Tracked(const std::string& helper)
        : advisor(config(helper))
    {
        tracker.set_advisor(&advisor);
    }
    bool take(const BlockType& b, uint32_t h, bool tagged, const char* peer = "peer-a")
    {
        const MwebAdviceTag t{MwebSource::Normal, peer};
        return tracker.update(b, h, b.m_mweb_raw, tagged ? &t : nullptr);
    }
    MwebAdvisor advisor;
    MWEBTracker tracker;
};

} // namespace

// K2, parent rule through update(): sums only when the state held before
// the block is its parent, by hash.
TEST_F(MwebAdvisorKat, K2_ParentRuleThroughUpdate)
{
    const Fx f602 = fixture(3200602), f603 = fixture(3200603), f604 = fixture(3200604);
    {
        SCOPED_TRACE("parent");
        Tracked t(real_helper());
        ASSERT_TRUE(t.take(block_of(f602), 3200602, false));
        ASSERT_TRUE(t.take(block_of(f603), 3200603, true));
        ASSERT_TRUE(wait_results(t.advisor, 1));
        EXPECT_EQ(t.advisor.snapshot().copies_sums_ok, 1u);
    }
    {
        SCOPED_TRACE("no state");
        Tracked t(real_helper());
        ASSERT_TRUE(t.take(block_of(f603), 3200603, true));
        ASSERT_TRUE(wait_results(t.advisor, 1));
        EXPECT_EQ(t.advisor.snapshot().copies_sums_skipped, 1u);
    }
    {
        SCOPED_TRACE("sibling");
        Tracked t(real_helper());
        ASSERT_TRUE(t.take(block_of(f603), 3200603, false));
        const BlockType sib = block_of(f603, 1);
        ASSERT_NE(block_hash(sib), block_hash(block_of(f603)));
        ASSERT_TRUE(t.take(sib, 3200603, true));
        ASSERT_TRUE(wait_results(t.advisor, 1));
        const auto s = t.advisor.snapshot();
        EXPECT_EQ(s.copies_sums_skipped, 1u);
        EXPECT_EQ(s.copies_sums_bad, 0u);
    }
    {
        SCOPED_TRACE("gap");
        Tracked t(real_helper());
        ASSERT_TRUE(t.take(block_of(f602), 3200602, false));
        ASSERT_TRUE(t.take(block_of(f604), 3200604, true));
        ASSERT_TRUE(wait_results(t.advisor, 1));
        const auto s = t.advisor.snapshot();
        EXPECT_EQ(s.copies_sums_skipped, 1u);
        EXPECT_EQ(s.copies_sums_bad, 0u);
    }
    {
        SCOPED_TRACE("reorg at h-1");
        Tracked t(real_helper());
        // The state is a block at h-1 on another branch (same MWEB data,
        // another hash), so a height compare would send its offset.
        ASSERT_TRUE(t.take(block_of(f602, 1), 3200602, false));
        ASSERT_TRUE(t.take(block_of(f603), 3200603, true));
        ASSERT_TRUE(wait_results(t.advisor, 1));
        const auto s = t.advisor.snapshot();
        EXPECT_EQ(s.copies_sums_skipped, 1u);
        EXPECT_EQ(s.copies_sums_ok, 0u);
    }
    {
        SCOPED_TRACE("same block re-taken");
        hold_pop();
        Tracked t(real_helper());
        ASSERT_TRUE(t.take(block_of(f602), 3200602, false));
        ASSERT_TRUE(t.take(block_of(f603), 3200603, true));
        ASSERT_TRUE(at_pop(1));
        // Four more jobs drop the first, which erases its entry.
        for (uint8_t i = 1; i <= 4; ++i) {
            const Copy j = junk_copy(i);
            t.advisor.post(j.post, tag_from("peer-x"), j.raw);
        }
        auto s = t.advisor.snapshot();
        ASSERT_EQ(s.per_source[size_t(MwebSource::Normal)].dropped, 1u);
        ASSERT_EQ(s.queued_jobs, 4u);
        // Clear the queue: four more drops, all of the junk.
        for (uint8_t i = 5; i <= 8; ++i) {
            const Copy j = junk_copy(i);
            t.advisor.post(j.post, tag_from("peer-x"), j.raw);
        }
        // H again, with H as the state: not its own parent.
        ASSERT_TRUE(t.take(block_of(f603), 3200603, true));
        s = t.advisor.snapshot();
        ASSERT_EQ(s.per_source[size_t(MwebSource::Normal)].posted, 10u);
        release_pop();
        ASSERT_TRUE(wait_results(t.advisor, 4));
        s = t.advisor.snapshot();
        EXPECT_EQ(s.copies_sums_skipped, 1u);
        EXPECT_EQ(s.copies_sums_ok, 0u);
        EXPECT_EQ(s.copies_sums_bad, 0u);
    }
}

// K3: binding. A header hash other than libmw's is a binding mismatch with
// no sums run; a copy libmw cannot parse is bad_parse, never a mismatch.
TEST_F(MwebAdvisorKat, K3_Binding)
{
    MwebAdvisor a(config(real_helper()));
    Copy c = copy_of(fixture(3200603));
    c.post.has_prev_offset = true;
    c.post.prev_kernel_offset = kernel_offset_of(fixture(3200602));
    c.post.expected_header_hash[0] ^= 0x01;
    a.post(c.post, tag_from("peer-a"), c.raw);
    ASSERT_TRUE(wait_results(a, 1));
    auto s = a.snapshot();
    EXPECT_EQ(s.binding_mismatch, 1u);
    EXPECT_EQ(s.copies_ok, 0u);
    EXPECT_EQ(s.copies_sums_ok + s.copies_sums_bad + s.copies_sums_fault + s.copies_sums_skipped, 0u)
        << "no sums on a mismatch";
    EXPECT_EQ(s.last_not_ok_copy.verdict, "binding_mismatch");
    const auto w = warnings();
    ASSERT_FALSE(w.empty());
    EXPECT_NE(w.back().find("c2pool header hash"), std::string::npos) << w.back();
    EXPECT_NE(w.back().find("libmw header hash"), std::string::npos) << w.back();
    EXPECT_NE(w.back().find("stop and look"), std::string::npos) << w.back();

    Copy t = copy_of(fixture(3172640));
    t.raw.resize(t.raw.size() - 1);
    a.post(t.post, tag_from("peer-a"), t.raw);
    ASSERT_TRUE(wait_results(a, 2));
    s = a.snapshot();
    EXPECT_EQ(s.copies_bad_parse, 1u);
    EXPECT_EQ(s.binding_mismatch, 1u) << "a copy that does not parse has no binding to compare";
}

// K4: changed bytes chosen for the check that refuses them.
TEST_F(MwebAdvisorKat, K4_ChangedBytes)
{
    const Fx f = fixture(3200572);
    const Copy base = copy_of(f);
    const auto l = layout(base.raw);
    ASSERT_EQ(l.end, base.raw.size());
    ASSERT_EQ(l.kernels.size(), 1u);
    struct Change {
        const char* what;
        size_t at;
        uint8_t xor_with;
        const char* verdict;
        int code;
    };
    // The excess is the 33 bytes before the kernel signature: a prefix
    // byte other than 08/09 is not a commitment.
    const Change changes[] = {
        {"kernel excess prefix", l.kernels[0].sig - 33, 0x0f, "bad_crypto", 3},
        {"kernel signature byte", l.kernels[0].sig + 10, 0x01, "bad_rule", 1},
    };
    uint64_t n = 0;
    for (const auto& ch : changes) {
        SCOPED_TRACE(ch.what);
        MwebAdvisor a(config(real_helper()));
        Copy c = base;
        c.raw[ch.at] ^= ch.xor_with;
        a.post(c.post, tag_from("peer-k4"), c.raw);
        ASSERT_TRUE(wait_results(a, 1));
        const auto s = a.snapshot();
        EXPECT_EQ(s.last_not_ok_copy.verdict, ch.verdict) << s.last_not_ok_copy.message;
        EXPECT_EQ(s.last_not_ok_copy.code, ch.code);
        EXPECT_EQ(s.last_not_ok_copy.peer, "peer-k4");
        if (ch.code == 1)
            EXPECT_NE(s.last_not_ok_copy.message.find("INVALID_SIG"), std::string::npos)
                << s.last_not_ok_copy.message;
        ++n;
    }
    MwebAdvisor a(config(real_helper()));
    Copy c = base;
    c.raw.resize(c.raw.size() / 2);
    a.post(c.post, tag_from("peer-k4"), c.raw);
    ASSERT_TRUE(wait_results(a, 1));
    EXPECT_EQ(a.snapshot().last_not_ok_copy.verdict, "bad_parse");
    EXPECT_EQ(n, 2u);
}

// ─── Helper failures ────────────────────────────────────────────────────────

// K5: each failure kind counts its own counter; the node lives and the next
// job is Ok.
TEST_F(MwebAdvisorKat, K5_HelperFailures)
{
    struct Kind {
        const char* kind;
        uint64_t MwebAdvisorStats::*counter;
    };
    const Kind kinds[] = {
        {"abort_mid", &MwebAdvisorStats::helper_died},
        {"kill_mid", &MwebAdvisorStats::helper_died},
        {"hang", &MwebAdvisorStats::timeout},
        {"garbage", &MwebAdvisorStats::reply_bad},
    };
    for (const auto& k : kinds) {
        SCOPED_TRACE(k.kind);
        auto cfg = config(test_helper(k.kind));
        cfg.job_deadline = milliseconds(2000);
        MwebAdvisor a(cfg);
        const auto t0 = Clock::now();
        const Copy c = junk_copy(1);
        a.post(c.post, tag_from("peer-a"), c.raw);
        ASSERT_TRUE(wait_results(a, 1));
        const auto s = a.snapshot();
        EXPECT_EQ(s.*k.counter, 1u);
        EXPECT_EQ(results(s), 1u) << "one counter only";
        EXPECT_EQ(s.io_error, 0u);
        EXPECT_EQ(s.start_failed, 0u);
        std::printf("[K5] %s: counted after %lld ms\n", k.kind,
                    (long long)std::chrono::duration_cast<milliseconds>(Clock::now() - t0).count());
    }
    {
        SCOPED_TRACE("reply_hang");
        {
            std::lock_guard<std::mutex> lk(g->mu);
            g->reaped.clear();
        }
        auto cfg = config(test_helper("reply_hang"));
        cfg.job_deadline = milliseconds(2000);
        MwebAdvisor a(cfg);
        const Copy c = junk_copy(2);
        a.post(c.post, tag_from("peer-a"), c.raw);
        // exit_late is counted before the verdict counter, which is
        // published last: wait for the verdict.
        ASSERT_TRUE(wait_results(a, 1));
        const auto s = a.snapshot();
        EXPECT_EQ(s.exit_late, 1u);
        EXPECT_EQ(s.copies_ok, 1u) << "the verdict is kept";
        std::lock_guard<std::mutex> lk(g->mu);
        ASSERT_EQ(g->reaped.size(), 1u);
        EXPECT_FALSE(pid_alive(g->reaped[0]));
    }
    // The node lives: the next job, through the real helper, is Ok.
    MwebAdvisor a(config(real_helper()));
    const Copy c = copy_of(fixture(3200572));
    a.post(c.post, tag_from("peer-a"), c.raw);
    ASSERT_TRUE(wait_results(a, 1));
    EXPECT_EQ(a.snapshot().copies_ok, 1u);
}

// K10: an fd the node opened without FD_CLOEXEC does not reach the helper
// (the helper refuses to start with any fd above 3).
TEST_F(MwebAdvisorKat, K10_NoInheritedFds)
{
    // No SOCK_CLOEXEC, and above the job fd: a socket that lands on fd 3
    // would be replaced by the job socket in the child and prove nothing.
    const int s0 = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(s0, 0);
    const int lsock = ::fcntl(s0, F_DUPFD, 64);   // F_DUPFD: FD_CLOEXEC clear
    ::close(s0);
    ASSERT_GE(lsock, 64);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(::bind(lsock, reinterpret_cast<sockaddr*>(&addr), sizeof addr), 0);
    ASSERT_EQ(::listen(lsock, 1), 0);
    ASSERT_EQ(::fcntl(lsock, F_GETFD) & FD_CLOEXEC, 0);
    {
        MwebAdvisor a(config(real_helper()));
        const Copy c = copy_of(fixture(3200572));
        a.post(c.post, tag_from("peer-a"), c.raw);
        ASSERT_TRUE(wait_results(a, 1));
        const auto s = a.snapshot();
        EXPECT_EQ(s.copies_ok, 1u);
        EXPECT_EQ(s.start_failed, 0u) << s.last_exit;
    }
    ::close(lsock);
}

// K14: a helper that exits after the request header; the node's send gets
// EPIPE, counts helper_died, and this process (SIGPIPE at its default) lives.
TEST_F(MwebAdvisorKat, K14_NoSigpipe)
{
    struct sigaction sa {};
    ASSERT_EQ(::sigaction(SIGPIPE, nullptr, &sa), 0);
    ASSERT_EQ(sa.sa_handler, SIG_DFL) << "the test needs SIGPIPE at its default";
    auto cfg = config(test_helper("header_exit"));
    MwebAdvisor a(cfg);
    const Copy c = junk_copy(3, 16u << 20);
    a.post(c.post, tag_from("peer-a"), c.raw);
    ASSERT_TRUE(wait_results(a, 1));
    EXPECT_EQ(a.snapshot().helper_died, 1u);
}

// K15: the helper dies with its parent (PDEATHSIG), and a wrong argv pid
// stops it before `ready`.
TEST_F(MwebAdvisorKat, K15_DiesWithItsParent)
{
    ASSERT_EQ(::prctl(PR_SET_CHILD_SUBREAPER, 1), 0);
    const std::string helper = test_helper("hang");
    const std::filesystem::path pid_file = helper + ".pid";   // written by the helper
    std::filesystem::remove(pid_file);
    const pid_t mid = ::fork();
    ASSERT_GE(mid, 0);
    if (mid == 0) {
        // The intermediate: the advisor with a hanging helper, until killed.
        MwebAdvisor::Config cfg;
        cfg.helper_path = helper;
        cfg.job_deadline = milliseconds(600'000);
        MwebAdvisor a(cfg);
        const Copy c = junk_copy(4);
        a.post(c.post, tag_from("peer-a"), c.raw);
        for (;;) ::pause();
    }
    // The pid file is written after `ready` and the request.
    int helper_pid = 0;
    ASSERT_TRUE(wait_for([&] {
        const std::string s = read_file(pid_file.string());
        helper_pid = s.empty() ? 0 : std::atoi(s.c_str());
        return helper_pid > 0;
    }));
    const auto t0 = Clock::now();
    ASSERT_EQ(::kill(mid, SIGKILL), 0);
    int st = 0;
    ASSERT_EQ(::waitpid(mid, &st, 0), mid);
    // The orphaned helper is this process's child (subreaper).
    int hst = 0;
    pid_t got = 0;
    const bool reaped = wait_for([&] {
        got = ::waitpid(helper_pid, &hst, WNOHANG);
        return got == helper_pid;
    });
    if (!reaped) {
        ::kill(helper_pid, SIGKILL);
        ::waitpid(helper_pid, &hst, 0);
    }
    ASSERT_TRUE(reaped) << "the helper outlived its parent by 30 s";
    EXPECT_TRUE(WIFSIGNALED(hst) && WTERMSIG(hst) == SIGKILL) << "status " << hst;
    std::printf("[K15] helper died %lld ms after its parent\n",
                (long long)std::chrono::duration_cast<milliseconds>(Clock::now() - t0).count());
    ::prctl(PR_SET_CHILD_SUBREAPER, 0);
}

namespace {

// Starts a helper directly (not through the advisor): fd 3 is a socket,
// stdin and stdout /dev/null, everything else closed. Returns the pid and
// the node's end.
struct Direct {
    pid_t pid = -1;
    int sock = -1;
};

Direct spawn_direct(const std::string& path, const std::string& argv_pid, uint64_t cap)
{
    Direct d;
    int sv[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) return d;
    for (int i = 0; i < 2; ++i) {
        if (sv[i] < 4) {
            const int n = ::fcntl(sv[i], F_DUPFD_CLOEXEC, 4);
            ::close(sv[i]);
            sv[i] = n;
        }
    }
    posix_spawn_file_actions_t fa;
    ::posix_spawn_file_actions_init(&fa);
    ::posix_spawn_file_actions_adddup2(&fa, sv[1], 3);
    ::posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    ::posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    ::posix_spawn_file_actions_addclosefrom_np(&fa, 4);
    const std::string cap_s = std::to_string(cap);
    const std::string ver_s = std::to_string(unsigned(mc::kProtocolVersion));
    char* argv[] = {const_cast<char*>(path.c_str()), const_cast<char*>(argv_pid.c_str()),
                    const_cast<char*>(cap_s.c_str()), const_cast<char*>(ver_s.c_str()), nullptr};
    char* envp[] = {nullptr};   // as the advisor spawns it
    if (::posix_spawn(&d.pid, path.c_str(), &fa, nullptr, argv, envp) != 0) d.pid = -1;
    ::posix_spawn_file_actions_destroy(&fa);
    ::close(sv[1]);
    d.sock = sv[0];
    return d;
}

bool read_n(int fd, void* p, size_t n)
{
    auto* b = static_cast<uint8_t*>(p);
    size_t got = 0;
    while (got < n) {
        const ssize_t r = ::read(fd, b + got, n - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return false;
        }
        got += static_cast<size_t>(r);
    }
    return true;
}

} // namespace

TEST_F(MwebAdvisorKat, K15b_WrongArgvPidExits3)
{
    const Direct d = spawn_direct(real_helper(), std::to_string(::getpid() + 100000), 640ull << 20);
    ASSERT_GT(d.pid, 0);
    int st = 0;
    ASSERT_EQ(::waitpid(d.pid, &st, 0), d.pid);
    EXPECT_TRUE(WIFEXITED(st));
    EXPECT_EQ(WEXITSTATUS(st), mc::kExitParent);
    ::close(d.sock);
}

// K16: the node's ends of a job carry FD_CLOEXEC: a child the node starts
// meanwhile holds none of them.
TEST_F(MwebAdvisorKat, K16_NodeEndsAreCloexec)
{
    const auto links = [] {
        std::map<int, std::string> m;
        if (DIR* dir = ::opendir("/proc/self/fd")) {
            const int dfd = ::dirfd(dir);
            while (const dirent* e = ::readdir(dir)) {
                if (e->d_name[0] == '.') continue;
                const int fd = std::atoi(e->d_name);
                if (fd == dfd) continue;
                char link[256] = {0};
                const std::string path = "/proc/self/fd/" + std::to_string(fd);
                if (::readlink(path.c_str(), link, sizeof link - 1) > 0) m[fd] = link;
            }
            ::closedir(dir);
        }
        return m;
    };
    auto cfg = config(test_helper("hang"));
    cfg.job_deadline = milliseconds(30'000);
    MwebAdvisor a(cfg);
    const auto before = links();
    const Copy c = junk_copy(5);
    a.post(c.post, tag_from("peer-a"), c.raw);
    // The job's socket and stderr pipe.
    std::vector<std::pair<int, std::string>> job_fds;
    ASSERT_TRUE(wait_for([&] {
        job_fds.clear();
        for (const auto& [fd, l] : links())
            if (!before.count(fd) && (l.rfind("socket:", 0) == 0 || l.rfind("pipe:", 0) == 0))
                job_fds.emplace_back(fd, l);
        return job_fds.size() >= 2;
    }));
    for (const auto& [fd, l] : job_fds)
        EXPECT_NE(::fcntl(fd, F_GETFD) & FD_CLOEXEC, 0) << "fd " << fd << " " << l;
    FILE* p = ::popen("ls -l /proc/self/fd/ 2>&1", "r");
    ASSERT_NE(p, nullptr);
    std::string out;
    char buf[512];
    while (std::fgets(buf, sizeof buf, p)) out += buf;
    ::pclose(p);
    ASSERT_NE(out.find("->"), std::string::npos) << out;
    for (const auto& [fd, l] : job_fds)
        EXPECT_EQ(out.find(l), std::string::npos) << "a child holds " << l << ":\n" << out;
    a.stop();
}

// The shutdown's stop has a limit. A helper that hangs is killed and reaped
// well inside it.
TEST_F(MwebAdvisorKat, StopWithALimit)
{
    auto cfg = config(test_helper("hang"));
    cfg.job_deadline = milliseconds(60'000);
    MwebAdvisor a(cfg);
    ASSERT_TRUE(a.available());
    const Copy c = junk_copy(7);
    a.post(c.post, tag_from("peer-a"), c.raw);
    ASSERT_TRUE(wait_for([&] { return a.snapshot().jobs_run >= 1; }));
    const auto t0 = Clock::now();
    EXPECT_TRUE(a.stop_until(t0 + std::chrono::seconds(3)));
    EXPECT_LT(Clock::now() - t0, std::chrono::seconds(3));
    EXPECT_TRUE(a.stop_until(Clock::now())) << "a second call";
}

// K17: a spawn that fails leaves no pid: the kill hook is never called.
TEST_F(MwebAdvisorKat, K17_PidGuard)
{
    // The constructor checks X_OK; the helper is removed after that, so
    // the spawn itself fails.
    const auto exe = scratch() / "vanishing-helper";
    std::filesystem::copy_file(LTC_MWEB_CHECK_TEST_HELPER, exe,
                               std::filesystem::copy_options::overwrite_existing);
    MwebAdvisor a(config(exe.string()));
    ASSERT_TRUE(a.available());
    std::filesystem::remove(exe);
    const Copy c = junk_copy(6);
    a.post(c.post, tag_from("peer-a"), c.raw);
    ASSERT_TRUE(wait_for([&] { return a.snapshot().start_failed >= 1; }));
    a.stop();
    std::lock_guard<std::mutex> lk(g->mu);
    EXPECT_EQ(g->kill_pids.size(), 0u);
    EXPECT_EQ(g->bad_pid, 0);
}

// K18: start failures back off 1, 2 (test: 100, 200 ms) and disable at the
// third in a row; a good `ready` resets the count; job failures never
// disable.
TEST_F(MwebAdvisorKat, K18_StartFailures)
{
    const MwebAdvisor::Config defaults;
    EXPECT_EQ(defaults.backoff[0], milliseconds(1000));
    EXPECT_EQ(defaults.backoff[1], milliseconds(2000));
    EXPECT_EQ(defaults.backoff[2], milliseconds(4000));
    EXPECT_EQ(defaults.start_failures_to_disable, 3u);
    {
        SCOPED_TRACE("three in a row");
        MwebAdvisor a(config(test_helper("exit_ready")));
        const Copy c = junk_copy(7);
        a.post(c.post, tag_from("peer-a"), c.raw);
        ASSERT_TRUE(wait_for([&] { return !a.snapshot().disabled_reason.empty(); }));
        const auto s = a.snapshot();
        EXPECT_EQ(s.start_failed, 3u);
        EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].not_checked, 1u);
        EXPECT_NE(s.disabled_reason.find("3 start failures"), std::string::npos) << s.disabled_reason;
        std::lock_guard<std::mutex> lk(g->mu);
        EXPECT_EQ(g->backoffs_ms, (std::vector<long long>{100, 200}));
        // A post after disable is not checked and starts nothing.
    }
    {
        SCOPED_TRACE("job failures x20");
        auto cfg = config(test_helper("garbage"));
        MwebAdvisor a(cfg);
        for (uint8_t i = 0; i < 20; ++i) {
            const Copy c = junk_copy(static_cast<uint8_t>(100 + i));
            a.post(c.post, tag_from("peer-a"), c.raw);
            ASSERT_TRUE(wait_results(a, i + 1u));
        }
        const auto s = a.snapshot();
        EXPECT_EQ(s.reply_bad, 20u);
        EXPECT_TRUE(s.disabled_reason.empty());
        EXPECT_TRUE(s.available);
    }
}

// K18 reset leg: 2 start failures, a good `ready`, 2 more: still enabled.
TEST_F(MwebAdvisorKat, K18_GoodReadyResetsTheCount)
{
    // The helper path is a symlink the test points at a failing or a
    // working helper while the I/O thread is parked between jobs.
    const auto link = scratch() / "k18-switch";
    const auto point = [&](const std::string& target) {
        std::filesystem::remove(link);
        std::filesystem::create_symlink(target, link);
    };
    point(test_helper("exit_ready"));
    hold_pop();
    MwebAdvisor a(config(link.string()));
    ASSERT_TRUE(at_pop(1));
    const Copy c1 = junk_copy(8);
    a.post(c1.post, tag_from("peer-a"), c1.raw);
    int parked = 1;
    // Each start failure puts the job back at the front; the thread parks
    // again after its backoff.
    for (int n = 1; n <= 2; ++n) {
        release_one();
        ASSERT_TRUE(at_pop(++parked));
        ASSERT_EQ(a.snapshot().start_failed, uint64_t(n));
    }
    point(test_helper("ok"));
    release_one();
    ASSERT_TRUE(at_pop(++parked));
    ASSERT_EQ(results(a.snapshot()), 1u);
    EXPECT_EQ(a.snapshot().start_failures_in_a_row, 0u);
    point(test_helper("exit_ready"));
    const Copy c2 = junk_copy(9);
    a.post(c2.post, tag_from("peer-a"), c2.raw);
    for (int n = 3; n <= 4; ++n) {
        release_one();
        ASSERT_TRUE(at_pop(++parked));
        ASSERT_EQ(a.snapshot().start_failed, uint64_t(n));
    }
    const auto s = a.snapshot();
    EXPECT_TRUE(s.disabled_reason.empty()) << s.disabled_reason;
    EXPECT_EQ(s.start_failures_in_a_row, 2u);
    release_pop();
    a.stop();
}

// K22: a protocol version other than this build's is a start failure; the
// default helper path is beside the running binary.
TEST_F(MwebAdvisorKat, K22_VersionAndPath)
{
    MwebAdvisor a(config(test_helper("bad_version")));
    const Copy c = junk_copy(10);
    a.post(c.post, tag_from("peer-a"), c.raw);
    // The advisor counts a start failure before it writes the warning:
    // wait for both.
    ASSERT_TRUE(wait_for([&] { return a.snapshot().start_failed >= 1 && !warnings().empty(); }));
    const auto w = warnings();
    ASSERT_FALSE(w.empty());
    EXPECT_NE(w.front().find("protocol version"), std::string::npos) << w.front();
    a.stop();

    const auto self = std::filesystem::read_symlink("/proc/self/exe");
    EXPECT_EQ(MwebAdvisor::default_helper_path(),
              (self.parent_path() / "c2pool-ltc-mweb-check").string());
    MwebAdvisor::Config none;
    none.helper_path = (scratch() / "no-such-helper").string();
    MwebAdvisor off(none);
    EXPECT_FALSE(off.available());
    EXPECT_NE(off.snapshot().disabled_reason.find("helper missing"), std::string::npos);
}

// K24: what the helper's `ready` reports, and its live oom_score_adj.
TEST_F(MwebAdvisorKat, K24_ReadyReportsTheFirstStatements)
{
    if (::geteuid() == 0) GTEST_SKIP() << "as root the oom_score_adj file is writable after DUMPABLE 0";
    const std::string own = read_file("/proc/self/oom_score_adj");
    ASSERT_LT(std::atoi(own.c_str()), 1000) << "this process already has oom_score_adj 1000";

    // ready, read directly.
    const uint64_t cap = 640ull << 20;
    Direct d = spawn_direct(real_helper(), std::to_string(::getpid()), cap);
    ASSERT_GT(d.pid, 0);
    uint8_t rb[mc::kReadySize];
    ASSERT_TRUE(read_n(d.sock, rb, sizeof rb));
    mc::Ready r;
    ASSERT_TRUE(mc::decode_ready(rb, r));
    EXPECT_EQ(r.version, mc::kProtocolVersion);
    EXPECT_EQ(r.dumpable, 0);
    EXPECT_EQ(r.core_limit, 0u);
    EXPECT_EQ(r.nice, 19);
    EXPECT_EQ(r.oom_score_adj, 1000);
    const std::string live = read_file("/proc/" + std::to_string(d.pid) + "/oom_score_adj");
    EXPECT_EQ(std::atoi(live.c_str()), 1000) << live;
#if defined(__SANITIZE_ADDRESS__)
    const bool sanitizer = true;
#else
    const bool sanitizer = false;
#endif
    if (sanitizer) {
        EXPECT_EQ(r.cap_off, mc::CapOff::Sanitizer);
        EXPECT_EQ(r.as_cap, 0u);
    } else {
        EXPECT_EQ(r.cap_off, mc::CapOff::None);
        EXPECT_EQ(r.as_cap, cap);
    }
    // The node closes before reading the reply: the helper's write fails
    // with EPIPE and it exits normally (SIGPIPE ignored), not by signal 13.
    const Copy c = copy_of(fixture(3200572));
    mc::RequestHeader h;
    h.job_id = 1;
    h.kind = mc::Kind::Block;
    h.expected_header_hash = c.post.expected_header_hash;
    h.length = static_cast<uint32_t>(c.raw.size());
    const auto hb = mc::encode_request_header(h);
    ASSERT_EQ(::send(d.sock, hb.data(), hb.size(), MSG_NOSIGNAL), ssize_t(hb.size()));
    ASSERT_EQ(::send(d.sock, c.raw.data(), c.raw.size(), MSG_NOSIGNAL), ssize_t(c.raw.size()));
    ::close(d.sock);
    int st = 0;
    ASSERT_EQ(::waitpid(d.pid, &st, 0), d.pid);
    EXPECT_TRUE(WIFEXITED(st)) << "status " << st;

    // Through the advisor: the counters and the last ready.
    MwebAdvisor a(config(real_helper()));
    for (uint32_t h2 : {3200572u, 3172640u}) {
        const Copy cc = copy_of(fixture(h2));
        a.post(cc.post, tag_from("peer-a"), cc.raw);
    }
    ASSERT_TRUE(wait_results(a, 2));
    const auto s = a.snapshot();
    ASSERT_TRUE(s.have_ready);
    EXPECT_EQ(s.ready_oom_score_adj, 1000);
    EXPECT_EQ(s.cap_off_vm_size, 0u);
    if (sanitizer) {
        EXPECT_EQ(s.cap_off_sanitizer, 2u) << "one per ready";
        EXPECT_EQ(s.ready_cap_off, "sanitizer");
    } else {
        EXPECT_EQ(s.cap_off_sanitizer, 0u);
        EXPECT_EQ(s.ready_as_cap, MwebAdvisor::Config{}.as_cap);
    }
}

// K11: stop() with queued jobs and a helper mid-job.
TEST_F(MwebAdvisorKat, K11_Stop)
{
    auto cfg = config(test_helper("hang"));
    cfg.job_deadline = milliseconds(60'000);
    MwebAdvisor a(cfg);
    for (uint8_t i = 1; i <= 4; ++i) {
        const Copy c = junk_copy(static_cast<uint8_t>(20 + i));
        a.post(c.post, tag_from("peer-a"), c.raw);
    }
    // The first job runs (its helper hangs); three wait.
    ASSERT_TRUE(wait_for([&] {
        const auto s = a.snapshot();
        return s.jobs_run == 1 && s.queued_jobs == 3;
    }));
    std::this_thread::sleep_for(milliseconds(300));   // the helper reads the job
    const auto t0 = Clock::now();
    a.stop();
    const auto ms = std::chrono::duration_cast<milliseconds>(Clock::now() - t0).count();
    std::printf("[K11] stop() took %lld ms\n", (long long)ms);
    EXPECT_LT(ms, 10'000);
    auto s = a.snapshot();
    EXPECT_EQ(s.jobs_run, 1u) << "no queued job starts after stop";
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].not_checked, 4u);
    {
        std::lock_guard<std::mutex> lk(g->mu);
        ASSERT_EQ(g->reaped.size(), 1u);
        EXPECT_FALSE(pid_alive(g->reaped[0]));
    }
    a.stop();
    const Copy c = junk_copy(30);
    a.post(c.post, tag_from("peer-a"), c.raw);
    s = a.snapshot();
    EXPECT_EQ(s.jobs_run, 1u);
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].not_checked, 5u);
}

// K27: an exception on the I/O thread at each point between spawn and
// reap: the helper is killed and reaped, the fds closed, the job counted
// not checked, its entry erased; the next job is Ok.
TEST_F(MwebAdvisorKat, K27_IoThreadExceptions)
{
    const int points[] = {MwebAdvisor::kAfterSpawn, MwebAdvisor::kAfterReady, MwebAdvisor::kMidSend,
                          MwebAdvisor::kAfterReply, MwebAdvisor::kBeforeWait};
    for (const int point : points) {
        SCOPED_TRACE(point);
        state = std::make_unique<HookState>();
        g = state.get();
        const int fds_before = open_fd_count();
        MwebAdvisor a(config(real_helper()));
        const int fds_idle = open_fd_count();
        g->throw_at = point;
        g->throws_left = 1;
        const Copy c = copy_of(fixture(3200572));
        a.post(c.post, tag_from("peer-a"), c.raw);
        ASSERT_TRUE(wait_for([&] { return a.snapshot().io_error == 1; }));
        // The next pass finishes the abandoned job.
        ASSERT_TRUE(wait_for([&] { return not_checked(a.snapshot()) == 1; }));
        auto s = a.snapshot();
        EXPECT_EQ(results(s), 0u);
        {
            std::lock_guard<std::mutex> lk(g->mu);
            ASSERT_EQ(g->reaped.size(), 1u);
            EXPECT_FALSE(pid_alive(g->reaped[0]));
            EXPECT_EQ(g->bad_pid, 0);
        }
        // Waited for, not read once: the warning of this job is the process's
        // first log line, and the I/O thread writes it after the count above.
        // Its time conversion opens /etc/localtime for a moment.
        EXPECT_TRUE(wait_for([&] { return open_fd_count() == fds_idle; }, milliseconds(5'000)))
            << "the job's fds are closed: " << open_fd_count() << " open, " << fds_idle << " before the job";
        // A later copy of that hash posts: its entry was erased.
        a.post(c.post, tag_from("peer-b"), c.raw);
        ASSERT_TRUE(wait_results(a, 1));
        s = a.snapshot();
        EXPECT_EQ(s.copies_ok, 1u);
        EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].dup_skipped, 0u);
        a.stop();
        (void)fds_before;
    }
}

// K27, a throw inside finish_abandoned: the record stays marked and the
// following pass completes it.
TEST_F(MwebAdvisorKat, K27_ThrowInFinishAbandoned)
{
    MwebAdvisor a(config(real_helper()));
    g->throw_at = MwebAdvisor::kAfterReady;
    g->throws_left = 1;
    const Copy c = copy_of(fixture(3200572));
    a.post(c.post, tag_from("peer-a"), c.raw);
    ASSERT_TRUE(wait_for([&] { return a.snapshot().io_error == 1; }));
    // The next pass throws inside finish_abandoned once.
    g->throw_at = MwebAdvisor::kFinishAbandoned;
    g->throws_left = 1;
    ASSERT_TRUE(wait_for([&] { return a.snapshot().io_error == 2; }));
    ASSERT_TRUE(wait_for([&] { return not_checked(a.snapshot()) == 1; }));
    a.post(c.post, tag_from("peer-b"), c.raw);
    ASSERT_TRUE(wait_results(a, 1));
    EXPECT_EQ(a.snapshot().copies_ok, 1u);
}

// K28: EMFILE at the spawn is spawn_resource: the job goes back to the
// queue front, nothing is disabled, and it runs once fds are free.
TEST_F(MwebAdvisorKat, K28_SpawnResource)
{
    rlimit old{};
    ASSERT_EQ(::getrlimit(RLIMIT_NOFILE, &old), 0);
    hold_pop();
    MwebAdvisor a(config(real_helper()));
    ASSERT_TRUE(at_pop(1));
    const Copy c = copy_of(fixture(3200572));
    a.post(c.post, tag_from("peer-a"), c.raw);
    // Files at high numbers, as a parent process can hand them down: a limit
    // taken from the count of open files leaves free numbers below it.
    std::vector<int> high;
    for (int i = 0; i < 3; ++i) {
        high.push_back(::fcntl(2, F_DUPFD_CLOEXEC, 200));
        ASSERT_GE(high.back(), 200);
    }
    // The lowest free number as the limit: no file opens below it.
    const int lowest_free = ::dup(0);
    ASSERT_GE(lowest_free, 0) << "file 0 is not open";
    ::close(lowest_free);
    rlimit low = old;
    low.rlim_cur = static_cast<rlim_t>(lowest_free);
    ASSERT_EQ(::setrlimit(RLIMIT_NOFILE, &low), 0);
    release_one();
    const bool parked = at_pop(2);
    ASSERT_EQ(::setrlimit(RLIMIT_NOFILE, &old), 0);
    for (const int fd : high)
        ::close(fd);
    ASSERT_TRUE(parked);
    auto s = a.snapshot();
    EXPECT_EQ(s.spawn_resource, 1u);
    EXPECT_EQ(s.start_failed, 0u);
    EXPECT_TRUE(s.disabled_reason.empty());
    EXPECT_EQ(s.queued_jobs, 1u) << "back at the queue";
    release_pop();
    ASSERT_TRUE(wait_results(a, 1));
    s = a.snapshot();
    EXPECT_EQ(s.copies_ok, 1u);
    EXPECT_EQ(s.start_failed, 0u);
}

// K29: 1 MiB on the helper's stderr: 4 KiB kept, the rest counted, none of
// it on this process's stderr, the verdict kept.
TEST_F(MwebAdvisorKat, K29_HelperStderr)
{
    auto cfg = config(test_helper("stderr_mb"));
    cfg.job_deadline = milliseconds(30'000);
    // Capture this process's fd 2 meanwhile.
    const auto cap_path = scratch() / "k29.stderr";
    std::fflush(stderr);
    const int saved = ::dup(2);
    const int capfd = ::open(cap_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    ASSERT_GE(capfd, 0);
    ::dup2(capfd, 2);
    ::close(capfd);
    MwebAdvisorStats s;
    milliseconds took{0};
    {
        MwebAdvisor a(cfg);
        const auto t0 = Clock::now();
        const Copy c = junk_copy(40);
        a.post(c.post, tag_from("peer-a"), c.raw);
        const bool done = wait_results(a, 1);
        took = std::chrono::duration_cast<milliseconds>(Clock::now() - t0);
        s = a.snapshot();
        a.stop();
        std::fflush(stderr);
        ::dup2(saved, 2);
        ::close(saved);
        ASSERT_TRUE(done);
    }
    EXPECT_EQ(s.copies_ok, 1u);
    EXPECT_EQ(s.stderr_dropped_bytes, (1u << 20) - 4096u);
    EXPECT_EQ(s.timeout, 0u);
    EXPECT_LT(took.count(), 20'000) << "the helper never blocked on its stderr";
    const std::string captured = read_file(cap_path.string());
    EXPECT_EQ(captured.find("eeeeeeee"), std::string::npos) << captured.size() << " bytes on stderr";
    std::printf("[K29] job with 1 MiB of stderr took %lld ms\n", (long long)took.count());
}

// K30: the helper starts with an empty environment, whatever this
// process's environment holds.
TEST_F(MwebAdvisorKat, K30_EmptyEnvironment)
{
    ASSERT_EQ(::setenv("MWCK_KAT_MARK", "1", 1), 0);
    MwebAdvisorStats s;
    {
        MwebAdvisor a(config(test_helper("env_empty")));
        const Copy c = junk_copy(41);
        a.post(c.post, tag_from("peer-a"), c.raw);
        ASSERT_TRUE(wait_results(a, 1));
        s = a.snapshot();
    }
    ::unsetenv("MWCK_KAT_MARK");
    EXPECT_EQ(s.copies_ok, 1u) << "the helper saw environment entries";
    EXPECT_EQ(s.copies_bad_rule, 0u);
    EXPECT_EQ(s.helper_died, 0u) << s.last_exit;
}

// ─── Queue and posting ──────────────────────────────────────────────────────

// K7: limits while the I/O thread waits between jobs.
TEST_F(MwebAdvisorKat, K7_QueueLimits)
{
    hold_pop();
    MwebAdvisor a(config(test_helper("ok")));
    // The I/O thread is parked before its first pop, not holding the mutex.
    const Copy first = junk_copy(50);
    a.post(first.post, tag_from("peer-a", MwebSource::Tip), first.raw);
    ASSERT_TRUE(at_pop(1));
    for (uint8_t i = 51; i <= 54; ++i) {
        const Copy c = junk_copy(i);
        a.post(c.post, tag_from("peer-a", MwebSource::Tip), c.raw);
    }
    auto s = a.snapshot();
    EXPECT_EQ(s.per_source[size_t(MwebSource::Tip)].dropped, 1u);
    EXPECT_EQ(s.queued_jobs, 4u);
    // Byte-limit posts: the queue holds at most 2 x MAX bytes. Two copies
    // of MAX - 10 leave no room for the four small jobs: the oldest go.
    const Copy big1 = junk_copy(60, mc::kMaxBlockBytes - 10);
    const Copy big2 = junk_copy(61, mc::kMaxBlockBytes - 10);
    a.post(big1.post, tag_from("peer-a", MwebSource::Gap), big1.raw);
    a.post(big2.post, tag_from("peer-a", MwebSource::Gap), big2.raw);
    s = a.snapshot();
    EXPECT_EQ(s.queued_jobs, 2u);
    EXPECT_EQ(s.queued_bytes, 2ull * (mc::kMaxBlockBytes - 10));
    EXPECT_EQ(s.per_source[size_t(MwebSource::Tip)].dropped, 5u) << "the small jobs went first";
    EXPECT_EQ(s.per_source[size_t(MwebSource::Gap)].dropped, 0u);
    // Oversize: refused before the queue.
    const Copy over = junk_copy(62, mc::kMaxBlockBytes + 1);
    a.post(over.post, tag_from("peer-a"), over.raw);
    s = a.snapshot();
    EXPECT_EQ(s.oversize, 1u);
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].posted, 0u);
    release_pop();
}

// K7b: post() returns at once while a job runs.
TEST_F(MwebAdvisorKat, K7b_PostDoesNotWaitForAJob)
{
    auto cfg = config(test_helper("hang"));
    cfg.job_deadline = milliseconds(20'000);
    MwebAdvisor a(cfg);
    const Copy c1 = junk_copy(70);
    a.post(c1.post, tag_from("peer-a"), c1.raw);
    ASSERT_TRUE(wait_for([&] { return a.snapshot().jobs_run == 1; }));
    const Copy big = junk_copy(71, mc::kMaxBlockBytes);
    const auto before = a.snapshot().queued_jobs;
    const auto t0 = Clock::now();
    a.post(big.post, tag_from("peer-a"), big.raw);
    const auto ms = std::chrono::duration_cast<milliseconds>(Clock::now() - t0).count();
    std::printf("[K7b] post() of a %zu-byte copy during a job took %lld ms\n", big.raw.size(),
                (long long)ms);
    EXPECT_LT(ms, 5'000);
    EXPECT_EQ(a.snapshot().queued_jobs, before + 1);
    EXPECT_EQ(a.snapshot().oversize, 0u);
    EXPECT_EQ(results(a.snapshot()), 0u) << "the running job has not ended";
    a.stop();
}

// K25: the per-hash table.
TEST_F(MwebAdvisorKat, K25_DedupTable)
{
    hold_pop();
    MwebAdvisor a(config(test_helper("ok")));
    const Copy x = junk_copy(80);
    a.post(x.post, tag_from("peer-a"), x.raw);
    ASSERT_TRUE(at_pop(1));
    a.post(x.post, tag_from("peer-b"), x.raw);
    auto s = a.snapshot();
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].dup_skipped, 1u);
    EXPECT_EQ(s.queued_jobs, 1u);
    // Dropped: four more push x out; a later copy of x posts.
    for (uint8_t i = 81; i <= 84; ++i) {
        const Copy c = junk_copy(i);
        a.post(c.post, tag_from("peer-a"), c.raw);
    }
    a.post(x.post, tag_from("peer-c"), x.raw);
    s = a.snapshot();
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].dropped, 2u);
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].dup_skipped, 1u);
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].posted, 6u);
    // Oversize never enters the table.
    Copy y = junk_copy(90, mc::kMaxBlockBytes + 1);
    a.post(y.post, tag_from("peer-a"), y.raw);
    y.raw.resize(100);
    a.post(y.post, tag_from("peer-a"), y.raw);
    s = a.snapshot();
    EXPECT_EQ(s.oversize, 1u);
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].posted, 7u);
    release_pop();
    a.stop();
}

// K25: one push that needs two drops by bytes.
TEST_F(MwebAdvisorKat, K25_OnePushTwoDrops)
{
    hold_pop();
    MwebAdvisor a(config(test_helper("ok")));
    // Three jobs of a little over MAX / 2, then one of MAX: with one of
    // the three dropped the queue is still over 2 x MAX.
    const size_t part = mc::kMaxBlockBytes / 2 + 1000;
    for (uint8_t i = 1; i <= 3; ++i) {
        const Copy c = junk_copy(i, part);
        a.post(c.post, tag_from("peer-a"), c.raw);
    }
    ASSERT_EQ(a.snapshot().queued_jobs, 3u);
    const Copy z = junk_copy(10, mc::kMaxBlockBytes);
    a.post(z.post, tag_from("peer-a", MwebSource::Gap), z.raw);
    const auto s = a.snapshot();
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].dropped, 2u);
    EXPECT_EQ(s.queued_jobs, 2u);
    EXPECT_EQ(s.queued_bytes, uint64_t(part) + mc::kMaxBlockBytes);
    release_pop();
    a.stop();
}

TEST_F(MwebAdvisorKat, K25_TableEvictsTheOldest)
{
    auto cfg = config(test_helper("ok"));
    cfg.max_jobs = 1000;
    cfg.max_queued_bytes = 1ull << 30;
    hold_pop();
    MwebAdvisor a(cfg);
    Copy first = junk_copy(0);
    first.post.block_hash[1] = 0xaa;
    a.post(first.post, tag_from("peer-a"), first.raw);
    ASSERT_TRUE(at_pop(1));
    for (int i = 1; i <= 256; ++i) {
        Copy c = junk_copy(static_cast<uint8_t>(i & 0xff));
        c.post.block_hash[1] = static_cast<uint8_t>(i >> 8);
        c.post.block_hash[2] = 0x77;
        a.post(c.post, tag_from("peer-a"), c.raw);
    }
    auto s = a.snapshot();
    EXPECT_EQ(s.entries, 256u);
    a.post(first.post, tag_from("peer-b"), first.raw);
    s = a.snapshot();
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].dup_skipped, 0u) << "the first was evicted";
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].posted, 258u);
    release_pop();
    a.stop();
}

// K8: one recheck of a non-Ok copy from another peer.
TEST_F(MwebAdvisorKat, K8_Recheck)
{
    const Fx f = fixture(3200572);
    {
        SCOPED_TRACE("non-ok then other peers");
        MwebAdvisor a(config(real_helper()));
        Copy bad = copy_of(f);
        bad.raw.resize(bad.raw.size() - 1);
        a.post(bad.post, tag_from("peer-a"), bad.raw);
        ASSERT_TRUE(wait_results(a, 1));
        const Copy good = copy_of(f);
        a.maybe_recheck(good.post.block_hash, "peer-a", good.raw);   // same peer: none
        a.maybe_recheck(good.post.block_hash, "peer-b", good.raw);   // one
        a.maybe_recheck(good.post.block_hash, "peer-c", good.raw);   // none more
        ASSERT_TRUE(wait_results(a, 2));
        std::this_thread::sleep_for(milliseconds(200));
        const auto s = a.snapshot();
        EXPECT_EQ(s.rechecks, 1u);
        EXPECT_EQ(s.copies_ok, 1u) << "the recheck of the good copy";
        EXPECT_EQ(s.per_source[size_t(MwebSource::Recheck)].posted, 1u);
        EXPECT_EQ(results(s), 2u);
    }
    {
        SCOPED_TRACE("binding mismatch then a matching copy");
        MwebAdvisor a(config(real_helper()));
        // The first copy's bytes are another valid MWEB block: libmw's
        // header hash is not the one the HogEx commits to.
        Copy mis = copy_of(f);
        mis.raw = ParseHex(fixture(3200571).mweb_hex);
        a.post(mis.post, tag_from("peer-a"), mis.raw);
        ASSERT_TRUE(wait_results(a, 1));
        ASSERT_EQ(a.snapshot().binding_mismatch, 1u);
        const Copy good = copy_of(f);
        a.maybe_recheck(good.post.block_hash, "peer-b", good.raw);
        ASSERT_TRUE(wait_results(a, 2));
        const auto s = a.snapshot();
        EXPECT_EQ(s.rechecks, 1u);
        EXPECT_EQ(s.copies_ok, 1u) << "the recheck of the matching copy is counted ok";
    }
    {
        SCOPED_TRACE("a dropped recheck");
        state = std::make_unique<HookState>();
        g = state.get();
        hold_pop();
        MwebAdvisor a(config(real_helper()));
        ASSERT_TRUE(at_pop(1));
        Copy bad = copy_of(f);
        bad.raw.resize(bad.raw.size() - 1);
        a.post(bad.post, tag_from("peer-a"), bad.raw);
        release_one();
        ASSERT_TRUE(wait_results(a, 1));
        ASSERT_TRUE(at_pop(2));   // parked again, the first job done
        const Copy good = copy_of(f);
        a.maybe_recheck(good.post.block_hash, "peer-b", good.raw);
        for (uint8_t i = 1; i <= 4; ++i) {
            const Copy j = junk_copy(i);
            a.post(j.post, tag_from("peer-x"), j.raw);
        }
        auto s = a.snapshot();
        ASSERT_EQ(s.per_source[size_t(MwebSource::Recheck)].dropped, 1u);
        a.maybe_recheck(good.post.block_hash, "peer-c", good.raw);
        s = a.snapshot();
        EXPECT_EQ(s.rechecks, 2u) << "a third peer gets the recheck";
        release_pop();
        a.stop();
    }
    {
        SCOPED_TRACE("a copy while the first job runs");
        auto cfg = config(test_helper("hang"));
        cfg.job_deadline = milliseconds(20'000);
        MwebAdvisor a(cfg);
        const Copy c = junk_copy(99);
        a.post(c.post, tag_from("peer-a"), c.raw);
        ASSERT_TRUE(wait_for([&] { return a.snapshot().jobs_run == 1; }));
        a.maybe_recheck(c.post.block_hash, "peer-b", c.raw);
        const auto s = a.snapshot();
        EXPECT_EQ(s.recheck_early, 1u);
        EXPECT_EQ(s.rechecks, 0u);
        a.stop();
    }
}

// K12: update() returns the same and takes the same state with a tag,
// without one, with the helper missing, and with a copy libmw refuses.
TEST_F(MwebAdvisorKat, K12_UpdateIsUnchanged)
{
    const Fx f602 = fixture(3200602), f603 = fixture(3200603);
    BlockType refused = block_of(f603);
    {
        const auto l = layout(refused.m_mweb_raw);
        ASSERT_FALSE(l.kernels.empty());
        refused.m_mweb_raw[l.kernels[0].sig + 10] ^= 0x01;   // libmw: INVALID_SIG
    }
    struct Leg {
        const char* name;
        std::string helper;
        bool tagged;
        const BlockType* block;
    };
    const BlockType good = block_of(f603);
    const Leg legs[] = {
        {"no advisor call", "", false, &good},
        {"tagged", real_helper(), true, &good},
        {"helper missing", (scratch() / "missing").string(), true, &good},
        {"refused copy", real_helper(), true, &refused},
    };
    for (const auto& leg : legs) {
        SCOPED_TRACE(leg.name);
        MwebAdvisor a(config(leg.helper.empty() ? real_helper() : leg.helper));
        MWEBTracker plain, with;
        with.set_advisor(&a);
        const MwebAdviceTag t{MwebSource::Normal, "peer-a"};
        ASSERT_TRUE(plain.update(block_of(f602), 3200602, block_of(f602).m_mweb_raw));
        ASSERT_TRUE(with.update(block_of(f602), 3200602, block_of(f602).m_mweb_raw, leg.tagged ? &t : nullptr));
        const bool r1 = plain.update(*leg.block, 3200603, leg.block->m_mweb_raw);
        const bool r2 = with.update(*leg.block, 3200603, leg.block->m_mweb_raw, leg.tagged ? &t : nullptr);
        EXPECT_TRUE(r1);
        EXPECT_EQ(r1, r2);
        EXPECT_EQ(plain.state_hash(), with.state_hash());
        const auto s1 = plain.get_state(), s2 = with.get_state();
        ASSERT_TRUE(s1 && s2);
        EXPECT_EQ(s1->prev_hogex_txid, s2->prev_hogex_txid);
        EXPECT_EQ(s1->prev_header.kernel_offset, s2->prev_header.kernel_offset);
        if (leg.block == &refused && leg.tagged) {
            ASSERT_TRUE(wait_results(a, 2));
            EXPECT_EQ(a.snapshot().copies_bad_rule, 1u);
            // The verdict changes nothing afterwards either.
            EXPECT_EQ(plain.state_hash(), with.state_hash());
        }
    }
}

// K12b: a throw inside post() leaves update() as it is: true, the state
// taken; post_failed counts. The state is taken before the post.
TEST_F(MwebAdvisorKat, K12b_ThrowInPost)
{
    MwebAdvisor a(config(real_helper()));
    MWEBTracker tracker;
    tracker.set_advisor(&a);
    const BlockType b = block_of(fixture(3200603));
    uint256 state_at_post;
    g->in_post = [&] { state_at_post = tracker.state_hash(); };
    g->throw_at = MwebAdvisor::kInPost;
    g->throws_left = 1;
    const MwebAdviceTag t{MwebSource::Tip, "peer-a"};
    EXPECT_TRUE(tracker.update(b, 3200603, b.m_mweb_raw, &t));
    EXPECT_EQ(tracker.state_hash(), block_hash(b));
    EXPECT_EQ(state_at_post, block_hash(b)) << "the post comes after the state";
    const auto s = a.snapshot();
    EXPECT_EQ(s.post_failed, 1u);
    EXPECT_EQ(s.per_source[size_t(MwebSource::Tip)].posted, 0u);
}

// ─── Output ─────────────────────────────────────────────────────────────────

// K19: saved copies are capped by count and bytes; each has a .peer file.
TEST_F(MwebAdvisorKat, K19_SavedCopies)
{
    auto cfg = config(test_helper("verdict_bad"));
    const std::string dir = cfg.saved_dir;
    {
        MwebAdvisor a(cfg);
        for (uint8_t i = 0; i < 20; ++i) {
            const Copy c = junk_copy(static_cast<uint8_t>(110 + i));
            a.post(c.post, tag_from("peer-s"), c.raw);
            ASSERT_TRUE(wait_results(a, i + 1u));
        }
    }
    size_t bins = 0, peers = 0;
    for (const auto& e : std::filesystem::directory_iterator(dir)) {
        if (e.path().extension() == ".bin") ++bins;
        if (e.path().extension() == ".peer") {
            ++peers;
            EXPECT_NE(read_file(e.path().string()).find("peer=peer-s"), std::string::npos);
        }
    }
    EXPECT_EQ(bins, 16u);
    EXPECT_EQ(peers, 16u);

    // Large copies: at most 64 MiB on disk.
    auto cfg2 = config(test_helper("verdict_bad"));
    {
        MwebAdvisor a(cfg2);
        for (uint8_t i = 0; i < 5; ++i) {
            const Copy c = junk_copy(static_cast<uint8_t>(140 + i), 20u << 20);
            a.post(c.post, tag_from("peer-s"), c.raw);
            ASSERT_TRUE(wait_results(a, i + 1u));
        }
    }
    uint64_t bytes = 0;
    for (const auto& e : std::filesystem::directory_iterator(cfg2.saved_dir))
        bytes += std::filesystem::file_size(e.path());
    EXPECT_LE(bytes, 64ull << 20);
    EXPECT_GT(bytes, 40ull << 20);
}

// K20: one WARNING per minute per kind, with a count; messages cut to 256
// bytes ending in "…".
TEST_F(MwebAdvisorKat, K20_WarningRateLimit)
{
    g->fake_clock = true;
    g->now_ms = 1'000'000;
    MwebAdvisor a(config(test_helper("verdict_bad")));
    for (uint8_t i = 0; i < 3; ++i) {
        const Copy c = junk_copy(static_cast<uint8_t>(150 + i));
        a.post(c.post, tag_from("peer-w"), c.raw);
        ASSERT_TRUE(wait_results(a, i + 1u));
    }
    EXPECT_EQ(warnings().size(), 1u);
    g->now_ms += 61'000;
    const Copy c = junk_copy(160);
    a.post(c.post, tag_from("peer-w"), c.raw);
    ASSERT_TRUE(wait_results(a, 4));
    const auto w = warnings();
    ASSERT_EQ(w.size(), 2u);
    EXPECT_NE(w[1].find("(+2 more"), std::string::npos) << w[1];

    const std::string longer(400, 'x');
    const std::string cut = mc::cut_message(longer);
    EXPECT_EQ(cut.size(), 256u);
    EXPECT_EQ(cut.substr(cut.size() - 3), "\xE2\x80\xA6");
}

// K21: the /local_stats object's keys and types.
TEST_F(MwebAdvisorKat, K21_StatsJson)
{
    MwebAdvisor a(config(test_helper("verdict_bad")));
    const Copy c = junk_copy(170);
    a.post(c.post, tag_from("peer-j"), c.raw);
    ASSERT_TRUE(wait_results(a, 1));
    const nlohmann::json j = mweb_advisor_stats_json(a.snapshot());
    for (const char* k : {"copies_ok", "copies_bad_rule", "copies_bad_parse", "copies_bad_crypto",
                          "copies_fault", "copies_sums_ok", "copies_sums_bad", "copies_sums_fault",
                          "copies_sums_skipped", "binding_mismatch", "oversize", "timeout",
                          "helper_died", "reply_bad", "exit_late", "start_failed", "spawn_resource",
                          "post_failed", "io_error", "recheck_early", "stderr_dropped_bytes",
                          "start_failures_in_a_row", "rechecks", "spawn_ms_max", "last_ms", "max_ms",
                          "vm_peak_kb_max", "rss_hwm_kb_max"}) {
        ASSERT_TRUE(j.contains(k)) << k;
        EXPECT_TRUE(j[k].is_number_unsigned()) << k;
    }
    EXPECT_TRUE(j["available"].is_boolean());
    EXPECT_TRUE(j["disabled_reason"].is_string());
    EXPECT_TRUE(j["last_exit"].is_string());
    EXPECT_TRUE(j["cap_off"]["sanitizer"].is_number_unsigned());
    EXPECT_TRUE(j["cap_off"]["vm_size"].is_number_unsigned());
    EXPECT_TRUE(j["last_ready"]["oom_score_adj"].is_number_integer());
    EXPECT_TRUE(j["last_ready"]["as_cap"].is_number_unsigned());
    for (const char* src : {"tip", "dup", "gap", "normal", "recheck"})
        for (const char* k : {"posted", "dup_skipped", "dropped", "not_checked"})
            EXPECT_TRUE(j["per_source"][src][k].is_number_unsigned()) << src << " " << k;
    const auto& last = j["last_not_ok_copy"];
    ASSERT_TRUE(last.is_object());
    EXPECT_EQ(last["peer"], "peer-j");
    EXPECT_EQ(last["verdict"], "bad_rule");
    EXPECT_TRUE(last["height"].is_number_unsigned());
    EXPECT_TRUE(last["recheck"].is_boolean());
}

// K23: the tagged sites in main_ltc.cpp.
TEST(MwebAdvisorSourcePin, K23_MainLtcSites)
{
    const std::string src = read_file(LTC_MAIN_LTC_CPP);
    ASSERT_FALSE(src.empty());
    // The drain callback's update() has no tag.
    EXPECT_NE(src.find("tracker->update(b, h, b.m_mweb_raw))"), std::string::npos);
    // The four tagged calls, each with its source.
    const std::pair<const char*, const char*> sites[] = {
        {"tip_tag", "MwebSource::Tip"},
        {"dup_tag", "MwebSource::Dup"},
        {"gap_tag", "MwebSource::Gap"},
        {"normal_tag", "MwebSource::Normal"},
    };
    size_t tagged = 0;
    for (const auto& [name, source] : sites) {
        SCOPED_TRACE(name);
        const std::string decl = std::string("ltc::coin::MwebAdviceTag ") + name + "{";
        const size_t d = src.find(decl);
        ASSERT_NE(d, std::string::npos);
        EXPECT_NE(src.substr(d, 160).find(source), std::string::npos);
        const std::string call = std::string("block.m_mweb_raw, &") + name + ")";
        const size_t c = src.find(call);
        ASSERT_NE(c, std::string::npos);
        // No advisor call between update() and the state's consumers.
        const size_t next_state = src.find("on_mweb_state(", c);
        ASSERT_NE(next_state, std::string::npos);
        const std::string between = src.substr(c, next_state - c);
        EXPECT_EQ(between.find("advisor"), std::string::npos) << between;
        EXPECT_EQ(between.find("maybe_recheck"), std::string::npos) << between;
        ++tagged;
    }
    EXPECT_EQ(tagged, 4u);
    size_t calls = 0;
    for (size_t p = src.find("tracker->update("); p != std::string::npos; p = src.find("tracker->update(", p + 1))
        ++calls;
    EXPECT_EQ(calls, 5u) << "four tagged calls and the drain";
    // maybe_recheck: one statement, after the dup site's `if`, not in its
    // condition.
    const size_t r = src.find("maybe_recheck(");
    ASSERT_NE(r, std::string::npos);
    EXPECT_EQ(src.find("maybe_recheck(", r + 1), std::string::npos);
    const size_t dup_call = src.find("&dup_tag)) {");
    ASSERT_NE(dup_call, std::string::npos);
    EXPECT_GT(r, dup_call);
    const size_t if_start = src.rfind("if (tracker && on_best_chain && tracker->state_hash() != block_hash", dup_call);
    ASSERT_NE(if_start, std::string::npos);
    EXPECT_EQ(src.substr(if_start, dup_call - if_start).find("maybe_recheck"), std::string::npos);
    // It sits after the closing brace of that `if` block.
    const size_t close = src.find("\n                                }\n", dup_call);
    ASSERT_NE(close, std::string::npos);
    EXPECT_GT(r, close);
}

// ─── Memory (K6, K9, K9b, K9c) ──────────────────────────────────────────────
// Values are printed in every leg; ranges are asserted only without a
// sanitizer, whose shadow memory changes every figure.

namespace {

#if defined(__SANITIZE_ADDRESS__)
constexpr bool kSanitizer = true;
constexpr const char* kLeg = "sanitizer";
#else
constexpr bool kSanitizer = false;
constexpr const char* kLeg = "plain";
#endif

constexpr uint64_t kMB = 1'000'000;   // MB as the design note counts them

void put_varint(Bytes& out, uint64_t n)   // VARINT of serialize.h
{
    uint8_t tmp[10];
    int len = 0;
    for (;;) {
        tmp[len] = static_cast<uint8_t>((n & 0x7f) | (len ? 0x80 : 0x00));
        if (n <= 0x7f) break;
        n = (n >> 7) - 1;
        ++len;
    }
    do {
        out.push_back(tmp[len]);
    } while (len--);
}

void put_compact(Bytes& out, uint64_t n)
{
    if (n < 253) {
        out.push_back(static_cast<uint8_t>(n));
    } else if (n <= 0xffff) {
        out.push_back(253);
        for (int i = 0; i < 2; ++i) out.push_back(static_cast<uint8_t>(n >> (8 * i)));
    } else {
        out.push_back(254);
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(n >> (8 * i)));
    }
}

// An mw::Block header: height, three roots, kernel and stealth offsets,
// output and kernel MMR sizes; the kernel count must match the body.
Bytes mw_header(uint64_t kernels)
{
    Bytes b;
    put_varint(b, 3'200'000);
    b.insert(b.end(), 5 * 32, 0x00);
    put_varint(b, 0);
    put_varint(b, kernels);
    return b;
}

void put_index(uint8_t* p, uint32_t i)
{
    p[0] = static_cast<uint8_t>(i >> 24);
    p[1] = static_cast<uint8_t>(i >> 16);
    p[2] = static_cast<uint8_t>(i >> 8);
    p[3] = static_cast<uint8_t>(i);
}

// K9b: as many minimal kernels as fit in MAX_BLOCK_BYTES (features 0, a
// 33-byte excess, a 64-byte signature), no inputs or outputs.
Bytes parse_limit_copy(size_t* kernels_out)
{
    const size_t fixed = mw_header(222'449).size() + 1 + 1 + 5;
    const size_t n = (mc::kMaxBlockBytes - fixed) / 98;
    Bytes b = mw_header(n);
    put_compact(b, 0);
    put_compact(b, 0);
    put_compact(b, n);
    b.reserve(b.size() + n * 98);
    for (size_t i = 0; i < n; ++i) {
        b.push_back(0x00);
        b.push_back(0x08);
        b.insert(b.end(), 32, 0x01);
        uint8_t sig[64];
        std::memset(sig, 0x02, sizeof sig);
        put_index(sig, static_cast<uint32_t>(i));
        b.insert(b.end(), sig, sig + 64);
    }
    if (kernels_out) *kernels_out = n;
    return b;
}


// K9c: a weight-valid copy that reaches the Schnorr batch: kernels
// (features 0) and inputs with curve points from 3200603, distinct output
// ids, and junk signatures whose s and R both start below 0x80 (s below
// the group order, R below p), sorted as the body check requires.
// `s_overflows` gives the paired control: every s is 32 bytes of 0xff,
// above the group order, and the s-sum check refuses the batch before
// its frame. (A top byte of 0xff alone is not enough: the order starts
// with fifteen 0xff bytes.)
Bytes schnorr_copy(uint32_t n_kernels, uint32_t n_inputs, bool s_overflows)
{
    const Bytes src = ParseHex(tf::kBlock3200603MwebRawHex);
    const auto l = layout(src);
    const ltc_mweb_layout::Layout::Input* tin = nullptr;
    for (const auto& in : l.inputs)
        if ((src[in.start] & 0x02) == 0) {
            tin = &in;
            break;
        }
    if (tin == nullptr) throw std::runtime_error("no input without extra data in 3200603");
    const uint8_t features = src[tin->start];
    const size_t keys = (features & 0x01) ? 3 * 33 : 2 * 33;   // commitment, output key[, input key]
    const Bytes in_keys(src.begin() + tin->start + 33, src.begin() + tin->start + 33 + keys);
    const Bytes excess(src.begin() + l.kernels.at(0).sig - 33, src.begin() + l.kernels.at(0).sig);

    Bytes b = mw_header(n_kernels);
    put_compact(b, n_inputs);
    for (uint32_t i = 0; i < n_inputs; ++i) {
        b.push_back(features);
        uint8_t id[32];
        std::memset(id, 0x5a, sizeof id);
        put_index(id, i);   // ascending: the inputs are sorted by output id
        b.insert(b.end(), id, id + 32);
        b.insert(b.end(), in_keys.begin(), in_keys.end());
        uint8_t sig[64];
        std::memset(sig, 0x21, sizeof sig);
        sig[0] = 0x11;               // R
        put_index(sig + 1, i);
        sig[32] = 0x7f;              // s
        put_index(sig + 33, i);
        if (s_overflows) std::memset(sig + 32, 0xff, 32);
        b.insert(b.end(), sig, sig + 64);
    }
    put_compact(b, 0);   // no outputs
    std::vector<std::pair<uint256, Bytes>> kernels;
    kernels.reserve(n_kernels);
    for (uint32_t i = 0; i < n_kernels; ++i) {
        Bytes k;
        k.reserve(98);
        k.push_back(0x00);
        k.insert(k.end(), excess.begin(), excess.end());
        uint8_t sig[64];
        std::memset(sig, 0x43, sizeof sig);
        sig[0] = 0x33;
        put_index(sig + 1, i);
        sig[32] = 0x7f;
        put_index(sig + 33, i);
        if (s_overflows) std::memset(sig + 32, 0xff, 32);
        k.insert(k.end(), sig, sig + 64);
        kernels.emplace_back(blake3_hash(k), std::move(k));
    }
    // A kernel without pegs or fee has supply change 0; such kernels sort
    // by hash, byte by byte.
    std::sort(kernels.begin(), kernels.end(), [](const auto& x, const auto& y) {
        return std::memcmp(x.first.data(), y.first.data(), 32) < 0;
    });
    put_compact(b, n_kernels);
    for (const auto& k : kernels) b.insert(b.end(), k.second.begin(), k.second.end());
    return b;
}

// A made-up mw::Block under the hash of its own header bytes, so the
// helper's binding matches and the check runs.
Copy written_copy(Bytes raw, size_t header_len, uint8_t tag)
{
    Copy c = junk_copy(tag);
    const uint256 h = blake3_hash(Bytes(raw.begin(), raw.begin() + header_len));
    std::memcpy(c.post.expected_header_hash.data(), h.data(), 32);
    c.raw = std::move(raw);
    return c;
}

uint64_t status_kb(const std::string& status, const char* key)
{
    const std::string k = std::string(key) + ":";
    const size_t at = status.find(k);
    if (at == std::string::npos) return 0;
    return std::strtoull(status.c_str() + at + k.size(), nullptr, 10);
}

// One job straight to the real helper, under the production argv and cap.
// `idle_*` are read from /proc while the helper waits for the request
// after `ready`, so the job's VmPeak is compared within one process.
struct DirectRun {
    bool replied = false;
    uint64_t idle_peak_kb = 0, idle_hwm_kb = 0;
    long long ready_ms = 0, job_ms = 0;
    mc::Reply reply;
    int status = 0;
};

DirectRun direct_job(const Copy& c, uint64_t cap = MwebAdvisor::Config{}.as_cap)
{
    DirectRun out;
    const auto t0 = Clock::now();
    const Direct d = spawn_direct(real_helper(), std::to_string(::getpid()), cap);
    if (d.pid <= 0) return out;
    uint8_t rb[mc::kReadySize];
    if (read_n(d.sock, rb, sizeof rb)) {
        const auto t_ready = Clock::now();
        out.ready_ms = std::chrono::duration_cast<milliseconds>(t_ready - t0).count();
        const std::string st = read_file("/proc/" + std::to_string(d.pid) + "/status");
        out.idle_peak_kb = status_kb(st, "VmPeak");
        out.idle_hwm_kb = status_kb(st, "VmHWM");
        mc::RequestHeader h;
        h.job_id = 7;
        h.kind = mc::Kind::Block;
        h.expected_header_hash = c.post.expected_header_hash;
        h.length = static_cast<uint32_t>(c.raw.size());
        const auto hb = mc::encode_request_header(h);
        bool sent = ::send(d.sock, hb.data(), hb.size(), MSG_NOSIGNAL) == ssize_t(hb.size());
        size_t off = 0;
        while (sent && off < c.raw.size()) {
            const ssize_t n = ::send(d.sock, c.raw.data() + off, c.raw.size() - off, MSG_NOSIGNAL);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                sent = false;
                break;
            }
            off += size_t(n);
        }
        uint8_t fixed[mc::kReplyFixedSize];
        size_t mlen = 0;
        if (sent && read_n(d.sock, fixed, sizeof fixed) && mc::decode_reply_fixed(fixed, out.reply, mlen)) {
            std::string msg(mlen, '\0');
            if (mlen == 0 || read_n(d.sock, msg.data(), mlen)) {
                out.reply.message = msg;
                out.replied = true;
            }
        }
        out.job_ms = std::chrono::duration_cast<milliseconds>(Clock::now() - t_ready).count();
    }
    ::close(d.sock);
    ::waitpid(d.pid, &out.status, 0);
    return out;
}

double mb_of_kb(uint64_t kb) { return double(kb) * 1024.0 / double(kMB); }

} // namespace

// K9: idle VmPeak and VmHWM, time to `ready`, and per-fixture VmPeak and
// VmHWM; each job's VmPeak is at or above its own idle VmPeak.
TEST_F(MwebAdvisorKat, K9_Measurements)
{
    for (const auto& f : fixtures()) {
        const DirectRun r = direct_job(copy_of(f));
        ASSERT_TRUE(r.replied) << f.height;
        EXPECT_EQ(r.reply.verdict, mc::kVerdictOk) << f.height << " " << r.reply.message;
        EXPECT_EQ(r.reply.binding, mc::Binding::Match) << f.height;
        EXPECT_GE(r.reply.vm_peak_kb, r.idle_peak_kb) << f.height;
        EXPECT_GE(r.reply.vm_hwm_kb, r.idle_hwm_kb) << f.height;
        std::printf("[K9] %s leg: %u (%zu B): idle VmPeak %llu kB VmHWM %llu kB, ready %lld ms; "
                    "job VmPeak %llu kB VmHWM %llu kB, %lld ms\n",
                    kLeg, f.height, ParseHex(f.mweb_hex).size(), (unsigned long long)r.idle_peak_kb,
                    (unsigned long long)r.idle_hwm_kb, r.ready_ms,
                    (unsigned long long)r.reply.vm_peak_kb, (unsigned long long)r.reply.vm_hwm_kb,
                    r.job_ms);
        if (!kSanitizer) {
            EXPECT_GT(r.idle_peak_kb, 4u * 1024) << "kB";
            EXPECT_LT(r.idle_peak_kb, 160u * 1024) << "kB";
            EXPECT_LT(r.reply.vm_peak_kb - r.idle_peak_kb, 64u * 1024) << f.height;
        }
    }
}

// K9b: the parse phase at MAX_BLOCK_BYTES.
TEST_F(MwebAdvisorKat, K9b_ParseAtTheByteLimit)
{
    size_t n = 0;
    Bytes b = parse_limit_copy(&n);
    ASSERT_LE(b.size(), mc::kMaxBlockBytes);
    ASSERT_GT(b.size(), mc::kMaxBlockBytes - 98);
    const size_t size = b.size();
    const DirectRun r = direct_job(written_copy(std::move(b), mw_header(n).size(), 201));
    ASSERT_TRUE(r.replied);
    EXPECT_EQ(r.reply.binding, mc::Binding::Match);
    EXPECT_EQ(r.reply.verdict, mc::kVerdictBad);
    EXPECT_NE(r.reply.message.find("BLOCK_WEIGHT"), std::string::npos) << r.reply.message;
    const uint64_t rise_kb = r.reply.vm_peak_kb - r.idle_peak_kb;
    std::printf("[K9b] %s leg: %zu kernels, %zu B: idle VmPeak %llu kB; job VmPeak %llu kB "
                "(+%.1f MB), VmHWM %llu kB, %lld ms; %s\n",
                kLeg, n, size, (unsigned long long)r.idle_peak_kb,
                (unsigned long long)r.reply.vm_peak_kb, mb_of_kb(rise_kb),
                (unsigned long long)r.reply.vm_hwm_kb, r.job_ms, r.reply.message.c_str());
    if (!kSanitizer) EXPECT_LE(rise_kb * 1024, 225'000'000ull + (48ull << 20));
}

// K9c: the Schnorr phase at the weight limit: 100,000 kernels and 50,000
// inputs, the most signatures a block can carry. The copy reaches the
// batch's frame; its paired control (every s above the group order) is
// refused by the s-sum check before the frame.
TEST_F(MwebAdvisorKat, K9c_SchnorrAtTheWeightLimit)
{
    uint64_t rise[2] = {};
    for (int ctl = 0; ctl < 2; ++ctl) {
        SCOPED_TRACE(ctl ? "control" : "valid");
        Bytes b = schnorr_copy(100'000, 50'000, ctl == 1);
        ASSERT_LE(b.size(), mc::kMaxBlockBytes);
        const size_t size = b.size();
        const DirectRun r =
            direct_job(written_copy(std::move(b), mw_header(100'000).size(), uint8_t(210 + ctl)));
        ASSERT_TRUE(r.replied);
        EXPECT_EQ(r.reply.binding, mc::Binding::Match);
        EXPECT_EQ(r.reply.verdict, mc::kVerdictBad);
        EXPECT_NE(r.reply.message.find("INVALID_SIG"), std::string::npos) << r.reply.message;
        rise[ctl] = (r.reply.vm_peak_kb - r.idle_peak_kb) * 1024;
        std::printf("[K9c] %s leg: %s, %zu B: idle VmPeak %llu kB; job VmPeak %llu kB (+%.1f MB), "
                    "VmHWM %llu kB, %lld ms\n",
                    kLeg, ctl ? "control (every s above the order)" : "valid", size,
                    (unsigned long long)r.idle_peak_kb, (unsigned long long)r.reply.vm_peak_kb,
                    double(rise[ctl]) / kMB, (unsigned long long)r.reply.vm_hwm_kb, r.job_ms);
        if (!kSanitizer && ctl == 0)
            EXPECT_LE(r.reply.vm_peak_kb * 1024, MwebAdvisor::Config{}.as_cap - (128ull << 20));
    }
    std::printf("[K9c] %s leg: valid - control = %.1f MB\n", kLeg,
                (double(rise[0]) - double(rise[1])) / kMB);
    if (!kSanitizer) {
        // Design note §6: 319.7 MB without the frame, 386.2 MB with it;
        // 353 MB is the midpoint.
        EXPECT_GE(rise[0], 353 * kMB) << "the frame was not allocated";
        // Paired: the frame for 300,000 points is 66.5 MB; 40 MB leaves
        // room for allocator slack in either run.
        EXPECT_GE(rise[0], rise[1] + 40 * kMB) << "the frame was not allocated";
    }
}

// K6: a test cap through the production setrlimit path ends a job that
// needs more (the K9b copy, which needs about 220 MB); the node lives and
// its next job is Ok.
TEST_F(MwebAdvisorKat, K6_AddressSpaceCap)
{
    if (kSanitizer) GTEST_SKIP() << "the sanitizer leg runs the helper without the cap (ready: sanitizer)";
    auto cfg = config(real_helper());
    cfg.as_cap = 128ull << 20;
    MwebAdvisor a(cfg);
    size_t n = 0;
    Bytes b = parse_limit_copy(&n);
    const Copy big = written_copy(std::move(b), mw_header(n).size(), 204);
    a.post(big.post, tag_from("peer-k6"), big.raw);
    ASSERT_TRUE(wait_results(a, 1));
    auto s = a.snapshot();
    EXPECT_EQ(s.cap_off_vm_size, 0u) << "the cap was on";
    EXPECT_EQ(s.ready_as_cap, 128ull << 20);
    EXPECT_EQ(s.copies_bad_rule, 0u) << "the job did not reach its verdict";
    EXPECT_EQ(s.helper_died + s.copies_fault, 1u)
        << "died " << s.helper_died << " fault " << s.copies_fault << " last_exit " << s.last_exit;
    std::printf("[K6] 128 MiB cap: helper_died %llu, fault %llu, last_exit '%s', verdict %s, message '%s'\n",
                (unsigned long long)s.helper_died, (unsigned long long)s.copies_fault,
                s.last_exit.c_str(), s.last_not_ok_copy.verdict.c_str(),
                s.last_not_ok_copy.message.c_str());
    const Copy next = copy_of(fixture(3200572));
    a.post(next.post, tag_from("peer-k6"), next.raw);
    ASSERT_TRUE(wait_results(a, 2));
    EXPECT_EQ(a.snapshot().copies_ok, 1u);
    EXPECT_TRUE(a.available());
}

// ─── P2 (#2137): one verdict per copy ───────────────────────────────────────
// The node pass, the helper's libmw steps and the parent rules through the
// advisor: real parent/child pairs fail no P2 rule; the parent rules read
// the parent's table entry (missing, pending, bad); #22 names apply=not_run;
// a helper fault or a value libmw never returns is not_run or proto_bad,
// never a rule; the recheck carries the P2 data; a refused block is counted
// with no job; an oversize trailer is never sent.

namespace {

const uint32_t kMainPin = make_ltc_chain_params_mainnet().mweb_activation_height;

uint64_t sum(const std::map<std::string, uint64_t>& m)
{
    uint64_t n = 0;
    for (const auto& [k, v] : m) n += v;
    return n;
}

uint64_t p2_verdicts(const MwebAdvisorStats& s)
{
    return s.p2.no_p2_rule_failed + sum(s.p2.rule_bad) + sum(s.p2.rule_bad_partial) + sum(s.p2.pre_p2)
         + s.p2.parse_bad + s.p2.proto_bad;
}

bool wait_p2(const MwebAdvisor& a, uint64_t n, milliseconds limit = milliseconds(30'000))
{
    return wait_for([&] { return p2_verdicts(a.snapshot()) >= n; }, limit);
}

uint64_t at(const std::map<std::string, uint64_t>& m, const std::string& k)
{
    const auto it = m.find(k);
    return it == m.end() ? 0 : it->second;
}

// 3200601 as litecoind relays it: the peg-in tx before the HogEx.
BlockType block_3200601_with_pegin()
{
    BlockType b = block_of(fixture(3200601));
    b.m_txs.insert(b.m_txs.begin() + 1, tx_from_hex(xf::kPeginTx3200601Hex));
    return b;
}

BlockType block_3200572_full()
{
    const Bytes raw = ParseHex(tf::kBlock3200572Hex);
    PackStream ps(raw);
    BlockType b;
    ps >> b;
    return b;
}

// A coinbase output with a peg-in script: #6.
BlockType with_coinbase_pegin(BlockType b)
{
    TxOut out;
    out.value = 1;
    out.scriptPubKey.m_data.assign(34, 0x00);
    out.scriptPubKey.m_data[0] = 0x59;
    out.scriptPubKey.m_data[1] = 0x20;
    b.m_txs.front().vout.push_back(out);
    return b;
}

// 3200603 with an MWEB block of one kernel: the peg-out feature without a
// peg-out (#11), which the header and the HogAddr commit to.
BlockType block_3200603_empty_pegout_feature()
{
    namespace kb = ltc_mweb_kernel_block;
    kb::Kernel k;
    k.features = 0x05;
    BlockType b = block_of(fixture(3200603));
    b.m_mweb_raw = kb::block_bytes(3200603, {k});
    const kb::Hash32 h = kb::hash_of(kb::header_bytes(3200603, {k}));
    std::memcpy(b.m_txs.back().vout.at(0).scriptPubKey.m_data.data() + 2, h.data(), h.size());
    return b;
}

// A post with the node pass's data, as update() makes it.
struct P2Copy {
    Copy c;
    p2::NodeData node;
    p2::NetParams net;
};

P2Copy p2_copy(const BlockType& b, uint32_t h, const p2::NetParams& net)
{
    P2Copy out;
    out.net = net;
    out.node = MWEBBuilder::p2_node_pass(b, h, net, b.m_mweb_raw);
    out.c.post.block_hash = to_mweb_hash(block_hash(b));
    out.c.post.height = h;
    const auto& script = b.m_txs.back().vout.at(0).scriptPubKey.m_data;
    std::memcpy(out.c.post.expected_header_hash.data(), script.data() + 2, 32);
    out.c.raw = b.m_mweb_raw;
    return out;
}

void post_p2(MwebAdvisor& a, const P2Copy& pc, const char* peer)
{
    MwebPost p = pc.c.post;
    p.p2 = &pc.node;
    p.net = pc.net;
    a.post(p, tag_from(peer), pc.c.raw);
}

struct TrackedP2 : Tracked {
    TrackedP2(const std::string& helper, const p2::NetParams& net)
        : Tracked(helper)
    {
        tracker.set_p2_network(net);
    }
};

} // namespace

TEST_F(MwebAdvisorKat, P2_RealParentChildPairsFailNoRule)
{
    struct Pair {
        BlockType parent;
        uint32_t parent_h;
        BlockType child;
        uint32_t child_h;
    };
    const std::vector<Pair> pairs{
        {block_of(fixture(3200571)), 3200571, block_3200572_full(), 3200572},
        {block_of(fixture(3200600)), 3200600, block_3200601_with_pegin(), 3200601},
        {block_of(fixture(3200602)), 3200602, block_of(fixture(3200603)), 3200603},
        {block_of(fixture(3200603)), 3200603, block_of(fixture(3200604)), 3200604},
    };
    for (const Pair& p : pairs) {
        SCOPED_TRACE(p.child_h);
        TrackedP2 t(real_helper(), p2::net_mainnet(kMainPin));
        ASSERT_TRUE(t.take(p.parent, p.parent_h, true));
        ASSERT_TRUE(t.take(p.child, p.child_h, true, "peer-b"));
        ASSERT_TRUE(wait_p2(t.advisor, 2));
        ASSERT_TRUE(wait_results(t.advisor, 2));   // V1's counters are bumped after P2's
        const auto s = t.advisor.snapshot();
        EXPECT_EQ(s.p2.no_p2_rule_failed, 2u) << (s.p2.rule_bad.empty() ? "" : s.p2.rule_bad.begin()->first)
                                              << (s.p2.rule_bad_partial.empty() ? "" : s.p2.rule_bad_partial.begin()->first);
        // Only the parent misses its parent; the child ran all 22 rules.
        for (const char* k : {"16:parent_missing", "17:parent_missing", "19:parent_missing",
                              "20:parent_missing", "21:parent_missing"})
            EXPECT_EQ(at(s.p2.rule_not_run, k), 1u) << k;
        EXPECT_EQ(sum(s.p2.rule_not_run), 5u);
        EXPECT_EQ(s.copies_ok, 2u);
        EXPECT_EQ(s.copies_sums_ok, 1u);
    }
}

TEST_F(MwebAdvisorKat, P2_ParentRulesFailOnTheChild)
{
    const BlockType parent = block_of(fixture(3200602));
    {
        SCOPED_TRACE("#16: HogEx input 0 is not the parent HogEx output 0");
        TrackedP2 t(real_helper(), p2::net_mainnet(kMainPin));
        BlockType child = block_of(fixture(3200603));
        child.m_txs.back().vin.at(0).prevout.index = 1;
        ASSERT_TRUE(t.take(parent, 3200602, true));
        ASSERT_TRUE(t.take(child, 3200603, true, "peer-b"));
        ASSERT_TRUE(wait_p2(t.advisor, 2));
        const auto s = t.advisor.snapshot();
        EXPECT_EQ(at(s.p2.rule_bad, "16:invalid-hogex-input"), 1u);
    }
    {
        SCOPED_TRACE("#19: the HogEx fee is not the MWEB fee");
        TrackedP2 t(real_helper(), p2::net_mainnet(kMainPin));
        BlockType child = block_of(fixture(3200603));
        child.m_txs.back().vout.at(0).value += 1;
        ASSERT_TRUE(t.take(parent, 3200602, true));
        ASSERT_TRUE(t.take(child, 3200603, true, "peer-b"));
        ASSERT_TRUE(wait_p2(t.advisor, 2));
        ASSERT_TRUE(wait_results(t.advisor, 2));   // counted after the line is written
        const auto s = t.advisor.snapshot();
        EXPECT_EQ(at(s.p2.rule_bad, "19:bad-txns-mweb-fee-mismatch"), 1u);
        // The line names the rule.
        bool named = false;
        for (const auto& w : warnings())
            named = named || w.find("rule=#19 bad-txns-mweb-fee-mismatch cls=C") != std::string::npos;
        EXPECT_TRUE(named);
    }
}

TEST_F(MwebAdvisorKat, P2_ParentPendingOrBad)
{
    const p2::NetParams net = p2::net_mainnet(kMainPin);
    {
        SCOPED_TRACE("the child first: its parent is queued, not final");
        hold_pop();
        MwebAdvisor a(config(real_helper()));
        ASSERT_TRUE(at_pop(1));
        const P2Copy child = p2_copy(block_of(fixture(3200603)), 3200603, net);
        const P2Copy parent = p2_copy(block_of(fixture(3200602)), 3200602, net);
        post_p2(a, child, "peer-a");
        post_p2(a, parent, "peer-a");
        release_pop();
        ASSERT_TRUE(wait_p2(a, 2));
        const auto s = a.snapshot();
        EXPECT_EQ(s.p2.no_p2_rule_failed, 2u);
        EXPECT_EQ(at(s.p2.rule_not_run, "16:parent_pending"), 1u);
        EXPECT_EQ(at(s.p2.rule_not_run, "21:parent_pending"), 1u);
        EXPECT_EQ(at(s.p2.rule_not_run, "16:parent_missing"), 1u);   // the parent's own
    }
    {
        SCOPED_TRACE("the parent failed a P2 rule");
        state = std::make_unique<HookState>();
        g = state.get();
        MwebAdvisor a(config(real_helper()));
        BlockType bad_parent = block_of(fixture(3200602));
        bad_parent.m_txs.back().vin.push_back(bad_parent.m_txs.back().vin.at(0));   // #14
        const P2Copy parent = p2_copy(bad_parent, 3200602, net);
        ASSERT_EQ(p2::first_failed(parent.node.states), 14);
        post_p2(a, parent, "peer-a");
        ASSERT_TRUE(wait_p2(a, 1));
        const P2Copy child = p2_copy(block_of(fixture(3200603)), 3200603, net);
        post_p2(a, child, "peer-a");
        ASSERT_TRUE(wait_p2(a, 2));
        const auto s = a.snapshot();
        EXPECT_EQ(at(s.p2.rule_bad, "14:extra-hogex-input"), 1u);
        EXPECT_EQ(s.p2.no_p2_rule_failed, 1u);
        EXPECT_EQ(at(s.p2.rule_not_run, "16:parent_bad"), 1u);
        EXPECT_EQ(at(s.p2.rule_not_run, "19:parent_bad"), 1u);
    }
}

// A class M failure is a fault of one copy: the child is still checked
// against the parent's data, which the block hash commits to.
TEST_F(MwebAdvisorKat, P2_ParentWithAFaultyCopyStillServesItsChild)
{
    const p2::NetParams net = p2::net_mainnet(kMainPin);
    MwebAdvisor a(config(real_helper()));
    BlockType faulty = block_of(fixture(3200603));
    faulty.m_mweb_raw.at(layout(faulty.m_mweb_raw).outputs.at(0).proof + 7) ^= 0x01;   // #15
    post_p2(a, p2_copy(faulty, 3200603, net), "peer-a");
    ASSERT_TRUE(wait_p2(a, 1));
    post_p2(a, p2_copy(block_of(fixture(3200604)), 3200604, net), "peer-a");
    ASSERT_TRUE(wait_p2(a, 2));
    const auto s = a.snapshot();
    EXPECT_EQ(at(s.p2.rule_bad, "15:bad-blk-mweb") + at(s.p2.rule_bad_partial, "15:bad-blk-mweb"), 1u);
    EXPECT_EQ(s.p2.no_p2_rule_failed, 1u);
    for (const char* k : {"16:parent_bad", "17:parent_bad", "19:parent_bad", "21:parent_bad",
                          "16:parent_missing", "19:parent_missing"})
        EXPECT_EQ(at(s.p2.rule_not_run, k), 0u) << k;
}

TEST_F(MwebAdvisorKat, P2_FrozenOutputIsRule22WithApplyNotRun)
{
    // The frozen id set to an output 3200603 spends (mweb_block_layout.hpp:
    // an input's output id follows its features byte).
    const Bytes raw = ParseHex(tf::kBlock3200603MwebRawHex);
    const auto in0 = layout(raw).inputs.at(0).start + 1;
    p2::NetParams net = p2::net_mainnet(kMainPin);
    std::memcpy(net.frozen_id.data(), raw.data() + in0, 32);
    TrackedP2 t(real_helper(), net);
    ASSERT_TRUE(t.take(block_of(fixture(3200602)), 3200602, true));
    ASSERT_TRUE(t.take(block_of(fixture(3200603)), 3200603, true, "peer-b"));
    ASSERT_TRUE(wait_p2(t.advisor, 2));
    ASSERT_TRUE(wait_results(t.advisor, 2));   // V1's counters are bumped after P2's
    const auto s = t.advisor.snapshot();
    EXPECT_EQ(at(s.p2.rule_bad, "22:frozen-mweb-output-spent"), 1u);
    bool named = false;
    for (const auto& w : warnings())
        named = named || w.find("rule=#22 frozen-mweb-output-spent cls=C apply=not_run") != std::string::npos;
    EXPECT_TRUE(named);
    // The V1 copy counters do not see #22 (it is not one of V1's steps).
    EXPECT_EQ(s.copies_ok, 2u);
}

TEST_F(MwebAdvisorKat, P2_HelperFaultIsNotRunNeverARule)
{
    const p2::NetParams net = p2::net_mainnet(kMainPin);
    {
        SCOPED_TRACE("fault at step 5");
        MwebAdvisor a(config(test_helper("p2_fault5")));
        post_p2(a, p2_copy(block_of(fixture(3200603)), 3200603, net), "peer-a");
        ASSERT_TRUE(wait_p2(a, 1));
        const auto s = a.snapshot();
        EXPECT_EQ(s.p2.no_p2_rule_failed, 1u);
        for (const char* k : {"15:helper_fault", "18:helper_fault", "22:helper_fault"})
            EXPECT_EQ(at(s.p2.rule_not_run, k), 1u) << k;
        EXPECT_EQ(at(s.p2.rule_not_run, "11:helper_fault"), 0u) << "step 4 was done";
    }
    {
        SCOPED_TRACE("fault at step 2, a node failure after it: partial");
        MwebAdvisor a(config(test_helper("p2_fault2")));
        // 3200601 without its peg-in tx: HogEx input 1 has no peg-in (#14).
        const P2Copy c = p2_copy(block_of(fixture(3200601)), 3200601, net);
        ASSERT_EQ(p2::first_failed(c.node.states), 14);
        post_p2(a, c, "peer-a");
        ASSERT_TRUE(wait_p2(a, 1));
        ASSERT_TRUE(wait_results(a, 1));   // counted after the line is written
        const auto s = a.snapshot();
        EXPECT_EQ(at(s.p2.rule_bad_partial, "14:extra-hogex-input"), 1u);
        EXPECT_EQ(at(s.p2.rule_not_run, "8:helper_fault"), 1u);
        bool named = false;
        for (const auto& w : warnings())
            named = named || w.find("rule=#14 extra-hogex-input cls=C partial=#8 helper_fault") != std::string::npos;
        EXPECT_TRUE(named);
    }
    {
        SCOPED_TRACE("no reply");
        MwebAdvisor a(config(test_helper("garbage")));
        post_p2(a, p2_copy(block_of(fixture(3200603)), 3200603, net), "peer-a");
        ASSERT_TRUE(wait_p2(a, 1));
        const auto s = a.snapshot();
        EXPECT_EQ(s.p2.no_p2_rule_failed, 1u);
        EXPECT_EQ(at(s.p2.rule_not_run, "8:reply_bad"), 1u);
        EXPECT_EQ(at(s.p2.rule_not_run, "22:reply_bad"), 1u);
    }
}

TEST_F(MwebAdvisorKat, P2_ValuesLibmwNeverReturnsAreProtoBad)
{
    const p2::NetParams net = p2::net_mainnet(kMainPin);
    for (const char* kind : {"p2_fee_range", "p2_frozen_flag"}) {
        SCOPED_TRACE(kind);
        MwebAdvisor a(config(test_helper(kind)));
        post_p2(a, p2_copy(block_of(fixture(3200603)), 3200603, net), "peer-a");
        ASSERT_TRUE(wait_p2(a, 1));
        const auto s = a.snapshot();
        EXPECT_EQ(s.p2.proto_bad, 1u);
        EXPECT_TRUE(s.p2.rule_bad.empty());
    }
}

// A reply with such a value does not replace a node failure at #1-#7.
TEST_F(MwebAdvisorKat, P2_ProtoBadKeepsAnEarlierNodeFailure)
{
    const p2::NetParams net = p2::net_mainnet(kMainPin);
    for (const char* kind : {"p2_fee_range", "p2_frozen_flag"}) {
        SCOPED_TRACE(kind);
        MwebAdvisor a(config(test_helper(kind)));
        post_p2(a, p2_copy(with_coinbase_pegin(block_of(fixture(3200603))), 3200603, net), "peer-a");
        ASSERT_TRUE(wait_p2(a, 1));
        const auto s = a.snapshot();
        EXPECT_EQ(at(s.p2.rule_bad, "6:bad-tx-unexpected-pegin"), 1u);
        EXPECT_EQ(s.p2.proto_bad, 0u);
    }
}

// A block that fails a node rule before #8 and is still taken as the state
// is posted with its own peg lists: the V1 counters see an Ok copy.
TEST_F(MwebAdvisorKat, P2_EarlyNodeFailureKeepsThePegLists)
{
    const auto check = [&](const char* what, const BlockType& b, uint32_t h, const p2::NetParams& net,
                           const std::function<bool(const MwebAdvisorStats&)>& p2_seen) {
        SCOPED_TRACE(what);
        TrackedP2 t(real_helper(), net);
        ASSERT_TRUE(t.take(b, h, true));
        ASSERT_TRUE(wait_p2(t.advisor, 1));
        ASSERT_TRUE(wait_results(t.advisor, 1));   // V1's counters are bumped after P2's
        const auto s = t.advisor.snapshot();
        EXPECT_TRUE(p2_seen(s));
        EXPECT_EQ(s.copies_ok, 1u);
        EXPECT_EQ(s.copies_bad_rule, 0u);
    };
    BlockType negative = block_of(fixture(3200603));   // one peg-out
    negative.m_txs.back().vout.at(0).value = -1;
    check("a tx value, one peg-out", negative, 3200603, p2::net_mainnet(kMainPin),
          [](const MwebAdvisorStats& s) { return at(s.p2.pre_p2, "bad-txns-vout-negative") == 1; });
    check("#2, one peg-in", block_3200601_with_pegin(), 3200601, p2::net_mainnet(3200602),
          [](const MwebAdvisorStats& s) { return at(s.p2.rule_bad, "2:unexpected-mweb-data") == 1; });
    check("#6, one peg-in", with_coinbase_pegin(block_3200601_with_pegin()), 3200601,
          p2::net_mainnet(kMainPin), [](const MwebAdvisorStats& s) {
              return at(s.p2.rule_bad, "6:bad-tx-unexpected-pegin") == 1;
          });
}

TEST_F(MwebAdvisorKat, P2_PegListsReachTheHelper)
{
    // No pin: #13 and #14 do not run, so the helper's #15 decides; the
    // peg-in tx left out of 3200601 makes its peg-in list empty.
    const p2::NetParams net = p2::net_regtest();
    MwebAdvisor a(config(real_helper()));
    post_p2(a, p2_copy(block_3200601_with_pegin(), 3200601, net), "peer-a");
    ASSERT_TRUE(wait_p2(a, 1));
    post_p2(a, p2_copy(block_of(fixture(3200601), 1), 3200601, net), "peer-a");
    ASSERT_TRUE(wait_p2(a, 2));
    // With the pin the node's #14 comes first: the helper's #15 on the
    // same copy is a later rule.
    post_p2(a, p2_copy(block_of(fixture(3200601), 2), 3200601, p2::net_mainnet(kMainPin)), "peer-a");
    ASSERT_TRUE(wait_p2(a, 3));
    ASSERT_TRUE(wait_results(a, 3));   // V1's counters are bumped after P2's
    const auto s = a.snapshot();
    EXPECT_EQ(s.p2.no_p2_rule_failed, 1u);
    EXPECT_EQ(at(s.p2.rule_bad_partial, "15:bad-blk-mweb"), 1u) << "partial: #2 no_pin first";
    EXPECT_EQ(at(s.p2.rule_bad, "14:extra-hogex-input"), 1u);
    EXPECT_EQ(sum(s.p2.rule_bad), 1u);
    EXPECT_EQ(at(s.p2.rule_not_run, "2:no_pin"), 2u);
    EXPECT_EQ(at(s.p2.rule_not_run, "13:no_pin"), 2u);
    // V1's copy counters in P2 mode include the peg checks.
    EXPECT_EQ(s.copies_ok, 1u);
    EXPECT_EQ(s.copies_bad_rule, 2u);
}

TEST_F(MwebAdvisorKat, P2_RecheckCarriesTheP2Data)
{
    const p2::NetParams net = p2::net_mainnet(kMainPin);
    MwebAdvisor a(config(real_helper()));
    const BlockType b = block_of(fixture(3200603));
    BlockType cut = b;
    cut.m_mweb_raw.resize(cut.m_mweb_raw.size() - 1);
    const P2Copy bad = p2_copy(cut, 3200603, net);
    ASSERT_TRUE(bad.node.parse_bad);
    post_p2(a, bad, "peer-a");
    ASSERT_TRUE(wait_p2(a, 1));
    EXPECT_EQ(a.snapshot().p2.parse_bad, 1u);
    // The tracker builds the recheck's data from the full block.
    MWEBTracker tracker;
    tracker.set_p2_network(net);
    const auto post = tracker.p2_post_for(b, 3200603, b.m_mweb_raw);
    EXPECT_EQ(post.net.pin, kMainPin);
    a.maybe_recheck(bad.c.post.block_hash, "peer-b", b.m_mweb_raw, &post.node, post.net);
    ASSERT_TRUE(wait_p2(a, 2));
    const auto s = a.snapshot();
    EXPECT_EQ(s.rechecks, 1u);
    EXPECT_EQ(s.p2.no_p2_rule_failed, 1u);
    EXPECT_EQ(at(s.p2.rule_not_run, "16:parent_missing"), 1u);
}

// The helper reads the height for #11 and #12 from the recheck's trailer.
TEST_F(MwebAdvisorKat, P2_RecheckChecksTheFeatureRules)
{
    const p2::NetParams net = p2::net_mainnet(kMainPin);
    MwebAdvisor a(config(real_helper()));
    const BlockType b = block_3200603_empty_pegout_feature();
    const P2Copy first = p2_copy(b, 3200603, net);
    ASSERT_EQ(p2::first_failed(first.node.states), 0);
    post_p2(a, first, "peer-a");
    ASSERT_TRUE(wait_p2(a, 1));
    ASSERT_TRUE(wait_results(a, 1));
    EXPECT_EQ(at(a.snapshot().p2.rule_bad, "11:bad-mweb-empty-pegout"), 1u);
    MWEBTracker tracker;
    tracker.set_p2_network(net);
    const auto post = tracker.p2_post_for(b, 3200603, b.m_mweb_raw);
    a.maybe_recheck(first.c.post.block_hash, "peer-b", b.m_mweb_raw, &post.node, post.net);
    ASSERT_TRUE(wait_p2(a, 2));
    const auto s = a.snapshot();
    EXPECT_EQ(s.rechecks, 1u);
    EXPECT_EQ(at(s.p2.rule_bad, "11:bad-mweb-empty-pegout"), 2u);
    EXPECT_EQ(s.p2.no_p2_rule_failed, 0u);
}

// The node pass did not run (no memory): the block is handled as without
// P2, and no P2 verdict is counted.
TEST_F(MwebAdvisorKat, P2_NodePassThatDidNotRun)
{
    static_assert(noexcept(MWEBBuilder::p2_node_pass_or_none(
        std::declval<const BlockType&>(), 0u, std::declval<const p2::NetParams&>(),
        std::declval<const Bytes&>())));
    const p2::NodeData none;
    EXPECT_EQ(MWEBBuilder::p2_refusal_text(none, "no MWEB raw data"), "no MWEB raw data");
    MwebAdvisor a(config(real_helper()));
    a.note_refused(none, tag_from("peer-a"));
    P2Copy c = p2_copy(block_of(fixture(3200601)), 3200601, p2::net_mainnet(kMainPin));
    c.node = none;
    post_p2(a, c, "peer-a");
    ASSERT_TRUE(wait_results(a, 1));
    const auto s = a.snapshot();
    EXPECT_EQ(s.copies_ok, 1u);   // V1's check, without peg lists
    EXPECT_EQ(p2_verdicts(s), 0u);
    EXPECT_TRUE(s.p2.rule_not_run.empty());
}

// A block below the state's height is ignored, not refused: no text and
// no P2 count.
TEST_F(MwebAdvisorKat, P2_LowerHeightIsNotARefusal)
{
    TrackedP2 t(real_helper(), p2::net_mainnet(kMainPin));
    ASSERT_TRUE(t.take(block_of(fixture(3200604)), 3200604, false));
    const uint256 held = t.tracker.state_hash();
    EXPECT_FALSE(t.take(block_of(fixture(3200603)), 3200603, true));
    EXPECT_EQ(t.tracker.last_refusal(), "");
    EXPECT_EQ(t.tracker.state_hash(), held);
    const auto s = t.advisor.snapshot();
    EXPECT_EQ(p2_verdicts(s), 0u);
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].posted, 0u);
}

TEST_F(MwebAdvisorKat, P2_RefusedBlockCountedWithoutAJob)
{
    TrackedP2 t(real_helper(), p2::net_mainnet(kMainPin));
    BlockType b = block_of(fixture(3200603));
    b.m_txs.back().vout.at(0).scriptPubKey.m_data.pop_back();   // #7
    EXPECT_FALSE(t.take(b, 3200603, true));
    EXPECT_EQ(t.tracker.last_refusal(), "rule=#7 bad-hogex cls=C");
    EXPECT_FALSE(t.take(b, 3200603, false));   // untagged: not counted
    const auto s = t.advisor.snapshot();
    EXPECT_EQ(at(s.p2.rule_bad, "7:bad-hogex"), 1u);
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].posted, 0u);
    EXPECT_EQ(s.jobs_run, 0u);
    // A refusal that names no rule is not counted (pre-activation).
    TrackedP2 u(real_helper(), p2::net_mainnet(3200604));
    BlockType pre = block_of(fixture(3200603));
    pre.m_mweb_raw.clear();
    pre.m_txs.pop_back();
    EXPECT_FALSE(u.take(pre, 3200603, true));
    EXPECT_EQ(u.tracker.last_refusal(), "no MWEB raw data (rule=none no P2 rule failed)");
    EXPECT_EQ(p2_verdicts(u.advisor.snapshot()), 0u);
}

TEST_F(MwebAdvisorKat, P2_OversizeTrailerIsNotSent)
{
    const p2::NetParams net = p2::net_mainnet(kMainPin);
    MwebAdvisor a(config(real_helper()));
    P2Copy c = p2_copy(block_of(fixture(3200603)), 3200603, net);
    // 100,000 peg-outs of 49 bytes each: a 4,900,010-byte trailer, over
    // its 4,000,012-byte bound.
    c.node.pegouts.assign(100'000, p2::PegOut{1, std::vector<uint8_t>(40, 0x51)});
    post_p2(a, c, "peer-a");
    const auto s = a.snapshot();
    EXPECT_EQ(s.oversize, 1u);
    EXPECT_EQ(s.per_source[size_t(MwebSource::Normal)].posted, 0u);
    EXPECT_EQ(s.p2.no_p2_rule_failed, 1u);
    for (const char* k : {"11:oversize", "15:oversize", "22:oversize", "16:oversize"})
        EXPECT_EQ(at(s.p2.rule_not_run, k), 1u) << k;
    // The same block under the bound posts.
    post_p2(a, p2_copy(block_of(fixture(3200603)), 3200603, net), "peer-a");
    ASSERT_TRUE(wait_p2(a, 2));
    EXPECT_EQ(a.snapshot().per_source[size_t(MwebSource::Normal)].posted, 1u);
}

TEST_F(MwebAdvisorKat, P2_V1OnlyPostsKeepV1AndCountNoP2)
{
    MwebAdvisor a(config(real_helper()));
    const Copy c = copy_of(fixture(3200601));   // V1 has no peg lists
    a.post(c.post, tag_from("peer-a"), c.raw);
    ASSERT_TRUE(wait_results(a, 1));
    std::this_thread::sleep_for(milliseconds(200));
    const auto s = a.snapshot();
    EXPECT_EQ(s.copies_ok, 1u);
    EXPECT_EQ(p2_verdicts(s), 0u);
    EXPECT_TRUE(s.p2.rule_not_run.empty());
}

TEST_F(MwebAdvisorKat, P2_StatsJson)
{
    MwebAdvisor a(config(real_helper()));
    post_p2(a, p2_copy(block_of(fixture(3200603)), 3200603, p2::net_mainnet(kMainPin)), "peer-a");
    ASSERT_TRUE(wait_p2(a, 1));
    const nlohmann::json j = mweb_advisor_stats_json(a.snapshot());
    const auto& p = j["p2"];
    ASSERT_TRUE(p.is_object());
    EXPECT_EQ(p["no_p2_rule_failed"], 1u);
    EXPECT_TRUE(p["parse_bad"].is_number_unsigned());
    EXPECT_TRUE(p["proto_bad"].is_number_unsigned());
    for (const char* k : {"rule_bad", "rule_bad_partial", "rule_not_run", "pre_p2"})
        EXPECT_TRUE(p[k].is_object()) << k;
    EXPECT_EQ(p["rule_not_run"]["16:parent_missing"], 1u);
}

// The P2 network at startup and the recheck's data (main_ltc.cpp).
TEST(MwebAdvisorSourcePin, P2_MainLtcNetworkAndRecheck)
{
    const std::string src = read_file(LTC_MAIN_LTC_CPP);
    ASSERT_FALSE(src.empty());
    const std::string set_call = "mweb_tracker->set_p2_network(";
    const size_t set = src.find(set_call);
    ASSERT_NE(set, std::string::npos);
    EXPECT_EQ(src.find("set_p2_network(", set + set_call.size()), std::string::npos) << "one call";
    const std::string call = src.substr(set, 400);
    EXPECT_NE(call.find("coin_regtest ? ltc::coin::p2::net_regtest()"), std::string::npos) << call;
    EXPECT_NE(call.find("ltc::coin::p2::net_testnet4(ltc_params.mweb_activation_height)"), std::string::npos);
    EXPECT_NE(call.find("ltc::coin::p2::net_mainnet(ltc_params.mweb_activation_height)"), std::string::npos);
    // Set right after the tracker is made, before any update().
    const size_t made = src.find("mweb_tracker    = std::make_unique<ltc::coin::MWEBTracker>();");
    ASSERT_NE(made, std::string::npos);
    EXPECT_LT(made, set);
    EXPECT_LT(set, src.find("tracker->update("));
    // The recheck passes the node pass's data.
    const size_t r = src.find("maybe_recheck(");
    ASSERT_NE(r, std::string::npos);
    const size_t pf = src.rfind("tracker->p2_post_for(", r);
    ASSERT_NE(pf, std::string::npos);
    EXPECT_LT(r - pf, 400u);
    EXPECT_NE(src.substr(r, 400).find("&p2post.node, p2post.net"), std::string::npos);
}

// ─── P2: advisory only (P2 note §10, D-2) ───────────────────────────────────

// Behaviour: every P2 verdict kind leaves update()'s result, its refusal
// text and the tracker state as they are with no advisor; `taken` is the
// result each block has without P2.
TEST_F(MwebAdvisorKat, P2_UpdateIsUnchangedByEveryVerdictKind)
{
    const p2::NetParams main = p2::net_mainnet(kMainPin);
    struct Leg {
        const char* name;
        std::string helper;
        p2::NetParams net;
        BlockType block;
        uint32_t height;
        std::function<bool(const MwebAdvisorStats&)> seen;
        bool taken = true;
    };
    std::vector<Leg> legs;
    legs.push_back({"no P2 rule failed", real_helper(), main, block_of(fixture(3200603)), 3200603,
                    [](const MwebAdvisorStats& s) { return s.p2.no_p2_rule_failed == 2; }});
    BlockType fee = block_of(fixture(3200603));
    fee.m_txs.back().vout.at(0).value += 1;
    legs.push_back({"rule_bad #19", real_helper(), main, fee, 3200603, [](const MwebAdvisorStats& s) {
                        return at(s.p2.rule_bad, "19:bad-txns-mweb-fee-mismatch") == 1;
                    }});
    legs.push_back({"rule_bad_partial #15", real_helper(), p2::net_regtest(), block_of(fixture(3200601)),
                    3200601, [](const MwebAdvisorStats& s) {
                        return at(s.p2.rule_bad_partial, "15:bad-blk-mweb") == 1;
                    }});
    BlockType negative = block_of(fixture(3200603));
    negative.m_txs.back().vout.at(0).value = -1;
    legs.push_back({"pre_p2", real_helper(), main, negative, 3200603, [](const MwebAdvisorStats& s) {
                        return at(s.p2.pre_p2, "bad-txns-vout-negative") == 1;
                    }});
    BlockType cut = block_of(fixture(3200603));
    cut.m_mweb_raw.pop_back();
    legs.push_back({"parse_bad (refused)", real_helper(), main, cut, 3200603,
                    [](const MwebAdvisorStats& s) { return s.p2.parse_bad == 1; }, false});
    BlockType hogaddr = block_of(fixture(3200603));
    hogaddr.m_txs.back().vout.at(0).scriptPubKey.m_data.pop_back();
    legs.push_back({"rule_bad #7 (refused)", real_helper(), main, hogaddr, 3200603,
                    [](const MwebAdvisorStats& s) { return at(s.p2.rule_bad, "7:bad-hogex") == 1; },
                    false});
    legs.push_back({"rule_bad #2", real_helper(), p2::net_mainnet(3200604), block_of(fixture(3200603)),
                    3200603, [](const MwebAdvisorStats& s) {
                        return at(s.p2.rule_bad, "2:unexpected-mweb-data") == 2;
                    }});
    legs.push_back({"rule_bad #6", real_helper(), main, with_coinbase_pegin(block_of(fixture(3200603))),
                    3200603, [](const MwebAdvisorStats& s) {
                        return at(s.p2.rule_bad, "6:bad-tx-unexpected-pegin") == 1;
                    }});
    BlockType mismatch = block_3200601_with_pegin();
    mismatch.m_txs.back().vin.at(1).prevout.index ^= 1;
    legs.push_back({"rule_bad #13", real_helper(), main, mismatch, 3200601, [](const MwebAdvisorStats& s) {
                        return at(s.p2.rule_bad, "13:pegin-mismatch") == 1;
                    }});
    legs.push_back({"rule_bad #14", real_helper(), main, block_of(fixture(3200601)), 3200601,
                    [](const MwebAdvisorStats& s) {
                        return at(s.p2.rule_bad, "14:extra-hogex-input") == 1;
                    }});
    legs.push_back({"proto_bad", test_helper("p2_fee_range"), main, block_of(fixture(3200603)), 3200603,
                    [](const MwebAdvisorStats& s) { return s.p2.proto_bad == 2; }});
    legs.push_back({"helper fault", test_helper("p2_fault5"), main, block_of(fixture(3200603)), 3200603,
                    [](const MwebAdvisorStats& s) { return at(s.p2.rule_not_run, "15:helper_fault") == 2; }});
    for (const Leg& leg : legs) {
        SCOPED_TRACE(leg.name);
        MwebAdvisor a(config(leg.helper));
        MWEBTracker plain, with;
        plain.set_p2_network(leg.net);
        with.set_p2_network(leg.net);
        with.set_advisor(&a);
        const MwebAdviceTag t{MwebSource::Normal, "peer-a"};
        const BlockType parent = block_of(fixture(leg.height - 1));
        ASSERT_TRUE(plain.update(parent, leg.height - 1, parent.m_mweb_raw));
        ASSERT_TRUE(with.update(parent, leg.height - 1, parent.m_mweb_raw, &t));
        const bool r1 = plain.update(leg.block, leg.height, leg.block.m_mweb_raw);
        const bool r2 = with.update(leg.block, leg.height, leg.block.m_mweb_raw, &t);
        EXPECT_EQ(r1, leg.taken);
        EXPECT_EQ(r2, leg.taken);
        EXPECT_EQ(with.state_hash(), block_hash(leg.taken ? leg.block : parent));
        EXPECT_EQ(plain.last_refusal(), with.last_refusal());
        EXPECT_EQ(plain.state_hash(), with.state_hash());
        ASSERT_TRUE(wait_for([&] { return leg.seen(a.snapshot()); }));
        // The verdict changes nothing afterwards either.
        EXPECT_EQ(plain.state_hash(), with.state_hash());
        const auto s1 = plain.get_state(), s2 = with.get_state();
        ASSERT_TRUE(s1 && s2);
        EXPECT_EQ(s1->prev_hogex_txid, s2->prev_hogex_txid);
        EXPECT_EQ(s1->prev_header.kernel_offset, s2->prev_header.kernel_offset);
    }
}

// Include allow-list: the advisor and P2 files include std and system
// headers, each other, the logger and the JSON library; nothing that
// reaches peers, bans, scores, templates or relay.
TEST(MwebAdvisorSourcePin, P2_IncludeAllowList)
{
    const std::string dir = LTC_IMPL_LTC_DIR;
    const std::set<std::string> allowed{
        "\"mweb_advisor.hpp\"", "\"mweb_p2.hpp\"", "\"../mweb_check/mweb_check_protocol.hpp\"",
        "\"mweb_process.hpp\"", "\"mweb_state_client.hpp\"", "\"../mweb_check/mweb_state_protocol.hpp\"",
        "\"mweb_check_protocol.hpp\"", "\"mweb_wire.hpp\"", "<core/log.hpp>", "<nlohmann/json.hpp>"};
    for (const char* f : {"/coin/mweb_p2.hpp", "/coin/mweb_advisor.hpp", "/coin/mweb_advisor.cpp",
                          "/coin/mweb_advisor_json.hpp", "/coin/mweb_process.hpp", "/coin/mweb_process.cpp",
                          "/coin/mweb_state_client.hpp", "/coin/mweb_state_client.cpp",
                          "/mweb_check/mweb_check_protocol.hpp", "/mweb_check/mweb_state_protocol.hpp",
                          "/mweb_check/mweb_wire.hpp"}) {
        SCOPED_TRACE(f);
        std::istringstream in(read_file(dir + f));
        ASSERT_FALSE(in.str().empty());
        size_t n = 0;
        for (std::string line; std::getline(in, line);) {
            const size_t at_inc = line.find("#include");
            if (at_inc == std::string::npos || line.find_first_not_of(" \t") != at_inc) continue;
            std::string what = line.substr(at_inc + 8);
            what.erase(0, what.find_first_not_of(" \t"));
            ASSERT_FALSE(what.empty()) << line;
            const size_t end = what.find(what[0] == '<' ? '>' : '"', 1);
            ASSERT_NE(end, std::string::npos) << line;
            what = what.substr(0, end + 1);
            ++n;
            if (allowed.count(what) != 0) continue;
            const bool system = what.front() == '<'
                && (what.find('/') == std::string::npos || what.rfind("<sys/", 0) == 0);
            EXPECT_TRUE(system) << what;
        }
        EXPECT_GT(n, 0u);
    }
}

// Readers: main_ltc.cpp reads the advisor at its two snapshot sites (the
// startup line and /local_stats) and calls it at the recheck; it reads no
// P2 stat by name.
TEST(MwebAdvisorSourcePin, P2_MainLtcReadsNoP2Stat)
{
    const std::string src = read_file(LTC_MAIN_LTC_CPP);
    ASSERT_FALSE(src.empty());
    const auto count = [&](const std::string& what) {
        size_t c = 0;
        for (size_t p = src.find(what); p != std::string::npos; p = src.find(what, p + 1)) ++c;
        return c;
    };
    EXPECT_EQ(count("advisor->snapshot()"), 2u);
    EXPECT_EQ(count("mweb_advisor->snapshot()"), 1u);
    EXPECT_EQ(count("mweb_advisor_stats_json("), 1u);
    EXPECT_EQ(count("tracker->advisor()"), 1u);
    for (const char* k : {".p2.", "no_p2_rule_failed", "rule_bad", "rule_not_run", "pre_p2", "parse_bad",
                          "proto_bad", "last_refusal", "p2::Verdict", "node_only_verdict"})
        EXPECT_EQ(src.find(k), std::string::npos) << k;
}
