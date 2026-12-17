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
        EXPECT_EQ(open_fd_count(), fds_idle) << "the job's fds are closed";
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
    rlimit low = old;
    low.rlim_cur = static_cast<rlim_t>(open_fd_count() + 1);
    ASSERT_EQ(::setrlimit(RLIMIT_NOFILE, &low), 0);
    release_one();
    const bool parked = at_pop(2);
    ASSERT_EQ(::setrlimit(RLIMIT_NOFILE, &old), 0);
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
