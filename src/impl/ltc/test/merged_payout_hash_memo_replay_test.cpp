// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The compute_merged_payout_hash memo against the direct computation over a
// RECORDED LTC mainnet share chain (rides ltc_walk_replay_test).
//
// L1 (CI): the committed topology fixture of walk_replay_test.cpp (the newest
// 2400 absheights of a recorded store, payout scripts replaced by indices),
// testnet parameters (REAL_CHAIN_LENGTH 400), in three arrival orders (parents
// first, children first, seeded random; one TEST each). After every add, then
// after every removal of a drain (tail children removed until 400 shares are
// left): the share just added or removed and its children, memo ==
// compute_merged_payout_hash_uncached bitwise; every 16th step also 4 heads
// (all when fewer) and their parents, every 64th step also 16 random fixture
// hashes; at the end of each phase every head, its parent and 64 random
// fixture hashes.
//
// L2 (build host): the full store at $C2POOL_REPLAY_STORE_LTC
// (<dir>/litecoin/sharechain_leveldb, copied, the source only read), loaded by
// the real NodeImpl::load_persisted_shares, mainnet parameters
// (REAL_CHAIN_LENGTH 8640). Compared after the load, then after each of two
// batches of a tail drain (200 tail children each) and of the drained shares
// re-added children first (the missing parents arriving): 2 heads (all when
// fewer), their parents, 4 tail children and 2 random hashes. Skipped when the
// variable is unset.

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

#include <boost/log/core.hpp>

#include <c2pool/storage/sharechain_storage.hpp>
#include <core/filesystem.hpp>
#include <core/uint256.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/node.hpp>
#include <impl/ltc/params.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_tracker.hpp>
#include <sharechain/test/merged_payout_hash_memo_harness.hpp>

#ifndef LTC_REPLAY_FIXTURE
#error "LTC_REPLAY_FIXTURE must be defined by CMake to the committed fixture path"
#endif

namespace {

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

struct TestnetScope {
    bool was = ltc::PoolConfig::is_testnet;
    explicit TestnetScope(bool on) { ltc::PoolConfig::is_testnet = on; }
    ~TestnetScope() { ltc::PoolConfig::is_testnet = was; }
};

// ── The fixture (format of walk_replay_test.cpp's writer) ────────────────────

struct TopoRecord {
    int64_t idx{0};
    int64_t prev{-1};
    uint32_t bits{0}, max_bits{0};
    uint32_t donation{0};
    uint32_t timestamp{0};
    int64_t version{36};
    uint64_t desired_version{36};
    uint32_t payee{0};
    uint32_t pubkey_type{0};
    bool verified{false};
    uint32_t absheight{0};
};

// The same renumbering as walk_replay_test.cpp (forest_test::make_hash with
// its salt): the hash values are only identities.
uint256 fixture_hash(int64_t idx) { return mph_test::make_hash(0x51c0ffee, static_cast<uint64_t>(idx)); }

uint160 payee_hash(uint32_t payee)
{
    const uint256 h = mph_test::make_hash(0xba1ee, payee);
    std::vector<unsigned char> b(h.data(), h.data() + 20);
    return uint160(b);
}

std::vector<TopoRecord> read_fixture(const std::string& path)
{
    std::vector<TopoRecord> out;
    std::ifstream in(path);
    EXPECT_TRUE(in.good()) << "cannot open fixture " << path;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#')
            continue;
        std::istringstream ss(line);
        TopoRecord r;
        int verified = 0;
        ss >> r.idx >> r.prev >> std::hex >> r.bits >> r.max_bits >> std::dec >> r.donation >> r.timestamp
           >> r.version >> r.desired_version >> r.payee >> r.pubkey_type >> verified >> r.absheight;
        EXPECT_FALSE(ss.fail()) << "bad fixture line: " << line;
        r.verified = verified != 0;
        out.push_back(r);
    }
    return out;
}

ltc::ShareType make_topo_share(const TopoRecord& r)
{
    auto fill = [&](auto* sh) {
        sh->m_hash = fixture_hash(r.idx);
        if (r.prev >= 0)
            sh->m_prev_hash = fixture_hash(r.prev);
        sh->m_bits = r.bits;
        sh->m_max_bits = r.max_bits;
        sh->m_donation = static_cast<uint16_t>(r.donation);
        sh->m_timestamp = r.timestamp;
        sh->m_absheight = r.absheight;
        sh->m_desired_version = r.desired_version;
        sh->m_pubkey_hash = payee_hash(r.payee);
        sh->m_pubkey_type = static_cast<uint8_t>(r.pubkey_type);
        sh->m_min_header.m_timestamp = r.timestamp;
        sh->m_min_header.m_bits = 0x1a0fffff;
    };
    ltc::ShareType st;
    if (r.version == ltc::FLAG_DAY_SHARE_VERSION) {
        auto* sh = new ltc::MergedMiningShareV3601();
        fill(sh);
        st = sh;
    } else {
        auto* sh = new ltc::MergedMiningShare();
        fill(sh);
        st = sh;
    }
    return st;
}

// `extra`, `max_heads` heads (all when fewer, else a random pick) and their
// parents, and `n_random` of `pool`.
std::vector<uint256> queries(ltc::ShareTracker& t, const std::vector<uint256>& extra,
                             const std::vector<uint256>& pool, size_t n_random, std::mt19937_64& rng,
                             size_t max_heads = SIZE_MAX)
{
    std::vector<uint256> q = extra;
    std::vector<uint256> heads;
    for (const auto& [h, tl] : t.chain.get_heads())
        heads.push_back(h);
    std::sort(heads.begin(), heads.end());
    if (heads.size() > max_heads) {
        std::shuffle(heads.begin(), heads.end(), rng);
        heads.resize(max_heads);
    }
    for (const auto& h : heads) {
        q.push_back(h);
        q.push_back(t.chain.contains(h) ? t.chain.get_index(h)->tail : uint256());
    }
    for (size_t i = 0; i < n_random && !pool.empty(); ++i)
        q.push_back(pool[std::uniform_int_distribution<size_t>(0, pool.size() - 1)(rng)]);
    return q;
}

// `h` and its children in the chain (h present or not).
std::vector<uint256> with_children(ltc::ShareTracker& t, const uint256& h)
{
    std::vector<uint256> out{h};
    const auto& rev = t.chain.get_reverse();
    if (auto it = rev.find(h); it != rev.end())
        for (const auto& c : it->second)
            if (t.chain.contains(c))
                out.push_back(c);
    return out;
}

// Tail children: the shares whose parent is absent (ShareChain::remove
// branches 3/4).
std::vector<uint256> tail_children(ltc::ShareTracker& t)
{
    std::vector<uint256> out;
    const auto& rev = t.chain.get_reverse();
    for (const auto& [tail, hs] : t.chain.get_tails()) {
        auto it = rev.find(tail);
        if (it == rev.end())
            continue;
        for (const auto& c : it->second)
            if (t.chain.contains(c))
                out.push_back(c);
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

}  // namespace

// ── L1 ───────────────────────────────────────────────────────────────────────

namespace {

enum class Arrival { ParentsFirst, ChildrenFirst, Random };

// One arrival order of the committed fixture: every share added in that
// order, then the tail drain to 400 shares (one TEST per order, so ctest runs
// them in parallel).
void replay_committed_fixture(Arrival arrival)
{
    QuietLog quiet;
    TestnetScope testnet(true);
    const auto recs = read_fixture(LTC_REPLAY_FIXTURE);
    ASSERT_GT(recs.size(), 2000u);
    std::vector<uint256> pool;
    for (const auto& r : recs)
        pool.push_back(fixture_hash(r.idx));

    std::vector<size_t> order(recs.size());
    for (size_t i = 0; i < recs.size(); ++i)
        order[i] = i;
    std::stable_sort(order.begin(), order.end(),
                     [&](size_t x, size_t y) { return recs[x].absheight < recs[y].absheight; });
    const char* name = "parents-first";
    if (arrival == Arrival::ChildrenFirst) {
        std::reverse(order.begin(), order.end());
        name = "children-first";
    } else if (arrival == Arrival::Random) {
        std::shuffle(order.begin(), order.end(), std::mt19937_64(20261128));
        name = "random";
    }

    ltc::ShareTracker t;
    t.merged_payout_hash_memo_for_test().set_capacity_for_test(4096);
    std::mt19937_64 rng(0xf1c5);
    mph_test::Compare c;
    size_t step = 0, adds = 0, removes = 0;
    for (size_t i : order) {
        const uint256 h = fixture_hash(recs[i].idx);
        t.add(make_topo_share(recs[i]));
        ++adds;
        ++step;
        c.run(t, queries(t, with_children(t, h), pool, step % 64 == 0 ? 16 : 0, rng, step % 16 == 0 ? 4 : 0), "add");
        if (::testing::Test::HasFailure())
            return;
    }
    c.run(t, queries(t, {}, pool, 64, rng), "added");
    // Drain: tail children removed one at a time until 400 shares are left.
    while (t.chain.size() > 400) {
        auto tc = tail_children(t);
        if (tc.empty())
            break;
        const uint256 h = tc[std::uniform_int_distribution<size_t>(0, tc.size() - 1)(rng)];
        ASSERT_TRUE(t.chain.remove(h));
        ++removes;
        ++step;
        c.run(t, queries(t, with_children(t, h), pool, step % 64 == 0 ? 16 : 0, rng, step % 16 == 0 ? 4 : 0), "remove");
        if (::testing::Test::HasFailure())
            return;
    }
    c.run(t, queries(t, {}, pool, 64, rng), "drained");
    EXPECT_EQ(c.mismatches, 0u) << name << ": " << c.first_mismatch;
    EXPECT_GT(c.nonzero, 1000u) << name;
    EXPECT_GT(removes, 1000u) << name;
    const auto st = t.merged_payout_hash_memo_for_test().stats();
    EXPECT_GT(st.hits, st.misses) << name;
    std::printf("[LtcMergedPayoutHashMemoReplay L1 %s] adds=%zu removes=%zu calls=%zu nonzero=%zu "
                "hits=%llu misses=%llu\n",
                name, adds, removes, c.calls, c.nonzero, static_cast<unsigned long long>(st.hits),
                static_cast<unsigned long long>(st.misses));
}

}  // namespace

TEST(LtcMergedPayoutHashMemoReplay, CommittedFixtureParentsFirstMemoEqualsDirectAfterEveryAddAndRemove)
{
    replay_committed_fixture(Arrival::ParentsFirst);
}

TEST(LtcMergedPayoutHashMemoReplay, CommittedFixtureChildrenFirstMemoEqualsDirectAfterEveryAddAndRemove)
{
    replay_committed_fixture(Arrival::ChildrenFirst);
}

TEST(LtcMergedPayoutHashMemoReplay, CommittedFixtureRandomOrderMemoEqualsDirectAfterEveryAddAndRemove)
{
    replay_committed_fixture(Arrival::Random);
}

// ── L2: the full recorded store ──────────────────────────────────────────────

namespace {

struct ReplayNode : public ltc::NodeImpl
{
    ReplayNode() : ltc::NodeImpl() { m_chain = &m_tracker.chain; }
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    using ltc::NodeImpl::m_storage;
    using ltc::NodeImpl::m_tracker;
    using ltc::NodeImpl::load_persisted_shares;
};

struct DataDirScope {
    std::filesystem::path saved = core::filesystem::data_dir_override();
    explicit DataDirScope(const std::filesystem::path& d) { core::filesystem::set_data_dir(d); }
    ~DataDirScope() { core::filesystem::set_data_dir(saved); }
};

std::filesystem::path copy_store(const std::filesystem::path& src)
{
    namespace fs = std::filesystem;
    const fs::path root = fs::temp_directory_path() / ("c2pool_ltc_mph_replay_" + std::to_string(::getpid()));
    fs::remove_all(root);
    const fs::path dst = root / "litecoin" / "sharechain_leveldb";
    fs::create_directories(dst);
    for (const auto& e : fs::directory_iterator(src / "litecoin" / "sharechain_leveldb")) {
        if (!e.is_regular_file() || e.path().filename() == "LOCK")
            continue;
        const fs::path to = dst / e.path().filename();
        fs::copy_file(e.path(), to);
        fs::permissions(to, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::add);
    }
    return root;
}

}  // namespace

TEST(LtcMergedPayoutHashMemoReplay, RecordedStoreMemoEqualsDirect)
{
    const char* src = std::getenv("C2POOL_REPLAY_STORE_LTC");
    if (!src || !*src)
        GTEST_SKIP() << "C2POOL_REPLAY_STORE_LTC unset: the full-store replay runs on the build host";
    QuietLog quiet;
    TestnetScope mainnet(false);
    const auto root = copy_store(std::filesystem::path(src));
    ReplayNode node;
    {
        DataDirScope dd(root);
        node.m_storage = std::make_unique<c2pool::storage::SharechainStorage>("litecoin");
        ASSERT_TRUE(node.m_storage->is_available());
        node.load_persisted_shares();
        node.m_storage.reset();
    }
    auto& t = node.m_tracker;
    ASSERT_GT(t.chain.size(), 1000u);
    t.merged_payout_hash_memo_for_test().set_capacity_for_test(4096);
    std::vector<uint256> pool;
    for (const auto& [h, tl] : t.chain.get_heads()) {
        uint256 cur = h;
        for (int i = 0; i < 200000 && !cur.IsNull() && t.chain.contains(cur); ++i) {
            pool.push_back(cur);
            cur = t.chain.get_index(cur)->tail;
        }
    }
    std::sort(pool.begin(), pool.end());
    pool.erase(std::unique(pool.begin(), pool.end()), pool.end());
    std::printf("[LtcMergedPayoutHashMemoReplay L2] loaded chain=%zu heads=%zu tails=%zu\n", t.chain.size(),
                t.chain.get_heads().size(), t.chain.get_tails().size());

    std::mt19937_64 rng(0x12);
    mph_test::Compare c;
    // 2 heads and their parents, 4 tail children, 2 random hashes.
    auto q = [&] {
        auto tc = tail_children(t);
        std::shuffle(tc.begin(), tc.end(), rng);
        tc.resize(std::min<size_t>(tc.size(), 4));
        return queries(t, tc, pool, 2, rng, 2);
    };
    c.run(t, q(), "load");
    // Drain 400 tail children in 2 batches, then re-add them in reverse
    // (each batch's shares parents last: the missing parents arrive).
    std::vector<std::vector<std::pair<uint256, ltc::ShareType>>> batches;
    for (int b = 0; b < 2 && !::testing::Test::HasFailure(); ++b) {
        std::vector<std::pair<uint256, ltc::ShareType>> batch;
        for (int k = 0; k < 200; ++k) {
            auto tc = tail_children(t);
            if (tc.empty())
                break;
            const uint256 h = tc[std::uniform_int_distribution<size_t>(0, tc.size() - 1)(rng)];
            // verified borrows the chain's share: out of it first (not owned).
            if (t.verified.contains(h) && !t.verified.remove(h, /*owns_data=*/false))
                continue;
            ltc::ShareType copy;
            t.chain.get_share(h).invoke([&](auto* obj) {
                using S = std::remove_pointer_t<decltype(obj)>;
                copy = new S(*obj);
            });
            ASSERT_TRUE(t.chain.remove(h));
            batch.emplace_back(h, copy);
        }
        c.run(t, q(), "drain");
        batches.push_back(std::move(batch));
    }
    for (auto bit = batches.rbegin(); bit != batches.rend() && !::testing::Test::HasFailure(); ++bit) {
        for (auto it = bit->rbegin(); it != bit->rend(); ++it)
            t.add(it->second);
        c.run(t, q(), "re-add");
    }
    EXPECT_EQ(c.mismatches, 0u) << c.first_mismatch;
    EXPECT_GT(c.nonzero, 0u);
    const auto st = t.merged_payout_hash_memo_for_test().stats();
    std::printf("[LtcMergedPayoutHashMemoReplay L2] calls=%zu nonzero=%zu hits=%llu misses=%llu chain=%zu\n",
                c.calls, c.nonzero, static_cast<unsigned long long>(st.hits),
                static_cast<unsigned long long>(st.misses), t.chain.size());
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}
