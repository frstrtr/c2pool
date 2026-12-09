// SPDX-License-Identifier: AGPL-3.0-or-later
// Regression test for issue #1719: core::AddrStore persistence (addrs.json).
// Lives in the core_test executable (already built + run in CI) -- never a new
// add_executable (the #769 "Not Run" trap). AddrStore is the one shared peer
// book behind every coin lane, so one KAT covers all of them.
//
// Drives the REAL core::AddrStore against a real file under an isolated
// set_data_dir() root. No mocks.
//
// Defects pinned (every TEST below except the two no-op ones fails on the
// pre-fix save()/remove()/from_json()):
//   1. save() opened std::fstream(m_path) = in|out with NO truncate. A shorter
//      document left the previous tail behind, the file stopped parsing, and
//      the next boot's from_json() logged a warning and dropped the whole book.
//   2. A legacy [[[k,v],...]] file (old brace-init to_json) is rewritten two
//      bytes shorter on its first save, so (1) corrupts it deterministically.
//   3. in|out never creates a missing file, so a save after addrs.json was
//      deleted underneath the store silently wrote nothing.
//   4. remove() had its guard inverted: it returned early when the entry
//      EXISTED and erased nothing.
//   5. from_json()'s legacy unwrap ("size 1 and element 0 is an array") also
//      matched a CURRENT one-entry book [[k,v]], unwrapped it to [k,v], and
//      failed the parse: a store holding exactly one peer never reloaded.
//   6. (#1733) concurrent add/update/save from several threads raced on the
//      book and on the one addrs.json.tmp name (no lock).

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>

#include <core/addr_store.hpp>
#include <core/filesystem.hpp>
#include <core/netaddress.hpp>

#include <nlohmann/json.hpp>

namespace fs = std::filesystem;

namespace {

constexpr const char* kCoin = "addr_store_1719";
// A realistic 10-digit unix timestamp; replacing it with 0 shrinks the JSON.
constexpr uint64_t kTs = 1785747656;

std::string read_file(const fs::path& p)
{
    std::ifstream f(p, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

bool parses(const fs::path& p)
{
    try {
        (void)nlohmann::json::parse(read_file(p));
        return true;
    } catch (const nlohmann::json::exception&) {
        return false;
    }
}

NetService peer(int n) { return NetService("10.0.0." + std::to_string(n), uint16_t{9999}); }

class AddrStoreSaveTest : public ::testing::Test {
protected:
    fs::path root;
    fs::path path;

    void SetUp() override
    {
        root = fs::temp_directory_path() / ("c2pool_addr_store_1719_" + std::to_string(::getpid()));
        fs::remove_all(root);
        fs::create_directories(root);
        core::filesystem::set_data_dir(root);
        path = root / kCoin / "addrs.json";
    }

    void TearDown() override
    {
        core::filesystem::set_data_dir("");
        std::error_code ec;
        fs::remove_all(root, ec);
    }
};

} // namespace

// (1) A rewrite that shrinks the document must leave a parseable file that
// round-trips on the next boot.
TEST_F(AddrStoreSaveTest, ShorterRewriteLeavesNoStaleTail)
{
    {
        core::AddrStore s(kCoin);
        for (int i = 1; i <= 3; ++i)
            s.add(peer(i), {1, kTs, kTs});
        ASSERT_TRUE(parses(path)) << read_file(path);
        const auto long_size = fs::file_size(path);

        for (int i = 1; i <= 3; ++i)
            s.update(peer(i), {0, 0, 0});
        EXPECT_LT(fs::file_size(path), long_size) << "file kept its old length: " << read_file(path);
        EXPECT_TRUE(parses(path)) << "stale tail after shorter rewrite: " << read_file(path);
    }

    core::AddrStore reloaded(kCoin);
    EXPECT_EQ(reloaded.len(), 3u) << "peer book lost on reload";
    EXPECT_EQ(reloaded.get(peer(2)).m_last_seen, 0u);

    // Nothing but addrs.json may be left in the store directory.
    int entries = 0;
    for (const auto& e : fs::directory_iterator(root / kCoin)) { (void)e; ++entries; }
    EXPECT_EQ(entries, 1);
}

// (2) A legacy [[[k,v],...]] file loads via the unwrap in from_json(); its first
// save is two bytes shorter and must not leave the old "]]" behind.
TEST_F(AddrStoreSaveTest, LegacyWrappedFileSurvivesFirstSave)
{
    std::map<NetService, core::AddrValue> book{{peer(1), {1, kTs, kTs}}};
    const nlohmann::json legacy = nlohmann::json::array({nlohmann::json(book)});
    const std::string legacy_str = legacy.dump();
    ASSERT_EQ(legacy_str.rfind("[[[", 0), 0u) << "fixture is not the legacy wrapped form: " << legacy_str;

    fs::create_directories(path.parent_path());
    { std::ofstream f(path); f << legacy_str; }

    {
        core::AddrStore s(kCoin);
        ASSERT_EQ(s.len(), 1u) << "legacy unwrap on load regressed";
        s.update(peer(1), {1, kTs, kTs});
        EXPECT_TRUE(parses(path)) << "legacy file corrupted by first save: " << read_file(path);
    }

    core::AddrStore reloaded(kCoin);
    EXPECT_EQ(reloaded.len(), 1u) << "peer book lost on reload";
}

// (3) If addrs.json is deleted underneath a live store, the next save must
// recreate it rather than silently write nothing.
TEST_F(AddrStoreSaveTest, SaveRecreatesMissingFile)
{
    core::AddrStore s(kCoin);
    ASSERT_TRUE(fs::exists(path));
    fs::remove(path);

    s.add(peer(1), {1, kTs, kTs});
    ASSERT_TRUE(fs::exists(path)) << "save() did not create the missing file";
    EXPECT_TRUE(parses(path)) << read_file(path);

    core::AddrStore reloaded(kCoin);
    EXPECT_EQ(reloaded.len(), 1u);
}

// (4) remove() must erase a present entry, in memory and on disk.
TEST_F(AddrStoreSaveTest, RemoveErasesPresentEntry)
{
    {
        core::AddrStore s(kCoin);
        s.add(peer(1), {1, kTs, kTs});
        s.add(peer(2), {1, kTs, kTs});

        s.remove(peer(1));
        EXPECT_FALSE(s.check(peer(1))) << "remove() left a present entry in place";
        EXPECT_TRUE(s.check(peer(2)));
        EXPECT_TRUE(parses(path)) << read_file(path);
    }

    core::AddrStore reloaded(kCoin);
    EXPECT_FALSE(reloaded.check(peer(1))) << "removed entry came back on reload";
    EXPECT_EQ(reloaded.len(), 1u);
}

// remove() of an absent entry is a no-op (passes before and after the fix).
TEST_F(AddrStoreSaveTest, RemoveAbsentIsNoOp)
{
    core::AddrStore s(kCoin);
    s.add(peer(1), {1, kTs, kTs});
    s.remove(peer(7));
    EXPECT_EQ(s.len(), 1u);
    EXPECT_TRUE(parses(path)) << read_file(path);
}

// (5) A current-format one-entry book [[k,v]] must reload. Isolated from (1)-(3):
// the file only ever grows here, so no stale tail and no missing file.
TEST_F(AddrStoreSaveTest, SingleEntryBookRoundTrips)
{
    {
        core::AddrStore s(kCoin);
        s.add(peer(1), {1, kTs, kTs});
        ASSERT_TRUE(parses(path)) << read_file(path);
    }

    core::AddrStore reloaded(kCoin);
    EXPECT_EQ(reloaded.len(), 1u) << "one-entry book taken for the legacy wrapped form: " << read_file(path);
    EXPECT_TRUE(reloaded.check(peer(1)));
}

// The legacy wrapped form of an EMPTY book, [[]], still loads as empty
// (passes before and after the fix).
TEST_F(AddrStoreSaveTest, LegacyWrappedEmptyBookLoadsEmpty)
{
    fs::create_directories(path.parent_path());
    { std::ofstream f(path); f << "[[]]"; }
    core::AddrStore s(kCoin);
    EXPECT_EQ(s.len(), 0u);
}

// replace_all() (the v37 XMR relay peer book, xmr_relay_peerstore.cpp) swaps the
// whole set and saves once through the same temp-file + rename path. Shrinking
// 3 -> 1 must leave a parseable file that reloads to exactly the new set.
TEST_F(AddrStoreSaveTest, ReplaceAllRoundTripsOnReload)
{
    {
        core::AddrStore s(kCoin);
        for (int i = 1; i <= 3; ++i)
            s.add(peer(i), {1, kTs, kTs});

        std::vector<core::AddrStorePair> next(1);
        next[0].addr = peer(5);
        next[0].value = {0, 0, 0};
        s.replace_all(next);
        EXPECT_EQ(s.len(), 1u);
        EXPECT_TRUE(parses(path)) << "replace_all left an unparsable file: " << read_file(path);
    }

    core::AddrStore reloaded(kCoin);
    EXPECT_EQ(reloaded.len(), 1u) << read_file(path);
    EXPECT_TRUE(reloaded.check(peer(5)));
    EXPECT_FALSE(reloaded.check(peer(1))) << "replace_all kept an entry of the old set";
    EXPECT_EQ(reloaded.get(peer(5)).m_last_seen, 0u);

    int entries = 0;
    for (const auto& e : fs::directory_iterator(root / kCoin)) { (void)e; ++entries; }
    EXPECT_EQ(entries, 1) << "temp file left behind";
}

// (#1733) AddrStore is shared by threads of one process: concurrent add(),
// update() and save() calls must leave every entry in the book, a parseable
// addrs.json holding all of them, and no temp file. Unsynchronised, the
// threads race on the std::map and on the one addrs.json.tmp name.
TEST_F(AddrStoreSaveTest, ConcurrentAddUpdateSaveKeepTheWholeBook)
{
    constexpr int kThreads = 8;
    constexpr int kPerThread = 40;
    {
        core::AddrStore s(kCoin);
        std::vector<std::thread> threads;
        for (int t = 0; t < kThreads; ++t) {
            threads.emplace_back([&s, t] {
                for (int i = 0; i < kPerThread; ++i) {
                    const NetService a("10." + std::to_string(t) + ".0." + std::to_string(i + 1), uint16_t{9999});
                    s.add(a, core::AddrValue(0, kTs, kTs));
                    s.update(a, core::AddrValue(1, kTs, kTs + 1));
                    if (i % 8 == 0)
                        s.save();
                    (void)s.get_all();
                }
            });
        }
        for (auto& th : threads)
            th.join();
        EXPECT_EQ(s.len(), static_cast<size_t>(kThreads * kPerThread));
        EXPECT_TRUE(parses(path)) << "concurrent saves left an unparsable file";
    }
    core::AddrStore reloaded(kCoin);
    EXPECT_EQ(reloaded.len(), static_cast<size_t>(kThreads * kPerThread));
    EXPECT_EQ(reloaded.get(NetService("10.7.0.40", uint16_t{9999})).m_service, 1u);
    int entries = 0;
    for (const auto& e : fs::directory_iterator(root / kCoin)) { (void)e; ++entries; }
    EXPECT_EQ(entries, 1) << "temp file left behind";
}

// (#1733) Concurrent writers on separate key ranges plus readers: an adder,
// a remover of a range added beforehand, check/get readers, and touch() on a
// shared address. The removed range is gone, the added range is whole, and
// the shared address keeps its first sighting and the latest last_seen.
TEST_F(AddrStoreSaveTest, ConcurrentRemoveAndReadersOnSeparateRanges)
{
    constexpr int kN = 60;
    auto addr_of = [](int range, int i) {
        return NetService("10." + std::to_string(range) + ".1." + std::to_string(i + 1), uint16_t{9999});
    };
    core::AddrStore s(kCoin);
    for (int i = 0; i < kN; ++i)
        s.add(addr_of(2, i), core::AddrValue(0, kTs, kTs));
    const NetService shared("10.9.9.9", uint16_t{9999});
    s.add(shared, core::AddrValue(0, kTs, kTs));

    std::vector<std::thread> threads;
    threads.emplace_back([&] { for (int i = 0; i < kN; ++i) s.add(addr_of(1, i), core::AddrValue(0, kTs, kTs)); });
    threads.emplace_back([&] { for (int i = 0; i < kN; ++i) s.remove(addr_of(2, i)); });
    for (int r = 0; r < 2; ++r)
        threads.emplace_back([&] {
            for (int i = 0; i < kN; ++i) {
                (void)s.check(addr_of(1, i));
                (void)s.get(addr_of(2, i));
                (void)s.len();
            }
        });
    for (int t = 0; t < 2; ++t)
        threads.emplace_back([&, t] {
            for (int i = 0; i < kN; ++i)
                s.touch(shared, 1, kTs + 1 + static_cast<uint64_t>(i * 2 + t), 10000);
        });
    for (auto& th : threads)
        th.join();

    for (int i = 0; i < kN; ++i) {
        EXPECT_TRUE(s.check(addr_of(1, i))) << "added range entry " << i;
        EXPECT_FALSE(s.check(addr_of(2, i))) << "removed range entry " << i;
    }
    const auto v = s.get(shared);
    EXPECT_EQ(v.m_first_seen, kTs);
    EXPECT_EQ(v.m_last_seen, kTs + 1 + static_cast<uint64_t>((kN - 1) * 2 + 1));
    EXPECT_EQ(v.m_service, 1u);
    EXPECT_EQ(s.len(), static_cast<size_t>(kN + 1));
    EXPECT_TRUE(parses(path));
}

// touch(): a known address keeps first_seen and takes the later last_seen; a
// new one is added only under the cap; got_addr's rule in one locked step.
TEST_F(AddrStoreSaveTest, TouchKeepsFirstSeenAndRespectsTheCap)
{
    core::AddrStore s(kCoin);
    const NetService a("10.3.0.1", uint16_t{9999});
    const NetService b("10.3.0.2", uint16_t{9999});
    EXPECT_TRUE(s.touch(a, 5, kTs, 1));
    EXPECT_FALSE(s.touch(b, 5, kTs, 1)) << "a new address past the cap is not added";
    EXPECT_FALSE(s.check(b));
    EXPECT_TRUE(s.touch(a, 7, kTs - 10, 1)) << "a known address is updated even at the cap";
    auto v = s.get(a);
    EXPECT_EQ(v.m_service, 7u);
    EXPECT_EQ(v.m_first_seen, kTs);
    EXPECT_EQ(v.m_last_seen, kTs) << "an older sighting does not move last_seen back";
    EXPECT_TRUE(s.touch(a, 7, kTs + 30, 1));
    EXPECT_EQ(s.get(a).m_last_seen, kTs + 30);
    EXPECT_EQ(core::AddrValue().m_service, 0u);
    EXPECT_EQ(core::AddrValue().m_first_seen, 0u);
    EXPECT_EQ(core::AddrValue().m_last_seen, 0u);
}
