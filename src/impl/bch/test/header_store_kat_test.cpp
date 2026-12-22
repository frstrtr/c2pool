// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: a stored header chain is kept only when it is this chain's (pure,
// LevelDB in a temp directory; synthetic mined headers, no chain data).
//
//   * a store rooted at the configured root, contiguous to its tip, reloads;
//   * index rows above the tip are dropped on load (and from the store);
//   * a testnet (genesis-rooted) store under the anchored chain's path is
//     moved aside as <path>.bad-<unix time> and the chain starts at the root;
//   * a store whose root entry lacks the root's recorded time (the earlier
//     {height, hash} seed) is moved aside the same way;
//   * at most one .bad- copy is kept.
//
// Rides the allowlisted bch_asert_kat_test executable (its main() calls
// run_header_store_checks()): a new add_executable is not in build.yml's
// --target list, so CI would never build it.

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#include <unistd.h>

#include <core/leveldb_store.hpp>

#include "../coin/bchn_anchor_record.hpp"
#include "../coin/header_chain.hpp"
#include "synthetic_chain.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ header_store_kat_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

namespace fs = std::filesystem;
using bch::coin::BCHChainParams;
using bch::coin::HeaderChain;
using Rec = bch::coin::BchnAnchorRecord;

const uint256 kAnchor = uint256S(std::string(Rec::hash));

BCHChainParams anchored(uint32_t root_time = Rec::time) {
    return bch::test::minable_params(Rec::height, kAnchor, root_time, Rec::mediantime);
}

int bad_copies(const fs::path& dir) {
    int n = 0;
    std::error_code ec;
    for (const auto& de : fs::directory_iterator(dir, ec))
        if (de.path().filename().string().rfind("embedded_headers.bad-", 0) == 0) ++n;
    return n;
}

std::string height_key(uint32_t h) {
    std::string k = "i";
    k.push_back(static_cast<char>((h >> 24) & 0xFF));
    k.push_back(static_cast<char>((h >> 16) & 0xFF));
    k.push_back(static_cast<char>((h >> 8) & 0xFF));
    k.push_back(static_cast<char>(h & 0xFF));
    return k;
}

void store_checks() {
    const fs::path dir = fs::temp_directory_path()
                       / ("bch_header_store_kat_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const std::string db = (dir / "embedded_headers").string();

    uint256 tip_hash;
    {   // A good anchored store with 5 headers.
        HeaderChain c(anchored(), db);
        CHECK(c.init());
        const auto run = bch::test::synth_chain(c.params(), Rec::height, kAnchor, Rec::time,
                                                5, 600, /*salt=*/3);
        CHECK(c.add_headers(bch::test::headers_of(run)) == 5);
        tip_hash = run.back().hash;
    }
    {   // A stale index row above the tip (left by a reorg to a shorter chain).
        core::LevelDBOptions o;
        core::LevelDBStore s(db, o);
        CHECK(s.open());
        std::vector<uint8_t> v(32, 0xab);
        CHECK(s.put(height_key(Rec::height + 9), v));
        s.close();
    }
    {   // Reloads; the stale row is gone.
        HeaderChain c(anchored(), db);
        CHECK(c.init());
        CHECK(c.height() == Rec::height + 5);
        CHECK(c.tip() && c.tip()->block_hash == tip_hash);
        CHECK(!c.get_header_by_height(Rec::height + 9).has_value());
        CHECK(c.tip() && c.tip()->header.m_timestamp == Rec::time + 5 * 600);
        const auto root = c.get_header_by_height(Rec::height);
        CHECK(root && root->header.m_timestamp == Rec::time);   // the root's time survives a reload
    }
    CHECK(bad_copies(dir) == 0);
    {
        core::LevelDBOptions o;
        core::LevelDBStore s(db, o);
        CHECK(s.open());
        std::vector<uint8_t> v;
        CHECK(!s.get(height_key(Rec::height + 9), v));
        s.close();
    }

    fs::remove_all(db);
    {   // A testnet store under this path.
        HeaderChain c(BCHChainParams::testnet(), db);
        CHECK(c.init());
        CHECK(c.height() == 0);
    }
    {
        HeaderChain c(anchored(), db);
        CHECK(c.init());
        CHECK(c.height() == Rec::height);                       // re-seeded at the root
        CHECK(c.tip() && c.tip()->block_hash == kAnchor);
        CHECK(!c.get_header_by_height(0).has_value());
    }
    CHECK(bad_copies(dir) == 1);

    {   // The earlier time-less seed: same height and hash, no time.
        HeaderChain c(anchored(/*root_time=*/0), db);
        fs::remove_all(db);
        CHECK(c.init());
        const auto run = bch::test::synth_chain(c.params(), Rec::height, kAnchor, Rec::time,
                                                3, 600, /*salt=*/4);
        CHECK(c.add_headers(bch::test::headers_of(run)) == 3);
    }
    {
        HeaderChain c(anchored(), db);
        CHECK(c.init());
        CHECK(c.height() == Rec::height);                       // moved aside, re-seeded
        CHECK(c.tip() && c.tip()->header.m_timestamp == Rec::time);
    }
    CHECK(bad_copies(dir) == 1);                                // the older copy replaced

    fs::remove_all(dir);
}

} // namespace

int run_header_store_checks() {
    failures = 0;
    store_checks();
    if (failures == 0)
        std::cout << "header_store_kat_test: ALL PASS\n";
    else
        std::cerr << "header_store_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
