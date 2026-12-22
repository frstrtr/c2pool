// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/test/xmr_rows_save_measure.cpp
//
// How long a save of the chain image holds the index's lock, by the number of
// rows the index keeps. A pool node keeps one row for each Monero block its
// pool is behind: 21,600 for a pool that stood still for a month, 262,800 for a
// year. To these come the rows under the pool blocks it holds: 1,221 at twelve
// shares to a Monero block, 13,297 after thousands of shares two blocks apart,
// 69,797 there with --journal-depth 15744. So 22,432 stands for a month and
// 263,632 for a year at twelve shares a block, within 389 rows, and 332,597 is
// the most a year can ask for. The image is written whole, under the lock,
// every five minutes. Beside it: how long another thread that asks the index
// for its tip waits meanwhile, what the follower rows' save takes (the serve
// loop's own time, once a minute, the index's lock taken once a row), and what
// the next start takes to load the image.
//
// A program to run by hand, on the machine in question. It judges nothing: its
// numbers are the machine's, so it is no test, it is not registered with ctest
// and no CI list builds it.
//
//   cmake --build <dir> --target xmr_native_rows_save_measure
//   <dir>/src/impl/xmr/native/test/xmr_native_rows_save_measure [rows ...]
//
// The rows given, or 2048 22432 263632 332597, ascending; about 1 kB of memory a row.
// ---------------------------------------------------------------------------

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "c2pool/v37/xmr/pathb/pathb_follower_rows.hpp"
#include "impl/xmr/native/chain/xmr_chain_index.hpp"
#include "impl/xmr/native/consensus/xmr_reward.hpp"

using namespace c2pool::xmr::native;

namespace {

constexpr std::uint8_t  MAJOR    = MAX_IMPLEMENTED_HF_VERSION;
constexpr std::uint64_t ROOT     = 10000;                      // the boot row's height
constexpr std::uint64_t DIFF     = 1000000;                    // every block's difficulty: one block in 120 s
constexpr std::uint64_t TAIL_AGC = 18446000000000000000ull;    // in tail emission: one reward for every block
constexpr int           SAVES    = 5;

double ms_since(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
}
std::uint64_t ts_at(std::uint64_t h) { return 1600000000ull + 120 * h; }
U128 u128_of(std::uint64_t lo) { U128 d; d.lo = lo; d.hi = 0; return d; }
Hash tag_id(std::uint64_t tag) {
    Hash h{};
    for (std::size_t i = 0; i < 8; ++i) h[i] = static_cast<std::uint8_t>((tag >> (8 * i)) & 0xff);
    h[31] = 0x5a;
    return h;
}
std::uint64_t base_at(std::uint64_t agc) {
    std::uint64_t base = 0;
    (void)get_block_reward(300'000, 300, agc, hf_rules_version(MAJOR), base);
    return base;
}
// The reorg-follow KAT's block: one coinbase output, no transactions.
BlockEntry make_block(std::uint64_t timestamp, const Hash& prev, std::uint64_t height, std::uint64_t reward) {
    std::vector<std::uint8_t> b;
    const auto v = [&](std::uint64_t x) { blob_write_varint(b, x); };
    v(MAJOR); v(MAJOR); v(timestamp);
    b.insert(b.end(), prev.begin(), prev.end());
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<std::uint8_t>((height >> (8 * i)) & 0xff));
    v(2); v(height + 60); v(1); b.push_back(0xFF); v(height); v(1); v(reward);
    b.push_back(0x03);
    for (int i = 0; i < 32; ++i) b.push_back(static_cast<std::uint8_t>(0x10 + i));
    b.push_back(0x00);
    v(33); b.push_back(0x01);
    for (int i = 0; i < 32; ++i) b.push_back(static_cast<std::uint8_t>(0x40 + i));
    b.push_back(0x00);
    v(0);
    BlockEntry e;
    e.block_blob = std::move(b);
    return e;
}

class ModelVerifier {
public:
    enum class VerifyStatus { Accept, BelowTarget, SeedNotResident, NotInitialized };
    bool prefetch_epoch(const Hash&, const std::optional<Hash>&) { return true; }
    bool seed_resident(const Hash&) const { return true; }
    VerifyStatus verify(const std::uint8_t*, std::size_t, const Hash&, std::uint64_t, std::uint64_t, std::uint8_t out[32]) {
        for (int i = 0; i < 32; ++i) out[i] = static_cast<std::uint8_t>(i);
        return VerifyStatus::Accept;
    }
};

ChainIndexOptions options() {
    ChainIndexOptions o;
    o.net         = XmrNet::Regtest;
    o.require_pow = false;
    o.rows_floor  = ROOT;   // a pool that needs every row from the boot row up
    return o;
}

struct Walk {
    ModelVerifier                          mv;
    LightVerifierPowSource<ModelVerifier>  src{mv};
    ChainIndex                             idx{options(), src};
    c2pool::xmr::pathb::PathbFollowerRows  rows;
    Hash                                   prev{};
    std::uint64_t                          height = ROOT;
    std::uint64_t                          agc    = TAIL_AGC;

    explicit Walk(const std::string& table) : rows(table) {
        idx.subscribe_rows([this](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
        rows.bind(&idx);
        ChainRow root;
        root.height = ROOT; root.id = tag_id(ROOT); root.prev_id = tag_id(ROOT - 1); root.timestamp = ts_at(ROOT);
        root.major_version = MAJOR; root.minor_version = MAJOR; root.block_weight = 80; root.long_term_weight = 80;
        root.difficulty = u128_of(DIFF); root.cumulative_difficulty = u128_of(DIFF * ROOT);
        root.already_generated_coins = TAIL_AGC;
        root.pow_verified = true;
        std::vector<DifficultyRow> window;
        std::vector<std::uint64_t> stamps;
        for (std::uint64_t h = ROOT + 1 - DIFFICULTY_BLOCKS_COUNT; h <= ROOT; ++h) {
            window.push_back(DifficultyRow{ts_at(h), u128_of(DIFF * h)});
            if (h + BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW > ROOT) stamps.push_back(ts_at(h));
        }
        const std::vector<std::uint64_t> weights(CRYPTONOTE_REWARD_BLOCKS_WINDOW, root.block_weight);
        const std::uint64_t seed = rx_seedheight(ROOT + 1);
        idx.seed_direct(root, window, weights, weights, stamps, {{seed, tag_id(seed)}});
        prev = root.id;
    }
    std::uint64_t held() const { return idx.sync_state().rows; }
    bool to(std::uint64_t n) {
        while (held() < n) {
            ++height;
            const std::uint64_t reward = base_at(agc);
            const OfferResult r = idx.offer_block(nullptr, make_block(ts_at(height), prev, height, reward), false);
            if (r.outcome != OfferOutcome::Connected) {
                std::printf("block %llu did not connect: %s\n", static_cast<unsigned long long>(height), r.why.c_str());
                return false;
            }
            agc  = accumulate_generated_coins(agc, reward);
            prev = r.id;
        }
        return true;
    }
};

bool measure(Walk& w, std::uint64_t n) {
    if (!w.to(n)) return false;
    // another thread asks for the tip all the while: its longest wait
    std::atomic<bool> stop{false};
    double longest = 0;
    std::thread asker([&] {
        while (!stop.load()) {
            const auto t0 = std::chrono::steady_clock::now();
            (void)w.idx.tip();
            longest = std::max(longest, ms_since(t0));
        }
    });
    std::vector<double> held;
    std::vector<std::uint8_t> image;
    std::string why;
    bool ok = true;
    for (int i = 0; i < SAVES && ok; ++i) {
        const auto t0 = std::chrono::steady_clock::now();
        ok = w.idx.save_snapshot(image, why);   // the lock is held from its first line to its last
        held.push_back(ms_since(t0));
    }
    stop = true;
    asker.join();
    std::sort(held.begin(), held.end());
    const auto t1 = std::chrono::steady_clock::now();
    ok = ok && w.rows.save(why);
    const double table = ms_since(t1);
    double load = 0;
    if (ok) {
        ModelVerifier mv;
        LightVerifierPowSource<ModelVerifier> src{mv};
        ChainIndex back(options(), src);
        const auto t2 = std::chrono::steady_clock::now();
        ok = back.load_snapshot(image, why);
        load = ms_since(t2);
    }
    if (!ok || held.empty()) {
        std::printf("%llu rows: %s\n", static_cast<unsigned long long>(n), why.c_str());
        return false;
    }
    std::printf("%8llu rows | image %9zu B | the lock held by a save: median %9.2f ms, longest %9.2f ms of %d | a thread that asks "
                "the index waits up to %9.2f ms | the row weights' save %9.2f ms | the image's load %9.2f ms\n",
                static_cast<unsigned long long>(n), image.size(), held[held.size() / 2], held.back(), SAVES, longest, table, load);
    std::fflush(nullptr);
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::uint64_t> sizes;
    for (int i = 1; i < argc; ++i) sizes.push_back(std::strtoull(argv[i], nullptr, 10));
    if (sizes.empty()) sizes = {2048, 22432, 263632, 332597};
    std::sort(sizes.begin(), sizes.end());
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() / ("xmr_rows_save_measure_" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    bool ok = true;
    {
        Walk w((dir / "row_weights").string());
        for (const std::uint64_t n : sizes) ok = ok && measure(w, n);
    }
    std::filesystem::remove_all(dir);
    return ok ? 0 : 1;
}
