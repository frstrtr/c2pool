// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/test/xmr_output_parts_measure.cpp
//
// What the output set of a node costs at an anchor of some age: a save, the
// taking in of a part, a start, and the memory, first with every block since the
// anchor in the heap, as a build without parts holds them, and then with the
// final ones in parts on the disk. "turn" is the time the thread that connects
// blocks is kept, with the set's lock; everything else runs beside it.
//
// A program to run by hand, on the machine in question. It judges nothing: its
// numbers are the machine's, so it is no test, it is not registered with ctest
// and no CI list builds it.
//
//   cmake --build <dir> --target xmr_native_output_parts_measure
//   <dir>/src/impl/xmr/native/test/xmr_native_output_parts_measure [--dir <d>] [blocks ...]
//   ... --dir <d> --files <output_set.bin> <anchor.inc> <snapshot>.outset
//
// The blocks given, or 65203 (an anchor of three months) and 262800 (a year), each
// with blocks of two shapes: 44 outputs and 41 key images, the average of all of
// Monero's past up to the pinned mainnet snapshot, and 64 and 61, the average of
// its blocks with RingCT outputs alone, which is nearer to today's. A year takes
// some 6 GB of memory while every block is in the heap, and 2 GB of the directory,
// "." by default; the files are removed again.
//
// --files does the same with the output set of a node, off its files alone: the
// output-set file it was seeded with, the anchor that file belongs to, and an
// overlay a build without parts wrote. The three are only read. No node is started
// and nobody is dialled. The chain index and its image are not in it.
// ---------------------------------------------------------------------------

#include <sys/resource.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <random>
#include <string>
#include <utility>
#include <vector>

#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include "impl/xmr/native/anchor/xmr_anchor_codec.hpp"
#include "impl/xmr/native/chain/xmr_chain_index.hpp"
#include "impl/xmr/native/chain/xmr_output_set.hpp"
#include "impl/xmr/native/contracts/anchor.hpp"
#include "impl/xmr/native/node/xmr_chain_snapshot_store.hpp"
#include "impl/xmr/native/node/xmr_output_parts.hpp"
#include "impl/xmr/native/node/xmr_synced_file.hpp"

using namespace c2pool::xmr::native;

namespace {

struct Shape { std::size_t outputs, key_images; };   // of one block
constexpr Shape SHAPES[] = {{44, 41}, {64, 61}};
constexpr int   SAVES = 5, ASKED = 10000;

using Clock = std::chrono::steady_clock;
double ms_since(Clock::time_point t0) { return std::chrono::duration<double, std::milli>(Clock::now() - t0).count(); }

// The heap in use, in MB; 0 where the library does not tell.
double heap_mb() {
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#if __GLIBC_PREREQ(2, 33)
    const struct mallinfo2 m = ::mallinfo2();
    return static_cast<double>(m.uordblks + m.hblkhd) / 1e6;
#endif
#endif
    return 0;
}
// The most the process ever held, in MB (Linux counts it in kB).
double peak_mb() {
    struct rusage u {};
    (void)::getrusage(RUSAGE_SELF, &u);
    return static_cast<double>(u.ru_maxrss) / 1e3;
}

Hash random_hash(std::mt19937_64& r) {
    Hash h{};
    for (std::size_t i = 0; i < 4; ++i) {
        const std::uint64_t v = r();
        std::memcpy(h.data() + 8 * i, &v, 8);
    }
    return h;
}

bool feed(ChainOutputSet& s, std::uint64_t blocks, const Shape& shape, std::mt19937_64& r) {
    for (std::uint64_t h = s.tip_height() + 1, last = h + blocks; h < last; ++h) {
        BlockTxEvent ev;
        ev.height             = h;
        ev.block_id           = random_hash(r);
        ev.first_output_index = s.frontier();
        ev.outputs.resize(shape.outputs);
        for (OutputRecord& o : ev.outputs) {
            o.pubkey     = random_hash(r);
            o.commitment = random_hash(r);
            o.height     = h;
        }
        ev.key_images.resize(shape.key_images);
        for (Hash& k : ev.key_images) k = random_hash(r);
        if (!s.on_block_connected(ev)) return false;
    }
    return true;
}

double median(std::vector<double> v) {
    std::sort(v.begin(), v.end());
    return v.empty() ? 0 : v[v.size() / 2];
}

// A save of what the set holds in the heap: the turn that copies it, and the digest and the file beside it.
bool measure_save(const ChainOutputSet& s, const std::string& path, const char* what) {
    std::vector<double> turn, beside;
    std::vector<std::uint8_t> ovl;
    std::string why;
    for (int i = 0; i < SAVES; ++i) {
        auto t0 = Clock::now();
        if (!s.capture_overlay(ovl, why)) { std::printf("  save: %s\n", why.c_str()); return false; }
        turn.push_back(ms_since(t0));
        t0 = Clock::now();
        ChainOutputSet::seal_overlay(ovl);
        if (!rt::write_snapshot_file(rt::snapshot_overlay_path(path), ovl, why)) { std::printf("  save: %s\n", why.c_str()); return false; }
        beside.push_back(ms_since(t0));
    }
    std::printf("  a save, %-22s turn %9.1f ms, digest and file %9.1f ms, %8.1f MB written, %7llu blocks\n", what, median(turn),
                median(beside), static_cast<double>(ovl.size()) / 1e6, static_cast<unsigned long long>(s.heap_block_count()));
    return true;
}

bool read_whole(const std::string& path, std::vector<std::uint8_t>& out) {
    std::ifstream f(path, std::ios::binary);
    f.seekg(0, std::ios::end);
    const std::streamoff size = f.tellg();
    if (!f || size < 0) return false;
    out.resize(static_cast<std::size_t>(size));
    f.seekg(0, std::ios::beg);
    f.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(size));
    return static_cast<bool>(f);
}

// The set a start begins with: empty, or seeded from an anchor's output-set file. null: it went wrong, and was said.
using Fresh = std::function<std::unique_ptr<ChainOutputSet>()>;

// A start: the overlay and its parts from the disk into a set of `fresh`. That set; null: it went wrong, and was said.
// The seeding itself is not in the times.
std::unique_ptr<ChainOutputSet> measure_start(const std::string& path, const Fresh& fresh, const std::string& set_digest,
                                              const char* what) {
    auto s = fresh();
    if (!s) return nullptr;
    const double before = heap_mb();
    auto t0 = Clock::now();
    std::string why = "the overlay cannot be read";
    std::vector<std::uint8_t> ovl;
    std::vector<ChainOutputSet::PartRef> listed;
    bool ok = read_whole(rt::snapshot_overlay_path(path), ovl)
              && ChainOutputSet::overlay_parts(ovl.data(), ovl.size(), listed, why);
    std::vector<ChainOutputSet::ReadyPart> parts(listed.size());
    for (std::size_t i = 0; ok && i < listed.size(); ++i) ok = rt::open_output_part(path, listed[i], parts[i], why);
    const double files = ms_since(t0);
    t0 = Clock::now();
    ChainOutputSet::LoadNote note;
    note.digest_checked = true;
    ok = ok && s->load_overlay(ovl.data(), ovl.size(), parts, why, &note);
    const double set = ms_since(t0);
    parts.clear();
    ovl = std::vector<std::uint8_t>();
    const auto d = s->set_digest();
    if (ok && std::string(reinterpret_cast<const char*>(d.data()), d.size()) != set_digest) { ok = false; why = "another set"; }
    if (!ok) { std::printf("  start: %s\n", why.c_str()); return nullptr; }
    std::printf("  a start, %-21s files %8.1f ms, the set %14.1f ms, %8.1f MB of heap afterwards\n", what, files, set, heap_mb() - before);
    return s;
}

// All of it with the set `s`, whose blocks since the anchor are in the heap; `before`: the heap before it was made.
bool measure_set(std::unique_ptr<ChainOutputSet> s, double before, const Fresh& fresh, const std::string& path) {
    const auto  d = s->set_digest();
    const std::string digest(reinterpret_cast<const char*>(d.data()), d.size());
    std::printf("  memory, all blocks in the heap:  %8.1f MB of heap (the process: %.1f MB at the most so far)\n", heap_mb() - before,
                peak_mb());
    if (!measure_save(*s, path, "all blocks in the heap")) return false;
    s.reset();
    s = measure_start(path, fresh, digest, "all blocks replayed");   // and goes on with the set of that start
    if (!s) return false;

    const std::size_t  rows  = ChainIndexOptions{}.row_retention;
    const std::uint64_t tip = s->tip_height(), last = tip + 1 > rows ? tip + 1 - rows : 0;
    std::vector<double> copies, takes;
    rt::SyncedFileSys sys;
    const auto t0 = Clock::now();
    const rt::OutputPartsMade made = rt::write_due_parts(
        path,
        [&] { return last; },
        [&](std::uint64_t height, ChainOutputSet::PartDraft& draft, std::string&) {
            const auto t = Clock::now();
            const bool due = s->copy_part(height, rows, draft);
            if (due) copies.push_back(ms_since(t));
            return due;
        },
        [&](ChainOutputSet::ReadyPart& part, std::string& w) {
            const auto t = Clock::now();
            const bool taken = s->take_part(part, w);
            takes.push_back(ms_since(t));
            return taken;
        },
        [&]() -> std::uint64_t { return s->overlay_room(); },
        sys);
    const double all = ms_since(t0);
    if (!made.why.empty()) { std::printf("  parts: %s\n", made.why.c_str()); return false; }
    if (made.parts != 0) {
        const auto longest = [](const std::vector<double>& v) { return *std::max_element(v.begin(), v.end()); };
        std::printf("  %llu parts of %llu blocks in %.1f ms, %.1f MB: the turn that copies %.1f ms (at the most %.1f), the turn "
                    "that takes in %.1f ms (at the most %.1f), between them %.1f ms a part\n",
                    static_cast<unsigned long long>(made.parts), static_cast<unsigned long long>(rows), all,
                    static_cast<double>(made.bytes) / 1e6, median(copies), longest(copies), median(takes), longest(takes),
                    (all - [&] { double x = 0; for (double c : copies) x += c; for (double c : takes) x += c; return x; }())
                        / static_cast<double>(made.parts));
    }
    std::printf("  memory, final blocks in parts:   %8.1f MB of heap\n", heap_mb() - before);
    if (!measure_save(*s, path, "final blocks in parts")) return false;
    {   // what a relayed transaction asks: a ring member and a key image, anywhere in the set
        std::mt19937_64 r(tip);
        const std::uint64_t first = s->first_output_index(), held = s->frontier() - first;
        std::vector<OutputRecord> out;
        std::uint64_t spent = 0;
        auto t = Clock::now();
        for (int i = 0; held != 0 && i < ASKED; ++i) (void)s->resolve(0, {first + r() % held}, out);
        const double ring = ms_since(t);
        t = Clock::now();
        for (int i = 0; i < ASKED; ++i) spent += s->is_spent(random_hash(r)) ? 1 : 0;
        std::printf("  %d ring members %.1f ms, %d key images that are not spent %.1f ms (%llu)\n", ASKED, ring, ASKED, ms_since(t),
                    static_cast<unsigned long long>(spent));
    }
    s.reset();
    s = measure_start(path, fresh, digest, "parts and new blocks");
    (void)rt::sweep_output_parts(path, {}, rt::SnapshotPairSave::Done, "", sys);
    sys.remove(rt::snapshot_overlay_path(path));
    std::printf("  the process: %.1f MB at the most so far\n", peak_mb());
    return s != nullptr;
}

bool measure(std::uint64_t blocks, const Shape& shape, const std::string& path) {
    std::printf("%llu blocks since the anchor, of %llu outputs and %llu key images each\n", static_cast<unsigned long long>(blocks),
                static_cast<unsigned long long>(shape.outputs), static_cast<unsigned long long>(shape.key_images));
    std::mt19937_64 r(blocks);
    const double before = heap_mb();
    auto s = std::make_unique<ChainOutputSet>(0);
    if (!feed(*s, blocks, shape, r)) { std::printf("  a block did not connect\n"); return false; }
    return measure_set(std::move(s), before, [] { return std::make_unique<ChainOutputSet>(0); }, path);
}

// The same off a node's own files: the output-set file, its anchor, and an overlay without parts.
bool measure_files(const std::string& set_file, const std::string& anchor_file, const std::string& overlay_file,
                   const std::string& path) {
    std::ifstream af(anchor_file, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(af)), std::istreambuf_iterator<char>());
    AnchorBundle anchor;
    std::string  why = "it is empty or cannot be read";
    if (text.empty() || parse_anchor_inc(text, anchor, why) != AnchorParse::Ok) {
        std::printf("the anchor %s: %s\n", anchor_file.c_str(), why.c_str());
        return false;
    }
    const Fresh fresh = [&]() -> std::unique_ptr<ChainOutputSet> {
        const auto t0 = Clock::now();
        auto s = std::make_unique<ChainOutputSet>(0);
        std::string w;
        if (!s->reset_base(anchor.rct_output_count) || !s->seed_from_snapshot_file(set_file, anchor, w)) {
            std::printf("  the output-set file: %s\n", w.c_str());
            return nullptr;
        }
        std::printf("  the output-set file seeded in %.1f ms\n", ms_since(t0));
        return s;
    };
    auto s = fresh();
    if (!s) return false;
    const double before = heap_mb();
    std::vector<std::uint8_t> file;
    if (!read_whole(overlay_file, file) || file.size() < 32) { std::printf("  cannot read %s\n", overlay_file.c_str()); return false; }
    file.erase(file.begin(), file.begin() + 32);   // the digest of the chain image it belongs to
    if (!s->load_overlay(file, why)) {   // with parts in its list it says so
        std::printf("  %s: %s\n", overlay_file.c_str(), why.c_str());
        return false;
    }
    std::printf("%s: %llu blocks since the anchor, up to height %llu\n", overlay_file.c_str(),
                static_cast<unsigned long long>(s->overlay_block_count()), static_cast<unsigned long long>(s->tip_height()));
    file = std::vector<std::uint8_t>();
    return measure_set(std::move(s), before, fresh, path);
}

} // namespace

int main(int argc, char** argv) {
    std::string dir = ".";
    std::vector<std::uint64_t> sizes;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--dir") == 0 && i + 1 < argc) { dir = argv[++i]; continue; }
        if (std::strcmp(argv[i], "--files") == 0 && i + 3 < argc)
            return measure_files(argv[i + 1], argv[i + 2], argv[i + 3], dir + "/xmr_output_parts_measure.snap") ? 0 : 1;
        const std::uint64_t n = std::strtoull(argv[i], nullptr, 10);
        if (n == 0) {
            std::printf("usage: %s [--dir <d>] [blocks ...] | --dir <d> --files <output_set.bin> <anchor.inc> <snapshot>.outset\n", argv[0]);
            return 2;
        }
        sizes.push_back(n);
    }
    if (sizes.empty()) sizes = {65203, 262800};
    for (const std::uint64_t n : sizes)
        for (const Shape& shape : SHAPES)
            if (!measure(n, shape, dir + "/xmr_output_parts_measure.snap")) return 1;
    return 0;
}
