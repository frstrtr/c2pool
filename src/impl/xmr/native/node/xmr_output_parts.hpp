// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/node/xmr_output_parts.hpp
//
// THE PARTS ON THE DISK: the final blocks of the output set, each part a file of
// its own beside the overlay that lists it (chain/xmr_output_set.hpp says what a
// part is, node/xmr_chain_snapshot_store.hpp what the pair is):
//
//   <snapshot>.outset.part-<first height>-<sha256 of the file>
//
// The name carries the whole digest, so no file that an overlay lists is ever
// written over by other bytes; the same blocks give the same name and bytes.
//
// ONE ORDER, the one of the pair with a step before and a step behind it:
//
//   1  each part that is due: written, synced, its directory synced; then the
//      set serves it from the file and lets its blocks go
//   2  the pair, whose overlay lists the parts
//   3  every file of this prefix that this overlay does not list is removed
//
// A cut in 1 leaves the pair as it was, and at the most files that nobody lists;
// from the switch in 2 on the new overlay is the pair's, and each part it lists
// is on the disk. 3 comes only behind a pair that is done and whose directory was
// synced: until then a power cut may bring the older overlay back, which lists
// parts of its own. What a cut before or in 3 leaves goes with the next save.
//
// A part that cannot be written ends step 1 and nothing else: its blocks stay in
// the heap, the overlay has them, and the next save tries again.
//
// ONE WRITER, the pair's own: the start's thread before the snapshot's loop runs,
// then that loop. Only it removes files of this prefix.
//
// A part is read through once, against its digest, before it is mapped: a file
// that is gone, cut short, damaged or another one is a reason in the log and a
// walk from the root, and so is one the disk cannot read.
//
// SCOPE FENCE (standing XMR-lane rule): src/impl/xmr/ only. One node's own files.
//
// Header-only. STL + <filesystem>.
// ---------------------------------------------------------------------------
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "impl/xmr/native/anchor/xmr_anchor_codec.hpp"
#include "impl/xmr/native/anchor/xmr_anchor_sha256.hpp"
#include "impl/xmr/native/chain/xmr_output_set.hpp"
#include "impl/xmr/native/node/xmr_chain_snapshot_store.hpp"
#include "impl/xmr/native/node/xmr_synced_file.hpp"

namespace c2pool::xmr::native::rt {

// What the names of all parts of the snapshot at `path` begin with, and of nothing else there.
inline std::string output_part_prefix(const std::string& path) { return snapshot_overlay_path(path) + ".part-"; }
inline std::string output_part_path(const std::string& path, const ChainOutputSet::PartRef& ref) {
    return output_part_prefix(path) + std::to_string(ref.first_height) + "-" + anchor_codec::to_hex(ref.sha256);
}

// The part `ref` of the snapshot at `path`, its bytes compared with its digest, mapped and made ready for the set.
// false: `why` names the file. O(the part).
inline bool open_output_part(const std::string& path, const ChainOutputSet::PartRef& ref, ChainOutputSet::ReadyPart& out,
                             std::string& why) {
    const std::string name = output_part_path(path, ref);
    {
        std::ifstream f(name, std::ios::binary);
        if (!f) { why = "cannot open the part " + name; return false; }
        anchor_hash::Sha256 h;
        std::array<char, BUFSIZ> buf;
        while (f) {
            f.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const std::streamsize n = f.gcount();
            if (n <= 0) break;
            h.update(reinterpret_cast<const std::uint8_t*>(buf.data()), static_cast<std::size_t>(n));
        }
        if (f.bad()) { why = "cannot read the part " + name; return false; }
        if (h.finish() != ref.sha256) {
            why = "the part " + name + " is cut short or damaged: its bytes do not give the digest in its name";
            return false;
        }
    }
    ChainOutputSet::FileBytes bytes;
    if (!ChainOutputSet::map_file(name, "the part", bytes, why)) return false;
    std::string refused;
    if (!ChainOutputSet::ready_part(ref, std::move(bytes), out, refused)) {
        why = "the part " + name + " is not used: " + refused;
        return false;
    }
    return true;
}

struct OutputPartsMade {
    std::size_t   parts = 0;
    std::uint64_t bytes = 0;
    std::string   why;        // the step that failed, when one did; the parts made before it are made
    std::string   unsynced;   // as write_snapshot_file()
};

// Step 1. `copy(draft, why)` copies the next part that is due out of the set (false: none is, or `why` says what
// failed); `take(part, why)` hands it back to the set. Each is one short turn of the set; everything between them is
// done without it. An allocation that fails is a step that failed.
template <class Sys, class Copy, class Take>
OutputPartsMade write_due_parts(const std::string& path, Copy copy, Take take, Sys& sys) {
    OutputPartsMade made;
    try {
        for (;;) {
            ChainOutputSet::PartRef   ref;
            ChainOutputSet::ReadyPart part;
            std::uint64_t             size = 0;
            {
                std::vector<std::uint8_t> bytes;
                {
                    ChainOutputSet::PartDraft draft;
                    if (!copy(draft, made.why)) return made;
                    if (!ChainOutputSet::part_bytes(draft, bytes, ref, made.why)) return made;
                }
                if (!write_snapshot_file(output_part_path(path, ref), bytes, made.why, sys, &made.unsynced)) return made;
                size = bytes.size();
            }
            if (!open_output_part(path, ref, part, made.why) || !take(part, made.why)) return made;
            ++made.parts;
            made.bytes += size;
        }
    } catch (const std::exception& e) {
        made.why = e.what();
    }
    return made;
}

// Step 3: `named` are the parts the overlay of this save lists, `saved` and `unsynced` what its pair came to. The
// files removed.
template <class Sys>
std::size_t sweep_output_parts(const std::string& path, const std::vector<ChainOutputSet::PartRef>& named,
                               SnapshotPairSave saved, const std::string& unsynced, Sys& sys) {
    if (saved != SnapshotPairSave::Done || !unsynced.empty()) return 0;
    namespace fs = std::filesystem;
    const std::string prefix = output_part_prefix(path);
    const fs::path    parent = fs::path(prefix).parent_path();
    const std::string start  = fs::path(prefix).filename().string();
    std::set<std::string> keep;
    for (const ChainOutputSet::PartRef& ref : named) keep.insert(output_part_path(path, ref));
    std::vector<std::string> gone;
    std::error_code ec;
    for (fs::directory_iterator it(parent.empty() ? fs::path(".") : parent, ec), end; !ec && it != end; it.increment(ec)) {
        const std::string file = it->path().filename().string();
        if (file.compare(0, start.size(), start) != 0) continue;
        const std::string name = prefix + file.substr(start.size());
        if (keep.count(name) == 0) gone.push_back(name);
    }
    for (const std::string& name : gone) sys.remove(name);
    return gone.size();
}

} // namespace c2pool::xmr::native::rt
