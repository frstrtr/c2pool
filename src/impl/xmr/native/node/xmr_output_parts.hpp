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
// THE PARTS ON THE DISK (chain/xmr_output_set.hpp says what a part is,
// node/xmr_chain_snapshot_store.hpp what the pair is), each beside the overlay
// that lists it:
//
//   <snapshot>.outset.part-<first height>-<sha256 of the file>
//
// The same blocks give the same name and bytes, so no listed file is ever
// written over by others.
//
// ONE ORDER, the one of the pair with a step before and a step behind it:
//
//   1  a part whose file is gone is written again; each part that is due is
//      written, synced, its directory synced, and then served from the file
//   2  the pair, whose overlay lists the parts
//   3  every file of this prefix that this overlay does not list is removed, and
//      only behind a pair that is done and whose directory was synced: until
//      then a power cut may bring the older overlay back, with parts of its own
//
// So at every cut each part that the overlay in place lists is on the disk; what
// nobody lists goes with the next save. A part that cannot be written ends step 1
// and nothing else: its blocks stay in the overlay.
//
// THE ROOM. Parts are begun only when the disk has room for them and for the pair
// behind them: a part that is served is mapped, and a mapped file gives no room
// back when it is removed, so nothing could be undone behind a pair that failed.
//
// WHILE A PART IS SERVED its file is read again now and then (read_parts_again):
// what is damaged on the disk is damaged in the mapping.
//
// ONE WRITER, the pair's own: the start's thread before the snapshot's loop runs,
// then that loop.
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
#include <optional>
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

enum class PartRead {
    Sound,     // its bytes give its digest
    Damaged,   // they do not: it is cut short, changed, or another file
    Gone,      // there is no such file
    NotNow     // it could not be opened or read now, which says nothing of its bytes
};

// One pass over the file `name` against the digest its name ends in. `why` names the file unless it is Sound.
inline PartRead read_output_part(const std::string& name, const Hash& sha256, std::string& why) {
    std::ifstream f(name, std::ios::binary);
    if (!f) {
        std::error_code ec;
        const bool there = std::filesystem::exists(name, ec);
        why = "cannot open the part " + name;
        return there || ec ? PartRead::NotNow : PartRead::Gone;
    }
    anchor_hash::Sha256 h;
    std::array<char, BUFSIZ> buf;
    while (f) {
        f.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize n = f.gcount();
        if (n <= 0) break;
        h.update(reinterpret_cast<const std::uint8_t*>(buf.data()), static_cast<std::size_t>(n));
    }
    if (f.bad()) { why = "cannot read the part " + name; return PartRead::NotNow; }
    if (h.finish() == sha256) return PartRead::Sound;
    why = "the part " + name + " is cut short or damaged: its bytes do not give the digest in its name";
    return PartRead::Damaged;
}

// The part `ref` of the snapshot at `path`, read through against its digest first (a mapping that cannot be read ends
// the process, a file that cannot is a reason), then mapped and made ready for the set. false: `why` names the file,
// and `not_now` is set when it could not be opened, read or mapped now.
inline bool open_output_part(const std::string& path, const ChainOutputSet::PartRef& ref, ChainOutputSet::ReadyPart& out,
                             std::string& why, bool* not_now = nullptr) {
    const std::string name = output_part_path(path, ref);
    const PartRead    read = read_output_part(name, ref.sha256, why);
    if (not_now != nullptr) *not_now = read == PartRead::NotNow;
    if (read != PartRead::Sound) return false;
    ChainOutputSet::FileBytes bytes;
    if (!ChainOutputSet::map_file(name, "the part", bytes, why)) {
        if (not_now != nullptr) *not_now = true;
        return false;
    }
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

// Step 1 for the parts the set serves: a file that is gone is written again from the bytes still mapped, when they are
// the ones of its digest. An allocation that fails is a step that failed, here and below.
template <class Sys>
OutputPartsMade write_gone_parts(const std::string& path,
                                 const std::vector<std::pair<ChainOutputSet::PartRef, ChainOutputSet::FileBytes>>& served,
                                 Sys& sys) {
    OutputPartsMade made;
    try {
        for (const auto& [ref, file] : served) {
            const std::string name = output_part_path(path, ref);
            std::error_code ec;
            if (std::filesystem::exists(name, ec) || ec) continue;
            const std::vector<std::uint8_t> bytes(file.data.get(), file.data.get() + file.size);
            anchor_hash::Sha256 h;
            h.update(bytes.data(), bytes.size());
            if (h.finish() != ref.sha256) { made.why = "what is served of the part " + name + " is damaged"; continue; }
            if (!write_snapshot_file(name, bytes, made.why, sys, &made.unsynced)) return made;
            ++made.parts;
            made.bytes += bytes.size();
        }
    } catch (const std::exception& e) {
        made.why = e.what();
    }
    return made;
}

// Step 1 for the parts that are due at `final_height()`, which is asked once: a walk that goes on meanwhile does not
// keep a save from its pair. `copy(height, draft, why)` copies the next one out of the set (false: none is due, or `why`
// says what failed); `take(part, why)` hands it back. Each is one short turn of the set; everything between them is done
// without it. `behind()`: the room this part, those after it and the pair behind them take.
template <class Sys, class Height, class Copy, class Take, class Behind>
OutputPartsMade write_due_parts(const std::string& path, Height final_height, Copy copy, Take take, Behind behind, Sys& sys) {
    OutputPartsMade made;
    try {
        const std::uint64_t height = final_height();
        for (;;) {
            ChainOutputSet::PartRef   ref;
            ChainOutputSet::ReadyPart part;
            std::uint64_t             size = 0;
            {
                std::vector<std::uint8_t> bytes;
                {
                    ChainOutputSet::PartDraft draft;
                    if (!copy(height, draft, made.why)) return made;
                    const std::uint64_t need = behind(), room = sys.room(path);
                    if (room < need) {
                        made.why = "the disk has room for " + std::to_string(room) + " bytes, the parts and the snapshot behind "
                                   "them take " + std::to_string(need);
                        return made;
                    }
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

// Behind each save: one part is read through against its digest once more, in turn (`turn` counts them), and beside it
// the one a key image cast doubt on since the last time. A doubt can come from a transaction nobody has checked yet, so
// it costs one read more and takes no part's turn. A row that is served damaged makes an honest ring fail, and the peer
// that relayed it is dropped for that; a spent key image reads as unspent: what is damaged the set asks no more
// (part_is_damaged). `say(line)` tells the owner, of each damaged part once. A part that cannot be read now has its next
// turn a round later.
template <class Say>
void read_parts_again(const std::string& path, ChainOutputSet& set, std::size_t& turn, Say say) {
    const std::vector<ChainOutputSet::PartRef> parts = set.parts();
    if (parts.empty()) return;
    std::vector<ChainOutputSet::PartRef> look;
    look.push_back(parts[turn++ % parts.size()]);
    if (const std::optional<ChainOutputSet::PartRef> doubted = set.take_doubted_part()) {
        say("[output-set] a key image has its first eight bytes, and no more, in " + output_part_path(path, *doubted)
            + ": that part is read again");
        if (!(*doubted == look.front())) look.push_back(*doubted);
    }
    for (const ChainOutputSet::PartRef& ref : look) {
        std::string why;
        if (read_output_part(output_part_path(path, ref), ref.sha256, why) != PartRead::Damaged) continue;
        if (set.part_is_damaged(ref))
            say("[output-set] ALARM: " + why + "; no ring with a member in it is checked from now on, and a transaction with one "
                "brings no fee. The node can go on like this. Its next start walks from the anchor, and has no work for "
                "miners until it is through");
    }
}

} // namespace c2pool::xmr::native::rt
