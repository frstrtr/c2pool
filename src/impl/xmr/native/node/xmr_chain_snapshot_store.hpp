// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/node/xmr_chain_snapshot_store.hpp
//
// THE RESUME FILE, and the one thing it is not allowed to become.
//
// chain/xmr_chain_index.hpp has carried save_snapshot()/load_snapshot() since
// C2: a self-describing, digest-checked image of the index taken
// `snapshot_depth` blocks below the tip, with the bodies above it so a resume
// lands with a rollback horizon rather than a frozen one. Nothing ever wrote
// one to disk, so every restart re-walked the chain from the anchor -- cheap
// on a fresh anchor, and an hour of somebody else's bandwidth on a pool that
// has been up for a month.
//
// This file is the disk half, and it exists as a SEPARATE ENVELOPE rather than
// as a path argument on the codec because of what a snapshot is: a trust root
// that did not come off the wire. The index's own image says which network it
// is for and carries the anchor height/id it was built over, but it is checked
// against those fields only loosely, and a file on disk is exactly the thing an
// operator's backup script, a shared volume, or a stale copy from another
// network can substitute. So the envelope BINDS the image to the anchor the
// running node just had confirmed:
//
//   magic "C2XSNAP1" | version | net | anchor_height | anchor_id | len | image
//   | sha256(everything above)
//
// and load() refuses on any of: a short file, a digest mismatch, a wrong magic
// or version, a different network, or an anchor identity that is not the one
// this node is booting on. Every refusal is the SAME refusal -- fall back to
// the anchor boot and sync -- which is why none of them is fatal and all of
// them are logged.
//
// WHAT THIS DOES NOT DO, deliberately and load-bearingly: it does not bypass
// gate 4. NativeNode loads a snapshot only AFTER the anchor confirm has
// settled Confirmed against live peers, and keys the envelope on the anchor
// identity the gate just confirmed. A snapshot can therefore only ever
// fast-forward a node along a chain whose ROOT the network has just vouched
// for; a tampered or foreign snapshot is refused by the key check, and a
// tampered ANCHOR is refused by gate 4 before this file is ever opened. There
// is no flag here that turns either check off.
//
// THE IMAGE HAS A PARTNER. A resume also needs the output-set overlay that was
// taken with the image, a second file. A save switches the two by one rename
// (THE PAIR, at the end of this file), so every cut of a save leaves one whole
// pair on the disk.
//
// SCOPE FENCE (standing XMR-lane rule): src/impl/xmr/ only. No consensus
// digest, no src/sharechain/v37.
//
// Header-only. STL + <filesystem>; the digest is the anchor tree's own SHA-256.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

#include "impl/xmr/native/anchor/xmr_anchor_sha256.hpp"
#include "impl/xmr/native/contracts/types.hpp"
#include "impl/xmr/native/node/xmr_synced_file.hpp"

namespace c2pool::xmr::native::rt {

// ---------------------------------------------------------------------------
// The identity a snapshot is bound to. Two nodes may only exchange snapshots
// when all three agree: same network, same anchor height, same anchor id.
//
// On a genesis boot there is no anchor bundle, and the key is {0, genesis id} --
// which is an identity in exactly the same sense (a node that booted from the
// stagenet genesis must not read an image written by a mainnet one) and keeps
// one code path instead of two.
// ---------------------------------------------------------------------------
struct SnapshotKey {
    std::uint64_t net           = 0;   // the XmrNet the index was built for
    std::uint64_t anchor_height = 0;
    Hash          anchor_id{};

    bool operator==(const SnapshotKey& o) const noexcept {
        return net == o.net && anchor_height == o.anchor_height && anchor_id == o.anchor_id;
    }
    bool operator!=(const SnapshotKey& o) const noexcept { return !(*this == o); }
};

// "C2XSNAP1", little-endian, the same trick the index's own magic uses.
inline constexpr std::uint64_t kSnapshotEnvelopeMagic   = 0x3150414E53583243ull;
inline constexpr std::uint64_t kSnapshotEnvelopeVersion = 1;

// A ceiling on what load() will read off disk before it has checked anything.
// The index's own image is bounded by row_retention * a row plus snapshot_depth
// block bodies; 512 MiB is far above any legitimate one and far below a file
// that could exhaust a pool host's memory by being pointed at.
// With a rows floor the rows are as many as the pool needs, one per Monero block
// since its newest share: at 224 bytes a row this ceiling is about 2.4 million
// blocks away, nine years. An image above it is written and not read back, and
// the node starts from its root again, its rows walked anew.
inline constexpr std::uint64_t kSnapshotMaxBytes = 512ull * 1024 * 1024;

namespace snapshot_detail {

inline void put_u64(std::vector<std::uint8_t>& o, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) o.push_back(static_cast<std::uint8_t>((v >> (8 * i)) & 0xff));
}

inline std::uint64_t get_u64(const std::uint8_t* p) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(p[i]) << (8 * i);
    return v;
}

// A directory that is there already is not an error; one that cannot be made shows at the open.
inline void make_parent_dir(const std::string& path) {
    const std::filesystem::path p(path);
    std::error_code ec;
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
}

} // namespace snapshot_detail

// ---------------------------------------------------------------------------
// encode: image -> envelope. Infallible by construction (it only appends), so
// it returns the bytes rather than a bool nobody could act on.
// ---------------------------------------------------------------------------
inline std::vector<std::uint8_t> encode_snapshot_envelope(const SnapshotKey& key,
                                                          const std::vector<std::uint8_t>& image) {
    using snapshot_detail::put_u64;
    std::vector<std::uint8_t> out;
    out.reserve(image.size() + 96);
    put_u64(out, kSnapshotEnvelopeMagic);
    put_u64(out, kSnapshotEnvelopeVersion);
    put_u64(out, key.net);
    put_u64(out, key.anchor_height);
    out.insert(out.end(), key.anchor_id.begin(), key.anchor_id.end());
    put_u64(out, static_cast<std::uint64_t>(image.size()));
    out.insert(out.end(), image.begin(), image.end());

    anchor_hash::Sha256 h;
    h.update(out.data(), out.size());
    const std::array<std::uint8_t, 32> d = h.finish();
    out.insert(out.end(), d.begin(), d.end());
    return out;
}

// ---------------------------------------------------------------------------
// decode: envelope -> image, or a reason. FAIL-CLOSED in every direction; the
// caller's only correct response to `false` is to stay on the anchor boot.
//
// The digest is checked BEFORE any length inside the file is trusted, so a
// truncated or corrupt file cannot steer the reader with its own header.
// ---------------------------------------------------------------------------
inline bool decode_snapshot_envelope(const std::vector<std::uint8_t>& in,
                                     const SnapshotKey& expect,
                                     std::vector<std::uint8_t>& image,
                                     std::string& why) {
    using snapshot_detail::get_u64;
    image.clear();

    // 8 magic + 8 version + 8 net + 8 height + 32 id + 8 len + 32 digest.
    constexpr std::size_t kFixed = 8 + 8 + 8 + 8 + 32 + 8 + 32;
    if (in.size() < kFixed) { why = "snapshot file is too short to be an envelope"; return false; }

    const std::size_t body_len = in.size() - 32;
    anchor_hash::Sha256 h;
    h.update(in.data(), body_len);
    const std::array<std::uint8_t, 32> d = h.finish();
    for (std::size_t i = 0; i < 32; ++i) {
        if (d[i] != in[body_len + i]) {
            why = "snapshot envelope digest does not match its contents";
            return false;
        }
    }

    const std::uint8_t* p = in.data();
    if (get_u64(p) != kSnapshotEnvelopeMagic) {
        why = "snapshot envelope magic is wrong (not a c2pool chain snapshot)";
        return false;
    }
    if (get_u64(p + 8) != kSnapshotEnvelopeVersion) {
        why = "snapshot envelope version is not one this build writes";
        return false;
    }

    SnapshotKey got;
    got.net           = get_u64(p + 16);
    got.anchor_height = get_u64(p + 24);
    for (std::size_t i = 0; i < got.anchor_id.size(); ++i) got.anchor_id[i] = p[32 + i];

    if (got.net != expect.net) {
        why = "snapshot was written for a different Monero network";
        return false;
    }
    if (got.anchor_height != expect.anchor_height || got.anchor_id != expect.anchor_id) {
        why = "snapshot is bound to a different trust anchor than the one this node "
              "booted on (height " + std::to_string(got.anchor_height) + " vs "
            + std::to_string(expect.anchor_height) + ")";
        return false;
    }

    const std::uint64_t len = get_u64(p + 64);
    if (len > kSnapshotMaxBytes) { why = "snapshot image length is implausible"; return false; }
    if (72 + len != static_cast<std::uint64_t>(body_len)) {
        why = "snapshot image length disagrees with the file size";
        return false;
    }
    image.assign(in.begin() + 72, in.begin() + static_cast<std::ptrdiff_t>(body_len));
    return true;
}

// ---------------------------------------------------------------------------
// Disk. Reading is bounded before the bytes are taken; writing goes through a
// synced sibling temporary and a rename so that a crash or a power cut mid-write
// leaves the previous file or the new one, never a half one. (A half one would
// be caught by the digest anyway -- and would still have cost the operator the
// good file.)
// ---------------------------------------------------------------------------
inline bool read_snapshot_file(const std::string& path,
                               std::vector<std::uint8_t>& out,
                               std::string& why) {
    out.clear();
    std::error_code ec;
    const bool there = std::filesystem::exists(path, ec);
    if (ec) { why = "cannot look at " + path + ": " + ec.message(); return false; }
    if (!there) { why = "no snapshot at " + path; return false; }
    const std::uintmax_t sz = std::filesystem::file_size(path, ec);
    if (ec) { why = "cannot size " + path; return false; }
    if (sz == 0 || sz > kSnapshotMaxBytes) {
        why = "snapshot file size is implausible (" + std::to_string(sz) + " bytes)";
        return false;
    }
    std::ifstream f(path, std::ios::binary);
    if (!f) { why = "cannot open " + path; return false; }
    out.resize(static_cast<std::size_t>(sz));
    f.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(sz));
    if (!f) { out.clear(); why = "short read on " + path; return false; }
    return true;
}

namespace snapshot_detail {

// What a save goes on without.
inline std::string unsynced_dir(const std::string& path, int err) {
    return "cannot sync the directory of " + path + synced_file_errno_text(err);
}

} // namespace snapshot_detail

// false: `why` names the step that failed, and `path` is the file it was. true:
// the new file is in its place. `unsynced` is set when its directory could not
// be synced (and is left as it is when it could): only a power cut may then
// still bring the old one back.
template <class Sys>
bool write_snapshot_file(const std::string& path,
                         const std::vector<std::uint8_t>& bytes,
                         std::string& why, Sys& sys, std::string* unsynced = nullptr) {
    snapshot_detail::make_parent_dir(path);
    const std::string tmp = path + ".tmp";
    const SyncedFileResult r = write_synced_file(path, bytes.data(), bytes.size(), sys);
    switch (r.failed) {
        case SyncedFileStep::None:    return true;
        case SyncedFileStep::Open:    why = "cannot open " + tmp + " for writing"; break;
        case SyncedFileStep::Write:   why = "short write on " + tmp + synced_file_errno_text(r.err); break;
        case SyncedFileStep::Sync:    why = "cannot sync " + tmp + synced_file_errno_text(r.err); break;
        case SyncedFileStep::Close:   why = "cannot close " + tmp + synced_file_errno_text(r.err); break;
        case SyncedFileStep::Rename:  why = "cannot rename " + tmp + " onto " + path; break;
        case SyncedFileStep::DirSync:
            if (unsynced != nullptr) *unsynced = snapshot_detail::unsynced_dir(path, r.err);
            return true;
    }
    if (r.err == ENOSPC)
        why += "; a save needs room for a second image and a second overlay beside the ones on the disk";
    return false;
}

inline bool write_snapshot_file(const std::string& path,
                                const std::vector<std::uint8_t>& bytes,
                                std::string& why) {
    SyncedFileSys sys;
    return write_snapshot_file(path, bytes, why, sys);
}

// ---------------------------------------------------------------------------
// THE PAIR: the image at `path` and the output-set overlay taken with it, at
// `<path>.outset`; the overlay's first 32 bytes are the sha256 of its image. A
// save puts a new pair on the disk in three steps:
//
//   1  the new overlay, whole, at `<path>.outset.next`
//   2  the new image over `path`                                 (the switch)
//   3  `<path>.outset.next` over `<path>.outset`
//
// Until 2 the pair is the old image with `<path>.outset`; from 2 on it is the
// new image with `<path>.outset.next`, until 3 gives the overlay its own name.
// An image on the disk has its overlay under one of the two names, and a reader
// takes the one that is bound to it.
//
// The directory is synced after 1, after 2 and after 3: the switch is on the
// disk before the old overlay goes, and 3 is on the disk before the next save's
// 1 takes the name `.next` again. A save therefore begins with
// settle_snapshot_pair(): a 3 that an earlier save left open is made before
// anything is written.
//
// A directory that cannot be synced (it refuses the call and its repetition)
// does not end a save: the steps and their order stay, so a kill at any point
// still leaves a whole pair, and `unsynced` says what is missing: a power cut
// may then cost the snapshot. SnapshotUnsyncedLine has the words for the log.
//
// The room: both new files are on the disk beside both old ones before the first
// old one goes, whatever the order of the steps; with less there is a moment with
// no whole pair. No third overlay is there at any time: an overlay at `.next`
// that belongs to no image is taken away before 1, and after a failed 2.
//
// An overlay may list files of its own, the parts (node/xmr_output_parts.hpp):
// they are on the disk before 1, and what the pair no longer lists goes after 3.
// ---------------------------------------------------------------------------
inline std::string snapshot_overlay_path(const std::string& path) { return path + ".outset"; }
inline std::string snapshot_overlay_next_path(const std::string& path) { return snapshot_overlay_path(path) + ".next"; }

// sha256 of the decoded image: what its overlay file begins with.
inline Hash snapshot_image_digest(const std::vector<std::uint8_t>& image) {
    anchor_hash::Sha256 h;
    h.update(image.data(), image.size());
    const std::array<std::uint8_t, 32> d = h.finish();
    Hash out{};
    std::copy(d.begin(), d.end(), out.begin());
    return out;
}

namespace snapshot_detail {

enum class Binding { No, Yes, Unread };   // Unread: a file may be there and could not be read now

inline Binding overlay_binding(const std::string& overlay, const Hash& digest) {
    std::error_code ec;
    const bool there = std::filesystem::exists(overlay, ec);
    if (ec) return Binding::Unread;
    if (!there) return Binding::No;
    std::ifstream f(overlay, std::ios::binary);
    if (!f) return Binding::Unread;
    Hash head{};
    if (!f.read(reinterpret_cast<char*>(head.data()), static_cast<std::streamsize>(head.size())))
        return f.bad() ? Binding::Unread : Binding::No;   // No: it ends before that
    return head == digest ? Binding::Yes : Binding::No;
}

} // namespace snapshot_detail

enum class SnapshotOverlay {
    None,      // neither name holds the overlay of this image
    InPlace,   // `<path>.outset` does; or it cannot be read now and may, and what waits does not
    Waiting,   // `<path>.outset.next` does: step 3 of its save was not made; or it cannot be read now and may, and the
               // one in place does not
    Unread     // neither can be read now: no proof that there is none
};

// One look at each file, and what the caller does rests on its last call of this alone.
inline SnapshotOverlay snapshot_overlay_of(const std::string& path, const Hash& digest) {
    using snapshot_detail::Binding;
    const Binding own = snapshot_detail::overlay_binding(snapshot_overlay_path(path), digest);
    if (own == Binding::Yes) return SnapshotOverlay::InPlace;
    const Binding next = snapshot_detail::overlay_binding(snapshot_overlay_next_path(path), digest);
    if (next == Binding::Yes) return SnapshotOverlay::Waiting;
    if (own == Binding::Unread) return next == Binding::Unread ? SnapshotOverlay::Unread : SnapshotOverlay::InPlace;
    return next == Binding::Unread ? SnapshotOverlay::Waiting : SnapshotOverlay::None;
}

// After a failed read of the image at `path`: one may be there all the same.
inline bool snapshot_image_unread(const std::string& path) {
    std::error_code ec;
    const std::uintmax_t sz = std::filesystem::file_size(path, ec);
    if (ec) return ec != std::errc::no_such_file_or_directory;
    return sz != 0 && sz <= kSnapshotMaxBytes;
}

// The digest of the image at `path`, if it is one of this key's. false with `unread`: an image may be there and could
// not be read now, which is no proof that there is none. O(the image).
inline bool snapshot_digest_on_disk(const std::string& path, const SnapshotKey& key, Hash& digest, bool& unread,
                                    std::string& why) {
    unread = false;
    std::vector<std::uint8_t> file, image;
    if (!read_snapshot_file(path, file, why)) {
        unread = snapshot_image_unread(path);
        return false;
    }
    if (!decode_snapshot_envelope(file, key, image, why)) return false;
    digest = snapshot_image_digest(image);
    return true;
}

// A whole pair of this key's is on the disk, the overlay under either name (or one of its files cannot be read now).
inline bool snapshot_pair_on_disk(const std::string& path, const SnapshotKey& key) {
    Hash digest{};
    bool unread = false;
    std::string why;
    if (!snapshot_digest_on_disk(path, key, digest, unread, why)) return unread;
    return snapshot_overlay_of(path, digest) != SnapshotOverlay::None;
}

// Step 3, when the overlay at `<path>.outset.next` is the one of the image at `path`, or may be and the one in place is
// not. false: `why` says what failed; the pair is still whole, its overlay under `.next` as before. `unsynced`: as
// write_snapshot_file().
template <class Sys>
bool finish_snapshot_pair(const std::string& path, std::string& why, std::string& unsynced, Sys& sys) {
    const std::string overlay = snapshot_overlay_path(path), next = snapshot_overlay_next_path(path);
    int err = sync_dir_of(path, sys);   // the switch first: a cut may have come before its own sync
    if (err != 0) unsynced = snapshot_detail::unsynced_dir(path, err);
    err = sys.rename_over(next, overlay);
    if (err != 0) { why = "cannot rename " + next + " onto " + overlay + synced_file_errno_text(err); return false; }
    err = sync_dir_of(path, sys);
    if (err != 0) unsynced = snapshot_detail::unsynced_dir(path, err);
    return true;
}

// The first act of every save. An overlay that waits for its step 3 gets it (`finished`), also when it cannot be read
// now: the one in place was read then and is not the image's, so the rename costs nothing. One that was read and belongs
// to no image here is taken away. The directory is synced (`unsynced`: as write_snapshot_file()).
// When the image, or both overlays, cannot be read they are looked at once more, at once: one failed read costs nothing.
// false: the caller writes nothing, because a new overlay at `<path>.outset.next` would take the place of the only one
// the image on the disk has, or may have: the step could not be made, or that second look failed too. `unread` carries
// this last case from one save to the next: what two saves in a row could not read is of no use to a start either, and
// the save goes on.
template <class Sys>
bool settle_snapshot_pair(const std::string& path, const SnapshotKey& key, bool& finished, bool& unread,
                          std::string& why, std::string& unsynced, Sys& sys) {
    finished = false;
    const bool unread_before = unread;
    unread = false;
    snapshot_detail::make_parent_dir(path);
    const std::string next = snapshot_overlay_next_path(path);
    std::error_code ec;
    if (std::filesystem::exists(next, ec) || ec) {
        Hash digest{};
        std::string refused;
        bool read = snapshot_digest_on_disk(path, key, digest, unread, refused);
        if (unread) {
            sys.look_again(path);
            read = snapshot_digest_on_disk(path, key, digest, unread, refused);
        }
        if (read) {
            SnapshotOverlay at = snapshot_overlay_of(path, digest);
            if (at == SnapshotOverlay::Unread) {
                sys.look_again(next);
                at = snapshot_overlay_of(path, digest);   // both anew; no other look below
            }
            if (at == SnapshotOverlay::Waiting) {
                finished = finish_snapshot_pair(path, why, unsynced, sys);
                return finished;
            }
            unread = at == SnapshotOverlay::Unread;
            refused = "cannot read either overlay";
        }
        if (unread && !unread_before) {
            why = refused + ", and what waits at " + next + " may be the only overlay of the image (the next save goes on)";
            return false;
        }
        if (!unread) sys.remove(next);   // read, and it belongs to no image here: its save was cut before the switch
    }
    const int err = sync_dir_of(path, sys);
    if (err != 0) unsynced = snapshot_detail::unsynced_dir(path, err);
    return true;
}

enum class SnapshotPairSave {
    Failed,         // the pair on the disk is the old one
    LastStepOpen,   // the new pair is on the disk; its step 3 is the next save's to make
    Done
};

// Steps 1 to 3, after settle_snapshot_pair(). `overlay` begins with the digest of the image in `envelope`.
template <class Sys>
SnapshotPairSave write_snapshot_pair(const std::string& path, const SnapshotKey& key,
                                     const std::vector<std::uint8_t>& overlay, const std::vector<std::uint8_t>& envelope,
                                     std::string& why, std::string& unsynced, Sys& sys) {
    const std::string next = snapshot_overlay_next_path(path);
    if (!write_snapshot_file(next, overlay, why, sys, &unsynced)) return SnapshotPairSave::Failed;
    if (!write_snapshot_file(path, envelope, why, sys, &unsynced)) {
        // The new overlay has no image and gives its room back, but for one case: the image on the disk is the same one
        // and has no other overlay.
        Hash digest{};
        bool unread = false;
        std::string refused;
        const bool read = snapshot_digest_on_disk(path, key, digest, unread, refused);
        const SnapshotOverlay at = read ? snapshot_overlay_of(path, digest) : SnapshotOverlay::None;
        if (!unread && at != SnapshotOverlay::Waiting && at != SnapshotOverlay::Unread) sys.remove(next);
        return SnapshotPairSave::Failed;
    }
    return finish_snapshot_pair(path, why, unsynced, sys) ? SnapshotPairSave::Done : SnapshotPairSave::LastStepOpen;
}

// ---------------------------------------------------------------------------
// A PAIR THAT COULD NOT BE TAKEN NOW. A start that finds no memory for the pair, or
// cannot open or read one of its files, has learned nothing about their bytes, and
// the walk it begins must not take their place with its first save. The pair stays,
// with its parts, until the walk stands as high (at the network's tip, when the image
// itself does not open and so tells no height), or until the next start has looked at
// it again: when that one cannot take it either, its saves go on as ever. The
// file `<path>.kept` is the word from the one start to the other; it goes when the
// pair is taken or a save takes its place. There is one set of names, so there is
// one such pair at the most, and it costs no room beside the parts the walk makes.
// A pair whose bytes are wrong is not kept.
// ---------------------------------------------------------------------------
inline std::string snapshot_kept_path(const std::string& path) { return path + ".kept"; }

// The first bytes of the image in the envelope at `path`, `n` of them, as they stand; fewer when the file is shorter or
// cannot be read.
inline std::vector<std::uint8_t> snapshot_image_head(const std::string& path, std::size_t n) {
    constexpr std::size_t kHead = 8 + 8 + 8 + 8 + 32 + 8;   // the envelope before its image
    std::vector<std::uint8_t> head(kHead + n);
    std::ifstream f(path, std::ios::binary);
    f.read(reinterpret_cast<char*>(head.data()), static_cast<std::streamsize>(head.size()));
    const std::size_t got = static_cast<std::size_t>(std::max<std::streamsize>(f.gcount(), 0));
    if (got <= kHead) return {};
    return std::vector<std::uint8_t>(head.begin() + static_cast<std::ptrdiff_t>(kHead),
                                     head.begin() + static_cast<std::ptrdiff_t>(got));
}

// The log's line about a directory that cannot be synced: said once, not at every save.
class SnapshotUnsyncedLine {
public:
    // Nothing when nothing is missing, or when it was said.
    std::string once(const std::string& unsynced) {
        if (said_ || unsynced.empty()) return {};
        said_ = true;
        return "[snapshot] " + unsynced + "; the saves go on without it: a kill costs nothing, a power cut may cost the "
               "snapshot";
    }

private:
    bool said_ = false;
};

} // namespace c2pool::xmr::native::rt
