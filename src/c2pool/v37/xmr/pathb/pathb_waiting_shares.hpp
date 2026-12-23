// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_waiting_shares.hpp
//
// THE NODE'S OWN SHARES THAT WAIT WHEN IT STOPS, kept for its next start.
//
// A share that became the pool's next one is in the node's store. One that
// still waits (for its hash, for a missing block or tip, for its place in the
// next share's list) is in memory only. An ordered stop writes these into one
// file beside the store directory, `<store dir>.waiting`, whole and synced
// (xmr_synced_file.hpp); the next start reads them and judges each again as it
// judges anybody's receipt, its RandomX hash included. Nothing is believed from
// the disk but which shares are this node's own.
//
//   The file and the store. No key of the store, no poison mark: a full disk or
// a failed write leaves the store as it is. The file is written while the store
// did not load too: such a node takes the pool's chain from its peers, and its
// miners' shares count there. A store that is moved aside takes the file along,
// into its directory, after the shares were read.
//   Who replaces it. Only a start that has read it (or found none); else what
// stands there stays. A file that does not decode is moved aside first, and
// nothing is deleted. Nothing is taken out of it as a share gets its end: the
// next ordered stop replaces it whole, and a share read twice is a duplicate or
// closed, both answered before any hash.
//   What it holds. For each share the FB_RECEIPTS frame of its one body (the
// Monero header with the nonce, the pool tip, the payee) and its origin height:
// a share whose Monero parent is not held at the start still ends with its bin.
//   A kill or a power cut writes nothing: what waited since the last ordered
// stop is lost with it, as before.
//   How large it gets. waiting_rows_most rows, each at most a head and the frame
// of one body within the receipt buffer (P-10). The write holds to it: over it
// the shares of the oldest heights stay out, as they leave a full pending set
// first, and the stop's line says how many. The read takes no memory for a
// larger file, which this program did not write: it is moved aside.
//
// Layout: magic | u8 version | u32le chain_id | u32le n |
//         n x (u64le origin height | u32le length | frame) | sha256d of it all
//
// No frame, digest or verdict changes by this file. Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "impl/xmr/native/node/xmr_synced_file.hpp"
#include "impl/xmr/pathb/pathb_admit.hpp"
#include "impl/xmr/pathb/pathb_caps.hpp"  // relay_horizons
#include "impl/xmr/pathb/pathb_relay_wire.hpp"

namespace c2pool::xmr::pathb {

namespace synced = ::c2pool::xmr::native::rt;  // the whole and synced write

struct WaitingShare {
    Hash32 id{};                      // its receipt id
    std::uint64_t h = 0;              // its origin height
    std::vector<std::uint8_t> frame;  // the FB_RECEIPTS frame of its one body
};

// The row of a share: its body (the nonce in it) and its origin height. None: the body does not encode.
inline std::optional<WaitingShare> waiting_share(std::uint32_t chain_id, const LaneParams& p, const ReceiptBodyV3& body,
                                                 std::uint64_t h) {
    std::optional<std::vector<std::uint8_t>> f = encode_fb_receipts(chain_id, std::vector<ReceiptBodyV3>{body}, p);
    if (!f) return std::nullopt;
    return WaitingShare{receipt_id(body), h, std::move(*f)};
}

namespace waiting_detail {
inline constexpr std::array<std::uint8_t, 8> kMagic{'v', '3', '7', 's', 'w', 'a', 'i', 't'};
inline constexpr std::uint8_t kVersion = 1;
inline constexpr std::size_t kDigestBytes = 32;

inline void put_le(std::vector<std::uint8_t>& out, std::uint64_t v, std::size_t bytes) {
    for (std::size_t i = 0; i < bytes; ++i) out.push_back(static_cast<std::uint8_t>((v >> (8 * i)) & 0xff));
}
// The next `bytes` bytes at `at` as a number; false: fewer are left.
inline bool get_le(std::span<const std::uint8_t> in, std::size_t& at, std::size_t bytes, std::uint64_t& v) {
    if (in.size() - at < bytes) return false;
    v = 0;
    for (std::size_t i = 0; i < bytes; ++i) v |= std::uint64_t{in[at + i]} << (8 * i);
    at += bytes;
    return true;
}
}  // namespace waiting_detail

inline std::vector<std::uint8_t> encode_waiting(std::uint32_t chain_id, const std::vector<WaitingShare>& rows) {
    using namespace waiting_detail;
    std::vector<std::uint8_t> out(kMagic.begin(), kMagic.end());
    out.push_back(kVersion);
    put_le(out, chain_id, 4);
    put_le(out, rows.size(), 4);
    for (const WaitingShare& w : rows) {
        put_le(out, w.h, 8);
        put_le(out, w.frame.size(), 4);
        out.insert(out.end(), w.frame.begin(), w.frame.end());
    }
    const Hash32 d = ::v37::sha256d(out);
    out.insert(out.end(), d.begin(), d.end());
    return out;
}

// The rows of a file as it was written; none: it is not one, or not whole. A row whose frame this program does not read is
// left out and counted in `skipped`.
inline std::optional<std::vector<WaitingShare>> decode_waiting(std::span<const std::uint8_t> in, std::uint32_t chain_id,
                                                               const RelayBuffers& buffers, const LaneParams& p,
                                                               std::size_t& skipped) {
    using namespace waiting_detail;
    skipped = 0;
    if (in.size() < kMagic.size() + kDigestBytes || !std::equal(kMagic.begin(), kMagic.end(), in.begin()))
        return std::nullopt;
    const std::span<const std::uint8_t> body = in.first(in.size() - kDigestBytes);
    const Hash32 d = ::v37::sha256d(std::vector<std::uint8_t>(body.begin(), body.end()));
    if (!std::equal(d.begin(), d.end(), in.begin() + static_cast<std::ptrdiff_t>(body.size()))) return std::nullopt;
    std::size_t at = kMagic.size();
    std::uint64_t version = 0, chain = 0, n = 0;
    if (!get_le(body, at, 1, version) || version != kVersion || !get_le(body, at, 4, chain) || chain != chain_id ||
        !get_le(body, at, 4, n))
        return std::nullopt;
    std::vector<WaitingShare> out;
    for (std::uint64_t i = 0; i < n; ++i) {
        std::uint64_t h = 0, len = 0;
        if (!get_le(body, at, 8, h) || !get_le(body, at, 4, len) || body.size() - at < len) return std::nullopt;
        WaitingShare w;
        w.h = h;
        w.frame.assign(body.begin() + static_cast<std::ptrdiff_t>(at),
                       body.begin() + static_cast<std::ptrdiff_t>(at + static_cast<std::size_t>(len)));
        at += static_cast<std::size_t>(len);
        ReceiptsFrame rf;
        ReceiptBodyV3 r;
        if (!decode_fb_receipts(w.frame, chain_id, buffers, p, rf).ok() || rf.bodies.size() != 1 ||
            decode_receipt_body_v3(rf.bodies[0].data(), rf.bodies[0].size(), ReceiptLimits{buffers.receipt}, r) !=
                    WireError::None) {
            ++skipped;
            continue;
        }
        w.id = receipt_id(r);
        out.push_back(std::move(w));
    }
    if (at != body.size()) return std::nullopt;
    return out;
}

inline std::string waiting_shares_path(const std::string& store_dir) { return store_dir + ".waiting"; }

// The most rows of the file. Derived: the receipts that the pool's chain can place while a block height is open (P-09's
// default, relay_horizons), and `queued`, the most submits that can wait unhashed at a stop (StratumListener::queue_most).
// The caller gives the queue of the listener's defaults, never of a flag: a file is read by a later start, whose flags can
// be others.
inline constexpr std::uint64_t waiting_rows_most(const LaneParams& p, std::uint64_t queued) noexcept {
    return relay_horizons(p).pending_cap + queued;
}

class WaitingSharesFile {
public:
    WaitingSharesFile(std::string path, std::uint32_t chain_id, const RelayBuffers& buffers, const LaneParams& p,
                      std::uint64_t most_rows)
        : path_(std::move(path)), chain_id_(chain_id), buffers_(buffers), p_(p), most_rows_(most_rows) {}

    const std::string& path() const noexcept { return path_; }
    // The most bytes of the file: the head, most_rows rows of a height, a length and a frame of one body, the digest.
    std::uint64_t bytes_most() const noexcept {
        const std::uint64_t row = 8 + 4 + kFrameHeaderBytes + 1 + buffers_.receipt;
        return waiting_detail::kMagic.size() + 1 + 4 + 4 + most_rows_ * row + waiting_detail::kDigestBytes;
    }

    // The first `size` bytes of the file; none: they cannot be read.
    static std::optional<std::vector<std::uint8_t>> load(const std::string& path, std::size_t size) {
        std::ifstream f(path, std::ios::binary);
        std::vector<std::uint8_t> bytes(size);
        if (!f || !f.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())))
            return std::nullopt;
        return bytes;
    }

    // The rows of the file, read once at the start, before the store may be moved aside; no file: none. What cannot be read
    // as such a file is moved aside to `<file>.corrupt-<unix_s>` (-2, -3 ... if taken; nothing deleted), and the start goes
    // on without its shares: `why` says it. When it cannot be moved either it stays, and no write of this run replaces it.
    // One larger than bytes_most() is no such file, and no memory is taken for it; whatever the read throws, the memory it
    // could not get included, is a file that cannot be read, and no end of the start. `load`: as WaitingSharesFile::load.
    std::vector<WaitingShare> read(std::uint64_t unix_s, std::string& why) { return read(unix_s, why, &WaitingSharesFile::load); }
    template <class Load>
    std::vector<WaitingShare> read(std::uint64_t unix_s, std::string& why, Load&& load) {
        namespace fs = std::filesystem;
        why.clear();
        std::error_code ec;
        const fs::file_status st = fs::status(path_, ec);
        if (st.type() == fs::file_type::not_found) {
            read_ = true;
            return {};
        }
        std::optional<std::vector<WaitingShare>> rows;
        std::size_t skipped = 0;
        std::string cause;
        try {
            const std::uintmax_t size = fs::file_size(path_, ec);
            if (!ec && size > bytes_most()) {
                cause = " (" + std::to_string(size) + " bytes, more than such a file has)";
            } else if (!ec) {
                if (const std::optional<std::vector<std::uint8_t>> bytes = load(path_, static_cast<std::size_t>(size)))
                    rows = decode_waiting(*bytes, chain_id_, buffers_, p_, skipped);
            }
            if (rows)
                for (const WaitingShare& w : *rows) on_disk_.insert(w.id);
        } catch (const std::exception& e) {
            rows.reset();
            on_disk_.clear();
            cause = std::string(" (") + e.what() + ")";
        }
        if (!rows) {
            std::string aside = path_ + ".corrupt-" + std::to_string(unix_s);
            for (int k = 2; fs::exists(aside, ec) && k < 1000; ++k)
                aside = path_ + ".corrupt-" + std::to_string(unix_s) + "-" + std::to_string(k);
            std::error_code moved;
            fs::rename(path_, aside, moved);
            read_ = !moved;
            why = path_ + " cannot be read" + cause + ": " +
                  (moved ? "it stays there, and this node's next stop keeps no waiting share (" + moved.message() + ")"
                         : "moved aside to " + aside) +
                  "; the shares in it are NOT COUNTED";
            return {};
        }
        read_ = stands_ = true;
        if (skipped != 0)
            why = path_ + ": " + std::to_string(skipped) + " share(s) that this program does not read are NOT COUNTED";
        return std::move(*rows);
    }

    // The store was moved aside to `dir`: the file goes with it, into that directory. `rows`, what was read of it, is judged
    // by this run all the same, and is written here anew, for a start that ends before its ordered stop. The line that says
    // so; empty: there was no file.
    std::string move_along(const std::string& dir, const std::vector<WaitingShare>& rows) {
        if (!stands_) return {};
        const std::string to = (std::filesystem::path(dir) / "waiting_shares").string();
        std::error_code ec;
        std::filesystem::rename(path_, to, ec);
        if (ec) return path_ + " was not moved to " + to + " with its store: " + ec.message();
        stands_ = false;
        on_disk_.clear();
        const Kept k = rows.empty() ? Kept{} : write(rows);
        return path_ + " moved with its store to " + to + "; the shares read from it are judged by this start" +
               (k.why.empty() ? std::string() : "; " + k.why);
    }

    // The file replaced by `rows`, whole. `kept`, `not_kept`: which of them stand on the disk after it, the ones that a
    // write before put there and a failed one left there included. `why`: what failed, or what the file does not take
    // (most_rows); the stop goes on. No rows and no file: nothing is written.
    struct Kept {
        std::size_t kept = 0;
        std::size_t not_kept = 0;
        std::string why;
    };
    template <class Sys>
    Kept write(const std::vector<WaitingShare>& rows, Sys& sys) {
        Kept out;
        if (!read_) {
            out.why = path_ + " could not be read at the start: it stays as it is";
        } else if (!rows.empty() || stands_) {
            try {
                const std::vector<WaitingShare>* in = &rows;
                std::vector<WaitingShare> newest;  // with more rows than the file takes: those of the newest heights
                if (rows.size() > most_rows_) {
                    newest = rows;
                    std::stable_sort(newest.begin(), newest.end(),
                                     [](const WaitingShare& a, const WaitingShare& b) { return a.h > b.h; });
                    newest.resize(static_cast<std::size_t>(most_rows_));
                    in = &newest;
                    out.why = "the file takes " + std::to_string(most_rows_) + " shares: " +
                              std::to_string(rows.size() - newest.size()) + " of the oldest block heights are left out";
                }
                const std::vector<std::uint8_t> bytes = encode_waiting(chain_id_, *in);
                std::set<Hash32> ids;
                for (const WaitingShare& w : *in) ids.insert(w.id);
                const synced::SyncedFileResult r = synced::write_synced_file(path_, bytes.data(), bytes.size(), sys);
                if (r.in_place()) {
                    on_disk_ = std::move(ids);
                    stands_ = true;
                }
                if (!r.ok())
                    out.why += (out.why.empty() ? "cannot write " : "; cannot write ") + path_ + " (" + step_name(r.failed) +
                               synced::synced_file_errno_text(r.err) + ")";
            } catch (const std::exception& e) {
                out.why += (out.why.empty() ? "cannot write " : "; cannot write ") + path_ + ": " + e.what();
            }
        }
        for (const WaitingShare& w : rows) ++(on_disk_.count(w.id) != 0 ? out.kept : out.not_kept);
        return out;
    }
    Kept write(const std::vector<WaitingShare>& rows) {
        synced::SyncedFileSys sys;
        return write(rows, sys);
    }

private:
    static const char* step_name(synced::SyncedFileStep s) {
        switch (s) {
            case synced::SyncedFileStep::Open: return "open";
            case synced::SyncedFileStep::Write: return "write";
            case synced::SyncedFileStep::Sync: return "sync";
            case synced::SyncedFileStep::Close: return "close";
            case synced::SyncedFileStep::Rename: return "rename";
            case synced::SyncedFileStep::DirSync: return "sync of the directory: a power cut may bring the old file back";
            case synced::SyncedFileStep::None: break;
        }
        return "none";
    }

    std::string path_;
    std::uint32_t chain_id_ = 0;
    RelayBuffers buffers_;
    LaneParams p_;
    std::uint64_t most_rows_ = 0;  // waiting_rows_most
    bool read_ = false;         // this start read the file, or found none, or moved it aside: a write may replace it
    bool stands_ = false;       // a file of this node stands at path_
    std::set<Hash32> on_disk_;  // the shares in it
};

// The stop's line after the FIRST write, before the `claims` queued submits that claim a Monero block are hashed, which no
// time bounds: how many shares are on the disk, and why some are not, said now. Empty: all are, and no claim is queued.
inline std::string waiting_first_line(const WaitingSharesFile::Kept& k, std::size_t claims) {
    if (claims == 0 && k.why.empty()) return {};
    std::string s = "stop: " + std::to_string(k.kept) + " waiting own share(s) on the disk";
    if (!k.why.empty()) s += ", " + std::to_string(k.not_kept) + " NOT (" + k.why + ")";
    if (claims != 0) s += "; " + std::to_string(claims) + " queued submit(s) that claim a Monero block are hashed now";
    return s;
}

// The stop's line, after the last write; empty: nothing waited. `no_job`: queued submits whose job this node holds no more,
// or that came after their job was taken back for good.
inline std::string waiting_kept_line(const WaitingSharesFile::Kept& k, std::size_t no_job, const std::string& path) {
    if (k.kept + k.not_kept + no_job == 0 && k.why.empty()) return {};
    std::string s = "stop: own shares that wait: " + std::to_string(k.kept) + " kept for the next start in " + path + ", " +
                    std::to_string(k.not_kept) + " NOT KEPT";
    if (!k.why.empty()) s += " (" + k.why + ")";
    if (no_job != 0) s += "; " + std::to_string(no_job) + " queued submit(s) stale: their job is gone";
    return s;
}

}  // namespace c2pool::xmr::pathb
