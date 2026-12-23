// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_launch.hpp
// The launch order (--pathb-launch): who may begin a pool's chain, and when.
//   A pool's chain begins once. Only a node with its owner's launch order may
//   begin it, and only on the launch day: while the pool's starting block (the
//   Monero block at H) is kLaunchDepthFirst to kLaunchDepthLast blocks deep on
//   the node's own Monero chain. Every other node at the first position waits
//   for the pool's chain and gives out no work.
//   launch_order is that decision, the one place it is made: it reads no flag,
//   file, clock or chain itself. A pool with a raw identity (test networks)
//   names its starting height only: there the order has no last depth, its
//   first is what the pool's first share needs (first_share_least: none on
//   regtest), and the age of the newest Monero block says nothing; every other
//   condition holds. launch_tip_recent is that age's rule, with its derivation:
//   the launch order alone reads it.
//
//   LaunchSignFile is the launch sign: a small file of fixed size beside the
//   store directory, one per network and pool id. It says whether this node
//   held a chain of the pool. At an empty start it says "not yet", written
//   before the listener starts; when the store first holds a carrier above the
//   first position, whoever made it, its value is changed in place, after the
//   store's batch and before a frame of that chain leaves the node. A node that
//   lost its store later finds the sign and does not begin a second chain.
//   The sign matters only while a launch order can count (launch_sign_needed):
//   there a sign that cannot be written ends the program; everywhere else the
//   node goes on without it and tries the write again.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <optional>
#include <string>
#include <system_error>
#include <utility>

#include "core/durable_file.hpp"
#include "impl/xmr/native/consensus/xmr_timestamp.hpp"  // CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT
#include "impl/xmr/pathb/pathb_pool_identity.hpp"

namespace c2pool::xmr::pathb {

// The launch day, in Monero blocks above the starting block: the order counts while the starting block is this deep,
// both ends included. No digest, frame or verdict reads either.
inline constexpr std::uint64_t kLaunchDepthFirst = 60;
inline constexpr std::uint64_t kLaunchDepthLast = 62;
static_assert(kLaunchDepthFirst == kGenesisMinDepth, "the launch day begins at the depth the pool identity needs");
static_assert(kLaunchDepthFirst <= kLaunchDepthLast);
static_assert(first_share_least(LaneNet::Mainnet) == kLaunchDepthFirst && first_share_least(LaneNet::Testnet) == kLaunchDepthFirst
                      && first_share_least(LaneNet::Stagenet) == kLaunchDepthFirst,
              "on its first day the pool's first share can stand on the newest Monero block");

// How deep the block at `height` is under the chain's best height `tip`.
constexpr std::uint64_t starting_block_depth(std::uint64_t tip, std::uint64_t height) noexcept {
    return tip >= height ? tip - height : 0;
}

// Is the newest Monero block of a synced view recent enough to be the network's? `tip_time`: its own timestamp; `now`: the
// node's clock, both in Unix seconds. "Synced" says only that the view is level with the Monero peers it is connected to;
// peers that are themselves behind the network do not say so, and the block's timestamp does.
//   The limit is Monero's own: CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT, 2 h, the distance that Monero allows between a block's
// timestamp and an honest clock; Monero reads it toward the future, this reads it toward the past. The newest block of the
// network is not further back than that, by Monero's own rules:
//   - a timestamp does not lie below the median of the last 60 timestamps (BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW). At one block
//     in 120 s (DIFFICULTY_TARGET_V2) that median is about 30 blocks back: one hour;
//   - so a block stamped at that lower end has one hour left until the next one comes, a block stamped rightly two hours.
//     One hour is 30 targets: no block comes in that time with a chance of e^-30.
// A clock that is wrong by some minutes takes or gives as many of those minutes. A block ahead of the clock is recent.
//   What is left: a view that stands at the launch day is taken for the network's for 2 h after its newest block, and for
// 4 h at worst, when that block's timestamp lies 2 h ahead, the most that a node accepts.
constexpr bool launch_tip_recent(std::uint64_t tip_time, std::uint64_t now) noexcept {
    return now <= tip_time || now - tip_time <= ::c2pool::xmr::native::CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT;
}

// What the node's own directory says about a chain of this pool it held before.
enum class LaunchSign : std::uint8_t {
    None,        // nothing: no sign, or the sign says "not yet"
    Held,        // the sign says that it held a chain of this pool
    Unreadable,  // the sign is there and cannot be read whole
    SetAside,    // a store of this pool was set aside beside the empty one
};

struct LaunchInputs {
    bool given = false;           // the owner's order
    bool first_position = false;  // the node's best tip is the first position
    LaunchSign sign = LaunchSign::None;
    bool synced = false;     // the node's Monero view is synced
    bool tip_recent = true;  // the newest block of that view is recent by the node's clock (launch_tip_recent)
    bool derived = false;  // the pool's identity is derived from the starting block (else: raw)
    // the starting block's depth; none: no Monero tip, or (derived) the starting block is not on the node's Monero chain
    std::optional<std::uint64_t> depth;
    std::uint64_t first_least = kGenesisMinDepth;  // first_share_least of the pool's network
    bool peer_tip = false;  // a connected peer names a best tip this node does not hold
};

// Counts, or the first reason why the order does not count.
enum class LaunchReason : std::uint8_t {
    Counts,
    NotGiven,
    NotFirstPosition,
    SignHeld,
    SignUnreadable,
    StoreSetAside,
    NotSynced,
    TipOld,
    BlockNotHeld,
    TooEarly,
    TooLate,
    PeerTip,
};

inline LaunchReason launch_order(const LaunchInputs& in) noexcept {
    if (!in.given) return LaunchReason::NotGiven;
    if (!in.first_position) return LaunchReason::NotFirstPosition;
    if (in.sign == LaunchSign::Held) return LaunchReason::SignHeld;
    if (in.sign == LaunchSign::Unreadable) return LaunchReason::SignUnreadable;
    if (in.sign == LaunchSign::SetAside) return LaunchReason::StoreSetAside;
    if (!in.synced) return LaunchReason::NotSynced;
    if (in.derived) {
        if (!in.tip_recent) return LaunchReason::TipOld;  // synced with peers that are behind themselves
        if (!in.depth) return LaunchReason::BlockNotHeld;
        if (*in.depth < kLaunchDepthFirst) return LaunchReason::TooEarly;
        if (*in.depth > kLaunchDepthLast) return LaunchReason::TooLate;
    } else if (in.depth && *in.depth < in.first_least) {
        return LaunchReason::TooEarly;  // no Monero block yet that the pool's first share may stand on
    }
    if (in.peer_tip) return LaunchReason::PeerTip;
    return LaunchReason::Counts;
}

// Can an order that does not count for this reason count again while the node runs on at the first position? The reasons
// that pass by themselves: the Monero view syncs, a newer Monero block comes, the starting block gets deeper, the peer that
// names a chain leaves (or its chain arrives). The others do not: the launch day is over, the starting block left the
// node's Monero chain, and what the start fixed (the flag, the sign, a store set aside) or what is true above the first
// position only.
constexpr bool launch_can_count_again(LaunchReason r) noexcept {
    switch (r) {
        case LaunchReason::Counts:
        case LaunchReason::NotSynced:
        case LaunchReason::TipOld:
        case LaunchReason::TooEarly:
        case LaunchReason::PeerTip: return true;
        case LaunchReason::NotGiven:
        case LaunchReason::NotFirstPosition:
        case LaunchReason::SignHeld:
        case LaunchReason::SignUnreadable:
        case LaunchReason::StoreSetAside:
        case LaunchReason::BlockNotHeld:
        case LaunchReason::TooLate: return false;
    }
    return false;
}

// Must the launch sign be written before the node goes on? Only where an order can count: the node has its owner's
// order, and the starting block is not known to lie more than kLaunchDepthLast blocks deep. `derived` and `depth` as in
// LaunchInputs: a raw identity has no last depth, and a depth that is not known is not past the last one.
constexpr bool launch_sign_needed(bool given, bool derived, const std::optional<std::uint64_t>& depth) noexcept {
    return given && !(derived && depth.has_value() && *depth > kLaunchDepthLast);
}

// The reason in words, for the log and the status.
inline std::string launch_reason_text(LaunchReason r) {
    switch (r) {
        case LaunchReason::Counts: return "the launch order counts";
        case LaunchReason::NotGiven: return "no launch order on this node";
        case LaunchReason::NotFirstPosition: return "this node holds a chain of this pool";
        case LaunchReason::SignHeld:
            return "the launch order does not count: this node held a chain of this pool before";
        case LaunchReason::SignUnreadable:
            return "the launch order does not count: this node's launch sign cannot be read whole";
        case LaunchReason::StoreSetAside:
            return "the launch order does not count: a store of this pool was set aside here";
        case LaunchReason::NotSynced: return "the launch order waits: the Monero view is not synced";
        case LaunchReason::TipOld:
            return "the launch order waits: the newest Monero block this node holds is more than " +
                   std::to_string(::c2pool::xmr::native::CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT) +
                   " s old by this node's clock: the monerod it connects to may itself be behind the network, or the clock "
                   "is wrong";
        case LaunchReason::BlockNotHeld:
            return "the launch order does not count: the starting block is not among this node's Monero rows, or another "
                   "block stands there";
        case LaunchReason::TooEarly:
            return "the launch order waits: the starting block is less than " + std::to_string(kLaunchDepthFirst) +
                   " blocks deep";
        case LaunchReason::TooLate:
            return "the launch order does not count: the starting block is more than " + std::to_string(kLaunchDepthLast) +
                   " blocks deep";
        case LaunchReason::PeerTip: return "the launch order waits: a peer names a chain of this pool";
    }
    return "?";
}

// The launch sign's name: one per network and pool id, beside the store directory (as the relay's peer book).
inline std::string launch_sign_file_name(std::uint8_t network, const std::string& pool_id_hex) {
    return "launch_sign_" + std::to_string(network) + "_" + pool_id_hex.substr(0, 16) + ".txt";
}

class LaunchSignFile {
public:
    // `file`: the sign's path; `store_dir`: the pool's store directory, whose set-aside siblings are looked for. Both
    // are read here, once per start: later only this object changes the sign.
    LaunchSignFile(const std::filesystem::path& file, std::uint8_t network, std::string pool_id_hex,
                   const std::filesystem::path& store_dir)
        : path_(file.string()), dir_(file.parent_path().string()), network_(network), pool_(std::move(pool_id_hex)) {
        read();
        find_set_aside(store_dir);
    }

    LaunchSign sign() const noexcept {
        if (state_ == State::Held) return LaunchSign::Held;
        if (state_ == State::Unreadable) return LaunchSign::Unreadable;
        return set_aside_.empty() ? LaunchSign::None : LaunchSign::SetAside;
    }
    const std::string& path() const noexcept { return path_; }
    // Why the last write was refused, or why the file could not be read whole.
    const std::string& why() const noexcept { return why_; }

    // An empty start: the sign says "not yet", durable when this returns true. A sign that says more, or cannot be read,
    // stays as it is. False: not written (why()).
    bool not_yet() { return state_ == State::Held || state_ == State::Unreadable || put(false); }
    // The store holds a carrier above the first position: the sign says "held", durable when this returns true. False:
    // not written (why()). A sign that says so already is not written again: a write that adds nothing stops no node.
    bool held() { return state_ == State::Held || put(true); }

    // The log's line for a sign that is not None: which one it is, and why the order does not count.
    std::string line() const {
        switch (sign()) {
            case LaunchSign::None: return "";
            case LaunchSign::Held:
                return "the launch order does not count: " + path_ + " says that this node held a chain of this pool before";
            case LaunchSign::Unreadable:
                return "the launch order does not count: " + path_ + " cannot be read whole (" + why_ + ")";
            case LaunchSign::SetAside:
                return "the launch order does not count: a store of this pool was set aside beside the empty one, at " +
                       set_aside_;
        }
        return "";
    }

private:
    enum class State : std::uint8_t { Absent, NotYet, Held, Unreadable };

    // The whole file. The two records differ in one byte, the value.
    std::string record(bool held) const {
        return "c2pool launch sign\nnetwork " + std::to_string(network_) + "\npool " + pool_ + "\nheld a chain: " +
               (held ? "1" : "0") + "\n";
    }

    void read() {
        std::error_code ec;
        if (!std::filesystem::exists(path_, ec)) {
            state_ = ec ? State::Unreadable : State::Absent;
            if (ec) why_ = ec.message();
            return;
        }
        // one byte more than a sign has: a longer file is no sign either
        const std::size_t size = record(true).size();
        std::string bytes(size + 1, '\0');
        errno = 0;
        std::FILE* f = std::fopen(path_.c_str(), "rb");
        const std::size_t n = f != nullptr ? std::fread(bytes.data(), 1, bytes.size(), f) : 0;
        const int e = f == nullptr || std::ferror(f) != 0 ? errno : 0;
        const bool whole = f != nullptr && std::ferror(f) == 0;
        if (f != nullptr) std::fclose(f);
        bytes.resize(n);
        if (whole && bytes == record(true)) {
            state_ = State::Held;
        } else if (whole && bytes == record(false)) {
            state_ = State::NotYet;
        } else {
            state_ = State::Unreadable;
            why_ = e != 0 ? std::generic_category().message(e)
                          : n < size ? "it is cut short" : "its text is not this pool's sign";
        }
    }

    // A store of this pool moved aside (xmr_pathb_store.hpp): <store dir>.corrupt-<unix s>.
    void find_set_aside(const std::filesystem::path& store_dir) {
        std::error_code ec;
        const std::string prefix = store_dir.filename().string() + ".corrupt-";
        for (std::filesystem::directory_iterator it(store_dir.parent_path(), ec), end; !ec && it != end; it.increment(ec))
            if (it->path().filename().string().rfind(prefix, 0) == 0) {
                set_aside_ = it->path().string();
                return;
            }
    }

    // A sign that can be read is changed in place and flushed: its name stands in its folder already. Any other, and one
    // whose change in place was refused, is replaced by a whole one, and the folder is flushed too; while that flush is
    // owed (whole_), each try makes a whole one again.
    bool put(bool held) {
        const std::string data = record(held);
        errno = 0;
        const bool changed = !whole_ && (state_ == State::NotYet || state_ == State::Held) && in_place(data);
        whole_ = !changed;
        const bool ok = changed || (core::durable_file::replace(path_, data) && sync_directory(dir_));
        if (!ok) {
            why_ = errno != 0 ? std::generic_category().message(errno) : "the write did not end";
            return false;
        }
        whole_ = false;
        state_ = held ? State::Held : State::NotYet;
        why_.clear();
        return true;
    }

    bool in_place(const std::string& data) const {
        std::FILE* f = std::fopen(path_.c_str(), "r+b");
        if (f == nullptr) return false;
        bool ok = std::fwrite(data.data(), 1, data.size(), f) == data.size() && std::fflush(f) == 0;
#if defined(_WIN32)
        ok = ok && core::durable_file::detail::sync_fd(::_fileno(f));
#else
        ok = ok && core::durable_file::detail::sync_fd(::fileno(f));
#endif
        const int e = errno;
        ok = std::fclose(f) == 0 && ok;
        if (!ok && e != 0) errno = e;
        return ok;
    }

    static bool sync_directory(const std::string& dir) {
#if defined(_WIN32)
        (void)dir;  // no directory handle to flush there
        return true;
#else
        const int fd = ::open(dir.empty() ? "." : dir.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        const bool ok = core::durable_file::detail::sync_fd(fd);
        core::durable_file::detail::close_fd(fd);
        return ok;
#endif
    }

    std::string path_, dir_;
    std::uint8_t network_ = 0;
    std::string pool_;
    State state_ = State::Absent;
    bool whole_ = false;  // a whole file was tried and its folder is not flushed
    std::string why_;
    std::string set_aside_;  // the first one found; empty: none
};

// The program's last words when the store holds a carrier and the sign could not say so (PathbNode::sign_refused).
inline std::string launch_sign_refused_line(const LaunchSignFile& f) {
    return "launch sign " + f.path() + " NOT WRITTEN: " + f.why() +
           ". The program ends: no carrier is sent and no work is given out. The store is good and is not marked as "
           "failed; the next start goes on from it and writes the sign first";
}

// The log's line for a sign that was not written on a node where no order can count (launch_sign_needed): once, not at
// every try. `given`: the node has the owner's order, and the starting block is past the launch day.
inline std::string launch_sign_owed_line(const LaunchSignFile& f, bool given) {
    return "launch sign " + f.path() + " not written: " + f.why() + ". The node goes on: " +
           (given ? "the starting block is more than " + std::to_string(kLaunchDepthLast) + " blocks deep"
                  : std::string("it has no launch order")) +
           ", so no order can count on it. It tries again at every carrier that extends its chain and says so once the "
           "sign is written";
}
// ... and the line for its write after that.
inline std::string launch_sign_written_line(const LaunchSignFile& f) {
    return "launch sign " + f.path() + " written: this node holds a chain of this pool";
}

}  // namespace c2pool::xmr::pathb
