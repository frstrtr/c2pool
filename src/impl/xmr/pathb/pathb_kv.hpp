// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/pathb_kv.hpp
// Path B, slice S4w-a: the key-value seam of the node's own store. A batch
// ends in commit_sync only (one synced write, applied whole or not at all);
// a read is a value, absent, or an error (an IO or checksum failure is never
// "absent"); a prefix scan returns false on an iterator or IO error, never
// "empty".
// The binding to a database is outside this tree (xmr_pathb_store).
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace c2pool::xmr::pathb {

class PathbKvBatch {
public:
    virtual ~PathbKvBatch() = default;
    virtual void put(const std::string& k, const std::string& v) = 0;
    virtual void remove(const std::string& k) = 0;
    virtual bool commit_sync() = 0;  // false: not written (torn / IO error)
};

struct KvRead {
    enum class Status : std::uint8_t { Absent, Value, Error };
    Status status = Status::Absent;
    std::string value;
};

class PathbKv {
public:
    virtual ~PathbKv() = default;
    virtual std::unique_ptr<PathbKvBatch> batch() = 0;
    virtual KvRead read(const std::string& k) = 0;
    // The value; nullopt when absent or unreadable.
    std::optional<std::string> get(const std::string& k) {
        KvRead r = read(k);
        if (r.status != KvRead::Status::Value) return std::nullopt;
        return std::move(r.value);
    }
    virtual bool for_each_prefix(const std::string& prefix,
                                 const std::function<bool(const std::string& k, const std::string& v)>& fn) = 0;
    // The free bytes that this program may use in the file system the store lies in, and the store's path; nullopt: not known.
    struct Room {
        std::uint64_t free = 0;
        std::string path;
    };
    virtual std::optional<Room> room() { return std::nullopt; }
};

}  // namespace c2pool::xmr::pathb
