// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/xmr_pathb_store.cpp
// The LevelDB binding of the Path B store (xmr_pathb_store.hpp).
// ---------------------------------------------------------------------------
#include "c2pool/v37/xmr/pathb/xmr_pathb_store.hpp"

#include <cstdint>
#include <filesystem>
#include <system_error>
#include <utility>
#include <vector>

#include <core/leveldb_store.hpp>

namespace c2pool::xmr::pathb {
namespace {

core::LevelDBOptions synced_options() {
    core::LevelDBOptions o;
    o.sync_writes = true;
    o.verify_checksums = true;
    o.paranoid_checks = true;
    // LevelDB's own block cache, no filter policy: core::LevelDBStore does not free the cache or the policy it creates
    o.block_cache_size = 0;
    o.bloom_filter_bits = 0;
    return o;
}

// The operations are buffered and written as one LevelDB WriteBatch at commit_sync.
class LevelDbBatch final : public PathbKvBatch {
public:
    explicit LevelDbBatch(core::LevelDBStore* db) : db_(db) {}
    void put(const std::string& k, const std::string& v) override { ops_.push_back(Op{false, k, v}); }
    void remove(const std::string& k) override { ops_.push_back(Op{true, k, {}}); }
    bool commit_sync() override {
        auto w = db_->create_batch();
        for (const Op& op : ops_) {
            if (op.remove)
                w.remove(op.key);
            else
                w.put(op.key, std::vector<std::uint8_t>(op.value.begin(), op.value.end()));
        }
        return w.commit_sync();
    }

private:
    struct Op {
        bool remove;
        std::string key;
        std::string value;
    };
    core::LevelDBStore* db_;
    std::vector<Op> ops_;
};

class LevelDbKv final : public PathbKv {
public:
    explicit LevelDbKv(const std::string& dir) : dir_(dir), db_(dir, synced_options()) {}
    bool open() { return db_.open(); }
    std::unique_ptr<PathbKvBatch> batch() override { return std::make_unique<LevelDbBatch>(&db_); }
    // core's get is false for an absent key and for a read error alike: a miss is
    // told apart by a scan from the key (the key present, or the scan failing, is
    // an error; the scan passing it by is absence).
    KvRead read(const std::string& k) override {
        KvRead out;
        std::vector<std::uint8_t> v;
        if (db_.get(k, v)) {
            out.status = KvRead::Status::Value;
            out.value.assign(v.begin(), v.end());
            return out;
        }
        bool present = false;
        const bool scanned = db_.for_each_prefix(k, [&](const std::string& key, const std::vector<std::uint8_t>&) {
            present = key == k;
            return false;
        });
        out.status = !scanned || present ? KvRead::Status::Error : KvRead::Status::Absent;
        return out;
    }
    bool for_each_prefix(const std::string& prefix,
                         const std::function<bool(const std::string&, const std::string&)>& fn) override {
        return db_.for_each_prefix(prefix, [&](const std::string& k, const std::vector<std::uint8_t>& v) {
            return fn(k, std::string(v.begin(), v.end()));
        });
    }
    std::optional<Room> room() override {
        std::error_code ec;
        const std::filesystem::space_info s = std::filesystem::space(dir_, ec);
        if (ec || s.available == static_cast<std::uintmax_t>(-1)) return std::nullopt;
        return Room{static_cast<std::uint64_t>(s.available), dir_};
    }

private:
    std::string dir_;
    core::LevelDBStore db_;
};

}  // namespace

std::unique_ptr<PathbKv> open_pathb_store(const std::string& dir) {
    auto kv = std::make_unique<LevelDbKv>(dir);
    if (!kv->open()) return nullptr;
    return kv;
}

bool store_readable(PathbKv& kv) {
    return kv.for_each_prefix("", [](const std::string&, const std::string&) { return true; });
}

std::unique_ptr<PathbKv> move_store_aside(std::unique_ptr<PathbKv> kv, const std::string& dir, std::uint64_t unix_s,
                                          std::string& moved, std::string& why) {
    kv.reset();  // LevelDB closed (its lock released) before the move
    namespace fs = std::filesystem;
    std::error_code ec;
    std::string to = dir + ".corrupt-" + std::to_string(unix_s);
    for (int k = 2; fs::exists(to, ec) && k < 1000; ++k) to = dir + ".corrupt-" + std::to_string(unix_s) + "-" + std::to_string(k);
    if (fs::exists(to, ec)) {
        why = "no free name beside " + dir;
        return nullptr;
    }
    fs::rename(dir, to, ec);
    if (ec) {
        why = "cannot move " + dir + " to " + to + ": " + ec.message();
        return nullptr;
    }
    moved = to;
    fs::create_directories(dir, ec);
    std::unique_ptr<PathbKv> fresh = open_pathb_store(dir);
    if (!fresh) why = "the empty store " + dir + " does not open";
    return fresh;
}

}  // namespace c2pool::xmr::pathb
