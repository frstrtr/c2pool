// SPDX-License-Identifier: AGPL-3.0-or-later
#include "state_store_leveldb.hpp"

#include <leveldb/db.h>
#include <leveldb/iterator.h>
#include <leveldb/options.h>
#include <leveldb/slice.h>
#include <leveldb/status.h>
#include <leveldb/write_batch.h>

namespace ltc {
namespace mweb_check {
namespace {

leveldb::ReadOptions read_options()
{
    leveldb::ReadOptions o;
    o.verify_checksums = true;
    return o;
}

void append(leveldb::WriteBatch& batch, const std::vector<mweb::native::StateStore::Op>& ops)
{
    for (const auto& op : ops) {
        if (op.erase) {
            batch.Delete(op.key);
        } else {
            batch.Put(op.key, leveldb::Slice(reinterpret_cast<const char*>(op.value.data()), op.value.size()));
        }
    }
}

} // namespace

LevelDbStateStore::LevelDbStateStore(leveldb::DB* db) : m_db(db) {}
LevelDbStateStore::~LevelDbStateStore() = default;

std::unique_ptr<LevelDbStateStore> LevelDbStateStore::open(const std::string& dir, std::string& error,
                                                           leveldb::Env* env, bool* damaged)
{
    leveldb::Options o;
    o.create_if_missing = true;
    o.paranoid_checks = true;
    // Keys and values are hashes, points and proofs.
    o.compression = leveldb::kNoCompression;
    // LevelDB maps each open table file (2 MB) into the address space,
    // which the helper caps.
    o.max_open_files = 64;
    if (env != nullptr) o.env = env;
    leveldb::DB* db = nullptr;
    const leveldb::Status s = leveldb::DB::Open(o, dir, &db);
    if (!s.ok()) {
        error = s.ToString();
        if (damaged != nullptr) *damaged = s.IsCorruption();
        return nullptr;
    }
    return std::unique_ptr<LevelDbStateStore>(new LevelDbStateStore(db));
}

// Always false.
bool LevelDbStateStore::failed(const leveldb::Status& s)
{
    m_error = s.ToString();
    m_damaged = m_damaged || s.IsCorruption();
    return false;
}

LevelDbStateStore::Get LevelDbStateStore::get(const std::string& key, std::vector<uint8_t>& value)
{
    std::string bytes;
    const leveldb::Status s = m_db->Get(read_options(), key, &bytes);
    if (s.IsNotFound()) return Get::Missing;
    if (!s.ok()) {
        failed(s);
        return Get::Error;
    }
    value.assign(bytes.begin(), bytes.end());
    return Get::Found;
}

bool LevelDbStateStore::write(const std::vector<Op>& ops)
{
    leveldb::WriteBatch batch;
    append(batch, ops);
    leveldb::WriteOptions o;
    o.sync = true;
    const leveldb::Status s = m_db->Write(o, &batch);
    return s.ok() || failed(s);
}

bool LevelDbStateStore::replace_all(const std::vector<Op>& ops)
{
    leveldb::WriteBatch batch;
    const std::unique_ptr<leveldb::Iterator> it(m_db->NewIterator(read_options()));
    for (it->SeekToFirst(); it->Valid(); it->Next()) batch.Delete(it->key());
    if (!it->status().ok()) return failed(it->status());
    append(batch, ops);
    leveldb::WriteOptions o;
    o.sync = true;
    const leveldb::Status s = m_db->Write(o, &batch);
    return s.ok() || failed(s);
}

bool LevelDbStateStore::count(char prefix, uint64_t& n)
{
    leveldb::ReadOptions o = read_options();
    o.fill_cache = false;
    const std::unique_ptr<leveldb::Iterator> it(m_db->NewIterator(o));
    n = 0;
    const leveldb::Slice start(&prefix, 1);
    for (it->Seek(start); it->Valid() && it->key().starts_with(start); it->Next()) ++n;
    if (!it->status().ok()) return failed(it->status());
    return true;
}

} // namespace mweb_check
} // namespace ltc
