// SPDX-License-Identifier: AGPL-3.0-or-later
// Compiled with -fno-rtti, as LevelDB is: a class derived from one of its
// classes refers to that class's type information otherwise.
#include "mweb_power_cut_env.hpp"

#include <leveldb/env.h>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <utility>

namespace mweb_state_test {
namespace {

class PowerCutEnv final : public leveldb::EnvWrapper, public PowerCut
{
public:
    PowerCutEnv() : leveldb::EnvWrapper(leveldb::Env::Default()) {}

    leveldb::Env* env() override { return this; }

    leveldb::Status NewWritableFile(const std::string& name, leveldb::WritableFile** file) override
    {
        leveldb::WritableFile* f = nullptr;
        const leveldb::Status s = target()->NewWritableFile(name, &f);
        if (!s.ok()) return s;
        m_files[name] = {0, 0};
        *file = new File(f, m_files[name]);
        return s;
    }
    leveldb::Status NewAppendableFile(const std::string& name, leveldb::WritableFile** file) override
    {
        leveldb::WritableFile* f = nullptr;
        const leveldb::Status s = target()->NewAppendableFile(name, &f);
        if (!s.ok()) return s;
        if (m_files.count(name) == 0) {
            uint64_t size = 0;
            target()->GetFileSize(name, &size);
            m_files[name] = {size, size};
        }
        *file = new File(f, m_files[name]);
        return s;
    }
    leveldb::Status RenameFile(const std::string& from, const std::string& to) override
    {
        const leveldb::Status s = target()->RenameFile(from, to);
        if (s.ok() && m_files.count(from) != 0) {
            m_files[to] = m_files[from];
            m_files.erase(from);
        }
        return s;
    }

    int cut() override
    {
        int lost = 0;
        for (const auto& f : m_files) {
            if (f.second.first == f.second.second || !std::filesystem::exists(f.first)) continue;
            std::filesystem::resize_file(f.first, f.second.second);
            ++lost;
        }
        m_files.clear();
        return lost;
    }

private:
    typedef std::pair<uint64_t, uint64_t> Sizes;   // written, synced
    class File final : public leveldb::WritableFile
    {
    public:
        File(leveldb::WritableFile* file, Sizes& sizes) : m_file(file), m_sizes(sizes) {}
        leveldb::Status Append(const leveldb::Slice& data) override
        {
            const leveldb::Status s = m_file->Append(data);
            if (s.ok()) m_sizes.first += data.size();
            return s;
        }
        leveldb::Status Close() override { return m_file->Close(); }
        leveldb::Status Flush() override { return m_file->Flush(); }
        leveldb::Status Sync() override
        {
            const leveldb::Status s = m_file->Sync();
            if (s.ok()) m_sizes.second = m_sizes.first;
            return s;
        }

    private:
        std::unique_ptr<leveldb::WritableFile> m_file;
        Sizes& m_sizes;
    };
    std::map<std::string, Sizes> m_files;   // node-based: the files keep references
};

class RefusedReadsEnv final : public leveldb::EnvWrapper, public RefusedReads
{
public:
    RefusedReadsEnv() : leveldb::EnvWrapper(leveldb::Env::Default()) {}

    leveldb::Env* env() override { return this; }
    void refuse() override { m_refuse = true; }

    leveldb::Status NewRandomAccessFile(const std::string& name, leveldb::RandomAccessFile** file) override
    {
        if (m_refuse) return leveldb::Status::IOError(name, "refused by the test");
        return target()->NewRandomAccessFile(name, file);
    }

private:
    std::atomic<bool> m_refuse{false};
};

} // namespace

std::unique_ptr<PowerCut> PowerCut::create() { return std::unique_ptr<PowerCut>(new PowerCutEnv()); }

std::unique_ptr<RefusedReads> RefusedReads::create()
{
    return std::unique_ptr<RefusedReads>(new RefusedReadsEnv());
}

} // namespace mweb_state_test
