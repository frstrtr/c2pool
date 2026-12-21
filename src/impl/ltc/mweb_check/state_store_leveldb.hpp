// SPDX-License-Identifier: AGPL-3.0-or-later
// The LevelDB store under the MWEB state (../mweb_native/mweb_state.hpp).
// LevelDB and the standard library only: it links into the helper, which
// holds no c2pool code.
#pragma once

#include "../mweb_native/mweb_state.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace leveldb {
class DB;
class Status;
class Env;
} // namespace leveldb

namespace ltc {
namespace mweb_check {

class LevelDbStateStore final : public mweb::native::StateStore
{
public:
    // Opens or creates the database in `dir`. Null on a failure, with
    // LevelDB's text in `error`. `env` is LevelDB's own when null. `damaged`:
    // the files are there and wrong.
    static std::unique_ptr<LevelDbStateStore> open(const std::string& dir, std::string& error,
                                                   leveldb::Env* env = nullptr, bool* damaged = nullptr);
    ~LevelDbStateStore() override;

    Get get(const std::string& key, std::vector<uint8_t>& value) override;
    bool write(const std::vector<Op>& ops) override;
    bool replace_all(const std::vector<Op>& ops) override;
    bool count(char prefix, uint64_t& n) override;

    // LevelDB's text for the last call that failed.
    const std::string& last_error() const noexcept { return m_error; }

    // A call failed on stored bytes that are wrong.
    bool damaged() const noexcept { return m_damaged; }

private:
    explicit LevelDbStateStore(leveldb::DB* db);

    std::unique_ptr<leveldb::DB> m_db;
    bool failed(const leveldb::Status& s);

    std::string m_error;
    bool m_damaged = false;
};

} // namespace mweb_check
} // namespace ltc
