// SPDX-License-Identifier: AGPL-3.0-or-later
// Stands in for Litecoin Core's mweb/mweb_db.h when libmw's own tests are
// built here: the same two names, over the MWEB state's database adapter
// (state_db.hpp) and its LevelDB store instead of Core's LevelDB wrapper.
#pragma once

#include "../../../mweb_check/state_store_leveldb.hpp"
#include "../../../mweb_native/state_db.hpp"

#include <mw/interfaces/db_interface.h>

#include <ghc/filesystem.hpp>

#include <cstddef>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

// Core's class of this name is declared in the vendored dbwrapper.h, which
// other parts of this program see; this one keeps a name of its own.
#define CDBWrapper MwebCoreTestDb
class MwebCoreTestDb
{
public:
    MwebCoreTestDb(const ghc::filesystem::path& dir, size_t)
    {
        std::string why;
        m_store = ltc::mweb_check::LevelDbStateStore::open(dir.string(), why);
        if (!m_store) throw std::runtime_error(why);
    }
    ltc::mweb::native::StateStore& store() { return *m_store; }

private:
    std::unique_ptr<ltc::mweb_check::LevelDbStateStore> m_store;
};

namespace MWEB {

class DBWrapper : public mw::DBWrapper
{
public:
    explicit DBWrapper(MwebCoreTestDb* db) : m_db(db->store()) {}

    bool Read(const std::string& key, std::vector<uint8_t>& value) const final { return m_db.Read(key, value); }
    std::unique_ptr<mw::DBIterator> NewIterator() final { return m_db.NewIterator(); }
    std::unique_ptr<mw::DBBatch> CreateBatch() final { return m_db.CreateBatch(); }

private:
    ltc::mweb::native::StateDb m_db;
};

} // namespace MWEB
