// SPDX-License-Identifier: AGPL-3.0-or-later
// libmw's database interface over a StateStore. Core's adapter for the same
// interface (mweb/mweb_db.h) needs its whole LevelDB wrapper.
#pragma once

#include "mweb_state.hpp"

#include <mw/interfaces/db_interface.h>
#include <mw/mmr/MMRInfo.h>
#include <mw/models/tx/UTXO.h>
#include <streams.h>
#include <version.h>

#include <exception>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace ltc {
namespace mweb {
namespace native {

// libmw's three tables (db/CoinDB.cpp, db/MMRInfoDB.cpp; mmr/PMMR.cpp and
// CoinsViewDB.cpp for the leaves, which are written and not read here).
constexpr char kOutputTable = 'U';
constexpr char kLeafTable = 'O';
constexpr char kFilesTable = 'M';
// Every key of the state's own rows starts with this.
constexpr char kOwnRows = 'c';

class StateBatch final : public mw::DBBatch
{
public:
    explicit StateBatch(StateStore& store) : m_store(store) {}

    void Write(const std::string& key, const std::vector<uint8_t>& value) final
    {
        StateStore::Op op;
        op.key = key;
        op.value = value;
        m_ops.push_back(std::move(op));
    }
    void Erase(const std::string& key) final
    {
        StateStore::Op op;
        op.erase = true;
        op.key = key;
        m_ops.push_back(std::move(op));
    }
    void Commit() final
    {
        if (!m_store.write(m_ops)) throw std::runtime_error("the store refused a batch");
        m_ops.clear();
    }

private:
    StateStore& m_store;
    std::vector<StateStore::Op> m_ops;
};

class StateDb final : public mw::DBWrapper
{
public:
    explicit StateDb(StateStore& store) : m_store(store) {}

    // libmw reads inside noexcept functions and knows only found and not
    // found. A failed read is kept in failed(); the state looks at it
    // before it uses what libmw computed. libmw also decodes the row there,
    // and an exception would end the process at every start again, so a row
    // that does not decode is found here: not_a_row().
    bool Read(const std::string& key, std::vector<uint8_t>& value) const final
    {
        if (m_held != nullptr && key == m_held->m_key) {
            if (m_held->m_found) value = m_held->m_value;
            return m_held->m_found;
        }
        const StateStore::Get got = m_store.get(key, value);
        if (got == StateStore::Get::Error) m_failed = true;
        if (got != StateStore::Get::Found) return false;
        if (!decodes(key, value)) {
            m_failed = true;
            m_not_a_row = true;
            return false;
        }
        return true;
    }

    // One row as read when this was made: while it lives, libmw is given
    // that answer and cannot meet a failed read of the row.
    class Held
    {
    public:
        Held(StateDb& db, std::string key) : m_db(db), m_key(std::move(key))
        {
            m_found = db.Read(m_key, m_value);
            if (db.failed()) throw std::runtime_error("the store failed a read");
            db.m_held = this;
        }
        ~Held() { m_db.m_held = nullptr; }
        Held(const Held&) = delete;
        Held& operator=(const Held&) = delete;

    private:
        friend class StateDb;
        StateDb& m_db;
        const std::string m_key;
        std::vector<uint8_t> m_value;
        bool m_found = false;
    };

    // Used by libmw's DeleteAll only, which nothing here calls.
    std::unique_ptr<mw::DBIterator> NewIterator() final
    {
        throw std::logic_error("the state store has no iterator");
    }
    std::unique_ptr<mw::DBBatch> CreateBatch() final
    {
        return std::unique_ptr<mw::DBBatch>(new StateBatch(m_store));
    }

    bool failed() const noexcept { return m_failed; }
    bool not_a_row() const noexcept { return m_not_a_row; }

private:
    template <typename T>
    static bool decodes_as(const std::vector<uint8_t>& value)
    {
        try {
            T item;
            CDataStream(value, SER_DISK, PROTOCOL_VERSION) >> item;   // as libmw's Database::Get
            return true;
        } catch (const std::exception&) {
            return false;
        }
    }
    static bool decodes(const std::string& key, const std::vector<uint8_t>& value)
    {
        switch (key.front()) {
        case kOutputTable: return decodes_as<UTXO>(value);
        case kLeafTable: return decodes_as<std::vector<uint8_t>>(value);
        case kFilesTable: return decodes_as<MMRInfo>(value);
        case kOwnRows: return true;   // read_row() looks at them
        default: return false;        // no table known here
        }
    }

    StateStore& m_store;
    mutable bool m_failed = false;
    mutable bool m_not_a_row = false;
    const Held* m_held = nullptr;
};

} // namespace native
} // namespace mweb
} // namespace ltc
