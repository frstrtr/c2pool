// SPDX-License-Identifier: AGPL-3.0-or-later
// libmw's database interface over a StateStore. Core's adapter for the same
// interface (mweb/mweb_db.h) needs its whole LevelDB wrapper.
#pragma once

#include "mweb_state.hpp"

#include <mw/interfaces/db_interface.h>

#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace ltc {
namespace mweb {
namespace native {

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
    // before it uses what libmw computed.
    bool Read(const std::string& key, std::vector<uint8_t>& value) const final
    {
        if (m_held != nullptr && key == m_held->m_key) {
            if (m_held->m_found) value = m_held->m_value;
            return m_held->m_found;
        }
        const StateStore::Get got = m_store.get(key, value);
        if (got == StateStore::Get::Error) m_failed = true;
        return got == StateStore::Get::Found;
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

private:
    StateStore& m_store;
    mutable bool m_failed = false;
    const Held* m_held = nullptr;
};

} // namespace native
} // namespace mweb
} // namespace ltc
