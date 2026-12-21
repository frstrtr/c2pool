// SPDX-License-Identifier: AGPL-3.0-or-later
// LevelDB's files as they would be after a power cut: what it did not sync
// is not there.
#pragma once

#include <memory>

namespace leveldb {
class Env;
}

namespace mweb_state_test {

class PowerCut
{
public:
    static std::unique_ptr<PowerCut> create();
    virtual ~PowerCut() = default;

    // For the database; it must outlive it.
    virtual leveldb::Env* env() = 0;

    // With the database closed: every file it wrote through env() ends
    // where its last sync was. The number of files that got shorter.
    virtual int cut() = 0;
};

// LevelDB's own files, and a switch: from then on every table file it opens
// for reading fails with an I/O error, as a disk that refuses reads does.
class RefusedReads
{
public:
    static std::unique_ptr<RefusedReads> create();
    virtual ~RefusedReads() = default;

    // For the database; it must outlive it.
    virtual leveldb::Env* env() = 0;

    virtual void refuse() = 0;
};

} // namespace mweb_state_test
