// SPDX-License-Identifier: AGPL-3.0-or-later
// The MWEB state of one chain: unspent outputs, output MMR and leafset at
// the tip, with undo data below it (#2137, P3). Blocks are connected and
// undone by Litecoin Core's own code (mweb/mweb_node.cpp and libmw's coins
// view, v0.21.5.8, unmodified); this file adds what Core keeps in its
// block index: the tip's record and the undo records.
//
// Same boundary rule as mweb_native.hpp: standard-library types only, and
// open_state is the one function the libmw object exports for it.
#pragma once

#include "mweb_native.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace ltc {
namespace mweb {
namespace native {

// The key-value store under the state. The libmw object links no database;
// the caller brings one (../mweb_check/state_store_leveldb.hpp).
class StateStore
{
public:
    enum class Get { Found, Missing, Error };

    struct Op {
        bool erase = false;
        std::string key;
        std::vector<uint8_t> value;
    };

    virtual ~StateStore() = default;

    virtual Get get(const std::string& key, std::vector<uint8_t>& value) = 0;

    // One batch, applied in order: all of it or nothing, and on the disk
    // when this returns true.
    virtual bool write(const std::vector<Op>& ops) = 0;

    // The same, after every key in the store is erased, in the one batch.
    virtual bool replace_all(const std::vector<Op>& ops) = 0;

    // The number of keys that start with `prefix`.
    virtual bool count(char prefix, uint64_t& n) = 0;
};

// Consensus values of one network (Litecoin chainparams.cpp).
struct StateParams {
    uint32_t pin = 0;                       // height of the first MWEB block
    uint32_t pegout_feature_height = 0;     // #11 from this height
    uint32_t extradata_feature_height = 0;  // #12 from this height
    bool has_grandfathered = false;
    Id grandfathered_block{};               // internal byte order
    std::vector<Id> frozen_ids;             // as NetParams::frozen_id
    uint32_t undo_depth = 288;              // undo records kept below the tip
};

struct StateTip {
    bool present = false;       // false: the store holds no state
    Id hash{};                  // block hash, internal byte order
    int32_t height = -1;
    Id hogex_txid{};            // zero before the first MWEB block
    int64_t amount = 0;         // the HogEx's first output
    bool has_header = false;    // false before the first MWEB block
    Id mweb_header_hash{};
    uint64_t num_outputs = 0;   // outputs ever created
    int32_t flushed_height = -1;
};

enum class StateStatus {
    Ok,
    NotNext,       // connect: the previous hash or height is not the tip's;
                   // disconnect: the hash is not the tip's
    BadCopy,       // this copy of the block is wrong; another may connect
    Consensus,     // a rule fails in every copy of the block
    NoUndoData,    // disconnect: no undo record for the tip
    UndoFailed,    // disconnect: libmw refused the undo data
    BadState,      // the stored state is wrong; it has to be built again
    Fatal,         // a flush or the store failed: the object cannot be used
                   // any more, the last flush on the disk can
};

struct StateResult {
    StateStatus status = StateStatus::Fatal;
    std::string reason;   // Core's reject reason, or one of this file's
    std::string detail;   // libmw's text, if any
};

struct StateCounts {
    uint64_t connects = 0;
    uint64_t disconnects = 0;
    uint64_t flushes = 0;
    uint64_t failures = 0;         // connect and disconnect, any status but Ok
    uint64_t unspent = 0;          // unspent outputs at the tip
    uint32_t undo_records = 0;     // disconnects possible from the tip
    uint32_t file_index = 0;       // libmw's MMR file number
};

// Not thread-safe. A call that returns Fatal leaves the object unusable, and
// so does BadState with the reason "stored-row" (a row of the store is not
// what it has to be); every other failure leaves the state as it was.
class MwebState
{
public:
    virtual ~MwebState() = default;

    // Makes an empty store into the state before the first MWEB block:
    // `height` is pin - 1 and `hash` that block's hash.
    virtual StateResult start(const Id& hash, int32_t height) noexcept = 0;

    // One whole block, with its extension block, in the network format.
    virtual StateResult connect(const Id& hash, const Id& prev_hash, int32_t height,
                                const uint8_t* data, size_t size) noexcept = 0;

    virtual StateResult disconnect(const Id& hash) noexcept = 0;

    // The state and the undo records on the disk. Ok when nothing changed
    // since the last one.
    virtual StateResult flush() noexcept = 0;

    // Compares the state with its tip's block: the roots and the output
    // count with the header, the tip record with the block's HogEx, and
    // the number of stored outputs with the leafset. Flushes. BadState
    // names the part that differs.
    virtual StateResult self_check(const uint8_t* tip_block, size_t size) noexcept = 0;

    virtual StateTip tip() const noexcept = 0;
    virtual StateCounts counts() const noexcept = 0;

    // Is the output unspent at the tip? -1: the store failed, or the row is
    // not an output.
    virtual int has_output(const Id& output_id) const noexcept = 0;
};

// Opens the state in `dir` (libmw's MMR files) and `store`, and compares
// its roots and output count with the stored header. Null on a failure,
// with the reason in `result`. An empty store gives a state without a tip:
// call start(). `store` must outlive the state.
LTC_MWEB_NATIVE_API std::unique_ptr<MwebState> open_state(const std::string& dir, StateStore& store,
                                                          const StateParams& params,
                                                          StateResult* result) noexcept;

// The node hash that stands for "not known" in a state built from LIP-0006
// segments: 32 bytes of 0xff.
constexpr uint8_t kUnknownNodeByte = 0xff;

} // namespace native
} // namespace mweb
} // namespace ltc
