// SPDX-License-Identifier: AGPL-3.0-or-later
// Litecoin Core's relay checks of one transaction, run by Core's own files
// (v0.21.5.8). Only standard-library types cross this boundary, as in
// mweb_native.hpp.
#pragma once

#include "mweb_native.hpp"

namespace ltc {
namespace mweb {
namespace native {

// Refused: Core's reject reason. Fault: no verdict on the transaction.
enum class TxStatus : uint8_t { Ok = 0, Refused = 1, Fault = 2 };

// Not Core's: the bytes are not exactly one transaction.
constexpr const char* kTxMalformed = "malformed";

struct TxOutputPlace {
    Id id{};
    uint32_t offset = 0;   // in the transaction's bytes
    uint32_t length = 0;
};

// What Core computes from the transaction alone.
struct TxFacts {
    Id txid{};                      // internal byte order
    Id wtxid{};
    bool mweb_only = false;         // no ordinary input and no ordinary output
    bool has_pegout = false;
    int64_t weight = 0;             // with the HogEx's share of peg-ins and peg-outs
    uint64_t mweb_weight = 0;
    bool has_mweb_fee = false;      // false: the kernels' fees leave the money range
    int64_t mweb_fee = 0;
    uint32_t pegout_sigops = 0;
    int32_t lock_height = 0;        // the highest of the kernels
    std::vector<Id> kernel_ids;     // in the order of the bytes, like the next two
    std::vector<Id> spent_ids;
    std::vector<TxOutputPlace> outputs;
};

struct TxCheck {
    TxStatus status = TxStatus::Fault;
    uint8_t core_class = 0;         // Core's TxValidationResult; 0 for kTxMalformed
    std::string reason;
    std::string detail;             // Core's debug text, or why there is no verdict
    TxFacts facts;                  // when Ok
};

// Core's MemPoolAccept::PreChecks from CheckTransaction to the minimum size,
// in its order (validation.cpp:580-626), with the standard rules on and
// Core's default settings. It needs no chain and no coins.
LTC_MWEB_NATIVE_API TxCheck check_relay_tx(const uint8_t* data, size_t size) noexcept;

// The coin of one ordinary input. The checks here read its output alone;
// its height and kind are for the state's check of the inputs.
struct TxCoin {
    int64_t value = 0;
    std::vector<uint8_t> script;
};

struct TxPolicy {
    // Standard inputs, standard witness, sigop cost (validation.cpp:735-765).
    TxStatus status = TxStatus::Fault;
    uint8_t core_class = 0;
    std::string reason;
    std::string detail;
    // When Ok:
    int64_t sigop_cost = 0;
    int64_t vsize = 0;
    int64_t min_fee = 0;            // Core's default minimum relay fee for this size
    int64_t fee_per_kb = 0;         // of `fee`, as CFeeRate gives it
    // The scripts under the standard flags (validation.cpp:981). Apart,
    // because two checks of the pool come before them.
    bool scripts_ok = false;
    uint8_t script_class = 0;
    std::string script_reason;
};

// `coins` are those of the ordinary inputs, in their order; `fee` is the
// transaction's whole fee. For a transaction that passed check_relay_tx.
LTC_MWEB_NATIVE_API TxPolicy check_tx_policy(const uint8_t* data, size_t size, const std::vector<TxCoin>& coins,
                                             int64_t fee, bool taproot_active) noexcept;

} // namespace native
} // namespace mweb
} // namespace ltc
