#pragma once

// Consensus script verification for embedded templates (LTC, DOGE).
//
// A thin wrapper over Bitcoin Core v27.2's script interpreter, vendored in
// src/btclibs (script/interpreter, pubkey, primitives/transaction; see
// src/btclibs/VENDOR.md). It answers one question the way litecoind and
// dogecoind do in CheckInputScripts: do the scriptSig and witness of input i
// satisfy the scriptPubKey of the coin it spends, under these consensus flags?
//
// This header carries no Bitcoin Core type, so a caller (the LTC/DOGE mempool)
// never sees legacy::CTransaction and pays for neither its headers nor its
// symbols. Everything here is plain bytes, integers and strings.
//
// Nothing calls this yet: it is the library half of the script-verification
// work, kept free of behaviour change. The per-coin flag tables are in
// impl/ltc/coin/script_flags.hpp and impl/doge/coin/script_flags.hpp.
//
// Hazards for callers:
//  - ok means the scripts pass, not that the tx is valid. It is not Core's
//    CheckTransaction (output values, MAX_MONEY, duplicate inputs, coinbase
//    shape) nor any contextual check (fees, locktime, BIP68, sigop limits);
//    the mempool keeps running its own.
//  - MWEB (LTC): a tx touching MWEB can pass here and still be invalid. A
//    peg-in output (OP_9 <32 bytes>) is valid only with a matching peg-in
//    kernel and the block's HogEx; a HogAddr output (OP_8 <32 bytes>, HogEx
//    output 0) is an unknown witness version, so spending it passes with no
//    signature. The LTC mempool must refuse MWEB-touching txs before or after
//    calling this (today: mempool_mweb_admission_test.cpp and
//    hogaddr_spend_guard_test.cpp pin those refusals).

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace core::coin {

/// Consensus script-verification flags. The values are Bitcoin Core's
/// SCRIPT_VERIFY_* bits (script_verify.cpp static_asserts each one against the
/// vendored interpreter), so a flag table written with these names IS the
/// daemon's GetBlockScriptFlags value. The interpreter also has policy-only
/// flags (STRICTENC, LOW_S, NULLFAIL, CLEANSTACK, ...); consensus tables never
/// set them, and verify_tx_scripts accepts any bit the interpreter knows.
namespace script_flags {
inline constexpr uint32_t NONE      = 0;
inline constexpr uint32_t P2SH      = 1u << 0;   // BIP16
inline constexpr uint32_t DERSIG    = 1u << 2;   // BIP66
inline constexpr uint32_t NULLDUMMY = 1u << 4;   // BIP147
inline constexpr uint32_t CLTV      = 1u << 9;   // BIP65 CHECKLOCKTIMEVERIFY
inline constexpr uint32_t CSV       = 1u << 10;  // BIP112 CHECKSEQUENCEVERIFY
inline constexpr uint32_t WITNESS   = 1u << 11;  // BIP141/143
inline constexpr uint32_t TAPROOT   = 1u << 17;  // BIP341/342
} // namespace script_flags

/// A ScriptError_t value of the vendored interpreter. 0 is SCRIPT_ERR_OK.
using ScriptErrorCode = int;
inline constexpr ScriptErrorCode kScriptErrOk = 0;
/// SCRIPT_ERR_UNKNOWN_ERROR: also what a refused request (see RequestError)
/// reports, because the interpreter never ran.
inline constexpr ScriptErrorCode kScriptErrUnknown = 1;

/// Core's ScriptErrorString() for a code ("No error", "Script evaluated
/// without error but finished with a false/empty top stack element", ...).
std::string script_error_string(ScriptErrorCode code);

/// Why the interpreter was not run at all. Every one of these is a reject: a
/// caller must never treat "could not check" as "checked".
enum class RequestError : uint8_t {
    none = 0,
    tx_deserialize,     ///< bytes are not one witness-serialized tx (MWEB data included)
    tx_size_mismatch,   ///< trailing bytes, or the tx does not re-serialize to the same bytes
    tx_input_index,     ///< input index >= vin.size()
    spent_output_count, ///< spent.size() != vin.size()
    invalid_flags,      ///< a combination Core asserts on (WITNESS or CLEANSTACK without P2SH, ...)
    unexpected_witness, ///< witness data while WITNESS is not in the flags (a block carrying it is
                        ///< "unexpected-witness" in ContextualCheckBlock)
    tx_vin_empty,       ///< no inputs ("bad-txns-vin-empty")
    tx_vout_empty,      ///< no outputs ("bad-txns-vout-empty")
};
const char* request_error_string(RequestError e);

/// The coin an input spends: its scriptPubKey and value (BIP143 and BIP341
/// sign the amount; BIP341 signs every input's coin).
struct SpentOutput {
    std::vector<uint8_t> script_pubkey;
    int64_t amount{0};
};

struct ScriptVerdict {
    bool ok{false};
    RequestError request{RequestError::none};
    /// Index of the first input that failed (inputs are checked in order and
    /// the check stops there, as Core does). Meaningless when ok.
    uint32_t failing_input{0};
    ScriptErrorCode error_code{kScriptErrUnknown};
    /// ScriptErrorString(error_code), or the request error text.
    std::string error;
};

/// Verify every input of one transaction.
///
/// `tx_bytes` is the witness serialization without MWEB data (Core
/// TX_WITH_WITNESS), parsed ONCE; `spent[i]` is the coin input i spends.
/// The signature checker gets every spent output (PrecomputedTransactionData
/// with BIP143 and BIP341 data) and MissingDataBehavior::FAIL, so a spend
/// whose data is missing fails instead of asserting.
/// Refused before any script runs (see RequestError): no inputs, no outputs,
/// and witness data when `flags` lacks WITNESS -- the interpreter ignores a
/// witness it is not told to check, but no block may carry one then.
ScriptVerdict verify_tx_scripts(std::span<const uint8_t> tx_bytes,
                                const std::vector<SpentOutput>& spent,
                                uint32_t flags);

/// Verify ONE input given only its own coin. Legacy and witness v0 spends need
/// nothing else. A Taproot (witness v1) signature signs every input's coin, so
/// here its sighash cannot be computed: a key-path spend, and a script-path
/// spend that checks a signature, fail with SCRIPT_ERR_SCHNORR_SIG_HASHTYPE.
/// A script-path spend that checks no signature (a hash lock, an OP_TRUE or
/// OP_SUCCESSx leaf, an unknown leaf version) needs no sighash and can return
/// OK here. Use verify_tx_scripts for Taproot spends.
/// The request refusals of verify_tx_scripts apply here too.
/// A refused request returns kScriptErrUnknown and, if `request` is set, why.
ScriptErrorCode verify_input_script(std::span<const uint8_t> tx_bytes,
                                    uint32_t input_index,
                                    std::span<const uint8_t> prevout_script_pubkey,
                                    int64_t amount,
                                    uint32_t flags,
                                    RequestError* request = nullptr);

} // namespace core::coin
