#include <core/coin/script_verify.hpp>

// Only btclibs headers below: this TU must not see c2pool's global uint256 /
// HashWriter / ::Serialize (core/uint256.hpp, core/hash.hpp, core/pack.hpp).
// The vendored interpreter lives in namespace legacy for the same reason.
#include <btclibs/primitives/transaction.h>
#include <btclibs/script/interpreter.h>
#include <btclibs/script/script.h>
#include <btclibs/script/script_error.h>
#include <btclibs/serialize.h>
#include <btclibs/span.h>
#include <btclibs/streams.h>

#include <exception>
#include <optional>
#include <utility>

namespace core::coin {

namespace {

using legacy::CMutableTransaction;
using legacy::CTransaction;
using legacy::CTxOut;
using legacy::MissingDataBehavior;
using legacy::PrecomputedTransactionData;
using legacy::ScriptError;
using legacy::TransactionSignatureChecker;

// The public flag names are Core's bits, not a translation of them.
static_assert(script_flags::P2SH == legacy::SCRIPT_VERIFY_P2SH);
static_assert(script_flags::DERSIG == legacy::SCRIPT_VERIFY_DERSIG);
static_assert(script_flags::NULLDUMMY == legacy::SCRIPT_VERIFY_NULLDUMMY);
static_assert(script_flags::CLTV == legacy::SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY);
static_assert(script_flags::CSV == legacy::SCRIPT_VERIFY_CHECKSEQUENCEVERIFY);
static_assert(script_flags::WITNESS == legacy::SCRIPT_VERIFY_WITNESS);
static_assert(script_flags::TAPROOT == legacy::SCRIPT_VERIFY_TAPROOT);
static_assert(kScriptErrOk == legacy::SCRIPT_ERR_OK);
static_assert(kScriptErrUnknown == legacy::SCRIPT_ERR_UNKNOWN_ERROR);

// Every bit the interpreter defines (SCRIPT_VERIFY_END_MARKER is one past the
// highest flag).
constexpr uint32_t kKnownFlags = ((legacy::SCRIPT_VERIFY_END_MARKER - 1) << 1) - 1;

/// Flag sets the interpreter cannot be given. VerifyScript asserts that
/// WITNESS and CLEANSTACK come with P2SH (and CLEANSTACK with WITNESS), because
/// the other combinations are not soft forks of anything; in a build with
/// NDEBUG those asserts vanish and the result would be neither Core's nor a
/// defined one. libbitcoinconsensus refuses unknown bits the same way.
bool flags_acceptable(uint32_t flags)
{
    if (flags & ~kKnownFlags) return false;
    if ((flags & legacy::SCRIPT_VERIFY_WITNESS) && !(flags & legacy::SCRIPT_VERIFY_P2SH)) return false;
    if ((flags & legacy::SCRIPT_VERIFY_CLEANSTACK) &&
        (~flags & (legacy::SCRIPT_VERIFY_P2SH | legacy::SCRIPT_VERIFY_WITNESS))) return false;
    return true;
}

struct ParsedTx {
    std::optional<CTransaction> tx;
    RequestError error{RequestError::none};
};

/// Witness serialization, no MWEB extension (Core TX_WITH_WITNESS). A tx that
/// carries MWEB data (flag bit 8) or any other unknown optional data throws in
/// UnserializeTransaction and is refused here. The round-trip size check
/// refuses bytes the serializer would not produce (as the DASH C4 wrapper and
/// libbitcoinconsensus do).
ParsedTx parse_tx(std::span<const uint8_t> bytes)
{
    ParsedTx out;
    try {
        SpanReader reader{Span<const unsigned char>{bytes.data(), bytes.size()}};
        CMutableTransaction mtx;
        reader >> legacy::TX_WITH_WITNESS(mtx);
        if (!reader.empty()) {
            out.error = RequestError::tx_size_mismatch;
            return out;
        }
        out.tx.emplace(std::move(mtx));
    } catch (const std::exception&) {
        out.tx.reset();
        out.error = RequestError::tx_deserialize;
        return out;
    }
    if (legacy::GetSerializeSize(legacy::TX_WITH_WITNESS(*out.tx)) != bytes.size()) {
        out.tx.reset();
        out.error = RequestError::tx_size_mismatch;
    }
    return out;
}

/// Refusals that apply to every request once the tx parsed: a tx with no
/// inputs or no outputs (Core CheckTransaction), and witness data when WITNESS
/// is not in force. VerifyScript ignores a witness it is not told to check, so
/// such a tx would pass; a block carrying it is "unexpected-witness"
/// (ContextualCheckBlock), on Dogecoin always (segwit never activated).
RequestError structural_refusal(const CTransaction& tx, uint32_t flags)
{
    if (tx.vin.empty()) return RequestError::tx_vin_empty;
    if (tx.vout.empty()) return RequestError::tx_vout_empty;
    if (!(flags & legacy::SCRIPT_VERIFY_WITNESS) && tx.HasWitness()) return RequestError::unexpected_witness;
    return RequestError::none;
}

ScriptVerdict refused(RequestError e)
{
    ScriptVerdict v;
    v.ok = false;
    v.request = e;
    v.error_code = kScriptErrUnknown;
    v.error = request_error_string(e);
    return v;
}

/// One input, as Core's CScriptCheck::operator() runs it.
ScriptError run_input(const CTransaction& tx, unsigned int n_in, const CTxOut& prevout,
                      const PrecomputedTransactionData& txdata, uint32_t flags)
{
    ScriptError serror = legacy::SCRIPT_ERR_UNKNOWN_ERROR;
    try {
        const TransactionSignatureChecker checker(&tx, n_in, prevout.nValue, txdata, MissingDataBehavior::FAIL);
        if (legacy::VerifyScript(tx.vin[n_in].scriptSig, prevout.scriptPubKey, &tx.vin[n_in].scriptWitness,
                                 flags, checker, &serror)) {
            return legacy::SCRIPT_ERR_OK;
        }
    } catch (const std::exception&) {
        // EvalScript already turns its own exceptions into SCRIPT_ERR_UNKNOWN_ERROR;
        // anything reaching here (allocation failure) is a failed check, never a pass.
        return legacy::SCRIPT_ERR_UNKNOWN_ERROR;
    }
    return serror == legacy::SCRIPT_ERR_OK ? legacy::SCRIPT_ERR_UNKNOWN_ERROR : serror;
}

} // namespace

std::string script_error_string(ScriptErrorCode code)
{
    if (code < 0 || code >= legacy::SCRIPT_ERR_ERROR_COUNT) return "unknown error";
    return legacy::ScriptErrorString(static_cast<ScriptError>(code));
}

const char* request_error_string(RequestError e)
{
    switch (e) {
    case RequestError::none: return "ok";
    case RequestError::tx_deserialize: return "tx-deserialize";
    case RequestError::tx_size_mismatch: return "tx-size-mismatch";
    case RequestError::tx_input_index: return "tx-input-index";
    case RequestError::spent_output_count: return "spent-output-count";
    case RequestError::invalid_flags: return "invalid-flags";
    case RequestError::unexpected_witness: return "unexpected-witness";
    case RequestError::tx_vin_empty: return "tx-vin-empty";
    case RequestError::tx_vout_empty: return "tx-vout-empty";
    }
    return "unknown-request-error";
}

ScriptVerdict verify_tx_scripts(std::span<const uint8_t> tx_bytes,
                                const std::vector<SpentOutput>& spent,
                                uint32_t flags)
{
    if (!flags_acceptable(flags)) return refused(RequestError::invalid_flags);

    ParsedTx parsed = parse_tx(tx_bytes);
    if (!parsed.tx) return refused(parsed.error);
    const CTransaction& tx = *parsed.tx;
    if (const RequestError e = structural_refusal(tx, flags); e != RequestError::none) return refused(e);
    if (spent.size() != tx.vin.size()) return refused(RequestError::spent_output_count);

    std::vector<CTxOut> spent_outputs;
    spent_outputs.reserve(spent.size());
    for (const SpentOutput& s : spent) {
        spent_outputs.emplace_back(s.amount, CScript(s.script_pubkey.begin(), s.script_pubkey.end()));
    }
    // Core CheckInputScripts: txdata.Init(tx, std::move(spent_outputs)).
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::move(spent_outputs));

    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        const ScriptError err = run_input(tx, i, txdata.m_spent_outputs[i], txdata, flags);
        if (err != legacy::SCRIPT_ERR_OK) {
            ScriptVerdict v;
            v.ok = false;
            v.failing_input = i;
            v.error_code = err;
            v.error = legacy::ScriptErrorString(err);
            return v;
        }
    }
    ScriptVerdict v;
    v.ok = true;
    v.error_code = kScriptErrOk;
    v.error = legacy::ScriptErrorString(legacy::SCRIPT_ERR_OK);
    return v;
}

ScriptErrorCode verify_input_script(std::span<const uint8_t> tx_bytes,
                                    uint32_t input_index,
                                    std::span<const uint8_t> prevout_script_pubkey,
                                    int64_t amount,
                                    uint32_t flags,
                                    RequestError* request)
{
    auto refuse = [&](RequestError e) {
        if (request) *request = e;
        return kScriptErrUnknown;
    };
    if (request) *request = RequestError::none;
    if (!flags_acceptable(flags)) return refuse(RequestError::invalid_flags);

    ParsedTx parsed = parse_tx(tx_bytes);
    if (!parsed.tx) return refuse(parsed.error);
    const CTransaction& tx = *parsed.tx;
    if (const RequestError e = structural_refusal(tx, flags); e != RequestError::none) return refuse(e);
    if (input_index >= tx.vin.size()) return refuse(RequestError::tx_input_index);

    // As libbitcoinconsensus without spent outputs: BIP143 data is precomputed,
    // BIP341 data is not (a Taproot spend fails with MissingDataBehavior::FAIL).
    const PrecomputedTransactionData txdata(tx);
    const CTxOut prevout(amount, CScript(prevout_script_pubkey.data(),
                                          prevout_script_pubkey.data() + prevout_script_pubkey.size()));
    return run_input(tx, input_index, prevout, txdata, flags);
}

} // namespace core::coin
