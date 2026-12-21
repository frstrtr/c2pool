// SPDX-License-Identifier: AGPL-3.0-or-later
#include "mweb_tx.hpp"

#include <amount.h>
#include <coins.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <mweb/mweb_node.h>
#include <mweb/mweb_policy.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script_error.h>
#include <streams.h>
#include <tinyformat.h>
#include <validation.h>
#include <version.h>

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace ltc {
namespace mweb {
namespace native {
namespace {

template <typename Bytes>
Id to_id(const Bytes& in)
{
    Id out{};
    std::copy(in.begin(), in.end(), out.begin());
    return out;
}

bool read_tx(const uint8_t* data, size_t size, CTransactionRef& tx, std::string& why)
{
    try {
        const std::vector<unsigned char> bytes(data, data + size);
        VectorReader reader(SER_NETWORK, PROTOCOL_VERSION, bytes, 0);
        CMutableTransaction mtx;
        reader >> mtx;
        if (!reader.empty()) {
            why = "bytes after the transaction";
            return false;
        }
        tx = MakeTransactionRef(std::move(mtx));
        return true;
    } catch (const std::bad_alloc&) {
        throw;
    } catch (const std::exception& e) {
        why = e.what();
        return false;
    }
}

template <typename Result>
Result refused(const TxValidationState& state)
{
    Result r;
    r.status = TxStatus::Refused;
    r.core_class = static_cast<uint8_t>(state.GetResult());
    r.reason = state.GetRejectReason();
    r.detail = state.GetDebugMessage();
    return r;
}

// The part of PreChecks that looks at the transaction alone.
bool pre_checks(const CTransaction& tx, TxValidationState& state)
{
    if (!CheckTransaction(tx, state)) return false;
    std::string reason;
    if (!MWEB::Policy::CheckWeight(tx, reason)) return state.Invalid(TxValidationResult::TX_NOT_STANDARD, reason);
    if (!MWEB::Node::CheckTransaction(tx, state)) return false;
    if (tx.IsCoinBase()) return state.Invalid(TxValidationResult::TX_CONSENSUS, "coinbase");
    if (tx.IsHogEx()) return state.Invalid(TxValidationResult::TX_CONSENSUS, "hogex");
    if (!IsStandardTx(tx, DEFAULT_PERMIT_BAREMULTISIG, CFeeRate(DUST_RELAY_TX_FEE), reason))
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, reason);
    if (!tx.IsMWEBOnly()
        && ::GetSerializeSize(tx, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS | SERIALIZE_NO_MWEB)
            < MIN_STANDARD_TX_NONWITNESS_SIZE)
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "tx-size-small");
    return true;
}

// The created outputs' places: the MWEB part ends where the lock time, the
// last four bytes, starts. Each place is compared with the output.
std::vector<TxOutputPlace> places(const mw::Transaction& tx, const uint8_t* data, size_t size)
{
    size_t at = size - sizeof(uint32_t) - ::GetSerializeSize(tx, PROTOCOL_VERSION)
        + ::GetSerializeSize(tx.GetKernelOffset(), PROTOCOL_VERSION)
        + ::GetSerializeSize(tx.GetStealthOffset(), PROTOCOL_VERSION)
        + ::GetSerializeSize(tx.GetInputs(), PROTOCOL_VERSION) + ::GetSizeOfCompactSize(tx.GetOutputs().size());
    std::vector<TxOutputPlace> out;
    out.reserve(tx.GetOutputs().size());
    for (const Output& output : tx.GetOutputs()) {
        std::vector<uint8_t> bytes;
        CVectorWriter(SER_NETWORK, PROTOCOL_VERSION, bytes, 0, output);
        if (at > size || bytes.size() > size - at || !std::equal(bytes.begin(), bytes.end(), data + at))
            throw std::logic_error("an output is not at its place");
        TxOutputPlace place;
        place.id = to_id(output.GetOutputID().vec());
        place.offset = static_cast<uint32_t>(at);
        place.length = static_cast<uint32_t>(bytes.size());
        out.push_back(place);
        at += bytes.size();
    }
    return out;
}

TxFacts facts_of(const CTransaction& tx, const uint8_t* data, size_t size)
{
    TxFacts f;
    f.txid = to_id(tx.GetHash());
    f.wtxid = to_id(tx.GetWitnessHash());
    f.mweb_only = tx.IsMWEBOnly();
    f.has_pegout = tx.mweb_tx.HasPegOut();
    f.weight = GetTransactionWeight(tx);
    f.mweb_weight = tx.mweb_tx.GetMWEBWeight();
    const auto fee = tx.mweb_tx.GetFee();
    f.has_mweb_fee = static_cast<bool>(fee);
    if (fee) f.mweb_fee = *fee;
    for (const PegOutCoin& pegout : tx.mweb_tx.GetPegOuts())
        f.pegout_sigops += pegout.GetScriptPubKey().GetSigOpCount(false);
    f.lock_height = tx.mweb_tx.GetLockHeight();
    if (tx.HasMWEBTx()) {
        const mw::Transaction& part = *tx.mweb_tx.m_transaction;
        for (const Kernel& kernel : part.GetKernels()) f.kernel_ids.push_back(to_id(kernel.GetKernelID().vec()));
        for (const Input& input : part.GetInputs()) f.spent_ids.push_back(to_id(input.GetOutputID().vec()));
        f.outputs = places(part, data, size);
    }
    return f;
}

// validation.cpp, CScriptCheck: one input's script.
bool input_ok(const CTransaction& tx, unsigned int i, const PrecomputedTransactionData& txdata, unsigned int flags,
              ScriptError& error)
{
    const CTxOut& spent = txdata.m_spent_outputs[i];
    return VerifyScript(tx.vin[i].scriptSig, spent.scriptPubKey, &tx.vin[i].scriptWitness, flags,
                        TransactionSignatureChecker(&tx, i, spent.nValue, txdata), &error);
}

// validation.cpp, CheckInputScripts, without its caches and threads.
void run_scripts(const CTransaction& tx, const CCoinsViewCache& view, TxPolicy& r)
{
    std::vector<CTxOut> spent;
    spent.reserve(tx.vin.size());
    for (const CTxIn& in : tx.vin) spent.push_back(view.AccessCoin(in.prevout).out);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::move(spent));
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        ScriptError error = SCRIPT_ERR_UNKNOWN_ERROR, ignored;
        if (input_ok(tx, i, txdata, STANDARD_SCRIPT_VERIFY_FLAGS, error)) continue;
        const bool policy_only =
            input_ok(tx, i, txdata, STANDARD_SCRIPT_VERIFY_FLAGS & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS, ignored);
        r.script_class = static_cast<uint8_t>(policy_only ? TxValidationResult::TX_NOT_STANDARD
                                                          : TxValidationResult::TX_CONSENSUS);
        r.script_reason = strprintf(policy_only ? "non-mandatory-script-verify-flag (%s)"
                                                : "mandatory-script-verify-flag-failed (%s)", ScriptErrorString(error));
        return;
    }
    r.scripts_ok = true;
}

TxPolicy policy_of(const CTransaction& tx, const CCoinsViewCache& view, int64_t fee, bool taproot_active)
{
    TxValidationState state;
    if (!AreInputsStandard(tx, view, taproot_active)) {
        state.Invalid(TxValidationResult::TX_INPUTS_NOT_STANDARD, "bad-txns-nonstandard-inputs");
        return refused<TxPolicy>(state);
    }
    if (tx.HasWitness() && !IsWitnessStandard(tx, view)) {
        state.Invalid(TxValidationResult::TX_WITNESS_MUTATED, "bad-witness-nonstandard");
        return refused<TxPolicy>(state);
    }
    const int64_t sigops = GetTransactionSigOpCost(tx, view, STANDARD_SCRIPT_VERIFY_FLAGS);
    if (sigops > MAX_STANDARD_TX_SIGOPS_COST) {
        state.Invalid(TxValidationResult::TX_NOT_STANDARD, "bad-txns-too-many-sigops", strprintf("%d", sigops));
        return refused<TxPolicy>(state);
    }
    TxPolicy r;
    r.sigop_cost = sigops;
    // CTxMemPoolEntry::GetTxSize.
    r.vsize = GetVirtualTransactionSize(tx, sigops, DEFAULT_BYTES_PER_SIGOP);
    // CFeeRate multiplies the rate by 1000 (GetFeePerK) in an int64_t; without
    // an ordinary size its rate is 0.
    if (r.vsize > 0 && fee > std::numeric_limits<int64_t>::max() / 1'000'000 * r.vsize)
        throw std::invalid_argument("the fee is out of range for the size");
    const uint64_t mweb_weight = tx.mweb_tx.GetMWEBWeight();
    r.min_fee = CFeeRate(DEFAULT_MIN_RELAY_TX_FEE).GetTotalFee(r.vsize, mweb_weight);
    r.fee_per_kb = CFeeRate(fee, r.vsize, mweb_weight).GetFeePerK();
    run_scripts(tx, view, r);
    r.status = TxStatus::Ok;
    return r;
}

// `f`'s result, or a Fault with the exception's text.
template <typename Result, typename F>
Result guarded(F&& f) noexcept
{
    std::string why = "unknown exception";
    try {
        return f();
    } catch (const std::exception& e) {
        why = e.what();
    } catch (...) {
    }
    Result r;
    r.detail = std::move(why);
    return r;
}

} // namespace

TxCheck check_relay_tx(const uint8_t* data, size_t size) noexcept
{
    return guarded<TxCheck>([&] {
        TxCheck r;
        CTransactionRef tx;
        if (!read_tx(data, size, tx, r.detail)) {
            r.status = TxStatus::Refused;
            r.reason = kTxMalformed;
            return r;
        }
        TxValidationState state;
        if (!pre_checks(*tx, state)) return refused<TxCheck>(state);
        r.facts = facts_of(*tx, data, size);
        r.status = TxStatus::Ok;
        return r;
    });
}

TxPolicy check_tx_policy(const uint8_t* data, size_t size, const std::vector<TxCoin>& coins, int64_t fee,
                         bool taproot_active) noexcept
{
    return guarded<TxPolicy>([&] {
        static const ECCVerifyHandle verify_context;
        TxPolicy r;
        CTransactionRef tx;
        if (!read_tx(data, size, tx, r.detail)) return r;
        if (coins.size() != tx->vin.size()) throw std::invalid_argument("one coin for each ordinary input");
        if (!MoneyRange(fee)) throw std::invalid_argument("the fee is out of range");
        CCoinsView none;
        CCoinsViewCache view(&none);
        for (size_t i = 0; i < coins.size(); ++i) {
            const TxCoin& c = coins[i];
            // Core asserts on -1, its mark for a spent coin.
            if (!MoneyRange(c.value)) throw std::invalid_argument("a coin's value is out of range");
            const COutPoint& at = tx->vin[i].prevout;
            view.AddCoin(at, Coin(CTxOut(c.value, CScript(c.script.begin(), c.script.end())), /*nHeightIn=*/0, false, false),
                         /*possible_overwrite=*/false);
            // Core's code asserts that each coin is there; a coin no script
            // can spend is not kept (coins.cpp, AddCoin).
            if (view.AccessCoin(at).IsSpent()) throw std::invalid_argument("a coin that cannot be spent");
        }
        return policy_of(*tx, view, fee, taproot_active);
    });
}

} // namespace native
} // namespace mweb
} // namespace ltc
