// Script-interpreter vectors from the daemons c2pool replaces, run through the
// Bitcoin Core v27.2 interpreter vendored in src/btclibs (VENDOR.md).
//
// The proof that one interpreter serves both coins is these vectors, not an
// argument: Litecoin Core master's and Dogecoin Core v1.14.9's own
// script_tests.json / tx_valid.json / tx_invalid.json / sighash.json
// (vectors/README.md) must give, through the vendored code, the verdict and the
// script error each daemon's own test suite asserts. The loops are ports of
// the daemons' script_tests.cpp (script_json_test + DoTest),
// transaction_tests.cpp (tx_valid / tx_invalid) and sighash_tests.cpp
// (sighash_from_data). Every vector is ALSO run through the c2pool wrapper
// (core::coin::verify_tx_scripts, the API the mempool will call) as raw tx
// bytes plus spent outputs, which must agree with the direct interpreter call.
//
// BIP341's wallet vectors (Bitcoin Core v27.2 bip341_wallet_vectors.json)
// cover Taproot key-path spends, which the 0.21-era Litecoin set predates.
//
// This TU includes btclibs headers only (no core/ c2pool headers): c2pool's
// global uint256 / ::Serialize must not meet the vendored legacy:: types.

#include <core/coin/script_verify.hpp>

#include <btclibs/core_io.h>
#include <btclibs/hash.h>
#include <btclibs/primitives/transaction.h>
#include <btclibs/pubkey.h>
#include <btclibs/script/interpreter.h>
#include <btclibs/script/script.h>
#include <btclibs/script/script_error.h>
#include <btclibs/serialize.h>
#include <btclibs/span.h>
#include <btclibs/streams.h>
#include <btclibs/uint256.h>
#include <btclibs/util/strencodings.h>

#include <nlohmann/json.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#ifndef C2POOL_SCRIPT_VECTORS_DIR
#error "C2POOL_SCRIPT_VECTORS_DIR must point at src/impl/ltc/test/vectors"
#endif

namespace {

using legacy::CAmount;
using legacy::CMutableTransaction;
using legacy::COutPoint;
using legacy::CTransaction;
using legacy::CTxIn;
using legacy::CTxOut;
using legacy::MissingDataBehavior;
using legacy::MutableTransactionSignatureChecker;
using legacy::PrecomputedTransactionData;
using legacy::ScriptError;
using legacy::SigVersion;
using legacy::TransactionSignatureChecker;
using nlohmann::json;

/// One daemon tree the vectors come from. MAX_MONEY is the coin's own
/// (amount.h): it bounds CheckTransaction's output-value rules. `core_0_14`
/// marks Dogecoin's Bitcoin Core 0.14 test tree (its ParseScript and the two
/// later Core changes below).
struct Source {
    const char* name;
    CAmount max_money;
    bool core_0_14;
};
const Source kLitecoin{"litecoin", CAmount{84000000} * 100000000, false};
const Source kDogecoin{"dogecoin", CAmount{10000000000} * 100000000, true};

/// The test-input parser of the vectors' own tree (core_read.cpp ParseScript).
/// Litecoin's (0.21) and btclibs' refuse decimal literals outside
/// +-0xFFFFFFFF; Dogecoin's (0.14) reads any int64 with atoi64 and pushes it
/// with CScript::operator<<(int64_t). Every other token is parsed the same way
/// by both, so it is handed to btclibs' ParseScript one word at a time.
CScript parse_script(const Source& src, const std::string& s)
{
    if (!src.core_0_14) return ParseScript(s);
    CScript result;
    std::stringstream words(s);
    std::string w;
    while (words >> w) {
        const bool digits = !w.empty() && std::all_of(w.begin(), w.end(), ::IsDigit);
        const bool neg = w.size() > 1 && w.front() == '-' && std::all_of(w.begin() + 1, w.end(), ::IsDigit);
        if (digits || neg) {
            result << static_cast<int64_t>(std::strtoll(w.c_str(), nullptr, 10));
        } else {
            const CScript part = ParseScript(w);
            result.insert(result.end(), part.begin(), part.end());
        }
    }
    return result;
}

json load_vectors(const std::string& dir, const std::string& file)
{
    const std::string path = std::string(C2POOL_SCRIPT_VECTORS_DIR) + "/" + dir + "/" + file;
    std::ifstream in(path);
    if (!in) throw std::runtime_error("cannot open " + path);
    return json::parse(in);
}

/// Bitcoin Core v27.2 transaction_tests.cpp mapFlagNames: every flag the
/// interpreter has (a superset of the 0.14 and 0.21 tables).
const std::map<std::string, uint32_t>& flag_names()
{
    static const std::map<std::string, uint32_t> names{
        {"P2SH", legacy::SCRIPT_VERIFY_P2SH},
        {"STRICTENC", legacy::SCRIPT_VERIFY_STRICTENC},
        {"DERSIG", legacy::SCRIPT_VERIFY_DERSIG},
        {"LOW_S", legacy::SCRIPT_VERIFY_LOW_S},
        {"SIGPUSHONLY", legacy::SCRIPT_VERIFY_SIGPUSHONLY},
        {"MINIMALDATA", legacy::SCRIPT_VERIFY_MINIMALDATA},
        {"NULLDUMMY", legacy::SCRIPT_VERIFY_NULLDUMMY},
        {"DISCOURAGE_UPGRADABLE_NOPS", legacy::SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS},
        {"CLEANSTACK", legacy::SCRIPT_VERIFY_CLEANSTACK},
        {"MINIMALIF", legacy::SCRIPT_VERIFY_MINIMALIF},
        {"NULLFAIL", legacy::SCRIPT_VERIFY_NULLFAIL},
        {"CHECKLOCKTIMEVERIFY", legacy::SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY},
        {"CHECKSEQUENCEVERIFY", legacy::SCRIPT_VERIFY_CHECKSEQUENCEVERIFY},
        {"WITNESS", legacy::SCRIPT_VERIFY_WITNESS},
        {"DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM", legacy::SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM},
        {"WITNESS_PUBKEYTYPE", legacy::SCRIPT_VERIFY_WITNESS_PUBKEYTYPE},
        {"CONST_SCRIPTCODE", legacy::SCRIPT_VERIFY_CONST_SCRIPTCODE},
        {"TAPROOT", legacy::SCRIPT_VERIFY_TAPROOT},
        {"DISCOURAGE_UPGRADABLE_PUBKEYTYPE", legacy::SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE},
        {"DISCOURAGE_OP_SUCCESS", legacy::SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS},
        {"DISCOURAGE_UPGRADABLE_TAPROOT_VERSION", legacy::SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION},
    };
    return names;
}

/// ParseScriptFlags: "" or "NONE" is no flag; an unknown name is a bad test.
uint32_t parse_flags(const std::string& s)
{
    uint32_t flags = legacy::SCRIPT_VERIFY_NONE;
    if (s.empty() || s == "NONE") return flags;
    std::stringstream ss(s);
    std::string word;
    while (std::getline(ss, word, ',')) {
        auto it = flag_names().find(word);
        if (it == flag_names().end()) throw std::runtime_error("unknown verification flag '" + word + "'");
        flags |= it->second;
    }
    return flags;
}

/// script_tests.cpp script_errors[] (Core v27.2; the 0.14 and 0.21 tables are subsets).
const std::map<std::string, ScriptError>& error_names()
{
    static const std::map<std::string, ScriptError> names{
        {"OK", legacy::SCRIPT_ERR_OK},
        {"UNKNOWN_ERROR", legacy::SCRIPT_ERR_UNKNOWN_ERROR},
        {"EVAL_FALSE", legacy::SCRIPT_ERR_EVAL_FALSE},
        {"OP_RETURN", legacy::SCRIPT_ERR_OP_RETURN},
        {"SCRIPT_SIZE", legacy::SCRIPT_ERR_SCRIPT_SIZE},
        {"PUSH_SIZE", legacy::SCRIPT_ERR_PUSH_SIZE},
        {"OP_COUNT", legacy::SCRIPT_ERR_OP_COUNT},
        {"STACK_SIZE", legacy::SCRIPT_ERR_STACK_SIZE},
        {"SIG_COUNT", legacy::SCRIPT_ERR_SIG_COUNT},
        {"PUBKEY_COUNT", legacy::SCRIPT_ERR_PUBKEY_COUNT},
        {"VERIFY", legacy::SCRIPT_ERR_VERIFY},
        {"EQUALVERIFY", legacy::SCRIPT_ERR_EQUALVERIFY},
        {"CHECKMULTISIGVERIFY", legacy::SCRIPT_ERR_CHECKMULTISIGVERIFY},
        {"CHECKSIGVERIFY", legacy::SCRIPT_ERR_CHECKSIGVERIFY},
        {"NUMEQUALVERIFY", legacy::SCRIPT_ERR_NUMEQUALVERIFY},
        {"BAD_OPCODE", legacy::SCRIPT_ERR_BAD_OPCODE},
        {"DISABLED_OPCODE", legacy::SCRIPT_ERR_DISABLED_OPCODE},
        {"INVALID_STACK_OPERATION", legacy::SCRIPT_ERR_INVALID_STACK_OPERATION},
        {"INVALID_ALTSTACK_OPERATION", legacy::SCRIPT_ERR_INVALID_ALTSTACK_OPERATION},
        {"UNBALANCED_CONDITIONAL", legacy::SCRIPT_ERR_UNBALANCED_CONDITIONAL},
        {"NEGATIVE_LOCKTIME", legacy::SCRIPT_ERR_NEGATIVE_LOCKTIME},
        {"UNSATISFIED_LOCKTIME", legacy::SCRIPT_ERR_UNSATISFIED_LOCKTIME},
        {"SIG_HASHTYPE", legacy::SCRIPT_ERR_SIG_HASHTYPE},
        {"SIG_DER", legacy::SCRIPT_ERR_SIG_DER},
        {"MINIMALDATA", legacy::SCRIPT_ERR_MINIMALDATA},
        {"SIG_PUSHONLY", legacy::SCRIPT_ERR_SIG_PUSHONLY},
        {"SIG_HIGH_S", legacy::SCRIPT_ERR_SIG_HIGH_S},
        {"SIG_NULLDUMMY", legacy::SCRIPT_ERR_SIG_NULLDUMMY},
        {"PUBKEYTYPE", legacy::SCRIPT_ERR_PUBKEYTYPE},
        {"CLEANSTACK", legacy::SCRIPT_ERR_CLEANSTACK},
        {"MINIMALIF", legacy::SCRIPT_ERR_MINIMALIF},
        {"NULLFAIL", legacy::SCRIPT_ERR_SIG_NULLFAIL},
        {"DISCOURAGE_UPGRADABLE_NOPS", legacy::SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS},
        {"DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM", legacy::SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM},
        {"WITNESS_PROGRAM_WRONG_LENGTH", legacy::SCRIPT_ERR_WITNESS_PROGRAM_WRONG_LENGTH},
        {"WITNESS_PROGRAM_WITNESS_EMPTY", legacy::SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY},
        {"WITNESS_PROGRAM_MISMATCH", legacy::SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH},
        {"WITNESS_MALLEATED", legacy::SCRIPT_ERR_WITNESS_MALLEATED},
        {"WITNESS_MALLEATED_P2SH", legacy::SCRIPT_ERR_WITNESS_MALLEATED_P2SH},
        {"WITNESS_UNEXPECTED", legacy::SCRIPT_ERR_WITNESS_UNEXPECTED},
        {"WITNESS_PUBKEYTYPE", legacy::SCRIPT_ERR_WITNESS_PUBKEYTYPE},
        {"OP_CODESEPARATOR", legacy::SCRIPT_ERR_OP_CODESEPARATOR},
        {"SIG_FINDANDDELETE", legacy::SCRIPT_ERR_SIG_FINDANDDELETE},
    };
    return names;
}

ScriptError parse_error(const std::string& s)
{
    auto it = error_names().find(s);
    if (it == error_names().end()) throw std::runtime_error("unknown scripterror \"" + s + "\"");
    return it->second;
}

std::string format_error(ScriptError e)
{
    for (const auto& [name, err] : error_names()) {
        if (err == e) return name;
    }
    return "<" + legacy::ScriptErrorString(e) + ">";
}

/// AmountFromValue for the witness amounts of script_tests.json (coins, 8
/// decimals; the files hold 0 and 0.00000001).
CAmount amount_from_json(const json& v)
{
    return static_cast<CAmount>(std::llround(v.get<double>() * 1e8));
}

std::vector<uint8_t> tx_bytes(const CMutableTransaction& tx)
{
    DataStream ss{};
    ss << legacy::TX_WITH_WITNESS(tx);
    return {reinterpret_cast<const uint8_t*>(ss.data()), reinterpret_cast<const uint8_t*>(ss.data()) + ss.size()};
}

std::vector<uint8_t> script_bytes(const CScript& s) { return {s.begin(), s.end()}; }

CMutableTransaction deserialize_tx(const std::vector<unsigned char>& raw)
{
    CMutableTransaction mtx;
    SpanReader{Span<const unsigned char>{raw.data(), raw.size()}} >> legacy::TX_WITH_WITNESS(mtx);
    return mtx;
}

/// test/util/transaction_utils.cpp (identical in Core v27.2, Litecoin and Dogecoin).
CMutableTransaction BuildCreditingTransaction(const CScript& scriptPubKey, CAmount nValue)
{
    CMutableTransaction txCredit;
    txCredit.nVersion = 1;
    txCredit.nLockTime = 0;
    txCredit.vin.resize(1);
    txCredit.vout.resize(1);
    txCredit.vin[0].prevout.SetNull();
    txCredit.vin[0].scriptSig = CScript() << CScriptNum(0) << CScriptNum(0);
    txCredit.vin[0].nSequence = CTxIn::SEQUENCE_FINAL;
    txCredit.vout[0].scriptPubKey = scriptPubKey;
    txCredit.vout[0].nValue = nValue;
    return txCredit;
}

CMutableTransaction BuildSpendingTransaction(const CScript& scriptSig, const CScriptWitness& scriptWitness,
                                             const CTransaction& txCredit)
{
    CMutableTransaction txSpend;
    txSpend.nVersion = 1;
    txSpend.nLockTime = 0;
    txSpend.vin.resize(1);
    txSpend.vout.resize(1);
    txSpend.vin[0].scriptWitness = scriptWitness;
    txSpend.vin[0].prevout.hash = txCredit.GetHash();
    txSpend.vin[0].prevout.n = 0;
    txSpend.vin[0].scriptSig = scriptSig;
    txSpend.vin[0].nSequence = CTxIn::SEQUENCE_FINAL;
    txSpend.vout[0].scriptPubKey = CScript();
    txSpend.vout[0].nValue = txCredit.vout[0].nValue;
    return txSpend;
}

/// CheckTransaction (Litecoin consensus/tx_check.cpp, Dogecoin validation.cpp):
/// the context-free structure rules tx_valid requires and tx_invalid may rely
/// on instead of a script failure. Both coins: base size <= 1,000,000
/// (Litecoin writes it as size * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT); the
/// money bound is the coin's MAX_MONEY. Returns the reject reason, "" if valid.
std::string check_transaction(const CTransaction& tx, CAmount max_money)
{
    if (tx.vin.empty()) return "bad-txns-vin-empty";
    if (tx.vout.empty()) return "bad-txns-vout-empty";
    if (legacy::GetSerializeSize(legacy::TX_NO_WITNESS(tx)) > 1000000) return "bad-txns-oversize";
    CAmount value_out = 0;
    for (const CTxOut& out : tx.vout) {
        if (out.nValue < 0) return "bad-txns-vout-negative";
        if (out.nValue > max_money) return "bad-txns-vout-toolarge";
        value_out += out.nValue;
        if (value_out < 0 || value_out > max_money) return "bad-txns-txouttotal-toolarge";
    }
    std::set<COutPoint> seen;
    for (const CTxIn& in : tx.vin) {
        if (!seen.insert(in.prevout).second) return "bad-txns-inputs-duplicate";
    }
    if (tx.IsCoinBase()) {
        if (tx.vin[0].scriptSig.size() < 2 || tx.vin[0].scriptSig.size() > 100) return "bad-cb-length";
    } else {
        for (const CTxIn& in : tx.vin) {
            if (in.prevout.IsNull()) return "bad-txns-prevout-null";
        }
    }
    return "";
}

/// Per-file counters, printed once per test so the run log carries them.
struct Tally {
    int entries = 0;    ///< array elements in the file
    int comments = 0;   ///< single-string (or otherwise non-vector) elements
    int run = 0;        ///< vectors executed
    int pass = 0;
    int skipped = 0;
    int wrapper = 0;    ///< vectors also verified through core::coin::verify_tx_scripts
    std::map<std::string, int> notes;  ///< category -> count (informational)
    std::vector<std::string> failures;

    void fail(const std::string& what)
    {
        if (failures.size() < 25) failures.push_back(what);
        else if (failures.size() == 25) failures.push_back("... (more failures not listed)");
    }
    void report(const char* coin, const char* file) const
    {
        std::printf("[script-vectors] %s/%s: entries=%d comments=%d run=%d pass=%d fail=%d skip=%d wrapper=%d",
                    coin, file, entries, comments, run, pass, run - pass - skipped, skipped, wrapper);
        for (const auto& [k, v] : notes) std::printf(" %s=%d", k.c_str(), v);
        std::printf("\n");
        for (const auto& f : failures) std::printf("[script-vectors]   FAIL %s\n", f.c_str());
        std::fflush(stdout);
    }
};

std::string flags_hex(uint32_t f)
{
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%x", f);
    return buf;
}

// ---------------------------------------------------------------------------
// script_tests.json
// ---------------------------------------------------------------------------

bool script_has_op(const CScript& script, opcodetype op)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    while (pc < script.end()) {
        if (!script.GetOp(pc, opcode)) return false;
        if (opcode == op) return true;
    }
    return false;
}

/// DoTest (script_tests.cpp). Returns "" on agreement, else what disagreed.
///
/// Two changes Bitcoin Core made AFTER 0.14 meet Dogecoin's 0.14 vectors; both
/// are recognised by rule (never by vector), counted, and printed:
///  - PR #12167 (Core 0.17): a witness script that leaves a stack of size != 1
///    fails with CLEANSTACK instead of EVAL_FALSE. Same verdict (fail), new
///    error code; Core's own vectors were updated to CLEANSTACK. Applies only
///    under WITNESS, which Dogecoin never enforces.
///  - PR #10699 (Core 0.16): DISCOURAGE_UPGRADABLE_NOPS no longer fires on
///    NOP2/NOP3 when CHECKLOCKTIMEVERIFY/CHECKSEQUENCEVERIFY is off (it made
///    turning those soft forks on non-monotone). A POLICY flag that never
///    appears in a block's consensus flags; the verdict differs only under it,
///    so the vector is skipped after checking that both interpreters agree
///    without it (0.14 then treats the opcode as a NOP too).
std::string do_script_test(const Source& src, const CScript& scriptPubKey, const CScript& scriptSig,
                           const CScriptWitness& witness, uint32_t flags, ScriptError expected, CAmount nValue,
                           std::mt19937& rng, Tally& tally, bool* skipped)
{
    *skipped = false;
    const bool expect = (expected == legacy::SCRIPT_ERR_OK);
    const uint32_t vector_flags = flags;
    if (flags & legacy::SCRIPT_VERIFY_CLEANSTACK) {
        flags |= legacy::SCRIPT_VERIFY_P2SH;
        flags |= legacy::SCRIPT_VERIFY_WITNESS;
    }
    const CTransaction txCredit{BuildCreditingTransaction(scriptPubKey, nValue)};
    const CMutableTransaction tx = BuildSpendingTransaction(scriptSig, witness, txCredit);
    auto verify = [&](uint32_t f, ScriptError* e) {
        // Core uses MissingDataBehavior::ASSERT_FAIL here: no vector may reach
        // missing data. FAIL turns that into a visible failure instead of an abort.
        return legacy::VerifyScript(scriptSig, scriptPubKey, &witness, f,
            MutableTransactionSignatureChecker(&tx, 0, txCredit.vout[0].nValue, MissingDataBehavior::FAIL), e);
    };

    ScriptError err = legacy::SCRIPT_ERR_UNKNOWN_ERROR;
    const bool got = verify(flags, &err);
    ScriptError want = expected;  // what the v27 interpreter must report
    if (got != expect || err != expected) {
        const std::string why =
            "got " + format_error(err) + " expected " + format_error(expected) + " (flags " + flags_hex(flags) + ")";
        if (!src.core_0_14) return why;
        if (!got && !expect && expected == legacy::SCRIPT_ERR_EVAL_FALSE && err == legacy::SCRIPT_ERR_CLEANSTACK &&
            (flags & legacy::SCRIPT_VERIFY_WITNESS) && !(vector_flags & legacy::SCRIPT_VERIFY_CLEANSTACK) &&
            !witness.stack.empty()) {
            ++tally.notes["core12167_witness_cleanstack_errcode"];
            std::printf("[script-vectors]   note core#12167 EVAL_FALSE->CLEANSTACK (same verdict)\n");
            want = legacy::SCRIPT_ERR_CLEANSTACK;
        } else if (got && !expect && expected == legacy::SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS &&
                   (flags & legacy::SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS) &&
                   ((script_has_op(scriptPubKey, OP_CHECKLOCKTIMEVERIFY) &&
                     !(flags & legacy::SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY)) ||
                    (script_has_op(scriptPubKey, OP_CHECKSEQUENCEVERIFY) &&
                     !(flags & legacy::SCRIPT_VERIFY_CHECKSEQUENCEVERIFY)))) {
            ScriptError e3 = legacy::SCRIPT_ERR_UNKNOWN_ERROR;
            if (!verify(flags & ~legacy::SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS, &e3) || e3 != legacy::SCRIPT_ERR_OK) {
                return why + "; and fails without the policy flag too";
            }
            ++tally.notes["skip_core10699_discourage_nops_policy"];
            std::printf("[script-vectors]   skip core#10699 (policy flag DISCOURAGE_UPGRADABLE_NOPS on NOP2/NOP3)\n");
            *skipped = true;
            return "";
        } else {
            return why;
        }
    }

    // Removing flags from a passing test, or adding flags to a failing one,
    // does not change the result (16 masks from the low 16 bits, as Core;
    // a fixed-seed generator keeps the run reproducible).
    for (int i = 0; i < 16; ++i) {
        const uint32_t extra = static_cast<uint32_t>(rng()) & 0xffffu;
        const uint32_t combined = expect ? (flags & ~extra) : (flags | extra);
        if ((combined & legacy::SCRIPT_VERIFY_CLEANSTACK) &&
            (~combined & (legacy::SCRIPT_VERIFY_P2SH | legacy::SCRIPT_VERIFY_WITNESS))) continue;
        if ((combined & legacy::SCRIPT_VERIFY_WITNESS) && (~combined & legacy::SCRIPT_VERIFY_P2SH)) continue;
        ScriptError e2 = legacy::SCRIPT_ERR_UNKNOWN_ERROR;
        if (verify(combined, &e2) != expect) {
            return "result changed with flags " + flags_hex(combined);
        }
    }

    // The wrapper: raw bytes + the spent coin, as the mempool will call it.
    const auto verdict = core::coin::verify_tx_scripts(tx_bytes(tx), {{script_bytes(scriptPubKey), nValue}}, flags);
    ++tally.wrapper;
    if (verdict.request == core::coin::RequestError::invalid_flags && !expect) {
        // A flag set Core would assert on had the script got that far (WITNESS
        // without P2SH): the wrapper refuses it up front, which is still a reject.
        ++tally.notes["wrapper_refused_invalid_flags"];
        return "";
    }
    if (verdict.request != core::coin::RequestError::none) {
        return std::string("wrapper refused the request: ") + core::coin::request_error_string(verdict.request);
    }
    if (verdict.ok != expect || verdict.error_code != static_cast<int>(want)) {
        return "wrapper gave " + format_error(static_cast<ScriptError>(verdict.error_code)) + " expected " +
               format_error(want);
    }
    return "";
}

Tally run_script_tests(const Source& src)
{
    Tally t;
    const json tests = load_vectors(src.name, "script_tests.json");
    std::mt19937 rng(0x5c21u);
    for (const json& test : tests) {
        ++t.entries;
        const std::string str = test.dump();
        if (!test.is_array()) { ++t.comments; continue; }
        CScriptWitness witness;
        CAmount nValue = 0;
        size_t pos = 0;
        if (!test.empty() && test[0].is_array()) {
            const json& w = test[0];
            for (size_t i = 0; i + 1 < w.size(); ++i) witness.stack.push_back(ParseHex(w[i].get<std::string>()));
            nValue = amount_from_json(w[w.size() - 1]);
            ++pos;
        }
        if (test.size() < 4 + pos) {
            if (test.size() != 1) { ++t.run; t.fail("bad test: " + str); }
            else ++t.comments;
            continue;
        }
        ++t.run;
        try {
            const CScript scriptSig = parse_script(src, test[pos++].get<std::string>());
            const CScript scriptPubKey = parse_script(src, test[pos++].get<std::string>());
            const uint32_t flags = parse_flags(test[pos++].get<std::string>());
            const ScriptError expected = parse_error(test[pos++].get<std::string>());
            if (!witness.stack.empty()) ++t.notes["witness"];
            bool skipped = false;
            const std::string why =
                do_script_test(src, scriptPubKey, scriptSig, witness, flags, expected, nValue, rng, t, &skipped);
            if (!why.empty()) t.fail(why + ": " + str);
            else if (skipped) ++t.skipped;
            else ++t.pass;
        } catch (const std::exception& e) {
            t.fail(std::string("exception ") + e.what() + ": " + str);
        }
    }
    return t;
}

// ---------------------------------------------------------------------------
// tx_valid.json / tx_invalid.json (Litecoin and Dogecoin: verifyFlags are the
// flags to APPLY; tx_invalid fails either CheckTransaction or a script)
// ---------------------------------------------------------------------------

struct TxVector {
    CMutableTransaction mtx;
    std::vector<uint8_t> raw;
    std::map<COutPoint, CScript> spk;
    std::map<COutPoint, CAmount> value;
    uint32_t flags = 0;
};

TxVector parse_tx_vector(const Source& src, const json& test)
{
    if (test.size() != 3 || !test[1].is_string() || !test[2].is_string()) throw std::runtime_error("bad test shape");
    TxVector v;
    for (const json& input : test[0]) {
        if (!input.is_array() || input.size() < 3 || input.size() > 4) throw std::runtime_error("bad input");
        const COutPoint outpoint{legacy::TxidFromString(input[0].get<std::string>()),
                                 static_cast<uint32_t>(input[1].get<int64_t>())};
        v.spk[outpoint] = parse_script(src, input[2].get<std::string>());
        if (input.size() >= 4) v.value[outpoint] = input[3].get<int64_t>();
    }
    const auto raw = ParseHex(test[1].get<std::string>());
    v.raw.assign(raw.begin(), raw.end());
    v.mtx = deserialize_tx(raw);
    v.flags = parse_flags(test[2].get<std::string>());
    return v;
}

/// Every input under `flags` with Core's per-input checker; returns the first
/// failing input's error (SCRIPT_ERR_OK if all pass).
ScriptError check_inputs(const CTransaction& tx, const TxVector& v, uint32_t flags, unsigned int* failing = nullptr)
{
    PrecomputedTransactionData txdata(tx);
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        auto it = v.spk.find(tx.vin[i].prevout);
        if (it == v.spk.end()) throw std::runtime_error("input without a prevout entry");
        auto vit = v.value.find(tx.vin[i].prevout);
        const CAmount amount = vit == v.value.end() ? 0 : vit->second;
        ScriptError err = legacy::SCRIPT_ERR_UNKNOWN_ERROR;
        if (!legacy::VerifyScript(tx.vin[i].scriptSig, it->second, &tx.vin[i].scriptWitness, flags,
                TransactionSignatureChecker(&tx, i, amount, txdata, MissingDataBehavior::FAIL), &err)) {
            if (failing) *failing = i;
            return err == legacy::SCRIPT_ERR_OK ? legacy::SCRIPT_ERR_UNKNOWN_ERROR : err;
        }
    }
    return legacy::SCRIPT_ERR_OK;
}

core::coin::ScriptVerdict wrapper_verdict(const CTransaction& tx, const TxVector& v, uint32_t flags)
{
    std::vector<core::coin::SpentOutput> spent;
    for (const CTxIn& in : tx.vin) {
        auto vit = v.value.find(in.prevout);
        spent.push_back({script_bytes(v.spk.at(in.prevout)), vit == v.value.end() ? 0 : vit->second});
    }
    return core::coin::verify_tx_scripts(v.raw, spent, flags);
}

Tally run_tx_vectors(const Source& src, bool valid)
{
    Tally t;
    const json tests = load_vectors(src.name, valid ? "tx_valid.json" : "tx_invalid.json");
    for (const json& test : tests) {
        ++t.entries;
        if (!test.is_array() || test.empty() || !test[0].is_array()) { ++t.comments; continue; }
        ++t.run;
        const std::string str = test.dump();
        try {
            const TxVector v = parse_tx_vector(src, test);
            const CTransaction tx(v.mtx);
            if (tx.HasWitness()) ++t.notes["witness"];
            const std::string structural = check_transaction(tx, src.max_money);
            if (!structural.empty()) {
                if (valid) {
                    t.fail("CheckTransaction " + structural + ": " + str);
                } else {
                    // Invalid by CheckTransaction; Core never runs its scripts.
                    ++t.notes["invalid_by_checktransaction"];
                    ++t.pass;
                }
                continue;
            }
            unsigned int failing = 0;
            const ScriptError err = check_inputs(tx, v, v.flags, &failing);
            const auto verdict = wrapper_verdict(tx, v, v.flags);
            ++t.wrapper;

            if (valid) {
                if (err != legacy::SCRIPT_ERR_OK) {
                    t.fail("input " + std::to_string(failing) + " " + format_error(err) + ": " + str);
                    continue;
                }
                if (!verdict.ok) {
                    t.fail(std::string("wrapper rejected (") + verdict.error + "): " + str);
                    continue;
                }
                ++t.pass;
            } else {
                if (err == legacy::SCRIPT_ERR_OK) { t.fail("every input passed: " + str); continue; }
                if (verdict.ok) { t.fail("wrapper accepted a script-invalid tx: " + str); continue; }
                if (verdict.request == core::coin::RequestError::none &&
                    (verdict.failing_input != failing || verdict.error_code != static_cast<int>(err))) {
                    t.fail("wrapper disagrees on input/error (" + verdict.error + "): " + str);
                    continue;
                }
                if (verdict.request != core::coin::RequestError::none) {
                    ++t.notes[std::string("wrapper_refused_") + core::coin::request_error_string(verdict.request)];
                }
                ++t.notes["invalid_by_script"];
                ++t.pass;
            }
        } catch (const std::exception& e) {
            t.fail(std::string("exception ") + e.what() + ": " + str);
        }
    }
    return t;
}

// ---------------------------------------------------------------------------
// sighash.json: legacy (SigVersion::BASE) SignatureHash
// ---------------------------------------------------------------------------

Tally run_sighash(const Source& src)
{
    Tally t;
    const json tests = load_vectors(src.name, "sighash.json");
    for (const json& test : tests) {
        ++t.entries;
        if (!test.is_array() || test.size() == 1) { ++t.comments; continue; }
        ++t.run;
        const std::string str = test.dump();
        try {
            if (test.size() < 5) throw std::runtime_error("bad test shape");
            const auto raw_tx = ParseHex(test[0].get<std::string>());
            const auto raw_script = ParseHex(test[1].get<std::string>());
            const int nIn = test[2].get<int>();
            const int nHashType = test[3].get<int>();
            const std::string expected = test[4].get<std::string>();
            const CTransaction tx(deserialize_tx(raw_tx));
            const std::string structural = check_transaction(tx, src.max_money);
            if (!structural.empty()) { t.fail("CheckTransaction " + structural + ": " + str); continue; }
            const CScript scriptCode(raw_script.begin(), raw_script.end());
            const legacy::uint256 sh = legacy::SignatureHash(scriptCode, tx, nIn, nHashType, 0, SigVersion::BASE);
            if (sh.GetHex() != expected) { t.fail("got " + sh.GetHex() + ": " + str); continue; }
            ++t.pass;
        } catch (const std::exception& e) {
            t.fail(std::string("exception ") + e.what() + ": " + str);
        }
    }
    return t;
}

void expect_clean(const Tally& t, const char* coin, const char* file)
{
    t.report(coin, file);
    EXPECT_GT(t.run, 0) << coin << "/" << file << " ran nothing";
    EXPECT_EQ(t.run, t.pass + t.skipped) << coin << "/" << file << ": " << t.failures.size() << " failure(s), first: "
                             << (t.failures.empty() ? std::string() : t.failures.front());
}

} // namespace

TEST(ScriptVectors, LitecoinScriptTests)
{
    const Tally t = run_script_tests(kLitecoin);
    expect_clean(t, "litecoin", "script_tests.json");
    EXPECT_GT(t.notes.count("witness") ? t.notes.at("witness") : 0, 0);
}

TEST(ScriptVectors, LitecoinTxValid)
{
    expect_clean(run_tx_vectors(kLitecoin, true), "litecoin", "tx_valid.json");
}

TEST(ScriptVectors, LitecoinTxInvalid)
{
    expect_clean(run_tx_vectors(kLitecoin, false), "litecoin", "tx_invalid.json");
}

TEST(ScriptVectors, LitecoinSighash)
{
    expect_clean(run_sighash(kLitecoin), "litecoin", "sighash.json");
}

TEST(ScriptVectors, DogecoinScriptTests)
{
    expect_clean(run_script_tests(kDogecoin), "dogecoin", "script_tests.json");
}

TEST(ScriptVectors, DogecoinTxValid)
{
    expect_clean(run_tx_vectors(kDogecoin, true), "dogecoin", "tx_valid.json");
}

TEST(ScriptVectors, DogecoinTxInvalid)
{
    expect_clean(run_tx_vectors(kDogecoin, false), "dogecoin", "tx_invalid.json");
}

TEST(ScriptVectors, DogecoinSighash)
{
    expect_clean(run_sighash(kDogecoin), "dogecoin", "sighash.json");
}

// BIP341 key-path spends (Bitcoin Core v27.2 bip341_wallet_vectors.json,
// itself from the bips repository): the BIP341 precomputed hashes, the
// signature hash of each signed input, the TapTweak, and the real signature
// verified by the interpreter under Litecoin's Taproot flags.
TEST(ScriptVectors, Bip341KeyPathSpending)
{
    const json root = load_vectors("bitcoin", "bip341_wallet_vectors.json");
    Tally t;
    const uint32_t taproot_flags = legacy::SCRIPT_VERIFY_P2SH | legacy::SCRIPT_VERIFY_WITNESS |
                                   legacy::SCRIPT_VERIFY_TAPROOT;
    for (const json& vec : root.at("keyPathSpending")) {
        ++t.entries;
        const auto txhex = ParseHex(vec["given"]["rawUnsignedTx"].get<std::string>());
        CMutableTransaction tx = deserialize_tx(txhex);
        std::vector<CTxOut> utxos;
        for (const json& u : vec["given"]["utxosSpent"]) {
            const auto spk = ParseHex(u["scriptPubKey"].get<std::string>());
            utxos.emplace_back(u["amountSats"].get<int64_t>(), CScript(spk.begin(), spk.end()));
        }
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{utxos}, true);
        EXPECT_TRUE(txdata.m_bip341_taproot_ready);
        EXPECT_EQ(HexStr(txdata.m_spent_amounts_single_hash), vec["intermediary"]["hashAmounts"].get<std::string>());
        EXPECT_EQ(HexStr(txdata.m_outputs_single_hash), vec["intermediary"]["hashOutputs"].get<std::string>());
        EXPECT_EQ(HexStr(txdata.m_prevouts_single_hash), vec["intermediary"]["hashPrevouts"].get<std::string>());
        EXPECT_EQ(HexStr(txdata.m_spent_scripts_single_hash), vec["intermediary"]["hashScriptPubkeys"].get<std::string>());
        EXPECT_EQ(HexStr(txdata.m_sequences_single_hash), vec["intermediary"]["hashSequences"].get<std::string>());

        for (const json& input : vec["inputSpending"]) {
            ++t.run;
            const int txinpos = input["given"]["txinIndex"].get<int>();
            const int hashtype = input["given"]["hashType"].get<int>();
            const std::string want_sighash = input["intermediary"]["sigHash"].get<std::string>();

            legacy::uint256 merkle_root;
            const bool has_root = !input["given"]["merkleRoot"].is_null();
            if (has_root) merkle_root = legacy::uint256{ParseHex(input["given"]["merkleRoot"].get<std::string>())};
            const auto internal = ParseHex(input["intermediary"]["internalPubkey"].get<std::string>());
            const legacy::XOnlyPubKey internal_key{Span<const unsigned char>{internal.data(), internal.size()}};
            const std::string tweak = HexStr(internal_key.ComputeTapTweakHash(has_root ? &merkle_root : nullptr));

            legacy::ScriptExecutionData sed;
            sed.m_annex_init = true;
            sed.m_annex_present = false;
            legacy::uint256 sighash;
            const bool sh_ok = legacy::SignatureHashSchnorr(sighash, sed, tx, txinpos, hashtype, SigVersion::TAPROOT,
                                                            txdata, MissingDataBehavior::FAIL);
            const auto sigmsg = ParseHex(input["intermediary"]["sigMsg"].get<std::string>());
            const std::string msg_hash =
                HexStr((legacy::HashWriter{legacy::HASHER_TAPSIGHASH} << Span{sigmsg}).GetSHA256());

            // The expected witness is a real BIP340 signature by the tweaked key.
            CMutableTransaction signed_tx = tx;
            for (const json& w : input["expected"]["witness"]) {
                signed_tx.vin[txinpos].scriptWitness.stack.push_back(ParseHex(w.get<std::string>()));
            }
            ScriptError err = legacy::SCRIPT_ERR_UNKNOWN_ERROR;
            const bool verified = legacy::VerifyScript(signed_tx.vin[txinpos].scriptSig, utxos[txinpos].scriptPubKey,
                &signed_tx.vin[txinpos].scriptWitness, taproot_flags,
                MutableTransactionSignatureChecker(&signed_tx, txinpos, utxos[txinpos].nValue, txdata,
                                                   MissingDataBehavior::FAIL), &err);
            // ... and fails once one signature bit is flipped.
            CMutableTransaction bad_tx = signed_tx;
            bad_tx.vin[txinpos].scriptWitness.stack[0][7] ^= 0x01;
            ScriptError bad_err = legacy::SCRIPT_ERR_OK;
            const bool bad_verified = legacy::VerifyScript(bad_tx.vin[txinpos].scriptSig, utxos[txinpos].scriptPubKey,
                &bad_tx.vin[txinpos].scriptWitness, taproot_flags,
                MutableTransactionSignatureChecker(&bad_tx, txinpos, utxos[txinpos].nValue, txdata,
                                                   MissingDataBehavior::FAIL), &bad_err);

            const std::string where = "keyPathSpending input " + std::to_string(txinpos);
            if (!sh_ok || HexStr(sighash) != want_sighash) { t.fail(where + " sighash " + HexStr(sighash)); continue; }
            if (msg_hash != want_sighash) { t.fail(where + " sigMsg hash " + msg_hash); continue; }
            if (tweak != input["intermediary"]["tweak"].get<std::string>()) { t.fail(where + " tweak " + tweak); continue; }
            if (!verified || err != legacy::SCRIPT_ERR_OK) { t.fail(where + " verify " + format_error(err)); continue; }
            if (bad_verified || bad_err != legacy::SCRIPT_ERR_SCHNORR_SIG) {
                t.fail(where + " flipped signature gave " + format_error(bad_err));
                continue;
            }
            ++t.pass;
        }
    }
    expect_clean(t, "bitcoin", "bip341_wallet_vectors.json");
}
