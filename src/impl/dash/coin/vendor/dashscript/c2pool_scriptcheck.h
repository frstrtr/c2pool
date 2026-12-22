// SPDX-License-Identifier: MIT
// PR-C4 — consensus-exact input-script verification over the C1 fold view.
//
// Pure-C boundary around dashcore's vendored script interpreter
// (coin/vendor/dashscript/, byte-identical to dashcore src/script/*, linked
// as a hidden-visibility shared object so its bitcoin-derived C++ symbols
// never collide with c2pool's own btclibs at final link). Only the two
// c2pool_dash_* entry points below are exported; every internal dashcore
// symbol is hidden.
//
// The DASH consensus script-flag bit values MUST equal dashcore's
// dashconsensus_SCRIPT_FLAGS_VERIFY_* (script/bitcoinconsensus.h) — the wrapper
// static_asserts the mapping. They are re-declared here so the pure-C caller
// (mempool serve path via main_dash.cpp) needs no dashcore header.

#ifndef C2POOL_DASH_SCRIPTCHECK_H
#define C2POOL_DASH_SCRIPTCHECK_H

#include <stddef.h>
#include <stdint.h>

// Export marker (dllexport on MSVC / visibility(default) on GCC-Clang). Shared
// with c2pool_scriptcheck.cpp so the DECLARATIONS below and the DEFINITIONS
// there carry IDENTICAL linkage — MSVC rejects a dllexport def whose decl was
// not also dllexport (C2375). No-op on Linux (visibility default, as before).
#include "c2pool_dash_export.h"

#ifdef __cplusplus
extern "C" {
#endif

// DASH consensus script-verify flags (== dashconsensus_SCRIPT_FLAGS_VERIFY_*).
enum {
    C2POOL_DASH_SCRIPT_VERIFY_P2SH    = (1u << 0),
    C2POOL_DASH_SCRIPT_VERIFY_DERSIG  = (1u << 2),
    C2POOL_DASH_SCRIPT_VERIFY_NULLDUMMY = (1u << 4),
    C2POOL_DASH_SCRIPT_VERIFY_CLTV    = (1u << 9),
    C2POOL_DASH_SCRIPT_VERIFY_CSV     = (1u << 10),
};

// Consensus-exact CheckInputScripts over ONE input, using dashcore's own
// VerifyScript + interpreter + secp256k1 ECDSA. Returns 1 iff the scriptSig of
// input `nIn` in the serialized transaction `tx_to` satisfies `script_pubkey`
// (the referenced coin's scriptPubKey) under `flags`. Returns 0 on ANY failure:
// script mismatch, out-of-range index, deserialization error, or a size
// mismatch between the deserialized tx and `tx_to_len`. FAIL-CLOSED: the caller
// treats 0 as "exclude this tx from the template".
C2POOL_DASH_SCRIPT_EXPORT
int c2pool_dash_verify_input(const unsigned char* script_pubkey, unsigned int script_pubkey_len,
                             const unsigned char* tx_to,         unsigned int tx_to_len,
                             unsigned int nIn, unsigned int flags);

// The same check over ALL inputs of one transaction, which is parsed once.
// `script_pubkeys[i]` / `script_pubkey_lens[i]` describe the coin input `i`
// spends; `n_inputs` must equal the transaction's input count and be non-zero.
// Returns 1 iff c2pool_dash_verify_input would return 1 for every input, else 0
// (stops at the first input that fails). FAIL-CLOSED, as above.
C2POOL_DASH_SCRIPT_EXPORT
int c2pool_dash_verify_tx(const unsigned char* tx_to, unsigned int tx_to_len,
                          const unsigned char* const* script_pubkeys,
                          const unsigned int* script_pubkey_lens,
                          unsigned int n_inputs, unsigned int flags);

// KAT helper: compute the legacy (SigVersion::BASE, amount 0) signature hash for
// input `nIn` of serialized tx `tx_to` under scriptCode `script_code` and
// `hash_type`. Writes 32 bytes to `out32`. Returns 1 on success, 0 on
// deserialize/index error. Used ONLY by the C4 self-signing KAT to produce a
// valid signature exercising the real interpreter path; not called on the serve
// path.
C2POOL_DASH_SCRIPT_EXPORT
int c2pool_dash_legacy_sighash(const unsigned char* tx_to, unsigned int tx_to_len,
                               unsigned int nIn,
                               const unsigned char* script_code, unsigned int script_code_len,
                               int hash_type, unsigned char* out32);

// KAT helper: Hash160 (RIPEMD160(SHA256(data))). Test-only.
C2POOL_DASH_SCRIPT_EXPORT
void c2pool_dash_hash160(const unsigned char* data, unsigned int len, unsigned char* out20);

// KAT helper: decode ONE transaction from the front of `buf` with dashcore's
// own CMutableTransaction codec (primitives/transaction.h) and report what it
// read — the reference for the c2pool codec's differential test (the nVersion
// / nType split and the IsSpecialTxVersion() extra-payload gate). Bytes after
// the transaction are left unread; `consumed` says how many were used.
// Returns 1 on success, 0 on a deserialization error. Test-only; never on the
// serve path.
typedef struct {
    int          n_version;     // dashd int16_t nVersion
    unsigned int n_type;        // dashd uint16_t nType
    unsigned int n_vin;
    unsigned int n_vout;
    unsigned int lock_time;
    unsigned int payload_len;   // vExtraPayload.size()
    unsigned int consumed;      // bytes of `buf` the decode used
} c2pool_dash_tx_probe;

C2POOL_DASH_SCRIPT_EXPORT
int c2pool_dash_tx_decode_probe(const unsigned char* buf, unsigned int len,
                                c2pool_dash_tx_probe* out);

#ifdef __cplusplus
}
#endif

#endif // C2POOL_DASH_SCRIPTCHECK_H
