// SPDX-License-Identifier: AGPL-3.0-or-later
//
// See mweb_zkp_two_library.hpp. Every secp256k1_* name in this file is the
// c2pool_zkp_* copy.
#include "mweb_zkp_two_library.hpp"

#include "ltc_secp256k1_zkp.h"

namespace ltc_zkp_two_library {

namespace {
secp256k1_context* zkp_ctx() {
    static secp256k1_context* const ctx =
        secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    return ctx;
}
} // namespace

int zkp_verify(const unsigned char* pub33, const unsigned char* msg32,
               const unsigned char* sig64) {
    secp256k1_pubkey pk;
    secp256k1_ecdsa_signature sig;
    if (secp256k1_ec_pubkey_parse(zkp_ctx(), &pk, pub33, 33) != 1) return -1;
    if (secp256k1_ecdsa_signature_parse_compact(zkp_ctx(), &sig, sig64) != 1) return -1;
    return secp256k1_ecdsa_verify(zkp_ctx(), &sig, msg32, &pk);
}

int zkp_sign(const unsigned char* seckey32, const unsigned char* msg32,
             unsigned char* sig64) {
    secp256k1_ecdsa_signature sig;
    if (secp256k1_ecdsa_sign(zkp_ctx(), &sig, msg32, seckey32, nullptr, nullptr) != 1)
        return 0;
    return secp256k1_ecdsa_signature_serialize_compact(zkp_ctx(), sig64, &sig);
}

const void* zkp_verify_address() {
    return reinterpret_cast<const void*>(&secp256k1_ecdsa_verify);
}

} // namespace ltc_zkp_two_library
