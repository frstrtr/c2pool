// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The vendored-library side of mweb_zkp_two_library_test.cpp. It is compiled
// in mweb_zkp_two_library_zkp.cpp against ltc_secp256k1_zkp.h. The test file
// includes this header next to the system <secp256k1.h>, so it uses plain
// types only.
#pragma once

namespace ltc_zkp_two_library {

// The vendored copy's secp256k1_ecdsa_verify on a 33-byte compressed key and
// a 64-byte compact signature: 1 valid, 0 invalid, -1 key or signature does
// not parse.
int zkp_verify(const unsigned char* pub33, const unsigned char* msg32,
               const unsigned char* sig64);

// The vendored copy's secp256k1_ecdsa_sign (RFC 6979 nonce, no extra data),
// compact output. 1 on success.
int zkp_sign(const unsigned char* seckey32, const unsigned char* msg32,
             unsigned char* sig64);

// Address of the vendored copy's secp256k1_ecdsa_verify.
const void* zkp_verify_address();

} // namespace ltc_zkp_two_library
