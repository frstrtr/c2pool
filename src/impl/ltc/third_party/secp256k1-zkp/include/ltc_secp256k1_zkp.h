/* SPDX-License-Identifier: AGPL-3.0-or-later */
/*
 * The only header c2pool code includes to use the vendored secp256k1-zkp.
 * Every secp256k1_* name below it refers to the c2pool_zkp_* copy (see
 * ../c2pool_zkp_prefix.h). A translation unit uses either this header or the
 * system <secp256k1.h>, never both: the two share the include guard
 * SECP256K1_H, so whichever comes second would be skipped without a warning.
 */
#ifndef C2POOL_LTC_SECP256K1_ZKP_H
#define C2POOL_LTC_SECP256K1_ZKP_H

#if defined(SECP256K1_H) && !defined(C2POOL_ZKP_PREFIXED)
#error "ltc_secp256k1_zkp.h after the system <secp256k1.h> in one translation unit; use one per file"
#endif

#include "../c2pool_zkp_prefix.h"
#include "../upstream/include/secp256k1.h"
#include "../upstream/include/secp256k1_aggsig.h"
#include "../upstream/include/secp256k1_bulletproofs.h"
#include "../upstream/include/secp256k1_commitment.h"
#include "../upstream/include/secp256k1_extrakeys.h"
#include "../upstream/include/secp256k1_generator.h"
#include "../upstream/include/secp256k1_recovery.h"
#include "../upstream/include/secp256k1_schnorrsig.h"

#endif /* C2POOL_LTC_SECP256K1_ZKP_H */
