/* SPDX-License-Identifier: AGPL-3.0-or-later */
/*
 * The one build unit of ltc_secp256k1_zkp. It applies the c2pool_zkp_ renames
 * first and then includes upstream's own unit, which is unmodified.
 */
#include "c2pool_zkp_prefix.h"
#include "upstream/src/secp256k1.c"
