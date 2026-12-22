/* SPDX-License-Identifier: AGPL-3.0-or-later */
/*
 * Renames the vendored secp256k1-zkp to c2pool_zkp_*, so it can share a binary
 * with the system libsecp256k1. Both export the same C names, some with other
 * signatures (secp256k1_schnorrsig_verify, secp256k1_nonce_function_bip340).
 * Without the prefix, the linker binds the system library's callers to
 * whichever copy it finds first, and nothing reports it.
 *
 * c2pool_zkp_unit.c includes this file before upstream/src/secp256k1.c, and
 * include/ltc_secp256k1_zkp.h includes it before the upstream headers. upstream/
 * stays byte-for-byte as MANIFEST lists it.
 *
 * Section 1 lists every global symbol the unit defines: `nm -g --defined-only`
 * on c2pool_zkp_unit.c built without this file, with the CMakeLists.txt
 * defines (x86_64, __int128). check_prefix.cmake runs nm on every build and
 * fails the build if a global symbol lacks the prefix, so a name that only
 * another configuration defines is caught where that configuration is built.
 * Section 2 lists the public type names of upstream/include. They have no
 * linkage. Renaming them makes a vendored type a different C++ type from the
 * system library's type of the same name, so mixing the two does not compile.
 */
#ifndef C2POOL_ZKP_PREFIX_H
#define C2POOL_ZKP_PREFIX_H

#define C2POOL_ZKP_PREFIXED 1

/* 1. Global symbols (91) */
#define CURVE_B                                                 c2pool_zkp_CURVE_B
#define secp256k1_aggsig_add_signatures_single                  c2pool_zkp_secp256k1_aggsig_add_signatures_single
#define secp256k1_aggsig_build_scratch_and_verify               c2pool_zkp_secp256k1_aggsig_build_scratch_and_verify
#define secp256k1_aggsig_combine_signatures                     c2pool_zkp_secp256k1_aggsig_combine_signatures
#define secp256k1_aggsig_context_create                         c2pool_zkp_secp256k1_aggsig_context_create
#define secp256k1_aggsig_context_destroy                        c2pool_zkp_secp256k1_aggsig_context_destroy
#define secp256k1_aggsig_export_secnonce_single                 c2pool_zkp_secp256k1_aggsig_export_secnonce_single
#define secp256k1_aggsig_generate_nonce                         c2pool_zkp_secp256k1_aggsig_generate_nonce
#define secp256k1_aggsig_generate_nonce_single                  c2pool_zkp_secp256k1_aggsig_generate_nonce_single
#define secp256k1_aggsig_partial_sign                           c2pool_zkp_secp256k1_aggsig_partial_sign
#define secp256k1_aggsig_sign_single                            c2pool_zkp_secp256k1_aggsig_sign_single
#define secp256k1_aggsig_verify                                 c2pool_zkp_secp256k1_aggsig_verify
#define secp256k1_aggsig_verify_single                          c2pool_zkp_secp256k1_aggsig_verify_single
#define secp256k1_blind_switch                                  c2pool_zkp_secp256k1_blind_switch
#define secp256k1_bulletproof_generators_create                 c2pool_zkp_secp256k1_bulletproof_generators_create
#define secp256k1_bulletproof_generators_destroy                c2pool_zkp_secp256k1_bulletproof_generators_destroy
#define secp256k1_bulletproof_innerproduct_proof_length         c2pool_zkp_secp256k1_bulletproof_innerproduct_proof_length
#define secp256k1_bulletproof_rangeproof_prove                  c2pool_zkp_secp256k1_bulletproof_rangeproof_prove
#define secp256k1_bulletproof_rangeproof_rewind                 c2pool_zkp_secp256k1_bulletproof_rangeproof_rewind
#define secp256k1_bulletproof_rangeproof_verify                 c2pool_zkp_secp256k1_bulletproof_rangeproof_verify
#define secp256k1_bulletproof_rangeproof_verify_multi           c2pool_zkp_secp256k1_bulletproof_rangeproof_verify_multi
#define secp256k1_context_clone                                 c2pool_zkp_secp256k1_context_clone
#define secp256k1_context_create                                c2pool_zkp_secp256k1_context_create
#define secp256k1_context_destroy                               c2pool_zkp_secp256k1_context_destroy
#define secp256k1_context_randomize                             c2pool_zkp_secp256k1_context_randomize
#define secp256k1_context_set_error_callback                    c2pool_zkp_secp256k1_context_set_error_callback
#define secp256k1_context_set_illegal_callback                  c2pool_zkp_secp256k1_context_set_illegal_callback
#define secp256k1_ec_privkey_negate                             c2pool_zkp_secp256k1_ec_privkey_negate
#define secp256k1_ec_privkey_tweak_add                          c2pool_zkp_secp256k1_ec_privkey_tweak_add
#define secp256k1_ec_privkey_tweak_inv                          c2pool_zkp_secp256k1_ec_privkey_tweak_inv
#define secp256k1_ec_privkey_tweak_mul                          c2pool_zkp_secp256k1_ec_privkey_tweak_mul
#define secp256k1_ec_privkey_tweak_neg                          c2pool_zkp_secp256k1_ec_privkey_tweak_neg
#define secp256k1_ec_pubkey_combine                             c2pool_zkp_secp256k1_ec_pubkey_combine
#define secp256k1_ec_pubkey_create                              c2pool_zkp_secp256k1_ec_pubkey_create
#define secp256k1_ec_pubkey_negate                              c2pool_zkp_secp256k1_ec_pubkey_negate
#define secp256k1_ec_pubkey_parse                               c2pool_zkp_secp256k1_ec_pubkey_parse
#define secp256k1_ec_pubkey_serialize                           c2pool_zkp_secp256k1_ec_pubkey_serialize
#define secp256k1_ec_pubkey_tweak_add                           c2pool_zkp_secp256k1_ec_pubkey_tweak_add
#define secp256k1_ec_pubkey_tweak_mul                           c2pool_zkp_secp256k1_ec_pubkey_tweak_mul
#define secp256k1_ec_seckey_negate                              c2pool_zkp_secp256k1_ec_seckey_negate
#define secp256k1_ec_seckey_tweak_add                           c2pool_zkp_secp256k1_ec_seckey_tweak_add
#define secp256k1_ec_seckey_verify                              c2pool_zkp_secp256k1_ec_seckey_verify
#define secp256k1_ecdsa_recover                                 c2pool_zkp_secp256k1_ecdsa_recover
#define secp256k1_ecdsa_recoverable_signature_convert           c2pool_zkp_secp256k1_ecdsa_recoverable_signature_convert
#define secp256k1_ecdsa_recoverable_signature_parse_compact     c2pool_zkp_secp256k1_ecdsa_recoverable_signature_parse_compact
#define secp256k1_ecdsa_recoverable_signature_serialize_compact c2pool_zkp_secp256k1_ecdsa_recoverable_signature_serialize_compact
#define secp256k1_ecdsa_sign                                    c2pool_zkp_secp256k1_ecdsa_sign
#define secp256k1_ecdsa_sign_recoverable                        c2pool_zkp_secp256k1_ecdsa_sign_recoverable
#define secp256k1_ecdsa_signature_normalize                     c2pool_zkp_secp256k1_ecdsa_signature_normalize
#define secp256k1_ecdsa_signature_parse_compact                 c2pool_zkp_secp256k1_ecdsa_signature_parse_compact
#define secp256k1_ecdsa_signature_parse_der                     c2pool_zkp_secp256k1_ecdsa_signature_parse_der
#define secp256k1_ecdsa_signature_serialize_compact             c2pool_zkp_secp256k1_ecdsa_signature_serialize_compact
#define secp256k1_ecdsa_signature_serialize_der                 c2pool_zkp_secp256k1_ecdsa_signature_serialize_der
#define secp256k1_ecdsa_verify                                  c2pool_zkp_secp256k1_ecdsa_verify
#define secp256k1_generator_const_g                             c2pool_zkp_secp256k1_generator_const_g
#define secp256k1_generator_const_h                             c2pool_zkp_secp256k1_generator_const_h
#define secp256k1_generator_generate                            c2pool_zkp_secp256k1_generator_generate
#define secp256k1_generator_generate_blinded                    c2pool_zkp_secp256k1_generator_generate_blinded
#define secp256k1_generator_h                                   c2pool_zkp_secp256k1_generator_h
#define secp256k1_generator_parse                               c2pool_zkp_secp256k1_generator_parse
#define secp256k1_generator_serialize                           c2pool_zkp_secp256k1_generator_serialize
#define secp256k1_keypair_create                                c2pool_zkp_secp256k1_keypair_create
#define secp256k1_keypair_pub                                   c2pool_zkp_secp256k1_keypair_pub
#define secp256k1_keypair_xonly_pub                             c2pool_zkp_secp256k1_keypair_xonly_pub
#define secp256k1_keypair_xonly_tweak_add                       c2pool_zkp_secp256k1_keypair_xonly_tweak_add
#define secp256k1_nonce_function_bip340                         c2pool_zkp_secp256k1_nonce_function_bip340
#define secp256k1_nonce_function_default                        c2pool_zkp_secp256k1_nonce_function_default
#define secp256k1_nonce_function_rfc6979                        c2pool_zkp_secp256k1_nonce_function_rfc6979
#define secp256k1_pedersen_blind_commit                         c2pool_zkp_secp256k1_pedersen_blind_commit
#define secp256k1_pedersen_blind_generator_blind_sum            c2pool_zkp_secp256k1_pedersen_blind_generator_blind_sum
#define secp256k1_pedersen_blind_sum                            c2pool_zkp_secp256k1_pedersen_blind_sum
#define secp256k1_pedersen_commit                               c2pool_zkp_secp256k1_pedersen_commit
#define secp256k1_pedersen_commit_sum                           c2pool_zkp_secp256k1_pedersen_commit_sum
#define secp256k1_pedersen_commitment_parse                     c2pool_zkp_secp256k1_pedersen_commitment_parse
#define secp256k1_pedersen_commitment_serialize                 c2pool_zkp_secp256k1_pedersen_commitment_serialize
#define secp256k1_pedersen_commitment_to_pubkey                 c2pool_zkp_secp256k1_pedersen_commitment_to_pubkey
#define secp256k1_pedersen_verify_tally                         c2pool_zkp_secp256k1_pedersen_verify_tally
#define secp256k1_schnorrsig_parse                              c2pool_zkp_secp256k1_schnorrsig_parse
#define secp256k1_schnorrsig_serialize                          c2pool_zkp_secp256k1_schnorrsig_serialize
#define secp256k1_schnorrsig_sign                               c2pool_zkp_secp256k1_schnorrsig_sign
#define secp256k1_schnorrsig_verify                             c2pool_zkp_secp256k1_schnorrsig_verify
#define secp256k1_schnorrsig_verify_batch                       c2pool_zkp_secp256k1_schnorrsig_verify_batch
#define secp256k1_schnorrsig_verify_batch_init_randomizer       c2pool_zkp_secp256k1_schnorrsig_verify_batch_init_randomizer
#define secp256k1_schnorrsig_verify_batch_sum_s                 c2pool_zkp_secp256k1_schnorrsig_verify_batch_sum_s
#define secp256k1_scratch_space_create                          c2pool_zkp_secp256k1_scratch_space_create
#define secp256k1_scratch_space_destroy                         c2pool_zkp_secp256k1_scratch_space_destroy
#define secp256k1_xonly_pubkey_from_pubkey                      c2pool_zkp_secp256k1_xonly_pubkey_from_pubkey
#define secp256k1_xonly_pubkey_parse                            c2pool_zkp_secp256k1_xonly_pubkey_parse
#define secp256k1_xonly_pubkey_serialize                        c2pool_zkp_secp256k1_xonly_pubkey_serialize
#define secp256k1_xonly_pubkey_tweak_add                        c2pool_zkp_secp256k1_xonly_pubkey_tweak_add
#define secp256k1_xonly_pubkey_tweak_add_check                  c2pool_zkp_secp256k1_xonly_pubkey_tweak_add_check

/* 2. Public type names and struct tags (21) */
#define secp256k1_aggsig_context                                c2pool_zkp_secp256k1_aggsig_context
#define secp256k1_aggsig_context_struct                         c2pool_zkp_secp256k1_aggsig_context_struct
#define secp256k1_aggsig_partial_signature                      c2pool_zkp_secp256k1_aggsig_partial_signature
#define secp256k1_bulletproof_generators                        c2pool_zkp_secp256k1_bulletproof_generators
#define secp256k1_context                                       c2pool_zkp_secp256k1_context
#define secp256k1_context_struct                                c2pool_zkp_secp256k1_context_struct
#define secp256k1_ecdsa_recoverable_signature                   c2pool_zkp_secp256k1_ecdsa_recoverable_signature
#define secp256k1_ecdsa_signature                               c2pool_zkp_secp256k1_ecdsa_signature
#define secp256k1_fixed_asset_tag                               c2pool_zkp_secp256k1_fixed_asset_tag
#define secp256k1_generator                                     c2pool_zkp_secp256k1_generator
#define secp256k1_keypair                                       c2pool_zkp_secp256k1_keypair
#define secp256k1_nonce_function                                c2pool_zkp_secp256k1_nonce_function
#define secp256k1_nonce_function_hardened                       c2pool_zkp_secp256k1_nonce_function_hardened
#define secp256k1_pedersen_commitment                           c2pool_zkp_secp256k1_pedersen_commitment
#define secp256k1_pubkey                                        c2pool_zkp_secp256k1_pubkey
#define secp256k1_schnorrsig                                    c2pool_zkp_secp256k1_schnorrsig
#define secp256k1_scratch_space                                 c2pool_zkp_secp256k1_scratch_space
#define secp256k1_scratch_space_struct                          c2pool_zkp_secp256k1_scratch_space_struct
#define secp256k1_surjectionproof                               c2pool_zkp_secp256k1_surjectionproof
#define secp256k1_whitelist_signature                           c2pool_zkp_secp256k1_whitelist_signature
#define secp256k1_xonly_pubkey                                  c2pool_zkp_secp256k1_xonly_pubkey

#endif /* C2POOL_ZKP_PREFIX_H */
