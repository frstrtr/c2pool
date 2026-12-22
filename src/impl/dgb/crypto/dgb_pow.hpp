// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// DGB proof-of-work hashes of every algo, as DigiByte Core v9.26.7 computes
// them (src/primitives/block.cpp CBlockHeader::GetPoWAlgoHash, as in v8.26.2):
//   SHA256D : the block id, SHA256(SHA256(header));
//   SCRYPT  : scrypt_1024_1_1_256(header);
//   GROESTL : SHA256(Groestl-512(header))                  (crypto/hashgroestl.h);
//   SKEIN   : SHA256(Skein-512(header))                    (crypto/hashskein.h);
//   QUBIT   : ECHO-512(SIMD-512(SHAvite-512(CubeHash-512(Luffa-512(header))))),
//             its first 32 bytes                            (crypto/hashqubit.h);
//   ODO     : the header, 0x01, zeros in a 100-byte Keccak-p[800] state;
//             OdoCrypt(key) encrypts its first 80 bytes, then the 12-round
//             Keccak-p[800] permutation; the first 32 bytes (crypto/hashodo.h),
//             key = nTime - nTime % nOdoShapechangeInterval (block.cpp OdoKey).
// GROESTL is out of the active set after the Odo fork (validation.cpp
// IsAlgoActive: the work, the miner, rpc), yet consensus still takes a valid
// GROESTL block (ContextualCheckBlockHeader checks its PoW and nBits only),
// so its digest is computed too. A digest is the hash's 32 bytes in
// DigiByte's uint256 byte order: u256::from_le_bytes(digest) compares
// against the target.
//
// The primitives are DigiByte's own sphlib / OdoCrypt / Keccak copies
// (crypto/digibyte/, PROVENANCE.md). SHA-256 and scrypt are btclibs': a
// program linking dgb_pow also links btclibs' crypto (or compiles
// crypto/sha256*.cpp and crypto/scrypt.cpp itself, as the DGB KATs do).

#include <impl/dgb/coin/dgb_block_algo.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace dgb::coin {

using PowDigest = std::array<unsigned char, 32>;

// nOdoShapechangeInterval: mainnet 10 days, testnet 1 day (chainparams.cpp).
inline constexpr uint32_t kOdoShapechangeMainnet = 10 * 24 * 60 * 60;
inline constexpr uint32_t kOdoShapechangeTestnet = 1 * 24 * 60 * 60;

// OdoKey: the start of nTime's shapechange interval.
constexpr uint32_t odo_key(uint32_t ntime, uint32_t interval)
{
    return ntime - ntime % interval;
}

PowDigest sha256d_pow(const unsigned char* data, std::size_t len);
PowDigest scrypt_pow(const unsigned char header80[80]);
PowDigest groestl_pow(const unsigned char* data, std::size_t len);
PowDigest skein_pow(const unsigned char* data, std::size_t len);
PowDigest qubit_pow(const unsigned char* data, std::size_t len);
// len <= 80 (OdoCrypt's block); the OdoCrypt of a key is kept per thread.
PowDigest odo_pow(const unsigned char* data, std::size_t len, uint32_t key);

// The PoW digest of an 80-byte header for `algo`, its Odo key from the
// header's nTime and `odo_interval`; none for an unknown algo.
std::optional<PowDigest> algo_pow_hash(const unsigned char header80[80], DgbAlgo algo, uint32_t odo_interval);

// OdoCrypt(key) is a permutation: Decrypt(Encrypt(plain)) == plain
// (DigiByte's test-only Decrypt).
bool odo_round_trips(uint32_t key, const unsigned char plain[80]);

} // namespace dgb::coin
