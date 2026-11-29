// SPDX-License-Identifier: AGPL-3.0-or-later
#include "dgb_pow.hpp"

#include "digibyte/KeccakP-800-SnP.h"
#include "digibyte/odocrypt.h"
#include "digibyte/sph_cubehash.h"
#include "digibyte/sph_echo.h"
#include "digibyte/sph_groestl.h"
#include "digibyte/sph_luffa.h"
#include "digibyte/sph_shavite.h"
#include "digibyte/sph_simd.h"
#include "digibyte/sph_skein.h"

#include <btclibs/crypto/scrypt.h>
#include <btclibs/crypto/sha256.h>

#include <cstring>
#include <memory>

namespace dgb::coin {

namespace {
// sphlib hashes an empty input from a 1-byte blank (hashskein.h, hashqubit.h).
const void* sph_in(const unsigned char* data, std::size_t len)
{
    static unsigned char blank[1];
    return len == 0 ? static_cast<const void*>(blank) : static_cast<const void*>(data);
}
} // namespace

PowDigest sha256d_pow(const unsigned char* data, std::size_t len)
{
    unsigned char h1[CSHA256::OUTPUT_SIZE];
    PowDigest out{};
    CSHA256().Write(data, len).Finalize(h1);
    CSHA256().Write(h1, sizeof h1).Finalize(out.data());
    return out;
}

PowDigest scrypt_pow(const unsigned char header80[80])
{
    PowDigest out{};
    scrypt_1024_1_1_256(reinterpret_cast<const char*>(header80), reinterpret_cast<char*>(out.data()));
    return out;
}

PowDigest groestl_pow(const unsigned char* data, std::size_t len)
{
    unsigned char h512[64];
    sph_groestl512_context ctx;
    sph_groestl512_init(&ctx);
    sph_groestl512(&ctx, sph_in(data, len), len);
    sph_groestl512_close(&ctx, h512);
    PowDigest out{};
    CSHA256().Write(h512, sizeof h512).Finalize(out.data());
    return out;
}

PowDigest skein_pow(const unsigned char* data, std::size_t len)
{
    unsigned char h512[64];
    sph_skein512_context ctx;
    sph_skein512_init(&ctx);
    sph_skein512(&ctx, sph_in(data, len), len);
    sph_skein512_close(&ctx, h512);
    PowDigest out{};
    CSHA256().Write(h512, sizeof h512).Finalize(out.data());
    return out;
}

PowDigest qubit_pow(const unsigned char* data, std::size_t len)
{
    unsigned char h[5][64];
    sph_luffa512_context luffa;
    sph_luffa512_init(&luffa);
    sph_luffa512(&luffa, sph_in(data, len), len);
    sph_luffa512_close(&luffa, h[0]);
    sph_cubehash512_context cube;
    sph_cubehash512_init(&cube);
    sph_cubehash512(&cube, h[0], 64);
    sph_cubehash512_close(&cube, h[1]);
    sph_shavite512_context shavite;
    sph_shavite512_init(&shavite);
    sph_shavite512(&shavite, h[1], 64);
    sph_shavite512_close(&shavite, h[2]);
    sph_simd512_context simd;
    sph_simd512_init(&simd);
    sph_simd512(&simd, h[2], 64);
    sph_simd512_close(&simd, h[3]);
    sph_echo512_context echo;
    sph_echo512_init(&echo);
    sph_echo512(&echo, h[3], 64);
    sph_echo512_close(&echo, h[4]);
    PowDigest out{};
    std::memcpy(out.data(), h[4], out.size());   // uint512::trim256: the low 32 bytes
    return out;
}

namespace {
// One OdoCrypt per thread for the last key (a key covers a whole interval).
const OdoCrypt& odo_for(uint32_t key)
{
    thread_local uint32_t cached_key = 0;
    thread_local std::unique_ptr<OdoCrypt> cached;
    if (!cached || cached_key != key) {
        cached = std::make_unique<OdoCrypt>(key);
        cached_key = key;
    }
    return *cached;
}
} // namespace

PowDigest odo_pow(const unsigned char* data, std::size_t len, uint32_t key)
{
    static_assert(OdoCrypt::DIGEST_SIZE < KeccakP800_stateSizeInBytes, "hashodo.h layout");
    PowDigest out{};
    if (len > static_cast<std::size_t>(OdoCrypt::DIGEST_SIZE))
        return out;   // DigiByte asserts; a header is 80 bytes
    char cipher[KeccakP800_stateSizeInBytes] = {};
    std::memcpy(cipher, data, len);
    cipher[len] = 1;
    odo_for(key).Encrypt(cipher, cipher);
    KeccakP800_Permute_12rounds(cipher);
    std::memcpy(out.data(), cipher, out.size());
    return out;
}

std::optional<PowDigest> algo_pow_hash(const unsigned char header80[80], DgbAlgo algo, uint32_t odo_interval)
{
    switch (algo) {
    case DgbAlgo::SHA256D:
        return sha256d_pow(header80, 80);
    case DgbAlgo::SCRYPT:
        return scrypt_pow(header80);
    case DgbAlgo::GROESTL:
        return groestl_pow(header80, 80);
    case DgbAlgo::SKEIN:
        return skein_pow(header80, 80);
    case DgbAlgo::QUBIT:
        return qubit_pow(header80, 80);
    case DgbAlgo::ODO: {
        if (odo_interval == 0)
            return std::nullopt;
        const uint32_t ntime = static_cast<uint32_t>(header80[68]) | (static_cast<uint32_t>(header80[69]) << 8)
            | (static_cast<uint32_t>(header80[70]) << 16) | (static_cast<uint32_t>(header80[71]) << 24);
        return odo_pow(header80, 80, odo_key(ntime, odo_interval));
    }
    default:
        return std::nullopt;   // UNKNOWN
    }
}

bool odo_round_trips(uint32_t key, const unsigned char plain[80])
{
    char enc[OdoCrypt::DIGEST_SIZE];
    char dec[OdoCrypt::DIGEST_SIZE];
    const OdoCrypt c(key);
    c.Encrypt(enc, reinterpret_cast<const char*>(plain));
    c.Decrypt(dec, enc);
    return std::memcmp(dec, plain, sizeof dec) == 0 && std::memcmp(enc, plain, sizeof enc) != 0;
}

} // namespace dgb::coin
