// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The vendored secp256k1-zkp and the system libsecp256k1 in one binary.
//
// ltc_mweb_zkp_kat links both: this file uses the system library through its
// own <secp256k1.h>, mweb_zkp_two_library_zkp.cpp and mweb_zkp_kat_test.cpp
// use the vendored one through ltc_secp256k1_zkp.h. The vendored library's
// global names carry the c2pool_zkp_ prefix, so each call reaches its own
// library:
//   - a fixed ECDSA vector verifies through each library, and a changed
//     signature or message fails in each;
//   - each library signs the vector's message to the vector's signature;
//   - the system name secp256k1_ecdsa_verify resolves inside the system
//     shared library, and the vendored copy resolves elsewhere. Without the
//     prefix the linker binds this file's calls to the vendored copy, which
//     gives the same ECDSA results, so of these tests only this one fails
//     (the library's check_prefix.cmake fails the build before that).
// The bulletproofs of mainnet block 3200603 verify through the vendored
// library in the same binary (mweb_zkp_kat_test.cpp).
//
// Vector: RFC 6979 deterministic ECDSA, secret key 1, message
// sha256("Satoshi Nakamoto"), low-S signature. This is the published vector
// for that key and message; it was also recomputed for this file outside
// both libraries.

#include <secp256k1.h>

#if defined(C2POOL_ZKP_PREFIXED)
#error "this file uses the system <secp256k1.h>; the vendored header belongs in mweb_zkp_two_library_zkp.cpp"
#endif

#include "mweb_zkp_two_library.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <stdexcept>
#include <string>

#if defined(__linux__) || defined(__APPLE__)
#include <dlfcn.h>
#endif

namespace {

using Bytes32 = std::array<unsigned char, 32>;
using Bytes33 = std::array<unsigned char, 33>;
using Bytes64 = std::array<unsigned char, 64>;

template <std::size_t N>
std::array<unsigned char, N> from_hex(const char* hex) {
    std::array<unsigned char, N> out{};
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < N; ++i) {
        const int hi = nib(hex[2 * i]);
        const int lo = nib(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) throw std::invalid_argument("bad hex");
        out[i] = static_cast<unsigned char>(hi * 16 + lo);
    }
    if (hex[2 * N] != '\0') throw std::invalid_argument("hex length");
    return out;
}

const Bytes32 kSeckey = from_hex<32>(
    "0000000000000000000000000000000000000000000000000000000000000001");
const Bytes32 kMsg = from_hex<32>(  // sha256("Satoshi Nakamoto")
    "a0dc65ffca799873cbea0ac274015b9526505daaaed385155425f7337704883e");
const Bytes33 kPub = from_hex<33>(  // 1*G, compressed
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
const Bytes64 kSig = from_hex<64>(  // r || s
    "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
    "2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5");

secp256k1_context* sys_ctx() {
    static secp256k1_context* const ctx =
        secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    return ctx;
}

// The system library's verify, same contract as zkp_verify.
int sys_verify(const Bytes33& pub, const Bytes32& msg, const Bytes64& sig64) {
    secp256k1_pubkey pk;
    secp256k1_ecdsa_signature sig;
    if (secp256k1_ec_pubkey_parse(sys_ctx(), &pk, pub.data(), pub.size()) != 1) return -1;
    if (secp256k1_ecdsa_signature_parse_compact(sys_ctx(), &sig, sig64.data()) != 1) return -1;
    return secp256k1_ecdsa_verify(sys_ctx(), &sig, msg.data(), &pk);
}

int zkp_verify(const Bytes33& pub, const Bytes32& msg, const Bytes64& sig64) {
    return ltc_zkp_two_library::zkp_verify(pub.data(), msg.data(), sig64.data());
}

} // namespace

TEST(LtcZkpTwoLibrary, SystemLibraryVerifiesTheVector) {
    ASSERT_NE(sys_ctx(), nullptr);
    EXPECT_EQ(sys_verify(kPub, kMsg, kSig), 1);
    Bytes64 sig = kSig;
    sig[63] ^= 0x01;
    EXPECT_EQ(sys_verify(kPub, kMsg, sig), 0);
    Bytes32 msg = kMsg;
    msg[0] ^= 0x01;
    EXPECT_EQ(sys_verify(kPub, msg, kSig), 0);
}

TEST(LtcZkpTwoLibrary, VendoredLibraryVerifiesTheVector) {
    EXPECT_EQ(zkp_verify(kPub, kMsg, kSig), 1);
    Bytes64 sig = kSig;
    sig[63] ^= 0x01;
    EXPECT_EQ(zkp_verify(kPub, kMsg, sig), 0);
    Bytes32 msg = kMsg;
    msg[0] ^= 0x01;
    EXPECT_EQ(zkp_verify(kPub, msg, kSig), 0);
}

TEST(LtcZkpTwoLibrary, BothLibrariesSignTheVector) {
    secp256k1_ecdsa_signature sig;
    ASSERT_EQ(secp256k1_ecdsa_sign(sys_ctx(), &sig, kMsg.data(), kSeckey.data(),
                                   nullptr, nullptr), 1);
    Bytes64 sys_sig{};
    ASSERT_EQ(secp256k1_ecdsa_signature_serialize_compact(sys_ctx(), sys_sig.data(), &sig), 1);
    EXPECT_EQ(sys_sig, kSig);

    Bytes64 zkp_sig{};
    ASSERT_EQ(ltc_zkp_two_library::zkp_sign(kSeckey.data(), kMsg.data(), zkp_sig.data()), 1);
    EXPECT_EQ(zkp_sig, kSig);
}

TEST(LtcZkpTwoLibrary, EachNameResolvesToItsOwnLibrary) {
    const void* sys_fn = reinterpret_cast<const void*>(&secp256k1_ecdsa_verify);
    const void* zkp_fn = ltc_zkp_two_library::zkp_verify_address();
    ASSERT_NE(sys_fn, zkp_fn);
#if C2POOL_ZKP_SYSTEM_SECP256K1_SHARED && (defined(__linux__) || defined(__APPLE__))
    Dl_info sys_info{};
    Dl_info zkp_info{};
    ASSERT_NE(dladdr(sys_fn, &sys_info), 0);
    ASSERT_NE(dladdr(zkp_fn, &zkp_info), 0);
    ASSERT_NE(sys_info.dli_fname, nullptr);
    ASSERT_NE(zkp_info.dli_fname, nullptr);
    const std::string sys_file = sys_info.dli_fname;
    const std::string zkp_file = zkp_info.dli_fname;
    EXPECT_NE(sys_file.find("libsecp256k1"), std::string::npos) << sys_file;
    EXPECT_EQ(zkp_file.find("libsecp256k1"), std::string::npos) << zkp_file;
#else
    GTEST_SKIP() << "the system libsecp256k1 is not a shared library in this build";
#endif
}
