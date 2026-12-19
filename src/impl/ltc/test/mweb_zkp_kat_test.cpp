// SPDX-License-Identifier: AGPL-3.0-or-later
//
// KAT for the vendored secp256k1-zkp (src/impl/ltc/third_party/secp256k1-zkp).
//
// Vector: the two MWEB outputs of Litecoin mainnet block 3200603
// (ltc_mweb_tx_fixtures.hpp kBlock3200603MwebRawHex, read from litecoind).
// Each output carries a Pedersen commitment and a 675-byte bulletproof; the
// chain accepted both, so litecoind's verify call returns 1 on them.
//
// The verify call is litecoind's, argument for argument:
//   libmw src/crypto/Bulletproofs.cpp Bulletproofs::BatchVerify
//     secp256k1_bulletproof_rangeproof_verify_multi(ctx, scratch, gens, proofs,
//         n, PROOF_LEN = 675, min_value = NULL, commits, n_commits = 1,
//         NUM_BITS_PROVEN = 64, value_gen = secp256k1_generator_const_h each,
//         extra_data, extra_data_len); scratch 256 * (1 << 20) bytes
//   libmw src/crypto/Context.h Context::Context
//     secp256k1_context_create(SIGN | VERIFY);
//     secp256k1_bulletproof_generators_create(ctx, &secp256k1_generator_const_g, 256)
//   libmw src/models/tx/Output.cpp Output::BuildProofData
//     extra data = the serialized OutputMessage
//   libmw src/crypto/ConversionUtil.cpp ConversionUtil::ToSecp256k1
//     secp256k1_pedersen_commitment_parse of the 33-byte commitment
//
// Any change to the proof, the commitment or the message bytes makes the
// verify return 0 (cases below).

// The secp256k1_* names below are the c2pool_zkp_* copy (the library's
// c2pool_zkp_prefix.h). mweb_zkp_two_library_test.cpp checks that the system
// libsecp256k1, linked into this same binary, keeps its own.
#include "ltc_secp256k1_zkp.h"

#include "ltc_mweb_tx_fixtures.hpp"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

namespace fx = ltc_mweb_tx_fixture;

constexpr size_t kProofLen = 675;          // libmw RangeProof::SIZE
constexpr size_t kNumBitsProven = 64;      // Bulletproofs.cpp NUM_BITS_PROVEN
constexpr size_t kScratchSize = 256u * (1u << 20);  // Bulletproofs.cpp SCRATCH_SPACE_SIZE
constexpr size_t kGenerators = 256;        // Context.h

std::vector<unsigned char> from_hex(const char* hex) {
    const size_t n = std::strlen(hex);
    if (n % 2) throw std::runtime_error("odd hex");
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw std::runtime_error("bad hex");
    };
    std::vector<unsigned char> out(n / 2);
    for (size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<unsigned char>(nib(hex[2 * i]) << 4 | nib(hex[2 * i + 1]));
    return out;
}

std::string to_hex(const unsigned char* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}

struct MwebOutput {
    std::vector<unsigned char> commitment;  // 33
    std::vector<unsigned char> message;     // serialized OutputMessage
    std::vector<unsigned char> proof;       // 675
};

// mw::Block = Header | TxBody, walked as libmw serializes them:
//   Header (block/Header.h): VARINT height, 5 x 32 bytes, VARINT, VARINT
//   TxBody (tx/TxBody.h): vector<Input>, vector<Output>, vector<Kernel>
//   Input  (tx/Input.h):  features, output_id[32], commitment[33],
//                         output_pubkey[33], [input_pubkey[33] if 0x01],
//                         [vector extra if 0x02], signature[64]
//   Output (tx/Output.h): commitment[33], sender_pubkey[33], receiver_pubkey[33],
//                         OutputMessage, proof[675], signature[64]
//   OutputMessage: features, [Ke[33] view_tag masked_value[8] masked_nonce[16]
//                  if 0x01], [vector extra if 0x02]
// Kernels are not read; the outputs are all the KAT needs.
class Reader {
public:
    explicit Reader(const std::vector<unsigned char>& b) : b_(b) {}
    const unsigned char* take(size_t n) {
        if (n > b_.size() - p_) throw std::runtime_error("short body");
        const unsigned char* r = b_.data() + p_;
        p_ += n;
        return r;
    }
    uint64_t varint() {  // serialize.h ReadVarInt
        uint64_t n = 0;
        for (;;) {
            const unsigned char c = *take(1);
            n = (n << 7) | (c & 0x7f);
            if (!(c & 0x80)) return n;
            ++n;
        }
    }
    uint64_t compact() {  // serialize.h ReadCompactSize
        const unsigned char c = *take(1);
        if (c < 253) return c;
        const size_t w = c == 253 ? 2 : c == 254 ? 4 : 8;
        const unsigned char* p = take(w);
        uint64_t v = 0;
        for (size_t i = 0; i < w; ++i) v |= uint64_t(p[i]) << (8 * i);
        return v;
    }
    size_t pos() const { return p_; }
private:
    const std::vector<unsigned char>& b_;
    size_t p_ = 0;
};

std::vector<MwebOutput> outputs_of_3200603() {
    const std::vector<unsigned char> body = from_hex(fx::kBlock3200603MwebRawHex);
    Reader r(body);
    EXPECT_EQ(r.varint(), fx::kBlock3200603Height);
    r.take(5 * 32);
    r.varint();
    r.varint();
    const uint64_t n_inputs = r.compact();
    EXPECT_EQ(n_inputs, 6u);
    for (uint64_t i = 0; i < n_inputs; ++i) {
        const unsigned char features = *r.take(1);
        r.take(32 + 33 + 33);
        if (features & 0x01) r.take(33);
        if (features & 0x02) r.take(r.compact());
        r.take(64);
    }
    const uint64_t n_outputs = r.compact();
    std::vector<MwebOutput> out;
    for (uint64_t i = 0; i < n_outputs; ++i) {
        MwebOutput o;
        const unsigned char* c = r.take(33);
        o.commitment.assign(c, c + 33);
        r.take(33 + 33);
        const size_t msg_start = r.pos();
        const unsigned char features = *r.take(1);
        if (features & 0x01) r.take(33 + 1 + 8 + 16);
        if (features & 0x02) r.take(r.compact());
        o.message.assign(body.data() + msg_start, body.data() + r.pos());
        const unsigned char* p = r.take(kProofLen);
        o.proof.assign(p, p + kProofLen);
        r.take(64);
        out.push_back(std::move(o));
    }
    return out;
}

class LtcMwebZkpKat : public ::testing::Test {
protected:
    void SetUp() override {
        ctx_ = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
        ASSERT_NE(ctx_, nullptr);
        gens_ = secp256k1_bulletproof_generators_create(ctx_, &secp256k1_generator_const_g, kGenerators);
        ASSERT_NE(gens_, nullptr);
        outs_ = outputs_of_3200603();
        ASSERT_EQ(outs_.size(), 2u);
    }
    void TearDown() override {
        if (gens_) secp256k1_bulletproof_generators_destroy(ctx_, gens_);
        if (ctx_) secp256k1_context_destroy(ctx_);
    }

    // Bulletproofs::BatchVerify over (commitment, proof, extra data) triples.
    int batch_verify(const std::vector<MwebOutput>& v) {
        std::vector<secp256k1_pedersen_commitment> commits(v.size());
        for (size_t i = 0; i < v.size(); ++i) {
            if (secp256k1_pedersen_commitment_parse(ctx_, &commits[i], v[i].commitment.data()) != 1)
                return -1;
        }
        std::vector<const unsigned char*> proofs, extra;
        std::vector<size_t> extra_len;
        std::vector<const secp256k1_pedersen_commitment*> commit_ptrs;
        std::vector<secp256k1_generator> value_gens(v.size(), secp256k1_generator_const_h);
        for (size_t i = 0; i < v.size(); ++i) {
            proofs.push_back(v[i].proof.data());
            extra.push_back(v[i].message.empty() ? nullptr : v[i].message.data());
            extra_len.push_back(v[i].message.size());
            commit_ptrs.push_back(&commits[i]);
        }
        secp256k1_scratch_space* scratch = secp256k1_scratch_space_create(ctx_, kScratchSize);
        if (!scratch) return -2;
        const int rc = secp256k1_bulletproof_rangeproof_verify_multi(
            ctx_, scratch, gens_, proofs.data(), v.size(), kProofLen, nullptr,
            commit_ptrs.data(), 1, kNumBitsProven, value_gens.data(), extra.data(),
            extra_len.data());
        secp256k1_scratch_space_destroy(scratch);
        return rc;
    }

    secp256k1_context* ctx_ = nullptr;
    secp256k1_bulletproof_generators* gens_ = nullptr;
    std::vector<MwebOutput> outs_;
};

TEST_F(LtcMwebZkpKat, VectorIsBlock3200603Outputs) {
    EXPECT_EQ(to_hex(outs_[0].commitment.data(), 33),
              "08a8539af70e6e33bd77f86ccfb9ca5317ef7304b5654d22e5d0fb2003b789f968");
    EXPECT_EQ(to_hex(outs_[1].commitment.data(), 33),
              "09ccfb49a989e93219afeb275c76a85232f739e3c6899a7ef7148f17502dddc593");
    EXPECT_EQ(outs_[0].message.size(), 59u);
    EXPECT_EQ(outs_[1].message.size(), 59u);
}

TEST_F(LtcMwebZkpKat, PedersenCommitmentRoundTrips) {
    for (const auto& o : outs_) {
        secp256k1_pedersen_commitment c;
        ASSERT_EQ(secp256k1_pedersen_commitment_parse(ctx_, &c, o.commitment.data()), 1);
        unsigned char ser[33];
        ASSERT_EQ(secp256k1_pedersen_commitment_serialize(ctx_, ser, &c), 1);
        EXPECT_EQ(to_hex(ser, 33), to_hex(o.commitment.data(), 33));
    }
}

TEST_F(LtcMwebZkpKat, MainnetBulletproofsVerify) {
    EXPECT_EQ(batch_verify({outs_[0]}), 1);
    EXPECT_EQ(batch_verify({outs_[1]}), 1);
    EXPECT_EQ(batch_verify(outs_), 1);
}

TEST_F(LtcMwebZkpKat, ChangedProofByteFails) {
    for (const size_t at : {size_t(0), size_t(64), size_t(337), kProofLen - 1}) {
        auto v = outs_;
        v[0].proof[at] ^= 0x01;
        EXPECT_EQ(batch_verify({v[0]}), 0) << "proof byte " << at;
        EXPECT_EQ(batch_verify(v), 0) << "proof byte " << at;
    }
}

TEST_F(LtcMwebZkpKat, ChangedMessageFails) {
    auto v = outs_;
    v[0].message.back() ^= 0x01;
    EXPECT_EQ(batch_verify({v[0]}), 0);
    v = outs_;
    v[1].message.clear();
    EXPECT_EQ(batch_verify({v[1]}), 0);
}

TEST_F(LtcMwebZkpKat, SwappedCommitmentFails) {
    auto v = outs_;
    std::swap(v[0].commitment, v[1].commitment);
    EXPECT_EQ(batch_verify({v[0]}), 0);
    EXPECT_EQ(batch_verify({v[1]}), 0);
}

}  // namespace
