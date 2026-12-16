// SPDX-License-Identifier: AGPL-3.0-or-later
// Context-free MWEB checks run by the vendored libmw (Litecoin v0.21.5.8).
// Only standard-library types cross this boundary, and these functions
// are the only symbols the libmw object exports (see CMakeLists.txt).
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#if defined(__GNUC__)
#define LTC_MWEB_NATIVE_API __attribute__((visibility("default")))
#else
#define LTC_MWEB_NATIVE_API
#endif

// C++14: this header is also compiled into the libmw object.
namespace ltc {
namespace mweb {
namespace native {

enum class Verdict { Ok, Bad, Fault };

// Why a Bad verdict was given.
constexpr int kRuleError = 1;   // a libmw consensus rule refused;
                                // `message` names the rule
constexpr int kParseError = 2;  // not exactly one whole object

struct Result {
    Verdict verdict = Verdict::Fault;
    int code = 0;          // kRuleError or kParseError when Bad, else 0
    std::string message;   // the exception text; empty when Ok
};

struct BlockInfo {
    int32_t height = -1;
    std::array<uint8_t, 32> header_hash{};    // mw::Header hash
    std::array<uint8_t, 32> kernel_offset{};  // cumulative, from the header
};

// Parses an mw::Block (exactly `size` bytes) and runs Block::Validate:
// body rules with Schnorr and bulletproof batch checks, the kernel lock
// height above the grandfather height, the stealth sum against the
// header's stealth offset, and the kernel MMR root. `info` (optional) is
// filled whenever the bytes parse.
LTC_MWEB_NATIVE_API Result check_block(const uint8_t* data, size_t size, BlockInfo* info) noexcept;

// Parses an mw::Block and checks its kernel sums against the previous
// block's cumulative kernel offset (all zero before the first MWEB block).
LTC_MWEB_NATIVE_API Result check_block_sums(const uint8_t* data, size_t size,
                        const std::array<uint8_t, 32>& prev_kernel_offset) noexcept;

// Parses an mw::Transaction (exactly `size` bytes) and runs
// Transaction::Validate.
LTC_MWEB_NATIVE_API Result check_tx(const uint8_t* data, size_t size) noexcept;

using Id = std::array<uint8_t, 32>;

struct BlockIds {
    std::vector<Id> kernel_ids;  // in body order
    std::vector<Id> output_ids;  // in body order
    std::vector<Id> spent_ids;   // the output id each input spends
};

// Parses an mw::Block and lists its ids. Does not validate.
LTC_MWEB_NATIVE_API Result block_ids(const uint8_t* data, size_t size, BlockIds* out) noexcept;

} // namespace native
} // namespace mweb
} // namespace ltc
