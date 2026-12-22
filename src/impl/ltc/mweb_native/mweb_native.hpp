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

// std::string and std::vector cross this boundary, so both sides need the
// same container layout; the libmw object is not built in debug mode.
#if defined(_GLIBCXX_DEBUG)
#error "mweb_native: std containers cross this boundary; _GLIBCXX_DEBUG changes their layout"
#endif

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
constexpr int kCryptoError = 3; // a libmw crypto primitive refused the
                                // bytes: a commitment, key or signature
                                // does not decode, or a sum is the point
                                // at infinity
// Fault: any other exception. litecoind refuses a block on every
// exception its MWEB checks throw (libmw node/BlockValidator.cpp:13-20).

struct Result {
    Verdict verdict = Verdict::Fault;
    int code = 0;          // kRuleError, kParseError or kCryptoError when
                           // Bad, else 0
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

// Runs check_block's checks, then checks the block's kernel sums against
// the previous block's cumulative kernel offset (all zero before the
// first MWEB block).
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

// Runs check_block's checks, then lists the block's ids. `out` is
// written only when the verdict is Ok.
LTC_MWEB_NATIVE_API Result block_ids(const uint8_t* data, size_t size, BlockIds* out) noexcept;

// ─── P2: litecoind's block-level MWEB rules that need libmw (#2137) ───────
// Rule numbers are those of src/impl/ltc/coin/mweb_p2.hpp.

struct PegInData {
    int64_t amount = 0;
    Id kernel_id{};
};

struct PegOutData {
    int64_t amount = 0;
    std::vector<uint8_t> script;
};

struct P2Request {
    uint32_t height = 0;                 // the block's height
    Id expected_header_hash{};           // the header hash the HogEx commits to
    bool sums = false;                   // step 6 runs (block+sums job)
    Id prev_kernel_offset{};
    uint32_t pegout_feature_height = 0;     // #11 from this height
    uint32_t extradata_feature_height = 0;  // #12 from this height
    bool has_frozen = false;
    Id frozen_id{};
    std::vector<PegInData> pegins;       // the block's peg-in outputs, in order
    std::vector<PegOutData> pegouts;     // HogEx vout[1..]
};

// Helper steps, in order.
constexpr int kStepParse = 1;       // parse one mw::Block
constexpr int kStepBinding = 2;     // #8: header hash == the HogEx commitment
constexpr int kStepKernelMmr = 3;   // #10: Block::HasValidKernelMMR
constexpr int kStepFeatures = 4;    // #11, #12 per kernel by height
constexpr int kStepValidate = 5;    // #15: Block::Validate + the peg checks
constexpr int kStepSums = 6;        // kernel sums (not a P2 rule)
constexpr int kStepAmounts = 7;     // GetTotalFee, GetSupplyChange
constexpr int kStepFrozen = 8;      // #22: no input spends the frozen output

struct P2Result {
    // Steps 1 and 3-5 as one result, the way check_block reports: Ok, the
    // first Bad, or a Fault. Bad at step 2 is kRuleError with binding off.
    Result block;
    BlockInfo info;                 // filled when step 1 passed
    bool binding_match = false;     // step 2 ran and matched
    bool sums_ran = false;
    Result sums;                    // step 6, when it ran
    int rule = 0;                   // the first failing rule: 8, 10, 11, 12, 15, 22; 0 none
    uint8_t steps_done = 0;         // bit (s - 1): step s ran to a decision
    int fault_step = 0;             // the step that faulted; 0 none
    std::string fault_message;      // its exception text
    bool fee_present = false;
    int64_t fee = 0;
    bool supply_present = false;
    int64_t supply_change = 0;
    bool frozen_hit = false;
};

// Runs the helper steps 1-8 on one mw::Block, each in its own exception
// guard; stops at the first failing rule (#8, #10, #11, #12, #15) or Fault.
// A Bad kernel sum (step 6) does not stop steps 7-8. Never calls libmw's
// BlockValidator::ValidateBlock, which is noexcept and turns every
// exception, bad_alloc too, into "invalid".
LTC_MWEB_NATIVE_API void check_block_p2(const uint8_t* data, size_t size, const P2Request& req,
                                        P2Result* out) noexcept;

// Step 5 alone: Block::Validate, then the peg checks of libmw's
// BlockValidator (node/BlockValidator.cpp:26-72), ported so that a mismatch
// throws into the guard: Bad kRuleError, never a Fault.
LTC_MWEB_NATIVE_API Result check_block_pegs(const uint8_t* data, size_t size,
                                            const std::vector<PegInData>& pegins,
                                            const std::vector<PegOutData>& pegouts) noexcept;

// libmw's own BlockValidator::ValidateBlock on the same inputs: 1 valid,
// 0 invalid, -1 the bytes do not parse. For the differential KAT only (it
// compares check_block_pegs with it); the helper never calls it.
LTC_MWEB_NATIVE_API int reference_validate_block(const uint8_t* data, size_t size,
                                                 const std::vector<PegInData>& pegins,
                                                 const std::vector<PegOutData>& pegouts) noexcept;

// #11 and #12 at `height` on serialized mw Kernels, back to back, with the
// code step 4 runs: #11 over every kernel, then #12. `rule` is 0 when both
// hold, else 11 or 12. Bad when the bytes are not whole kernels.
LTC_MWEB_NATIVE_API Result check_kernel_features(const uint8_t* data, size_t size, uint32_t height,
                                                 uint32_t pegout_feature_height,
                                                 uint32_t extradata_feature_height,
                                                 int* rule) noexcept;

} // namespace native
} // namespace mweb
} // namespace ltc
