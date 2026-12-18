// SPDX-License-Identifier: AGPL-3.0-or-later
// Wire format between the MWEB advisor in c2pool-ltc and its helper process
// c2pool-ltc-mweb-check. Standard library only: the helper links no c2pool
// code, and c2pool-ltc links no libmw code.
//
// Every integer is little-endian. Messages on the helper's fd 3:
//   helper -> node  ready    (kReadySize bytes), after the helper's first
//                            statements (mweb_check_prologue.hpp)
//   node -> helper  request  (kRequestHeaderSize bytes, then `length` bytes
//                            of one mw::Block)
//   helper -> node  reply    (kReplyFixedSize bytes, then the message)
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace ltc {
namespace mweb_check {

constexpr uint8_t kProtocolVersion = 1;

// Litecoin's mw::MAX_BLOCK_BYTES (libmw consensus/Params.h:31-33). libmw does
// not enforce it; here it is the largest copy one job takes.
constexpr uint32_t kMaxBlockBytes = 21'800'195;

// Longest message in a reply; longer libmw messages are cut (cut_message).
constexpr size_t kMaxMessage = 256;

// The helper's end of the socket pair.
constexpr int kJobFd = 3;

// Helper exit statuses other than 0.
constexpr int kExitParent = 3;    // getppid() is not the pid in argv
constexpr int kExitAsCap = 4;     // setrlimit(RLIMIT_AS) failed
constexpr int kExitFds = 5;       // an fd other than 0-3 is open at start
constexpr int kExitOomAdj = 6;    // writing oom_score_adj failed
constexpr int kExitOversize = 7;  // the request is longer than kMaxBlockBytes
constexpr int kExitUsage = 8;     // bad argv, or fd 3 failed or closed early

enum class Kind : uint8_t { Block = 1, BlockSums = 2 };

// The helper compares the MWEB header hash it was sent (the HogEx
// commitment c2pool checked) with the hash of the header libmw parsed.
enum class Binding : uint8_t { Match = 0, Mismatch = 1, NotParsed = 2 };

// Kernel sums of a block+sums job. NotRun: the block check did not pass or
// the binding did not match. Skipped: a block job (no parent offset).
enum class Sums : uint8_t { NotRun = 0, Ok = 1, Bad = 2, Fault = 3, Skipped = 4 };

// Why the helper runs without its RLIMIT_AS cap.
enum class CapOff : uint8_t { None = 0, Sanitizer = 1, VmSize = 2 };

// Verdict values, as ltc::mweb::native::Verdict.
constexpr uint8_t kVerdictOk = 0;
constexpr uint8_t kVerdictBad = 1;
constexpr uint8_t kVerdictFault = 2;

using Hash32 = std::array<uint8_t, 32>;

struct Ready {
    uint8_t version = 0;
    uint8_t dumpable = 1;
    CapOff cap_off = CapOff::None;
    uint64_t core_limit = 0;    // soft RLIMIT_CORE
    int32_t nice = 0;
    int32_t oom_score_adj = 0;
    uint64_t as_cap = 0;        // 0 when cap_off != None
};

struct RequestHeader {
    uint64_t job_id = 0;
    Kind kind = Kind::Block;
    Hash32 expected_header_hash{};
    Hash32 prev_kernel_offset{};  // all zero for Kind::Block
    uint32_t length = 0;
};

struct Reply {
    uint64_t job_id = 0;
    uint8_t verdict = kVerdictFault;
    uint8_t code = 0;
    Binding binding = Binding::NotParsed;
    Sums sums = Sums::NotRun;
    uint8_t sums_code = 0;
    int32_t height = -1;          // from the header libmw parsed
    Hash32 header_hash{};         // libmw's header hash
    Hash32 kernel_offset{};
    uint64_t elapsed_us = 0;
    uint64_t vm_peak_kb = 0;      // the helper's VmPeak at job end
    uint64_t vm_hwm_kb = 0;       // the helper's VmHWM at job end
    std::string message;          // at most kMaxMessage bytes
};

constexpr size_t kReadySize = 32;
constexpr size_t kRequestHeaderSize = 84;
constexpr size_t kReplyFixedSize = 112;

namespace wire {

inline void put_u16(uint8_t* p, uint16_t v) { p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); }
inline void put_u32(uint8_t* p, uint32_t v)
{
    for (int i = 0; i < 4; ++i) p[i] = uint8_t(v >> (8 * i));
}
inline void put_u64(uint8_t* p, uint64_t v)
{
    for (int i = 0; i < 8; ++i) p[i] = uint8_t(v >> (8 * i));
}
inline uint16_t get_u16(const uint8_t* p) { return uint16_t(p[0] | (uint16_t(p[1]) << 8)); }
inline uint32_t get_u32(const uint8_t* p)
{
    uint32_t v = 0;
    for (int i = 3; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}
inline uint64_t get_u64(const uint8_t* p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

constexpr uint8_t kReadyMagic[4] = {'M', 'W', 'R', 'D'};
constexpr uint8_t kRequestMagic[4] = {'M', 'W', 'R', 'Q'};
constexpr uint8_t kReplyMagic[4] = {'M', 'W', 'R', 'P'};

} // namespace wire

// Cuts a message to kMaxMessage bytes; a cut message ends in "…" (3 bytes).
inline std::string cut_message(const std::string& m)
{
    if (m.size() <= kMaxMessage) return m;
    static const char kEllipsis[] = "\xE2\x80\xA6";
    std::string out = m.substr(0, kMaxMessage - 3);
    out += kEllipsis;
    return out;
}

inline std::array<uint8_t, kReadySize> encode_ready(const Ready& r)
{
    std::array<uint8_t, kReadySize> b{};
    std::memcpy(b.data(), wire::kReadyMagic, 4);
    b[4] = r.version;
    b[5] = r.dumpable;
    b[6] = static_cast<uint8_t>(r.cap_off);
    wire::put_u64(&b[8], r.core_limit);
    wire::put_u32(&b[16], static_cast<uint32_t>(r.nice));
    wire::put_u32(&b[20], static_cast<uint32_t>(r.oom_score_adj));
    wire::put_u64(&b[24], r.as_cap);
    return b;
}

// False when the bytes are not a ready message. The version is returned
// as sent; the caller compares it with kProtocolVersion.
inline bool decode_ready(const uint8_t* b, Ready& r)
{
    if (std::memcmp(b, wire::kReadyMagic, 4) != 0) return false;
    if (b[6] > static_cast<uint8_t>(CapOff::VmSize) || b[7] != 0) return false;
    r.version = b[4];
    r.dumpable = b[5];
    r.cap_off = static_cast<CapOff>(b[6]);
    r.core_limit = wire::get_u64(&b[8]);
    r.nice = static_cast<int32_t>(wire::get_u32(&b[16]));
    r.oom_score_adj = static_cast<int32_t>(wire::get_u32(&b[20]));
    r.as_cap = wire::get_u64(&b[24]);
    return true;
}

inline std::array<uint8_t, kRequestHeaderSize> encode_request_header(const RequestHeader& h)
{
    std::array<uint8_t, kRequestHeaderSize> b{};
    std::memcpy(b.data(), wire::kRequestMagic, 4);
    wire::put_u64(&b[4], h.job_id);
    b[12] = static_cast<uint8_t>(h.kind);
    std::memcpy(&b[16], h.expected_header_hash.data(), 32);
    std::memcpy(&b[48], h.prev_kernel_offset.data(), 32);
    wire::put_u32(&b[80], h.length);
    return b;
}

inline bool decode_request_header(const uint8_t* b, RequestHeader& h)
{
    if (std::memcmp(b, wire::kRequestMagic, 4) != 0) return false;
    if (b[12] != static_cast<uint8_t>(Kind::Block) && b[12] != static_cast<uint8_t>(Kind::BlockSums))
        return false;
    if (b[13] != 0 || b[14] != 0 || b[15] != 0) return false;
    h.job_id = wire::get_u64(&b[4]);
    h.kind = static_cast<Kind>(b[12]);
    std::memcpy(h.expected_header_hash.data(), &b[16], 32);
    std::memcpy(h.prev_kernel_offset.data(), &b[48], 32);
    h.length = wire::get_u32(&b[80]);
    return true;
}

inline std::vector<uint8_t> encode_reply(const Reply& r)
{
    const std::string msg = cut_message(r.message);
    std::vector<uint8_t> b(kReplyFixedSize + msg.size(), 0);
    std::memcpy(b.data(), wire::kReplyMagic, 4);
    wire::put_u64(&b[4], r.job_id);
    b[12] = r.verdict;
    b[13] = r.code;
    b[14] = static_cast<uint8_t>(r.binding);
    b[15] = static_cast<uint8_t>(r.sums);
    b[16] = r.sums_code;
    wire::put_u16(&b[18], static_cast<uint16_t>(msg.size()));
    wire::put_u32(&b[20], static_cast<uint32_t>(r.height));
    std::memcpy(&b[24], r.header_hash.data(), 32);
    std::memcpy(&b[56], r.kernel_offset.data(), 32);
    wire::put_u64(&b[88], r.elapsed_us);
    wire::put_u64(&b[96], r.vm_peak_kb);
    wire::put_u64(&b[104], r.vm_hwm_kb);
    std::memcpy(&b[kReplyFixedSize], msg.data(), msg.size());
    return b;
}

// Decodes the fixed part. `message_len` is the number of message bytes that
// follow; false when the bytes are not a reply or a field is out of range.
inline bool decode_reply_fixed(const uint8_t* b, Reply& r, size_t& message_len)
{
    if (std::memcmp(b, wire::kReplyMagic, 4) != 0) return false;
    if (b[12] > kVerdictFault) return false;
    if (b[14] > static_cast<uint8_t>(Binding::NotParsed)) return false;
    if (b[15] > static_cast<uint8_t>(Sums::Skipped)) return false;
    if (b[17] != 0) return false;
    message_len = wire::get_u16(&b[18]);
    if (message_len > kMaxMessage) return false;
    r.job_id = wire::get_u64(&b[4]);
    r.verdict = b[12];
    r.code = b[13];
    r.binding = static_cast<Binding>(b[14]);
    r.sums = static_cast<Sums>(b[15]);
    r.sums_code = b[16];
    r.height = static_cast<int32_t>(wire::get_u32(&b[20]));
    std::memcpy(r.header_hash.data(), &b[24], 32);
    std::memcpy(r.kernel_offset.data(), &b[56], 32);
    r.elapsed_us = wire::get_u64(&b[88]);
    r.vm_peak_kb = wire::get_u64(&b[96]);
    r.vm_hwm_kb = wire::get_u64(&b[104]);
    return true;
}

} // namespace mweb_check
} // namespace ltc
