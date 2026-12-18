// SPDX-License-Identifier: AGPL-3.0-or-later
// Wire format between the MWEB advisor in c2pool-ltc and its helper process
// c2pool-ltc-mweb-check. Standard library only: the helper links no c2pool
// code, and c2pool-ltc links no libmw code.
//
// Every integer is little-endian. Messages on the helper's fd 3:
//   helper -> node  ready    (kReadySize bytes), after the helper's first
//                            statements (mweb_check_prologue.hpp)
//   node -> helper  request  (kRequestHeaderSize bytes, then `length` bytes
//                            of one mw::Block, then `trailer_length` bytes
//                            of the P2 trailer)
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

// 2: the P2 request fields and trailer, and the P2 reply fields.
constexpr uint8_t kProtocolVersion = 2;

// Litecoin's mw::MAX_BLOCK_BYTES (libmw consensus/Params.h:31-33). libmw does
// not enforce it; here it is the largest copy one job takes.
constexpr uint32_t kMaxBlockBytes = 21'800'195;

// The P2 trailer's bound: each entry is no larger than the canonical output
// it copies (a peg-in entry is 40 bytes against its 43-byte output; a
// peg-out entry is the output's own bytes), so the entries fit in the
// canonical block. Its bytes are at most its weight, which the network rule
// keeps at MAX_BLOCK_WEIGHT = 4,000,000 (Litecoin consensus.h:18; weight is
// 3 x stripped size + full size). The fixed part is the height (4 bytes) and the
// two counts (compact sizes: 1 byte below 253, 3 below 65,536, 5 below
// 2^32). It is at most 4 + 3 + 3 = 10 bytes when both counts are below
// 65,536, and 4 + 3 + 5 = 12 when only the peg-out count reaches 65,536. When
// the peg-in count reaches 65,536, the 3 bytes each peg-in entry saves
// (at least 196,608 bytes) cover its 2 extra count bytes and the other
// count's. So the trailer is at most 4,000,000 + 12 bytes. A post above it
// is not sent (counted oversize).
constexpr uint32_t kMaxTrailerBytes = 4'000'012;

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
    // P2 (version 2). Without `p2` the helper runs V1's checks only and
    // the trailer is empty.
    bool p2 = false;
    uint32_t trailer_length = 0;
    uint32_t pegout_feature_height = 0;     // #11 from this height
    uint32_t extradata_feature_height = 0;  // #12 from this height
    bool has_frozen = false;                // #22 checks frozen_id
    Hash32 frozen_id{};
};

// The P2 trailer, after the block bytes: the block's height, its peg-in
// outputs (amount, kernel id) in block order, and the HogEx's peg-outs
// (vout[1..]: amount, script). Little-endian; counts and script lengths are
// canonical compact sizes.
struct TrailerPegIn {
    int64_t amount = 0;
    Hash32 kernel_id{};
};
struct TrailerPegOut {
    int64_t amount = 0;
    std::vector<uint8_t> script;
};
struct Trailer {
    uint32_t height = 0;
    std::vector<TrailerPegIn> pegins;
    std::vector<TrailerPegOut> pegouts;
};

// The first failing helper rule in a reply; 0 none.
inline bool is_helper_rule(uint8_t rule)
{
    return rule == 0 || rule == 8 || rule == 10 || rule == 11 || rule == 12 || rule == 15
        || rule == 22;
}

// Helper steps (mweb_native.hpp kStep*); bit (s - 1) of steps_done.
constexpr int kSteps = 8;
inline uint8_t step_bit(int step) { return static_cast<uint8_t>(1u << (step - 1)); }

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
    // P2 (version 2).
    uint8_t rule = 0;             // the first failing helper rule; 0 none
    uint8_t steps_done = 0;       // bit (s - 1): step s ran to a decision
    uint8_t fault_step = 0;       // the step that faulted; 0 none
    bool fee_present = false;
    bool supply_present = false;
    bool frozen_hit = false;
    int64_t fee = 0;
    int64_t supply_change = 0;
};

constexpr size_t kReadySize = 32;
constexpr size_t kRequestHeaderSize = 128;
constexpr size_t kReplyFixedSize = 136;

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
    b[13] = h.has_frozen ? 1 : 0;
    b[14] = h.p2 ? 1 : 0;
    wire::put_u32(&b[84], h.trailer_length);
    wire::put_u32(&b[88], h.pegout_feature_height);
    wire::put_u32(&b[92], h.extradata_feature_height);
    std::memcpy(&b[96], h.frozen_id.data(), 32);
    return b;
}

inline bool decode_request_header(const uint8_t* b, RequestHeader& h)
{
    if (std::memcmp(b, wire::kRequestMagic, 4) != 0) return false;
    if (b[12] != static_cast<uint8_t>(Kind::Block) && b[12] != static_cast<uint8_t>(Kind::BlockSums))
        return false;
    if (b[13] > 1 || b[14] > 1 || b[15] != 0) return false;
    h.job_id = wire::get_u64(&b[4]);
    h.kind = static_cast<Kind>(b[12]);
    std::memcpy(h.expected_header_hash.data(), &b[16], 32);
    std::memcpy(h.prev_kernel_offset.data(), &b[48], 32);
    h.length = wire::get_u32(&b[80]);
    h.has_frozen = b[13] == 1;
    h.p2 = b[14] == 1;
    h.trailer_length = wire::get_u32(&b[84]);
    h.pegout_feature_height = wire::get_u32(&b[88]);
    h.extradata_feature_height = wire::get_u32(&b[92]);
    std::memcpy(h.frozen_id.data(), &b[96], 32);
    return true;
}

namespace wire {

inline void put_compact(std::vector<uint8_t>& out, uint64_t n)
{
    if (n < 253) {
        out.push_back(static_cast<uint8_t>(n));
    } else if (n <= 0xffff) {
        out.push_back(253);
        out.push_back(uint8_t(n));
        out.push_back(uint8_t(n >> 8));
    } else if (n <= 0xffffffffu) {
        out.push_back(254);
        for (int i = 0; i < 4; ++i) out.push_back(uint8_t(n >> (8 * i)));
    } else {
        out.push_back(255);
        for (int i = 0; i < 8; ++i) out.push_back(uint8_t(n >> (8 * i)));
    }
}

inline size_t compact_size(uint64_t n)
{
    return n < 253 ? 1 : n <= 0xffff ? 3 : n <= 0xffffffffu ? 5 : 9;
}

// A canonical compact size; false when it is cut short or not minimal.
inline bool get_compact(const uint8_t*& p, const uint8_t* end, uint64_t& n)
{
    if (p == end) return false;
    const uint8_t first = *p++;
    size_t len = first < 253 ? 0 : first == 253 ? 2 : first == 254 ? 4 : 8;
    if (static_cast<size_t>(end - p) < len) return false;
    if (len == 0) {
        n = first;
        return true;
    }
    n = 0;
    for (size_t i = len; i-- > 0;) n = (n << 8) | p[i];
    p += len;
    return compact_size(n) == len + 1;
}

} // namespace wire

inline std::vector<uint8_t> encode_trailer(const Trailer& t)
{
    std::vector<uint8_t> b;
    uint8_t u[8];
    wire::put_u32(u, t.height);
    b.insert(b.end(), u, u + 4);
    wire::put_compact(b, t.pegins.size());
    for (const TrailerPegIn& p : t.pegins) {
        wire::put_u64(u, static_cast<uint64_t>(p.amount));
        b.insert(b.end(), u, u + 8);
        b.insert(b.end(), p.kernel_id.begin(), p.kernel_id.end());
    }
    wire::put_compact(b, t.pegouts.size());
    for (const TrailerPegOut& p : t.pegouts) {
        wire::put_u64(u, static_cast<uint64_t>(p.amount));
        b.insert(b.end(), u, u + 8);
        wire::put_compact(b, p.script.size());
        b.insert(b.end(), p.script.begin(), p.script.end());
    }
    return b;
}

// The exact size encode_trailer gives, without building it.
inline uint64_t trailer_size(const Trailer& t)
{
    uint64_t n = 4 + wire::compact_size(t.pegins.size()) + 40ull * t.pegins.size()
               + wire::compact_size(t.pegouts.size());
    for (const TrailerPegOut& p : t.pegouts) n += 8 + wire::compact_size(p.script.size()) + p.script.size();
    return n;
}

// False unless the bytes are exactly one trailer. A count is checked
// against the bytes left before anything is allocated.
inline bool decode_trailer(const uint8_t* data, size_t size, Trailer& t)
{
    const uint8_t* p = data;
    const uint8_t* end = data + size;
    if (size < 4) return false;
    t.height = wire::get_u32(p);
    p += 4;
    uint64_t n = 0;
    if (!wire::get_compact(p, end, n) || n > static_cast<uint64_t>(end - p) / 40) return false;
    t.pegins.assign(static_cast<size_t>(n), TrailerPegIn{});
    for (TrailerPegIn& e : t.pegins) {
        e.amount = static_cast<int64_t>(wire::get_u64(p));
        std::memcpy(e.kernel_id.data(), p + 8, 32);
        p += 40;
    }
    if (!wire::get_compact(p, end, n) || n > static_cast<uint64_t>(end - p) / 9) return false;
    t.pegouts.assign(static_cast<size_t>(n), TrailerPegOut{});
    for (TrailerPegOut& e : t.pegouts) {
        if (end - p < 8) return false;
        e.amount = static_cast<int64_t>(wire::get_u64(p));
        p += 8;
        uint64_t len = 0;
        if (!wire::get_compact(p, end, len) || len > static_cast<uint64_t>(end - p)) return false;
        e.script.assign(p, p + len);
        p += len;
    }
    return p == end;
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
    b[112] = r.rule;
    b[113] = r.steps_done;
    b[114] = r.fault_step;
    b[115] = r.fee_present ? 1 : 0;
    b[116] = r.supply_present ? 1 : 0;
    b[117] = r.frozen_hit ? 1 : 0;
    wire::put_u64(&b[120], static_cast<uint64_t>(r.fee));
    wire::put_u64(&b[128], static_cast<uint64_t>(r.supply_change));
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
    if (!is_helper_rule(b[112]) || b[114] > kSteps) return false;
    if (b[115] > 1 || b[116] > 1 || b[117] > 1 || b[118] != 0 || b[119] != 0) return false;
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
    r.rule = b[112];
    r.steps_done = b[113];
    r.fault_step = b[114];
    r.fee_present = b[115] == 1;
    r.supply_present = b[116] == 1;
    r.frozen_hit = b[117] == 1;
    r.fee = static_cast<int64_t>(wire::get_u64(&b[120]));
    r.supply_change = static_cast<int64_t>(wire::get_u64(&b[128]));
    return true;
}

} // namespace mweb_check
} // namespace ltc
