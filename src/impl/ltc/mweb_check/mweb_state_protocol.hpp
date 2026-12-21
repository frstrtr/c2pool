// SPDX-License-Identifier: AGPL-3.0-or-later
// Wire format between c2pool-ltc and the process that holds the MWEB state:
// c2pool-ltc-mweb-check in its second mode (mweb_state_server.hpp).
// Standard library only, as mweb_check_protocol.hpp.
//
// Every integer is little-endian. Messages on the helper's fd 3:
//   node -> helper  open     (kOpenSize bytes), right after the start
//   helper -> node  ready    (kReadyFixedSize bytes, then the reason), when
//                            the state is open and its roots are checked
//   node -> helper  request  (kRequestSize bytes, then `length` bytes)
//   helper -> node  answer   (kAnswerFixedSize bytes, then the reason and
//                            the detail)
// One request at a time. Closing the node's end asks for a flush and ends
// the helper.
#pragma once

#include "mweb_check_protocol.hpp"
#include "mweb_wire.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ltc {
namespace mweb_check {
namespace state {

constexpr uint8_t kStateProtocolVersion = 1;

// One whole block in the network format: the canonical part is at most its
// weight (4,000,000; see kMaxTrailerBytes), then one byte that says whether
// an extension block follows, then the extension block.
constexpr uint32_t kMaxFullBlockBytes = 4'000'000 + 1 + kMaxBlockBytes;

// Helper exit statuses of this mode, beside those of the first statements
// (mweb_check_protocol.hpp).
constexpr int kExitMemory = 9;   // an allocation failed
constexpr int kExitLocked = 10;  // another process holds the state directory
constexpr int kExitState = 11;   // the directory cannot be locked, made, renamed or opened
constexpr int kExitFatal = 12;   // a flush or the store failed; the answer said so

constexpr size_t kMaxFrozenIds = 4;

// The first message: the network's values, as native::StateParams.
struct Open {
    uint32_t pin = 0;
    uint32_t pegout_feature_height = 0;
    uint32_t extradata_feature_height = 0;
    uint32_t undo_depth = 0;
    uint32_t flush_blocks = 0;      // flush after this many connects and disconnects
    bool has_grandfathered = false;
    Hash32 grandfathered_block{};   // internal byte order
    std::vector<Hash32> frozen_ids; // at most kMaxFrozenIds
};

enum class Request : uint8_t {
    Tip = 1,         // also the counters
    Start = 2,       // height, hash: the empty state before the first MWEB block
    Connect = 3,     // height, hash, prev_hash, the block's bytes
    Disconnect = 4,  // hash
    Flush = 5,
    SelfCheck = 6,   // the tip's block's bytes
};

struct RequestHeader {
    uint64_t id = 0;
    Request kind = Request::Tip;
    int32_t height = -1;
    Hash32 hash{};
    Hash32 prev_hash{};
    uint32_t length = 0;
};

// Values of native::StateStatus.
enum class Status : uint8_t {
    Ok = 0, NotNext = 1, BadCopy = 2, Consensus = 3, NoUndoData = 4, UndoFailed = 5, BadState = 6, Fatal = 7,
};

struct Tip {
    bool present = false;
    Hash32 hash{};
    int32_t height = -1;
    Hash32 hogex_txid{};
    int64_t amount = 0;
    bool has_header = false;
    Hash32 mweb_header_hash{};
    uint64_t num_outputs = 0;
    int32_t flushed_height = -1;
};

struct Counters {
    uint64_t connects = 0;
    uint64_t disconnects = 0;
    uint64_t failures = 0;
    uint64_t flushes = 0;
    uint64_t unspent = 0;
    uint32_t undo_records = 0;
    uint64_t flush_us_last = 0;
    uint64_t flush_us_max = 0;
    uint64_t vm_peak_kb = 0;
    uint64_t vm_hwm_kb = 0;
};

// `bad` in ready and in an answer: the stored state was wrong, for the
// reason that follows. It was moved aside and the state is empty.
struct ReadyMessage {
    Ready process;          // what the first statements report
    bool bad = false;
    Tip tip;
    std::string reason;
};

struct Answer {
    uint64_t id = 0;
    Status status = Status::Fatal;
    bool bad = false;
    uint64_t elapsed_us = 0;
    Tip tip;                // after the request
    Counters counters;
    std::string reason;     // at most kMaxMessage bytes
    std::string detail;     // at most kMaxMessage bytes
};

namespace detail {

using wire::In;
using wire::Out;

inline void put_tip(Out& o, const Tip& t)
{
    o.u8(t.present).h(t.hash).i32(t.height).h(t.hogex_txid).i64(t.amount).u8(t.has_header)
        .h(t.mweb_header_hash).u64(t.num_outputs).i32(t.flushed_height);
}

inline Tip get_tip(In& in)
{
    Tip t;
    t.present = in.flag();
    t.hash = in.h();
    t.height = in.i32();
    t.hogex_txid = in.h();
    t.amount = in.i64();
    t.has_header = in.flag();
    t.mweb_header_hash = in.h();
    t.num_outputs = in.u64();
    t.flushed_height = in.i32();
    return t;
}

} // namespace detail

constexpr size_t kTipSize = 1 + 32 + 4 + 32 + 8 + 1 + 32 + 8 + 4;
constexpr size_t kOpenSize = 4 + 5 * 4 + 1 + 32 + 1 + kMaxFrozenIds * 32;
constexpr size_t kReadyFixedSize = 4 + kReadySize + 1 + kTipSize + 2;
constexpr size_t kRequestSize = 4 + 8 + 1 + 4 + 32 + 32 + 4;
constexpr size_t kAnswerFixedSize = 4 + 8 + 1 + 1 + 8 + kTipSize + 5 * 8 + 4 + 4 * 8 + 2 + 2;

inline std::vector<uint8_t> encode_open(const Open& m)
{
    detail::Out o;
    o.magic("MWSO").u32(m.pin).u32(m.pegout_feature_height).u32(m.extradata_feature_height).u32(m.undo_depth)
        .u32(m.flush_blocks).u8(m.has_grandfathered).h(m.grandfathered_block);
    const size_t n = m.frozen_ids.size() < kMaxFrozenIds ? m.frozen_ids.size() : kMaxFrozenIds;
    o.u8(static_cast<uint8_t>(n));
    for (size_t i = 0; i < kMaxFrozenIds; ++i) o.h(i < n ? m.frozen_ids[i] : Hash32{});
    return o.b;
}

inline bool decode_open(const uint8_t* b, Open& m)
{
    detail::In in(b);
    in.magic("MWSO");
    m.pin = in.u32();
    m.pegout_feature_height = in.u32();
    m.extradata_feature_height = in.u32();
    m.undo_depth = in.u32();
    m.flush_blocks = in.u32();
    m.has_grandfathered = in.flag();
    m.grandfathered_block = in.h();
    const uint8_t n = in.u8_up_to(static_cast<uint8_t>(kMaxFrozenIds));
    m.frozen_ids.clear();
    for (uint8_t i = 0; in.good && i < n; ++i) m.frozen_ids.push_back(in.h());
    // The state is kept from the block before the pin, at a height.
    return in.good && m.pin > 0 && m.pin <= 0x7fffffffu && m.undo_depth > 0 && m.flush_blocks > 0;
}

inline std::vector<uint8_t> encode_ready_message(const ReadyMessage& m)
{
    const std::string reason = cut_message(m.reason);
    detail::Out o;
    o.magic("MWSR");
    const auto process = encode_ready(m.process);
    o.b.insert(o.b.end(), process.begin(), process.end());
    o.u8(m.bad);
    detail::put_tip(o, m.tip);
    o.u16(static_cast<uint16_t>(reason.size())).text(reason);
    return o.b;
}

// The fixed part; `reason_len` bytes of text follow.
inline bool decode_ready_fixed(const uint8_t* b, ReadyMessage& m, size_t& reason_len)
{
    detail::In in(b);
    in.magic("MWSR");
    if (!in.good || !decode_ready(b + 4, m.process)) return false;
    detail::In rest(b + 4 + kReadySize);
    m.bad = rest.flag();
    m.tip = detail::get_tip(rest);
    reason_len = rest.u16();
    return rest.good && reason_len <= kMaxMessage;
}

inline std::vector<uint8_t> encode_request(const RequestHeader& r)
{
    detail::Out o;
    o.magic("MWSQ").u64(r.id).u8(static_cast<uint8_t>(r.kind)).i32(r.height).h(r.hash).h(r.prev_hash).u32(r.length);
    return o.b;
}

inline bool decode_request(const uint8_t* b, RequestHeader& r)
{
    detail::In in(b);
    in.magic("MWSQ");
    r.id = in.u64();
    const uint8_t kind = in.u8_up_to(static_cast<uint8_t>(Request::SelfCheck));
    r.kind = static_cast<Request>(kind);
    r.height = in.i32();
    r.hash = in.h();
    r.prev_hash = in.h();
    r.length = in.u32();
    const bool has_bytes = r.kind == Request::Connect || r.kind == Request::SelfCheck;
    return in.good && kind != 0 && (has_bytes || r.length == 0);
}

inline std::vector<uint8_t> encode_answer(const Answer& a)
{
    const std::string reason = cut_message(a.reason), text = cut_message(a.detail);
    const Counters& c = a.counters;
    detail::Out o;
    o.magic("MWSA").u64(a.id).u8(static_cast<uint8_t>(a.status)).u8(a.bad).u64(a.elapsed_us);
    detail::put_tip(o, a.tip);
    o.u64(c.connects).u64(c.disconnects).u64(c.failures).u64(c.flushes).u64(c.unspent).u32(c.undo_records)
        .u64(c.flush_us_last).u64(c.flush_us_max).u64(c.vm_peak_kb).u64(c.vm_hwm_kb);
    o.u16(static_cast<uint16_t>(reason.size())).u16(static_cast<uint16_t>(text.size())).text(reason).text(text);
    return o.b;
}

// The fixed part; `reason_len`, then `detail_len` bytes of text follow.
inline bool decode_answer_fixed(const uint8_t* b, Answer& a, size_t& reason_len, size_t& detail_len)
{
    detail::In in(b);
    in.magic("MWSA");
    a.id = in.u64();
    a.status = static_cast<Status>(in.u8_up_to(static_cast<uint8_t>(Status::Fatal)));
    a.bad = in.flag();
    a.elapsed_us = in.u64();
    a.tip = detail::get_tip(in);
    Counters& c = a.counters;
    c.connects = in.u64();
    c.disconnects = in.u64();
    c.failures = in.u64();
    c.flushes = in.u64();
    c.unspent = in.u64();
    c.undo_records = in.u32();
    c.flush_us_last = in.u64();
    c.flush_us_max = in.u64();
    c.vm_peak_kb = in.u64();
    c.vm_hwm_kb = in.u64();
    reason_len = in.u16();
    detail_len = in.u16();
    return in.good && reason_len <= kMaxMessage && detail_len <= kMaxMessage;
}

} // namespace state
} // namespace mweb_check
} // namespace ltc
