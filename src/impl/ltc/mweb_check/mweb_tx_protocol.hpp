// SPDX-License-Identifier: AGPL-3.0-or-later
// Wire format between c2pool-ltc and the process that checks transactions:
// c2pool-ltc-mweb-check in its third mode (mweb_tx_server.hpp). Standard
// library only, as mweb_check_protocol.hpp.
//
// Messages on the helper's fd 3:
//   helper -> node  ready    (kReadySize bytes), after the first statements
//   node -> helper  request  (kRequestSize bytes, then the transaction, then
//                            for TxPolicy the coins)
//   helper -> node  answer   (kAnswerFixedSize bytes, then `rest` bytes)
// One request at a time. Closing the node's end ends the helper.
#pragma once

#include "mweb_check_protocol.hpp"
#include "mweb_wire.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ltc {
namespace mweb_check {
namespace tx {

constexpr uint8_t kTxProtocolVersion = 1;

// The largest transaction a check is queued for.
constexpr uint32_t kMaxTxBytes = 3 * 512 * 1024;
// A standard transaction weighs at most 400,000 and an input at least
// 4 x 41, so it has at most 2,439 inputs. A script that can be spent has at
// most 10,000 bytes.
constexpr uint32_t kMaxCoins = 2'439;
constexpr size_t kCoinFixedSize = 8 + 4;
constexpr uint32_t kMaxCoinBytes = kMaxCoins * (kCoinFixedSize + 10'000);

// Beside those of the first statements (mweb_check_protocol.hpp).
constexpr int kExitMemory = 9;   // an allocation failed

enum class Request : uint8_t {
    Tx = 1,        // the transaction alone
    TxPolicy = 2,  // with the coins of its ordinary inputs, in their order
};

struct RequestHeader {
    uint64_t id = 0;
    Request kind = Request::Tx;
    uint32_t tx_length = 0;
    // TxPolicy; zero in Tx.
    uint32_t coins_length = 0;
    int64_t fee = 0;
    bool taproot_active = false;
};

struct Coin {
    int64_t value = 0;
    std::vector<uint8_t> script;
};

// Values of native::TxStatus.
enum class Status : uint8_t { Ok = 0, Refused = 1, Fault = 2 };

struct OutputPlace {
    Hash32 id{};
    uint32_t offset = 0;
    uint32_t length = 0;
};

struct Facts {              // as native::TxFacts
    Hash32 txid{};
    Hash32 wtxid{};
    bool mweb_only = false;
    bool has_pegout = false;
    int64_t weight = 0;
    uint64_t mweb_weight = 0;
    bool has_mweb_fee = false;
    int64_t mweb_fee = 0;
    uint32_t pegout_sigops = 0;
    int32_t lock_height = 0;
    std::vector<Hash32> kernel_ids;
    std::vector<Hash32> spent_ids;
    std::vector<OutputPlace> outputs;
};

struct Policy {             // as native::TxPolicy
    int64_t sigop_cost = 0;
    int64_t vsize = 0;
    int64_t min_fee = 0;
    int64_t fee_per_kb = 0;
    bool scripts_ok = false;
    uint8_t script_class = 0;
    std::string script_reason;
};

struct Answer {
    uint64_t id = 0;
    Request kind = Request::Tx;
    Status status = Status::Fault;
    uint8_t core_class = 0;
    uint64_t cpu_us = 0;    // of this request
    uint64_t vm_hwm_kb = 0;
    std::string reason;     // at most kMaxMessage bytes, like the next two
    std::string detail;
    Facts facts;            // Tx, when Ok
    Policy policy;          // TxPolicy, when Ok
};

constexpr size_t kRequestSize = 4 + 8 + 1 + 4 + 4 + 8 + 1;
constexpr size_t kAnswerFixedSize = 4 + 8 + 1 + 1 + 1 + 8 + 8 + 2 + 2 + 4;
constexpr size_t kFactsFixedSize = 32 + 32 + 1 + 1 + 8 + 8 + 1 + 8 + 4 + 4 + 3 * 4;
constexpr size_t kPolicyFixedSize = 4 * 8 + 1 + 1 + 2;
// Every id takes more than 32 bytes of the transaction, and a place more
// than its 40.
constexpr uint32_t kMaxRest = 2 * kMaxMessage + kFactsFixedSize + kMaxTxBytes;

inline std::vector<uint8_t> encode_request(const RequestHeader& r)
{
    wire::Out o;
    o.magic("MWTQ").u64(r.id).u8(static_cast<uint8_t>(r.kind)).u32(r.tx_length).u32(r.coins_length).i64(r.fee)
        .u8(r.taproot_active);
    return o.b;
}

inline bool decode_request(const uint8_t* b, RequestHeader& r)
{
    wire::In in(b);
    in.magic("MWTQ");
    r.id = in.u64();
    const uint8_t kind = in.u8_up_to(static_cast<uint8_t>(Request::TxPolicy));
    r.kind = static_cast<Request>(kind);
    r.tx_length = in.u32();
    r.coins_length = in.u32();
    r.fee = in.i64();
    r.taproot_active = in.flag();
    const bool alone = r.coins_length == 0 && r.fee == 0 && !r.taproot_active;
    return in.good && kind != 0 && (r.kind == Request::TxPolicy || alone);
}

inline std::vector<uint8_t> encode_coins(const std::vector<Coin>& coins)
{
    wire::Out o;
    for (const Coin& c : coins) {
        o.i64(c.value).u32(static_cast<uint32_t>(c.script.size()));
        o.b.insert(o.b.end(), c.script.begin(), c.script.end());
    }
    return o.b;
}

inline bool decode_coins(const std::vector<uint8_t>& bytes, std::vector<Coin>& coins)
{
    coins.clear();
    size_t at = 0;
    while (at < bytes.size()) {
        if (bytes.size() - at < kCoinFixedSize || coins.size() == kMaxCoins) return false;
        wire::In in(bytes.data() + at);
        Coin c;
        c.value = in.i64();
        const uint32_t n = in.u32();
        at += kCoinFixedSize;
        if (!in.good || n > bytes.size() - at) return false;
        c.script.assign(bytes.begin() + static_cast<std::ptrdiff_t>(at),
                        bytes.begin() + static_cast<std::ptrdiff_t>(at + n));
        at += n;
        coins.push_back(std::move(c));
    }
    return true;
}

inline std::vector<uint8_t> encode_answer(const Answer& a)
{
    const std::string reason = cut_message(a.reason), detail = cut_message(a.detail);
    wire::Out rest;
    rest.text(reason).text(detail);
    if (a.status == Status::Ok && a.kind == Request::Tx) {
        const Facts& f = a.facts;
        rest.h(f.txid).h(f.wtxid).u8(f.mweb_only).u8(f.has_pegout).i64(f.weight).u64(f.mweb_weight)
            .u8(f.has_mweb_fee).i64(f.mweb_fee).u32(f.pegout_sigops).i32(f.lock_height)
            .u32(static_cast<uint32_t>(f.kernel_ids.size())).u32(static_cast<uint32_t>(f.spent_ids.size()))
            .u32(static_cast<uint32_t>(f.outputs.size()));
        for (const Hash32& id : f.kernel_ids) rest.h(id);
        for (const Hash32& id : f.spent_ids) rest.h(id);
        for (const OutputPlace& p : f.outputs) rest.h(p.id).u32(p.offset).u32(p.length);
    } else if (a.status == Status::Ok) {
        const Policy& p = a.policy;
        const std::string text = cut_message(p.script_reason);
        rest.i64(p.sigop_cost).i64(p.vsize).i64(p.min_fee).i64(p.fee_per_kb).u8(p.scripts_ok).u8(p.script_class)
            .u16(static_cast<uint16_t>(text.size())).text(text);
    }
    wire::Out o;
    o.magic("MWTA").u64(a.id).u8(static_cast<uint8_t>(a.kind)).u8(static_cast<uint8_t>(a.status)).u8(a.core_class)
        .u64(a.cpu_us).u64(a.vm_hwm_kb).u16(static_cast<uint16_t>(reason.size()))
        .u16(static_cast<uint16_t>(detail.size())).u32(static_cast<uint32_t>(rest.b.size()));
    o.b.insert(o.b.end(), rest.b.begin(), rest.b.end());
    return o.b;
}

// What the fixed part says about the rest.
struct AnswerSizes {
    uint16_t reason = 0;
    uint16_t detail = 0;
    uint32_t rest = 0;
};

inline bool decode_answer_fixed(const uint8_t* b, Answer& a, AnswerSizes& n)
{
    wire::In in(b);
    in.magic("MWTA");
    a.id = in.u64();
    const uint8_t kind = in.u8_up_to(static_cast<uint8_t>(Request::TxPolicy));
    a.kind = static_cast<Request>(kind);
    a.status = static_cast<Status>(in.u8_up_to(static_cast<uint8_t>(Status::Fault)));
    a.core_class = in.u8();
    a.cpu_us = in.u64();
    a.vm_hwm_kb = in.u64();
    n.reason = in.u16();
    n.detail = in.u16();
    n.rest = in.u32();
    return in.good && kind != 0 && n.reason <= kMaxMessage && n.detail <= kMaxMessage && n.rest <= kMaxRest
        && n.rest >= uint32_t{n.reason} + n.detail;
}

inline bool decode_answer_rest(const std::vector<uint8_t>& bytes, const AnswerSizes& n, Answer& a)
{
    if (bytes.size() != n.rest) return false;
    a.reason.assign(bytes.begin(), bytes.begin() + n.reason);
    a.detail.assign(bytes.begin() + n.reason, bytes.begin() + n.reason + n.detail);
    size_t at = size_t{n.reason} + n.detail;
    if (a.status != Status::Ok) return at == bytes.size();
    wire::In in(bytes.data() + at);
    if (a.kind == Request::Tx) {
        if (bytes.size() - at < kFactsFixedSize) return false;
        Facts& f = a.facts;
        f.txid = in.h();
        f.wtxid = in.h();
        f.mweb_only = in.flag();
        f.has_pegout = in.flag();
        f.weight = in.i64();
        f.mweb_weight = in.u64();
        f.has_mweb_fee = in.flag();
        f.mweb_fee = in.i64();
        f.pegout_sigops = in.u32();
        f.lock_height = in.i32();
        const uint64_t kernels = in.u32(), spent = in.u32(), outputs = in.u32();
        at += kFactsFixedSize;
        if (!in.good || (kernels + spent) * 32 + outputs * 40 != bytes.size() - at) return false;
        for (uint64_t i = 0; i < kernels; ++i) f.kernel_ids.push_back(in.h());
        for (uint64_t i = 0; i < spent; ++i) f.spent_ids.push_back(in.h());
        for (uint64_t i = 0; i < outputs; ++i) {
            OutputPlace p;
            p.id = in.h();
            p.offset = in.u32();
            p.length = in.u32();
            f.outputs.push_back(p);
        }
        return true;
    }
    if (bytes.size() - at < kPolicyFixedSize) return false;
    Policy& p = a.policy;
    p.sigop_cost = in.i64();
    p.vsize = in.i64();
    p.min_fee = in.i64();
    p.fee_per_kb = in.i64();
    p.scripts_ok = in.flag();
    p.script_class = in.u8();
    const size_t text = in.u16();
    at += kPolicyFixedSize;
    if (!in.good || text != bytes.size() - at) return false;
    p.script_reason.assign(bytes.begin() + static_cast<std::ptrdiff_t>(at), bytes.end());
    return true;
}

} // namespace tx
} // namespace mweb_check
} // namespace ltc
