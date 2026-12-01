// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The block a BTC stratum job makes, and whether it fits Bitcoin Core's
// MAX_BLOCK_WEIGHT (4,000,000) and MAX_BLOCK_SIGOPS_COST (80,000)
// (bad-blk-weight / bad-blk-sigops).
//
// A job's coinbase is coinb1 || extranonce1 || extranonce2 || coinb2: the
// 8-byte nonce slot holds the session's 4-byte extranonce1 and the miner's
// 4-byte extranonce2. Under segwit the won block carries the coinbase in
// BIP 144 form with the 32-byte witness reserved value as its one witness
// item (BTCWorkSource::mining_submit): marker, flag, the item count, the
// item length and the value, 2 + 1 + 1 + 32 bytes at 1 WU each. The block is
// the 80-byte header, the tx count (CompactSize), the coinbase and the
// template's transactions at their own weight, the header and count at 4 WU
// a byte.
// ---------------------------------------------------------------------------

#include <impl/btc/coin/sigops.hpp>
#include <impl/btc/coin/template_builder.hpp>

#include <nlohmann/json.hpp>

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <string>

namespace btc::stratum {

inline constexpr size_t   kExtranonce1Bytes      = 4;
inline constexpr size_t   kExtranonce2Bytes      = 4;
inline constexpr size_t   kNonceSlotBytes        = kExtranonce1Bytes + kExtranonce2Bytes;
inline constexpr uint64_t kCoinbaseWitnessWeight = 2 + 1 + 1 + 32;

/// The serialized length of a CompactSize.
inline uint64_t compact_size_len(uint64_t n)
{
    return n < 0xfd ? 1 : n <= 0xffff ? 3 : n <= 0xffffffffull ? 5 : 9;
}

/// The coinbase's weight in the won block.
inline uint64_t job_coinbase_weight(uint64_t coinb1_bytes, uint64_t coinb2_bytes, bool segwit)
{
    return (coinb1_bytes + kNonceSlotBytes + coinb2_bytes) * 4 + (segwit ? kCoinbaseWitnessWeight : 0);
}

/// The won block's weight. `tx_weight` and `tx_count` are the template's
/// transactions, the coinbase not included.
inline uint64_t job_block_weight(uint64_t coinb1_bytes, uint64_t coinb2_bytes, bool segwit,
                                 uint64_t tx_weight, uint64_t tx_count)
{
    return (80 + compact_size_len(tx_count + 1)) * 4 + job_coinbase_weight(coinb1_bytes, coinb2_bytes, segwit)
         + tx_weight;
}

/// The template's transactions: their total weight and sigop cost (the
/// TemplateBuilder's per-tx "weight" and "sigops"). `measured` is false when
/// any entry lacks either, or carries a negative or non-integer one: its block
/// cannot be shown to fit, and the job is refused.
struct TemplateTxTotals {
    uint64_t weight{0};
    int64_t  sigops{0};
    uint64_t count{0};
    bool     measured{true};
};

inline TemplateTxTotals template_tx_totals(const nlohmann::json& txs)
{
    TemplateTxTotals r;
    if (!txs.is_array())
        return r;
    for (const auto& t : txs) {
        const auto w = t.is_object() ? t.find("weight") : t.end();
        const auto s = t.is_object() ? t.find("sigops") : t.end();
        if (w == t.end() || s == t.end() || !w->is_number_integer() || !s->is_number_integer()
            || w->get<int64_t>() < 0 || s->get<int64_t>() < 0) {
            r.measured = false;
            continue;
        }
        r.weight += w->get<uint64_t>();
        r.sigops += s->get<int64_t>();
        ++r.count;
    }
    return r;
}

/// Whether a block of this weight and sigop cost is within Core's limits.
inline bool job_block_fits(uint64_t weight, int64_t sigop_cost)
{
    return weight <= btc::coin::TemplateBuilder::MAX_BLOCK_WEIGHT
        && sigop_cost <= btc::coin::sigops::BTC_SIGOP_RULES.max_block_cost;
}

/// A submit's extranonces fill the coinbase's nonce slot exactly: hex digits
/// only, the miner's extranonce2 is kExtranonce2Bytes, and with extranonce1
/// it makes kNonceSlotBytes. Any other length builds another coinbase than the
/// job measured (a block whose weight was never checked) and than its share
/// committed to.
inline bool extranonces_fill_slot(const std::string& extranonce1_hex, const std::string& extranonce2_hex)
{
    auto hex = [](const std::string& v) {
        if (v.size() % 2 != 0)
            return false;
        for (unsigned char c : v)
            if (!std::isxdigit(c))
                return false;
        return true;
    };
    return hex(extranonce1_hex) && hex(extranonce2_hex) && extranonce2_hex.size() == 2 * kExtranonce2Bytes
        && extranonce1_hex.size() / 2 + extranonce2_hex.size() / 2 == kNonceSlotBytes;
}

}  // namespace btc::stratum
