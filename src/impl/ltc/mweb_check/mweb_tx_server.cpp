// SPDX-License-Identifier: AGPL-3.0-or-later
#include "mweb_tx_server.hpp"

#include "mweb_tx_protocol.hpp"

#include "../mweb_native/mweb_tx.hpp"

#include <new>
#include <utility>
#include <vector>

#include <time.h>
#include <unistd.h>

namespace ltc {
namespace mweb_check {
namespace {

namespace native = ltc::mweb::native;

// A failed allocation says nothing about the transaction, and Core's code
// would turn it into a refusal.
[[noreturn]] void out_of_memory() { _exit(tx::kExitMemory); }

uint64_t cpu_us()
{
    struct timespec t = {};
    ::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    return static_cast<uint64_t>(t.tv_sec) * 1'000'000 + static_cast<uint64_t>(t.tv_nsec) / 1'000;
}

void check_tx(const std::vector<uint8_t>& bytes, tx::Answer& a)
{
    native::TxCheck r = native::check_relay_tx(bytes.data(), bytes.size());
    a.status = static_cast<tx::Status>(r.status);
    a.core_class = r.core_class;
    a.reason = std::move(r.reason);
    a.detail = std::move(r.detail);
    tx::Facts& f = a.facts;
    f.txid = r.facts.txid;
    f.wtxid = r.facts.wtxid;
    f.mweb_only = r.facts.mweb_only;
    f.has_pegout = r.facts.has_pegout;
    f.weight = r.facts.weight;
    f.mweb_weight = r.facts.mweb_weight;
    f.has_mweb_fee = r.facts.has_mweb_fee;
    f.mweb_fee = r.facts.mweb_fee;
    f.pegout_sigops = r.facts.pegout_sigops;
    f.lock_height = r.facts.lock_height;
    f.kernel_ids = std::move(r.facts.kernel_ids);
    f.spent_ids = std::move(r.facts.spent_ids);
    f.outputs.reserve(r.facts.outputs.size());
    for (const native::TxOutputPlace& p : r.facts.outputs) f.outputs.push_back({p.id, p.offset, p.length});
}

void check_policy(const tx::RequestHeader& req, const std::vector<uint8_t>& bytes, std::vector<tx::Coin>& coins,
                  tx::Answer& a)
{
    std::vector<native::TxCoin> spent;
    spent.reserve(coins.size());
    for (tx::Coin& c : coins) spent.push_back({c.value, std::move(c.script)});
    native::TxPolicy r = native::check_tx_policy(bytes.data(), bytes.size(), spent, req.fee, req.taproot_active);
    a.status = static_cast<tx::Status>(r.status);
    a.core_class = r.core_class;
    a.reason = std::move(r.reason);
    a.detail = std::move(r.detail);
    a.policy = {r.sigop_cost, r.vsize, r.min_fee, r.fee_per_kb, r.scripts_ok, r.script_class,
                std::move(r.script_reason)};
}

int serve(int fd, const Ready& process)
{
    const auto ready = encode_ready(process);
    if (!write_all(fd, ready.data(), ready.size())) return kExitUsage;
    for (;;) {
        uint8_t header[tx::kRequestSize];
        if (!read_all(fd, header, sizeof header)) return 0;
        tx::RequestHeader req;
        if (!tx::decode_request(header, req)) return kExitUsage;
        // Refused before the buffers are allocated.
        if (req.tx_length > tx::kMaxTxBytes || req.coins_length > tx::kMaxCoinBytes) return kExitOversize;
        std::vector<uint8_t> bytes(req.tx_length), coin_bytes(req.coins_length);
        if (!bytes.empty() && !read_all(fd, bytes.data(), bytes.size())) return 0;
        if (!coin_bytes.empty() && !read_all(fd, coin_bytes.data(), coin_bytes.size())) return 0;
        std::vector<tx::Coin> coins;
        if (!tx::decode_coins(coin_bytes, coins)) return kExitUsage;

        const uint64_t start = cpu_us();
        tx::Answer answer;
        answer.id = req.id;
        answer.kind = req.kind;
        if (req.kind == tx::Request::Tx) {
            check_tx(bytes, answer);
        } else {
            check_policy(req, bytes, coins, answer);
        }
        answer.vm_hwm_kb = proc_status_kb("VmHWM");
        answer.cpu_us = cpu_us() - start;
        const std::vector<uint8_t> out = tx::encode_answer(answer);
        if (!write_all(fd, out.data(), out.size())) return 0;
    }
}

} // namespace

int serve_transactions(int fd, const Ready& process) noexcept
{
    std::set_new_handler(out_of_memory);
    try {
        return serve(fd, process);
    } catch (...) {
        return kExitUsage;
    }
}

} // namespace mweb_check
} // namespace ltc
