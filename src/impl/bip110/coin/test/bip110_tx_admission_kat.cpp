// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// bip110_tx_admission_kat — what a relayed transaction must meet to enter the
// BIP-110 mempool and a template.
//   (M) money bounds: Bitcoin's MAX_MONEY (21,000,000 BTC) and coinbase
//       maturity 100 (BIP110_LIMITS), in check_transaction, the mempool (its
//       default) and the template's fee re-sum (serve_xcheck); an ordinary
//       transaction is still admitted and priced.
//   (M5) coinbase maturity is counted at the spend height (tip + 1).
//   (B) a block removes its transactions from the pool only when it
//       connects (the UTXO follower's connect; main_bip110's wiring).
// Runs inside the allowlisted bip110_explorer_getblock_kat executable.
// ---------------------------------------------------------------------------
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

#include <core/coin/utxo_view_cache.hpp>
#include <core/coin/utxo_view_db.hpp>
#include <core/opscript.hpp>
#include <core/pack.hpp>

#include "../check_transaction.hpp"
#include "../mempool.hpp"
#include "../transaction.hpp"
#include "../utxo_follow.hpp"
#include <impl/bip110/stratum/serve_xcheck.hpp>

namespace {

int g_fail = 0;
void expect(const char* name, bool cond)
{
    std::printf("  [%s] %s\n", cond ? "ok" : "FAIL", name);
    if (!cond) ++g_fail;
}

constexpr int64_t COIN = 100'000'000;
constexpr int64_t MAX_MONEY = 21'000'000 * COIN;

uint256 h_of(uint8_t b)
{
    uint256 h;
    for (int i = 0; i < 32; ++i) h.data()[i] = static_cast<unsigned char>(b + i);
    return h;
}

bip110::coin::MutableTransaction mk_tx(const uint256& prev, uint32_t idx, std::vector<int64_t> outs)
{
    bip110::coin::MutableTransaction tx;
    tx.version = 2;
    tx.locktime = 0;
    bip110::coin::TxIn in;
    in.prevout.hash = prev;
    in.prevout.index = idx;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    for (int64_t v : outs) {
        bip110::coin::TxOut out;
        out.value = v;
        tx.vout.push_back(out);
    }
    return tx;
}

std::vector<unsigned char> ser(bip110::coin::MutableTransaction& tx)
{
    auto packed = pack(bip110::coin::TX_WITH_WITNESS(tx));
    const unsigned char* p = reinterpret_cast<const unsigned char*>(packed.data());
    return std::vector<unsigned char>(p, p + packed.size());
}

} // namespace

int run_tx_admission_kat()
{
    using namespace bip110::coin;
    std::printf("=== bip110 tx admission (money bounds) ===\n");

    // (M1) the limits themselves.
    expect("[M1] BIP110_LIMITS is Bitcoin's: MAX_MONEY 21M BTC, maturity 100, no pegout",
           BIP110_LIMITS.max_money == MAX_MONEY && BIP110_LIMITS.coinbase_maturity == 100
           && BIP110_LIMITS.pegout_maturity == 0);

    // (M2) check_transaction at the bound.
    {
        std::string why;
        auto at = mk_tx(h_of(1), 0, {MAX_MONEY});
        expect("[M2] an output of exactly 21M BTC is in range", check_transaction(at, BIP110_LIMITS, why));
        auto over = mk_tx(h_of(1), 0, {MAX_MONEY + 1});
        why.clear();
        expect("[M2] an output of 21M BTC + 1 sat is refused (bad-txns-vout-toolarge)",
               !check_transaction(over, BIP110_LIMITS, why) && why == "bad-txns-vout-toolarge");
        auto sum = mk_tx(h_of(1), 0, {MAX_MONEY, 1});
        why.clear();
        expect("[M2] outputs summing to 21M BTC + 1 sat are refused (bad-txns-txouttotal-toolarge)",
               !check_transaction(sum, BIP110_LIMITS, why) && why == "bad-txns-txouttotal-toolarge");
    }

    // (M3) the mempool's default bounds and its money checks.
    const std::string path = "/tmp/bip110_kat_txadm_" + std::to_string(::getpid());
    core::coin::UTXOViewDB db(path);
    db.open();
    core::coin::UTXOViewCache utxo(&db);
    const uint256 fund = h_of(40);
    utxo.add_coin(core::coin::Outpoint(fund, 0), core::coin::Coin(2 * COIN, OPScript{}, 1, false));
    {
        Mempool def;
        expect("[M3] a default mempool has BIP110_LIMITS",
               def.limits().max_money == BIP110_LIMITS.max_money
               && def.limits().coinbase_maturity == BIP110_LIMITS.coinbase_maturity);
        Mempool pool;
        pool.set_utxo(&utxo);
        pool.set_tip_height(1000);
        auto over = mk_tx(fund, 0, {MAX_MONEY + 1});
        expect("[M3] the mempool refuses an output above 21M BTC", !pool.add_tx(over, &utxo));
        // An ordinary spend: 2 BTC in, 1.9999 BTC out, fee 10,000 sat.
        auto ok = mk_tx(fund, 0, {2 * COIN - 10'000});
        expect("[M3] an ordinary transaction is admitted", pool.add_tx(ok, &utxo));
        const auto e = pool.get_entry(compute_txid(ok));
        expect("[M3] and priced from its input (fee 10,000 sat), so a template can take it",
               e && e->fee_known && e->fee == 10'000);
    }

    // (M4) the template's fee re-sum uses the bounds too.
    {
        auto utxo_get = [&utxo](const core::coin::Outpoint& op, core::coin::Coin& c) {
            return utxo.get_coin(op, c);
        };
        auto ok = mk_tx(fund, 0, {2 * COIN - 10'000});
        auto fee = bip110::stratum::xcheck_resum_fees({ser(ok)}, utxo_get, BIP110_LIMITS);
        expect("[M4] the re-sum of an ordinary template is its fee", fee && *fee == 10'000);
        const uint256 big = h_of(41);
        utxo.add_coin(core::coin::Outpoint(big, 0), core::coin::Coin(MAX_MONEY + 2, OPScript{}, 1, false));
        auto over = mk_tx(big, 0, {MAX_MONEY + 1});
        expect("[M4] a template value above 21M BTC fails the re-sum",
               !bip110::stratum::xcheck_resum_fees({ser(over)}, utxo_get, BIP110_LIMITS).has_value());
    }
    {
        // (M5) Coinbase maturity counts at the spend height, the next block's
        // (Core nSpendHeight = tip + 1): a coinbase at 900 is spendable in
        // block 1000, so with the tip at 999, not with the tip at 998.
        const uint256 cb = h_of(40);
        utxo.add_coin(core::coin::Outpoint(cb, 0), core::coin::Coin(COIN, OPScript{}, 900, true));
        auto spend = mk_tx(cb, 0, {COIN - 1000});
        Mempool early;
        early.set_utxo(&utxo);
        early.set_tip_height(998);
        early.add_tx(spend, &utxo);
        const auto e = early.get_entry(compute_txid(spend));
        expect("[M5] tip 998: a coinbase from 900 is not spendable in block 999", !(e && e->fee_known));
        Mempool ready;
        ready.set_utxo(&utxo);
        ready.set_tip_height(999);
        const bool in = ready.add_tx(spend, &utxo);
        const auto r = ready.get_entry(compute_txid(spend));
        expect("[M5] tip 999: it is spendable in block 1000, admitted and priced",
               in && r && r->fee_known && r->fee == 1000);
    }
    // (B) A block takes its transactions out of the pool only when it
    // connects: the UTXO view's follower calls connect only for a body on the
    // active chain contiguous with the view (main_bip110: connected_block in
    // the follower's connect).
    std::printf("=== bip110 tx admission (block removal) ===\n");
    {
        Mempool pool;
        pool.set_utxo(&utxo);
        pool.set_tip_height(1000);
        const uint256 bf = h_of(130);
        utxo.add_coin(core::coin::Outpoint(bf, 0), core::coin::Coin(COIN, OPScript{}, 1, false));
        const auto t0 = mk_tx(bf, 0, {COIN - 1000});
        const std::vector<bip110::coin::MutableTransaction> c = {t0, mk_tx(compute_txid(t0), 0, {COIN - 2000})};
        for (const auto& t : c) pool.add_tx(t, &utxo);
        uint256 root;
        root.SetHex("00000000000000000000000000000000000000000000000000000000000000aa");
        uint256 best = root;
        uint32_t best_h = 1000;
        std::map<uint256, uint32_t> heights;
        std::map<uint32_t, uint256> active;
        active[1000] = root;
        heights[root] = 1000;
        auto block_on = [&](const uint256& prev, uint32_t nonce) {
            bip110::coin::BlockType b;
            b.m_version = 0x20000000u;
            b.m_previous_block = prev;
            b.m_timestamp = 1790000000;
            b.m_bits = 0x207fffff;
            b.m_nonce = nonce;
            b.m_txs = {c[0], c[1]};
            return b;
        };
        bip110::coin::UtxoFollowHost fh;
        fh.view = [&]() { return std::make_pair(best, best_h); };
        fh.tip_height = [&]() { return active.rbegin()->first; };
        fh.active_at = [&](uint32_t h) -> std::optional<uint256> {
            auto it = active.find(h);
            if (it == active.end()) return std::nullopt;
            return it->second;
        };
        fh.height_of = [&](const uint256& id) -> std::optional<uint32_t> {
            auto it = heights.find(id);
            if (it == heights.end()) return std::nullopt;
            return it->second;
        };
        fh.connect = [&](const bip110::coin::BlockType& b, uint32_t h) {
            pool.connected_block(b, h);
            best = bip110::coin::block_hash(b);
            best_h = h;
            return true;
        };
        fh.now = []() { return std::chrono::steady_clock::now(); };
        bip110::coin::UtxoFollower follower(std::move(fh));

        const auto honest = block_on(root, 1);
        const uint256 hid = bip110::coin::block_hash(honest);
        active[1001] = hid;
        heights[hid] = 1001;
        const auto forged = block_on(root, 2);                  // no header for it
        const auto side = block_on(root, 3);                    // a header, not on the active chain
        heights[bip110::coin::block_hash(side)] = 1001;
        const bool cf = follower.on_body(forged);
        const bool cs = follower.on_body(side);
        expect("[B] a block without a header, or off the active chain, removes nothing",
               !cf && !cs && pool.size() == 2);
        const bool ch = follower.on_body(honest);
        expect("[B] the connected block removes its transactions", ch && pool.size() == 0
               && pool.tip_height() == 1001);
    }
    {
        // (B) main_bip110 wires it so: connected_block in the follower's
        // connect, and the full_block subscriber removes nothing.
        std::ifstream in(BIP110_MAIN_SRC);
        std::stringstream ss;
        ss << in.rdbuf();
        const std::string src = ss.str();
        const auto conn = src.find("fh.connect = ");
        const auto conn_end = src.find("fh.after_kept", conn);
        const bool in_connect = conn != std::string::npos && conn_end != std::string::npos
            && src.find("mempool.connected_block(block, height);", conn) < conn_end;
        expect("[B] main_bip110: the follower's connect calls mempool.connected_block", in_connect);
        expect("[B] main_bip110: nothing else removes a block's transactions from the pool",
               !src.empty() && src.find("remove_for_block") == std::string::npos);
    }

    db.close();
    std::string rm = "rm -rf " + path;
    (void)!std::system(rm.c_str());

    std::printf("bip110_tx_admission_kat: %s\n", g_fail ? "FAIL" : "PASS");
    return g_fail;
}
