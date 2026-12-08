// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// bip110_tx_admission_kat — what a relayed transaction must meet to enter the
// BIP-110 mempool and a template.
//   (M) money bounds: Bitcoin's MAX_MONEY (21,000,000 BTC) and coinbase
//       maturity 100 (BIP110_LIMITS), in check_transaction, the mempool (its
//       default) and the template's fee re-sum (serve_xcheck); an ordinary
//       transaction is still admitted and priced.
//   (M5) coinbase maturity is counted at the spend height (tip + 1).
//   (B) a block removes its transactions and their conflicts from the pool
//       only when it connects (the UTXO follower's connect); an active body
//       the follower drops unconnected removes them only if it matches its
//       header; main_bip110's wiring (comments stripped).
// Runs inside the allowlisted bip110_explorer_getblock_kat executable.
// ---------------------------------------------------------------------------
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

#include <core/coin/utxo_view_cache.hpp>
#include <core/coin/utxo_view_db.hpp>
#include <core/opscript.hpp>
#include <core/pack.hpp>

#include "../block_body_check.hpp"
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

/// `src` without its // and /* */ comments (string and character literals
/// kept), for matching code, not comments.
std::string strip_comments(const std::string& src)
{
    std::string out;
    out.reserve(src.size());
    for (size_t i = 0; i < src.size();) {
        const char c = src[i];
        // A quote opens a literal; a ' after a digit or letter is a digit
        // separator or part of a prefix, not a character literal.
        const bool lit = c == '"'
            || (c == '\'' && (i == 0 || !std::isalnum(static_cast<unsigned char>(src[i - 1]))));
        if (lit) {
            const char q = c;
            out += src[i++];
            while (i < src.size() && src[i] != q) {
                if (src[i] == '\\' && i + 1 < src.size()) out += src[i++];
                out += src[i++];
            }
            if (i < src.size()) out += src[i++];
        } else if (c == '/' && i + 1 < src.size() && src[i + 1] == '/') {
            while (i < src.size() && src[i] != '\n') ++i;
        } else if (c == '/' && i + 1 < src.size() && src[i + 1] == '*') {
            const auto end = src.find("*/", i + 2);
            i = end == std::string::npos ? src.size() : end + 2;
        } else {
            out += src[i++];
        }
    }
    return out;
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
    // (B) A block takes its transactions (and their conflicts) out of the pool
    // only when it connects: the UTXO view's follower calls connect only for a
    // body on the active chain contiguous with the view (main_bip110:
    // connected_block in the follower's connect). An active body the view
    // will not connect (a kept one dropped) takes them out through the
    // follower's `skipped` hook, only if it matches its header.
    std::printf("=== bip110 tx admission (block removal) ===\n");
    // A small active chain over a pool, with main_bip110's hooks.
    struct Chain {
        Mempool& pool;
        uint256 best;
        uint32_t best_h;
        std::map<uint256, uint32_t> heights;
        std::map<uint32_t, uint256> active;
        std::unique_ptr<bip110::coin::UtxoFollower> follower;
        int skipped = 0;
        Chain(Mempool& p, const uint256& root, uint32_t h) : pool(p), best(root), best_h(h)
        {
            heights[root] = h;
            active[h] = root;
            bip110::coin::UtxoFollowHost fh;
            fh.view = [this]() { return std::make_pair(best, best_h); };
            fh.tip_height = [this]() { return active.rbegin()->first; };
            fh.active_at = [this](uint32_t at) -> std::optional<uint256> {
                auto it = active.find(at);
                if (it == active.end()) return std::nullopt;
                return it->second;
            };
            fh.height_of = [this](const uint256& id) -> std::optional<uint32_t> {
                auto it = heights.find(id);
                if (it == heights.end()) return std::nullopt;
                return it->second;
            };
            fh.connect = [this](const bip110::coin::BlockType& b, uint32_t at) {
                pool.connected_block(b, at);
                best = bip110::coin::block_hash(b);
                best_h = at;
                return true;
            };
            fh.skipped = [this](const bip110::coin::BlockType& b) {
                ++skipped;
                if (bip110::coin::block_body_matches_header(b, false))   // as main_bip110
                    pool.remove_for_block(b);
            };
            fh.now = []() { return std::chrono::steady_clock::now(); };
            follower = std::make_unique<bip110::coin::UtxoFollower>(std::move(fh));
        }
    };
    auto block_on = [](const uint256& prev, uint32_t nonce, std::vector<bip110::coin::MutableTransaction> txs) {
        bip110::coin::BlockType b;
        b.m_version = 0x20000000u;
        b.m_previous_block = prev;
        b.m_timestamp = 1790000000;
        b.m_bits = 0x207fffff;
        b.m_nonce = nonce;
        b.m_txs = std::move(txs);
        return b;
    };
    // A body that matches its header: a coinbase first, the merkle root.
    auto valid_body = [&](const uint256& prev, uint32_t nonce, std::vector<bip110::coin::MutableTransaction> txs) {
        bip110::coin::MutableTransaction cb;
        cb.version = 2;
        bip110::coin::TxIn in;
        in.prevout.hash.SetNull();
        in.prevout.index = 0xffffffff;
        const std::vector<unsigned char> tag = {0x03, 0x01, 0x02, 0x03};
        in.scriptSig = OPScript(tag.data(), tag.data() + tag.size());
        in.sequence = 0xffffffff;
        cb.vin.push_back(in);
        bip110::coin::TxOut out;
        out.value = 50 * COIN;
        cb.vout.push_back(out);
        txs.insert(txs.begin(), cb);
        auto b = block_on(prev, nonce, std::move(txs));
        std::vector<uint256> ids;
        for (const auto& t : b.m_txs) ids.push_back(compute_txid(t));
        b.m_merkle_root = bip110::coin::Bip110BodyHashes::merkle_root(ids);
        return b;
    };
    uint256 root;
    root.SetHex("00000000000000000000000000000000000000000000000000000000000000aa");
    {
        // Connected: the block's transactions and the pool's spender of an
        // output the block spends (a conflict) leave; a block without a
        // header or off the active chain removes nothing.
        Mempool pool;
        pool.set_utxo(&utxo);
        pool.set_tip_height(1000);
        const uint256 bf = h_of(130), df = h_of(131);
        utxo.add_coin(core::coin::Outpoint(bf, 0), core::coin::Coin(COIN, OPScript{}, 1, false));
        utxo.add_coin(core::coin::Outpoint(df, 0), core::coin::Coin(COIN, OPScript{}, 1, false));
        const auto t0 = mk_tx(bf, 0, {COIN - 1000});
        const auto t1 = mk_tx(compute_txid(t0), 0, {COIN - 2000});
        const auto d0 = mk_tx(df, 0, {COIN - 1000});   // in the pool
        const auto y = mk_tx(df, 0, {COIN - 5000});    // in the block, spends df:0 too
        pool.add_tx(t0, &utxo); pool.add_tx(t1, &utxo); pool.add_tx(d0, &utxo);
        Chain ch(pool, root, 1000);
        const auto honest = block_on(root, 1, {t0, t1, y});
        const uint256 hid = bip110::coin::block_hash(honest);
        ch.active[1001] = hid;
        ch.heights[hid] = 1001;
        const auto forged = block_on(root, 2, {t0, t1, y});        // no header for it
        const auto side = block_on(root, 3, {t0, t1, y});          // a header, not on the active chain
        ch.heights[bip110::coin::block_hash(side)] = 1001;
        const bool cf = ch.follower->on_body(forged);
        const bool cs = ch.follower->on_body(side);
        expect("[B] a block without a header, or off the active chain, removes nothing",
               !cf && !cs && pool.size() == 3);
        const bool chd = ch.follower->on_body(honest);
        expect("[B] the connected block removes its transactions and the pool's conflicting spender",
               chd && pool.size() == 0 && !pool.contains(compute_txid(d0)) && pool.tip_height() == 1001);
    }
    for (bool body_ok : {true, false}) {
        // Skipped: an active body two above the view (a gap) is kept; eight
        // side bodies push it out of the kept set; its transactions leave the
        // pool only if it matches its header.
        Mempool pool;
        pool.set_utxo(&utxo);
        pool.set_tip_height(1000);
        const uint256 sf = h_of(body_ok ? 132 : 133);
        utxo.add_coin(core::coin::Outpoint(sf, 0), core::coin::Coin(COIN, OPScript{}, 1, false));
        const auto u0 = mk_tx(sf, 0, {COIN - 1000});
        pool.add_tx(u0, &utxo);
        Chain ch(pool, root, 1000);
        const auto a1 = block_on(root, 10, {});                     // header only
        const uint256 a1id = bip110::coin::block_hash(a1);
        auto a2 = valid_body(a1id, 11, {u0});
        if (!body_ok) a2.m_merkle_root.SetHex("00000000000000000000000000000000000000000000000000000000000000ee");
        const uint256 a2id = bip110::coin::block_hash(a2);
        ch.active[1001] = a1id; ch.heights[a1id] = 1001;
        ch.active[1002] = a2id; ch.heights[a2id] = 1002;
        ch.follower->on_body(a2);
        const size_t before = pool.size();
        for (uint32_t k = 0; k < bip110::coin::UtxoFollower::kKeptMax; ++k) {
            const auto side = valid_body(root, 100 + k, {});
            ch.heights[bip110::coin::block_hash(side)] = 1001;
            ch.follower->on_body(side);
        }
        if (body_ok)
            expect("[B] a kept active body pushed out of the kept set takes its transactions out",
                   before == 1 && ch.skipped == 1 && pool.size() == 0);
        else
            expect("[B] the same body not matching its header takes nothing out",
                   before == 1 && ch.skipped == 1 && pool.size() == 1);
    }
    {
        // main_bip110 wires it so (comments stripped): exactly one
        // connected_block call, in the follower's connect, after the view's
        // connect succeeded; exactly one remove_for_block call, in the
        // skipped hook, behind the body check.
        std::ifstream in(BIP110_MAIN_SRC);
        std::stringstream ss;
        ss << in.rdbuf();
        const std::string src = strip_comments(ss.str());
        auto count = [&src](const std::string& s) {
            size_t n = 0;
            for (size_t at = src.find(s); at != std::string::npos; at = src.find(s, at + 1)) ++n;
            return n;
        };
        const auto conn = src.find("fh.connect = ");
        const auto flush = src.find("utxo_connect_and_flush(", conn);
        const auto flush_fail = src.find("return false;", flush);
        const auto call = src.find("mempool.connected_block(block, height);", conn);
        const auto conn_end = src.find("fh.after_kept", conn);
        expect("[B] main_bip110: one connected_block call, in the follower's connect, after a successful view connect",
               count("connected_block(") == 1 && conn != std::string::npos && flush < flush_fail
               && flush_fail < call && call < conn_end && conn_end != std::string::npos);
        const auto skip = src.find("fh.skipped = ");
        const auto check = src.find("block_body_matches_header(", skip);
        const auto remove = src.find("mempool.remove_for_block(block);", skip);
        expect("[B] main_bip110: one remove_for_block call, in the skipped hook, behind the body check",
               count("remove_for_block(") == 1 && skip != std::string::npos && skip < check && check < remove
               && remove != std::string::npos && remove - skip < 400);
    }

    db.close();
    std::string rm = "rm -rf " + path;
    (void)!std::system(rm.c_str());

    std::printf("bip110_tx_admission_kat: %s\n", g_fail ? "FAIL" : "PASS");
    return g_fail;
}
