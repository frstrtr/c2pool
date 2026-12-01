// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// bip110_template_finality_kat -- transaction finality in the block a
// template builds (template_finality.hpp over core/coin/tx_finality.hpp):
//   - the median time past of a height: its 11-block window, fewer only down
//     to genesis; a header missing from the window: unknown;
//   - the cutoff: the tip's height + 1 and the tip's median time past; none
//     when the tip's is unknown, and then every candidate is left out;
//   - nLockTime at the block's height and median time past, at the edges;
//     all inputs final; BIP68 height and time locks at their edges, the
//     disable flag, version 1, an unknown coin height; a parent in the pool
//     (relative lock 0 met in the same block, 1 not); a left-out entry
//     leaves pool_txids;
//   - through the stratum work source (Bip110WorkSource, frozen_txids): a
//     tx final in the next block is selected; one not final, its child and
//     one whose BIP68 lock that block does not meet are not.
// Runs inside the allowlisted bip110_m3_serving_kat executable.
// ---------------------------------------------------------------------------
#include <cstdio>
#include <cstdlib>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <unistd.h>

#include <core/coin/tx_finality.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/coin/utxo_view_db.hpp>
#include <core/opscript.hpp>

#include <impl/bip110/coin/header_chain.hpp>
#include <impl/bip110/coin/mempool.hpp>
#include <impl/bip110/coin/template_finality.hpp>
#include <impl/bip110/pool/config_pool.hpp>
#include <impl/bip110/stratum/work_source.hpp>

namespace {

int g_fail = 0;
void expect(const char* name, bool cond)
{
    std::printf("  [%s] %s\n", cond ? "PASS" : "FAIL", name);
    if (!cond) ++g_fail;
}

constexpr int64_t COIN = 100'000'000;
constexpr uint32_t SEQ_FINAL = 0xffffffff;

uint256 id_of(uint32_t n)
{
    uint256 h;
    for (int i = 0; i < 32; ++i) h.data()[i] = static_cast<unsigned char>(0x30 + n + i);
    return h;
}

bip110::coin::MutableTransaction tx_of(const uint256& prev, uint32_t locktime, uint32_t sequence,
                                       int32_t version = 2, int64_t value = COIN - 1000)
{
    bip110::coin::MutableTransaction tx;
    tx.version = version;
    tx.locktime = locktime;
    bip110::coin::TxIn in;
    in.prevout.hash = prev;
    in.prevout.index = 0;
    in.sequence = sequence;
    tx.vin.push_back(in);
    bip110::coin::TxOut out;
    out.value = value;
    tx.vout.push_back(out);
    return tx;
}

bip110::coin::MempoolEntry entry_of(const bip110::coin::MutableTransaction& tx)
{
    bip110::coin::MempoolEntry e;
    e.tx = tx;
    e.txid = bip110::coin::compute_txid(tx);
    e.wtxid = e.txid;
    return e;
}

} // namespace

int run_template_finality_kat()
{
    using namespace bip110::coin;
    std::printf("(21) transaction finality in the block a template builds\n");

    // ── the median time past and the cutoff ────────────────────────────────
    std::map<uint32_t, int64_t> times;   // nTime by height: 1000 + 10 h, height 7 out of order
    for (uint32_t h = 0; h <= 30; ++h) times[h] = 1000 + 10 * h;
    times[25] = 5000;
    auto time_at = [&times](uint32_t h) -> std::optional<int64_t> {
        auto it = times.find(h);
        if (it == times.end()) return std::nullopt;
        return it->second;
    };
    expect("[21] the median of the 11-block window", median_time_past_at(20, time_at) == std::optional<int64_t>(1150));
    expect("[21] an out-of-order nTime in the window counts by its value",
           median_time_past_at(30, time_at) == std::optional<int64_t>(1260));
    expect("[21] fewer blocks only down to genesis", median_time_past_at(3, time_at) == std::optional<int64_t>(1020));
    auto gap_at = [&times](uint32_t h) -> std::optional<int64_t> {
        if (h == 12) return std::nullopt;
        return times.at(h);
    };
    expect("[21] a header missing from the window: unknown",
           !median_time_past_at(20, gap_at) && median_time_past_at(11, gap_at) && !median_time_past_at(12, gap_at));
    const auto cut = template_lock_cutoff(20, time_at);
    expect("[21] the cutoff: tip + 1 and the tip's median time past",
           cut && cut->height == 21 && cut->mtp == 1150 && cut->mtp_at && cut->mtp_at(10) == std::optional<int64_t>(1050));
    expect("[21] no cutoff when the tip's median time past is unknown", !template_lock_cutoff(20, gap_at));

    // ── the filter, at the edges ───────────────────────────────────────────
    // Times are nLockTimes at or above LOCKTIME_THRESHOLD (500000000).
    const core::coin::LockTimeCutoff block{100, 1'600'000'000, [](uint32_t h) -> std::optional<int64_t> {
                                               return 1'599'000'000 + static_cast<int64_t>(h);
                                           }};
    std::map<std::pair<uint256, uint32_t>, uint32_t> coin_heights;
    auto coin_height = [&coin_heights](const uint256& h, uint32_t i) -> std::optional<uint32_t> {
        auto it = coin_heights.find({h, i});
        if (it == coin_heights.end()) return std::nullopt;
        return it->second;
    };
    auto final_here = [&](const MutableTransaction& tx, std::set<uint256> pool = {}) {
        std::vector<MempoolEntry> priced{entry_of(tx)};
        pool.insert(priced[0].txid);
        filter_final_candidates(priced, pool, block, coin_height);
        return priced.size() == 1;
    };
    coin_heights[{id_of(1), 0}] = 95;
    coin_heights[{id_of(2), 0}] = 96;
    const uint32_t nolock = core::coin::SEQUENCE_LOCKTIME_DISABLE_FLAG;   // non-final, no BIP68 lock
    expect("[21] nLockTime 99 at height 100: final", final_here(tx_of(id_of(1), 99, nolock)));
    expect("[21] nLockTime 100 at height 100: not final", !final_here(tx_of(id_of(1), 100, nolock)));
    expect("[21] nLockTime 100, every input final: final", final_here(tx_of(id_of(1), 100, SEQ_FINAL)));
    expect("[21] nLockTime one second before the median time past: final",
           final_here(tx_of(id_of(1), 1'599'999'999, nolock)));
    expect("[21] nLockTime at the median time past: not final", !final_here(tx_of(id_of(1), 1'600'000'000, nolock)));
    expect("[21] BIP68 5 blocks on a coin at 95: met at 100", final_here(tx_of(id_of(1), 0, 5)));
    expect("[21] BIP68 5 blocks on a coin at 96: not met at 100", !final_here(tx_of(id_of(2), 0, 5)));
    expect("[21] the disable flag: no lock", final_here(tx_of(id_of(2), 0, 5 | nolock)));
    expect("[21] version 1: no lock", final_here(tx_of(id_of(2), 0, 5, 1)));
    // A time lock of 1 x 512 s on the coin at 95: its coin time is the median
    // time past at 94 (1599000094); met while 1599000094 + 511 is below the
    // block's median time past.
    const uint32_t time_lock = core::coin::SEQUENCE_LOCKTIME_TYPE_FLAG | 1;
    expect("[21] a BIP68 time lock met", final_here(tx_of(id_of(1), 0, time_lock)));
    const core::coin::LockTimeCutoff tight{100, 1'599'000'094 + 511, block.mtp_at};
    {
        std::vector<MempoolEntry> priced{entry_of(tx_of(id_of(1), 0, time_lock))};
        std::set<uint256> pool{priced[0].txid};
        filter_final_candidates(priced, pool, tight, coin_height);
        expect("[21] a BIP68 time lock at its edge: not met", priced.empty());
    }
    expect("[21] a locking input whose coin height is unknown: not met", !final_here(tx_of(id_of(3), 0, 5)));
    {
        // A parent in the pool counts at the block's height.
        const auto parent = tx_of(id_of(1), 0, SEQ_FINAL);
        const uint256 pid = compute_txid(parent);
        expect("[21] a relative lock of 0 on a parent in the pool: met in the same block",
               final_here(tx_of(pid, 0, 0), {pid}));
        expect("[21] a relative lock of 1 on a parent in the pool: not met", !final_here(tx_of(pid, 0, 1), {pid}));
    }
    {
        // A left-out entry leaves pool_txids, the others stay; no cutoff: all out.
        const auto a = tx_of(id_of(1), 100, nolock), b = tx_of(id_of(1), 0, SEQ_FINAL);
        std::vector<MempoolEntry> priced{entry_of(a), entry_of(b)};
        std::set<uint256> pool{compute_txid(a), compute_txid(b)};
        const auto r = filter_final_candidates(priced, pool, block, coin_height);
        expect("[21] the entry not final leaves pool_txids, named not-final",
               priced.size() == 1 && !pool.count(compute_txid(a)) && pool.count(compute_txid(b))
                   && r.excluded.size() == 1 && r.excluded[0].second == "not-final");
        std::vector<MempoolEntry> priced2{entry_of(b)};
        std::set<uint256> pool2{compute_txid(b)};
        const auto r2 = filter_final_candidates(priced2, pool2, std::nullopt, coin_height);
        expect("[21] no cutoff: every candidate left out, named no-lock-time-cutoff",
               priced2.empty() && pool2.empty() && r2.excluded.size() == 1
                   && r2.excluded[0].second == "no-lock-time-cutoff");
    }

    // ── through the stratum work source ────────────────────────────────────
    const std::string path = "/tmp/bip110_kat_finality_" + std::to_string(::getpid());
    core::coin::UTXOViewDB db(path);
    db.open();
    core::coin::UTXOViewCache utxo(&db);
    BTCChainParams params = BTCChainParams::regtest();
    HeaderChain chain(params);
    expect("[21] header chain init (genesis tip)", chain.init() && static_cast<bool>(chain.tip()));
    Mempool pool;
    pool.set_utxo(&utxo);
    utxo.add_coin(core::coin::Outpoint(id_of(10), 0), core::coin::Coin(COIN, OPScript{}, 0, false));
    utxo.add_coin(core::coin::Outpoint(id_of(11), 0), core::coin::Coin(COIN, OPScript{}, 0, false));
    utxo.add_coin(core::coin::Outpoint(id_of(12), 0), core::coin::Coin(COIN, OPScript{}, 0, false));
    utxo.add_coin(core::coin::Outpoint(id_of(13), 0), core::coin::Coin(COIN, OPScript{}, 1, false));
    // The next block is height 1 (genesis tip).
    const auto ok = tx_of(id_of(10), 0, SEQ_FINAL);
    const auto locked = tx_of(id_of(11), 1, nolock);                       // nLockTime 1 at height 1
    const auto child = tx_of(compute_txid(locked), 0, SEQ_FINAL, 2, COIN - 2000);
    const auto bip68_ok = tx_of(id_of(12), 0, 1);                          // coin at 0: 0 + 1 - 1 < 1
    const auto bip68_no = tx_of(id_of(13), 0, 1);                          // coin at 1: 1 + 1 - 1 >= 1
    for (const auto* t : {&ok, &locked, &child, &bip68_ok, &bip68_no})
        pool.add_tx(*t, &utxo);
    auto ws = std::make_shared<bip110::stratum::Bip110WorkSource>(
        chain, /*is_testnet=*/false, [](const std::vector<unsigned char>&, uint32_t) { return false; });
    ws->set_regtest(true);
    ws->set_share_target(0x207fffff, 0x207fffff);
    ws->set_donation_script(bip110::pool::PoolConfig::get_donation_script(36));
    ws->set_mempool(&pool, /*serve=*/true, [] { return true; });
    ws->set_tx_eligibility([](const uint256&) { return true; });
    std::vector<unsigned char> payout = {0x00, 0x14};
    payout.insert(payout.end(), 20, 0x44);
    const auto ids = ws->frozen_txids(ws->build_connection_coinbase(uint256::ZERO, "00000000", payout, {}).coinb1);
    const std::set<uint256> sel(ids.begin(), ids.end());
    std::printf("      template: %zu transaction(s) of %zu pooled\n", sel.size(), pool.size());
    expect("[21] work source: final in the next block, selected",
           pool.size() == 5 && sel.count(compute_txid(ok)) == 1 && sel.count(compute_txid(bip68_ok)) == 1);
    expect("[21] work source: not final, and its child, not selected",
           !sel.count(compute_txid(locked)) && !sel.count(compute_txid(child)));
    expect("[21] work source: a BIP68 lock the next block does not meet, not selected",
           !sel.count(compute_txid(bip68_no)) && sel.size() == 2);

    db.close();
    std::string rm = "rm -rf " + path;
    (void)!std::system(rm.c_str());
    return g_fail;
}
