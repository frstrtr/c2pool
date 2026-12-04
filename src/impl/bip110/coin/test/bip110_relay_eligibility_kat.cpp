// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// bip110_relay_eligibility_kat -- which relayed transactions a template may
// take: the announce quorum, keyed by the stored copy's wtxid. One
// announcer, two in one /16 (not in a template), two /16s (in it); a tx
// from one peer never; over the sigop limit never; a copy with other
// witness data never, until the announced copy replaces it; an entry
// leaving the pool is forgotten; an eligible stored copy kept against
// another eligible one; the child of an ineligible parent excluded; no
// rule, no candidates; the quorum key of a peer (an IPv6 /64; 6to4, Teredo
// and NAT64 with their IPv4; non-routable peers; two /16s); main_bip110's
// wiring.
// Runs inside the allowlisted bip110_explorer_getblock_kat executable.
// ---------------------------------------------------------------------------
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

#include <core/coin/tx_announce_quorum.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/coin/utxo_view_db.hpp>
#include <core/opscript.hpp>
#include <core/pack.hpp>

#include "../block_assembler.hpp"
#include "../mempool.hpp"
#include "../coin_peer_pool.hpp"   // btc::coin::relay_quorum_key, the pool's slot keys
#include "../template_filter.hpp"
#include "../transaction.hpp"
#include "../witness_alternates.hpp"

#ifndef BIP110_MAIN_SRC
#error "BIP110_MAIN_SRC must be defined by CMake to the path of src/c2pool/main_bip110.cpp"
#endif

namespace {

int g_fail = 0;
void expect(const char* name, bool cond)
{
    std::printf("  [%s] %s\n", cond ? "ok" : "FAIL", name);
    if (!cond) ++g_fail;
}

constexpr int64_t COIN = 100'000'000;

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

} // namespace

int run_relay_eligibility_kat()
{
    using namespace bip110::coin;
    const std::string path = "/tmp/bip110_kat_relay_" + std::to_string(::getpid());
    core::coin::UTXOViewDB db(path);
    db.open();
    core::coin::UTXOViewCache utxo(&db);

    // (Q) announce quorum: a template takes a relayed transaction only once
    // peers in two network groups announced or sent it; an entry that leaves
    // the pool is forgotten.
    std::printf("=== bip110 relay template eligibility (announce quorum) ===\n");
    {
        Mempool pool;
        pool.set_utxo(&utxo);
        pool.set_tip_height(1000);
        core::coin::TxAnnounceQuorum q;
        pool.set_on_removed([&q](const uint256&, const uint256& w) { q.forget(w); });
        uint8_t qf = 200;
        auto qtx = [&](std::vector<unsigned char> script_sig, std::vector<unsigned char> out_script) {
            const uint256 f = h_of(qf++);
            utxo.add_coin(core::coin::Outpoint(f, 0), core::coin::Coin(COIN, OPScript{}, 990, false));
            auto t = mk_tx(f, 0, {COIN - 1000});
            t.vin[0].scriptSig = OPScript(script_sig.data(), script_sig.data() + script_sig.size());
            t.vout[0].scriptPubKey = OPScript(out_script.data(), out_script.data() + out_script.size());
            return t;
        };
        const std::vector<unsigned char> p2wpkh = {0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
                                                   11, 12, 13, 14, 15, 16, 17, 18, 19, 20};
        const auto one = qtx({}, p2wpkh);                     // one announcer
        const auto same16 = qtx({}, p2wpkh);                  // two in one /16
        const auto two16 = qtx({}, p2wpkh);                   // two /16s
        const auto lone = qtx({0x47, 0x30, 0x44, 0x02, 0x20}, p2wpkh);   // from one peer
        const auto oversig = qtx({}, std::vector<unsigned char>(4001, 0xac)); // 4,001 OP_CHECKSIG, two /16s
        const std::vector<bip110::coin::MutableTransaction> all = {one, same16, two16, lone, oversig};
        for (const auto& t : all) pool.add_tx(t, &utxo);
        q.note(compute_txid(one), "1.2.3.4");
        q.note(compute_txid(same16), "1.2.3.4");
        q.note(compute_txid(same16), "1.2.200.7");
        q.note(compute_txid(two16), "1.2.3.4");
        q.note(compute_txid(two16), "5.6.7.8");
        q.note(compute_txid(lone), "9.9.9.9");
        q.note(compute_txid(oversig), "1.2.3.4");
        q.note(compute_txid(oversig), "5.6.7.8");

        auto priced = pool.snapshot_priced();
        auto ids_v = pool.all_txids();
        std::set<uint256> ids(ids_v.begin(), ids_v.end());
        const auto fr = bip110::coin::filter_template_candidates(
            priced, ids, [&q](const uint256& w) { return q.eligible(w); });
        ConfirmedInputView view;
        view.is_confirmed_mature = [&](const uint256& h, uint32_t i) {
            core::coin::Coin c;
            return utxo.get_coin(core::coin::Outpoint(h, i), c);
        };
        view.script_of = [](const uint256&, uint32_t) -> std::optional<std::vector<unsigned char>> {
            return std::vector<unsigned char>{};
        };
        const auto r = assemble_block_txs(priced, ids, bip110::RDTS_MAX_BLOCK_WEIGHT - 4000, view);
        std::set<uint256> sel;
        for (const auto& t : r.txs) sel.insert(t.txid);
        std::printf("  [info] (Q) %zu ineligible, %zu selected\n", fr.ineligible, r.txs.size());
        expect("[Q] one announcer: not in the template", !sel.count(compute_txid(one)));
        expect("[Q] two announcers in one /16: not in the template", !sel.count(compute_txid(same16)));
        expect("[Q] two announcers in two /16s: in the template", sel.count(compute_txid(two16)) == 1);
        expect("[Q] a tx from one peer: never in the template", !sel.count(compute_txid(lone)));
        expect("[Q] over the sigop limit, though announced by two /16s: never in the template",
               !sel.count(compute_txid(oversig)));
        expect("[Q] the three ineligible are named so", fr.ineligible == 3 && fr.excluded.size() == 3
               && fr.excluded.front().second == "ineligible");

        pool.remove_tx(compute_txid(two16));
        expect("[Q] an entry that leaves the pool is forgotten",
               !q.eligible(compute_txid(two16)) && q.size() == 4);
        pool.clear();
        expect("[Q] a cleared pool forgets all its entries", q.size() == 0 && q.index_sizes().first == 0);
    }
    {
        // Keyed by the stored copy's wtxid: M, a copy of H with another
        // witness, reached the pool first from one peer; H's wtxid is
        // announced from two /16s. M is never in a template; once H arrives
        // it replaces M and is selected.
        Mempool pool;
        pool.set_utxo(&utxo);
        pool.set_tip_height(1000);
        core::coin::TxAnnounceQuorum q;
        pool.set_on_removed([&q](const uint256&, const uint256& w) { q.forget(w); });
        const uint256 f = h_of(220);
        utxo.add_coin(core::coin::Outpoint(f, 0), core::coin::Coin(COIN, OPScript{}, 990, false));
        auto h = mk_tx(f, 0, {COIN - 1000});
        h.vin[0].scriptWitness.stack = {std::vector<unsigned char>(72, 0x30), std::vector<unsigned char>(33, 0x02)};
        auto m = h;
        m.vin[0].scriptWitness.stack = {std::vector<unsigned char>(72, 0x66)};
        const uint256 txid = compute_txid(h);
        pool.add_tx(m, &utxo);
        q.note(compute_wtxid(m), "9.9.9.9");
        q.note(compute_wtxid(h), "1.2.3.4");
        q.note(compute_wtxid(h), "5.6.7.8");
        auto selected = [&]() {
            auto priced = pool.snapshot_priced();
            auto ids_v = pool.all_txids();
            std::set<uint256> ids(ids_v.begin(), ids_v.end());
            bip110::coin::filter_template_candidates(priced, ids,
                                                     [&q](const uint256& w) { return q.eligible(w); });
            ConfirmedInputView view;
            view.is_confirmed_mature = [&](const uint256& hh, uint32_t i) {
                core::coin::Coin c;
                return utxo.get_coin(core::coin::Outpoint(hh, i), c);
            };
            view.script_of = [](const uint256&, uint32_t) -> std::optional<std::vector<unsigned char>> {
                return std::vector<unsigned char>{};
            };
            std::set<uint256> out;
            for (const auto& t : assemble_block_txs(priced, ids, bip110::RDTS_MAX_BLOCK_WEIGHT - 4000, view).txs)
                out.insert(t.wtxid);
            return out;
        };
        const auto before = selected();
        expect("[Q] a copy with another witness, from one peer, is never in the template",
               compute_wtxid(m) != compute_wtxid(h) && before.empty());
        bip110::coin::WitnessAlternates alts;
        const bool kept = alts.offer(pool, h);
        const size_t swapped = alts.resolve(pool, &utxo, [&q](const uint256& w) { return q.eligible(w); });
        const auto after = selected();
        expect("[Q] the announced copy arrives, replaces it, and is selected",
               kept && swapped == 1 && pool.wtxid_of(txid) == compute_wtxid(h)
               && after == std::set<uint256>{compute_wtxid(h)} && alts.size() == 0);
        // A third copy, eligible too, does not replace an eligible stored copy.
        auto third = h;
        third.vin[0].scriptWitness.stack = {std::vector<unsigned char>(71, 0x31), std::vector<unsigned char>(33, 0x03)};
        q.note(compute_wtxid(third), "1.2.3.4");
        q.note(compute_wtxid(third), "5.6.7.8");
        const bool kept3 = alts.offer(pool, third);
        const size_t swapped3 = alts.resolve(pool, &utxo, [&q](const uint256& w) { return q.eligible(w); });
        expect("[Q] an eligible stored copy is not replaced by another eligible one",
               kept3 && swapped3 == 0 && pool.wtxid_of(txid) == compute_wtxid(h));
    }
    {
        // An ineligible entry leaves the candidates with its in-pool children:
        // the eligible child of an ineligible parent is excluded as an input
        // neither confirmed nor in the template.
        Mempool pool;
        pool.set_utxo(&utxo);
        pool.set_tip_height(1000);
        core::coin::TxAnnounceQuorum q;
        const uint256 f = h_of(230);
        utxo.add_coin(core::coin::Outpoint(f, 0), core::coin::Coin(COIN, OPScript{}, 990, false));
        const auto parent = mk_tx(f, 0, {COIN - 1000});
        const auto child = mk_tx(compute_txid(parent), 0, {COIN - 2000});
        pool.add_tx(parent, &utxo);
        pool.add_tx(child, &utxo);
        q.note(compute_wtxid(parent), "1.2.3.4");          // one group
        q.note(compute_wtxid(child), "1.2.3.4");
        q.note(compute_wtxid(child), "5.6.7.8");           // two groups
        auto priced = pool.snapshot_priced();
        auto ids_v = pool.all_txids();
        std::set<uint256> ids(ids_v.begin(), ids_v.end());
        const auto fr = bip110::coin::filter_template_candidates(priced, ids,
                                                                 [&q](const uint256& w) { return q.eligible(w); });
        ConfirmedInputView view;
        view.is_confirmed_mature = [&](const uint256& hh, uint32_t i) {
            core::coin::Coin c;
            return utxo.get_coin(core::coin::Outpoint(hh, i), c);
        };
        view.script_of = [](const uint256&, uint32_t) -> std::optional<std::vector<unsigned char>> {
            return std::vector<unsigned char>{};
        };
        const auto r = assemble_block_txs(priced, ids, bip110::RDTS_MAX_BLOCK_WEIGHT - 4000, view);
        bool child_named = false;
        for (const auto& x : r.excluded)
            child_named = child_named || (x.first == compute_txid(child) && x.second == "input-not-in-view-or-template");
        expect("[Q] the eligible child of an ineligible parent is excluded, its parent not a candidate",
               fr.ineligible == 1 && r.txs.empty() && child_named && !ids.count(compute_txid(parent)));
        // With no rule, no entry is a candidate.
        auto priced2 = pool.snapshot_priced();
        std::set<uint256> ids2(ids_v.begin(), ids_v.end());
        const auto fr2 = bip110::coin::filter_template_candidates(priced2, ids2, {});
        expect("[Q] with no eligibility rule, no entry is a candidate", priced2.empty() && fr2.ineligible == 2);
    }
    {
        // The quorum key of a pooled peer, as main_bip110 notes it:
        // relay_quorum_key of the pool's slot key (PeerEndpoint::to_string,
        // host:port), so the quorum groups the host; every peer that is not
        // routable is one key.
        core::coin::TxAnnounceQuorum q;
        auto key_of = [](const NetService& a) {
            const auto ep = PeerEndpoint::from(a);
            return btc::coin::relay_quorum_key(ep ? ep->to_string() : a.to_string(), std::nullopt);
        };
        auto groups = [&q, &key_of](uint8_t n, const NetService& a, const NetService& b) {
            const uint256 id = h_of(n);
            q.note(id, key_of(a));
            q.note(id, key_of(b));
            return q.group_count(id);
        };
        expect("[Q] two IPv6 addresses of one /64 are one group",
               groups(240, NetService("2a01:4f8:1:2::5", 8333), NetService("2a01:4f8:1:2::5:6", 8333)) == 1);
        expect("[Q] a 6to4 address and the native IPv4 of the same host are one group",
               groups(241, NetService("2002:102:304::1", 8333), NetService("1.2.3.4", 8333)) == 1);
        expect("[Q] a Teredo address and its client's IPv4 are one group",
               groups(244, NetService("2001:0:4136:e378:8000:63bf:fefd:fcfb", 8333), NetService("1.2.3.4", 8333)) == 1);
        expect("[Q] a NAT64 address and the IPv4 it carries are one group",
               groups(245, NetService("64:ff9b::102:304", 8333), NetService("1.2.3.4", 8333)) == 1);
        expect("[Q] two peers that are not routable are one group",
               groups(242, NetService("10.0.0.1", 8333), NetService("192.168.1.1", 8333)) == 1);
        expect("[Q] two IPv4 peers in two /16s are two groups",
               groups(243, NetService("1.2.3.4", 8333), NetService("5.6.7.8", 8333)) == 2);
    }
    {
        // main_bip110 wires it: the pool reports, the mempool forgets, the
        // work source asks.
        std::ifstream in(BIP110_MAIN_SRC);
        std::stringstream ss;
        ss << in.rdbuf();
        const std::string src = ss.str();
        auto has = [&src](const char* s) { return src.find(s) != std::string::npos; };
        expect("[Q] main_bip110: the pool's announcements and deliveries go to the quorum by relay_quorum_key",
               has("ph.on_tx_announced = [&tx_quorum](const uint256& wtxid, const std::string& key) {")
               && has("tx_quorum.note(wtxid, btc::coin::relay_quorum_key(key, std::nullopt));")
               && has("ph.on_tx_from = [&tx_quorum](const std::string& key, const bip110::coin::Transaction& tx) {")
               && has("tx_quorum.note(bip110::coin::Bip110PoolCoin::wtxid(tx), btc::coin::relay_quorum_key(key, std::nullopt));"));
        expect("[Q] main_bip110: the mempool marks pooled ids and forgets, the work source asks the quorum by wtxid",
               has("tx_quorum.set_pooled(wtxid, true);") && has("tx_quorum.forget(wtxid);")
               && has("work_source->set_tx_eligibility([&tx_quorum](const uint256& wtxid) { return tx_quorum.eligible(wtxid); });"));
        expect("[Q] main_bip110: another witness for a stored txid is offered, and swapped in by the mempool loop",
               has("tx_alternates.offer(mempool, mtx)") && has("tx_alternates.resolve(mempool, &utxo_cache,"));
    }

    db.close();
    std::string rm = "rm -rf " + path;
    (void)!std::system(rm.c_str());
    if (g_fail) std::printf("bip110_relay_eligibility_kat: FAIL\n");
    return g_fail;
}
