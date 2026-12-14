// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// DGB+DOGE merged mining pays (rides dgb_work_source_test, allowlisted).
//
// Before: main_dgb registered no merged payout provider, so every rebuild of
// the DOGE block recorded "no_provider", the commitment stayed empty and the
// DGB coinbase never carried fabe6d6d; DGBWorkSource::has_merged_chain() was
// hard false, so no stratum login reached the DOGE chain; the createauxblock
// address was a placeholder. These pin, on the real functions:
//   - the provider is registered (wire_doge_merged_payouts) and the DOGE
//     commitment is non-empty and spliced into the DGB coinbase;
//   - the DOGE outputs are the share chain's PPLNS split with the shares'
//     merged addresses (get_merged_expected_payouts), conserving the value;
//   - a share without a merged address is paid at its own key (derived);
//   - the fallback address is the single donation P2PKH c2pool-dash pays,
//     as a DOGE address, recomputed from the hash160 bytes;
//   - has_merged_chain() follows the manager: the "DGB,DOGE" login, the
//     auto-derived DOGE address, and an explicit PRIMARY/98:ADDR winning;
//   - no --merged: nothing bound and the coinbase is byte-identical.
// ---------------------------------------------------------------------------

#include <impl/dgb/coin/aux_doge_payout_provider.hpp>
#include "doge_backend_fixture.hpp"

#include <impl/dgb/address_encoding.hpp>       // dgb::address_acceptance
#include <impl/dgb/best_share_cell.hpp>        // wire_best_share (the one best-change hook)
#include <impl/dgb/coin/connection_coinbase.hpp>
#include <impl/dgb/coin/header_chain.hpp>
#include <impl/dgb/coin/mempool.hpp>
#include <impl/dgb/config_coin.hpp>
#include <impl/dgb/config_pool.hpp>
#include <impl/dgb/share.hpp>
#include <impl/dgb/share_check.hpp>           // pubkey_hash_to_script
#include <impl/dgb/share_tracker.hpp>
#include <impl/dgb/auto_ratchet_wire.hpp>
#include <impl/dgb/stratum/work_source.hpp>

#include <c2pool/merged/aux_chain_params.hpp>
#include <c2pool/merged/merged_mining.hpp>
#include <core/address_utils.hpp>
#include <core/donation.hpp>
#include <core/merged_chain_addr.hpp>
#include <core/pow.hpp>
#include <core/uint256.hpp>

#include <boost/asio/io_context.hpp>
#include <c2pool/merged/merged_donation.hpp>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "ratchet_test_node.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <thread>
#include <fstream>
#include <filesystem>
#include <tuple>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;
using Payouts = dgb::coin::DogePayouts;
using c2pool::merged::MergedMiningManager;

constexpr uint32_t kDoge = 98;

std::string hex(const Bytes& b)
{
    static const char* H = "0123456789abcdef";
    std::string s;
    s.reserve(b.size() * 2);
    for (auto c : b) {
        s += H[c >> 4];
        s += H[c & 0xf];
    }
    return s;
}

std::string le64_hex(uint64_t v)
{
    Bytes b(8);
    for (int i = 0; i < 8; ++i)
        b[i] = static_cast<unsigned char>((v >> (8 * i)) & 0xff);
    return hex(b);
}

Bytes h160(unsigned char fill) { return Bytes(20, fill); }

Bytes p2pkh(const Bytes& h)
{
    Bytes s{0x76, 0xa9, 0x14};
    s.insert(s.end(), h.begin(), h.end());
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

Bytes p2wpkh(const Bytes& h)
{
    Bytes s{0x00, 0x14};
    s.insert(s.end(), h.begin(), h.end());
    return s;
}

uint160 as_uint160(const Bytes& h) { return uint160(base_uint<160>(h)); }

// ── A share chain with known merged weights ────────────────────────────────
// Four V36 shares of equal work, donation 0 (oldest first):
//   s0, s1: miner A (P2PKH a1..), explicit merged address X on chain 98;
//   s2:     miner B (P2PKH b2..), no merged address  -> paid at its own key;
//   s3:     miner C (P2WPKH c3..), no merged address -> its key as P2PKH.
const Bytes kHashA = h160(0xa1);
const Bytes kHashB = h160(0xb2);
const Bytes kHashC = h160(0xc3);
const Bytes kDogeX = p2pkh(h160(0x5c));   // miner A's explicit DOGE script

struct ShareChain {
    dgb::ShareTracker tracker;
    uint256 best;

    ShareChain()
    {
        auto mk = [&](uint8_t n, const Bytes& h, uint8_t type, const Bytes* merged) {
            auto* s = new dgb::MergedMiningShare();
            s->m_hash = uint256(std::vector<unsigned char>(32, static_cast<unsigned char>(0xd0 + n)));
            if (n == 0)
                s->m_prev_hash.SetNull();
            else
                s->m_prev_hash = uint256(std::vector<unsigned char>(32, static_cast<unsigned char>(0xd0 + n - 1)));
            s->m_pubkey_hash = as_uint160(h);
            s->m_pubkey_type = type;
            s->m_donation = 0;
            s->m_desired_version = 36;
            s->m_bits = 0x1e0fffff;
            s->m_max_bits = 0x1e0fffff;
            s->m_min_header.m_bits = 0x1e0ffff0;
            if (merged) {
                dgb::MergedAddressEntry e;
                e.m_chain_id = kDoge;
                e.m_script.m_data = *merged;
                s->m_merged_addresses.push_back(e);
            }
            best = s->m_hash;
            dgb::ShareType st;
            st = s;
            tracker.add(st);
        };
        mk(0, kHashA, 0, &kDogeX);
        mk(1, kHashA, 0, &kDogeX);
        mk(2, kHashB, 0, nullptr);
        mk(3, kHashC, 1, nullptr);
    }
};

// The node surface the provider uses (dgb::NodeImpl's): best_share_hash(),
// a try-locked read_tracker() guard, set_on_best_share_changed().
struct FakeNode {
    dgb::ShareTracker& tracker;
    uint256 best;
    std::shared_mutex mtx;
    std::function<void()> on_best;

    struct Guard {
        std::shared_lock<std::shared_mutex> lk;
        dgb::ShareTracker* t;
        explicit operator bool() const { return lk.owns_lock(); }
        dgb::ShareTracker& operator*() { return *t; }
    };

    FakeNode(dgb::ShareTracker& t, const uint256& b) : tracker(t), best(b) {}
    uint256 best_share_hash() { return best; }
    Guard read_tracker() { return Guard{std::shared_lock<std::shared_mutex>(mtx, std::try_to_lock), &tracker}; }
    void set_on_best_share_changed(std::function<void()> fn) { on_best = std::move(fn); }
};

using dgb_test::DogeBackend;
using dgb_test::add_doge;

const core::SubsidyFunc kSubsidy = [](uint32_t h) -> uint64_t { return dgb::CoinParams::subsidy(h); };

struct WsFixture {
    c2pool::dgb::HeaderChain chain;
    dgb::coin::Mempool mempool;
    std::unique_ptr<dgb::stratum::DGBWorkSource> make()
    {
        auto fn = [](const std::vector<unsigned char>&, uint32_t) -> bool { return false; };
        auto ws = std::make_unique<dgb::stratum::DGBWorkSource>(chain, mempool, /*is_testnet=*/false, fn, kSubsidy);
        // A job needs a template (its block): the external-daemon tip fallback.
        ws->set_gbt_tip_fn([]() -> std::optional<dgb::stratum::DGBWorkSource::GbtTip> {
            return dgb::stratum::DGBWorkSource::GbtTip{std::string(64, '1'), "1b0404cb", 20000000};
        });
        return ws;
    }
};

dgb::coin::ConnCoinbasePplnsInputs pplns_inputs()
{
    dgb::coin::ConnCoinbasePplnsInputs in;
    in.coinbase_script = Bytes{0x03, 0x01, 0x02, 0x03};
    in.weights = {{p2pkh(kHashA), uint288(3)}, {p2pkh(kHashB), uint288(1)}};
    in.total_weight = uint288(4);
    in.subsidy = 72000000000ULL;
    in.use_v36_pplns = true;
    in.donation_script = dgb::PoolConfig::get_donation_script(36);
    in.ref_hash = uint256(std::vector<unsigned char>(32, 0xab));
    in.last_txout_nonce = 0x0102030405060708ULL;
    return in;
}

void bind_inputs(dgb::stratum::DGBWorkSource& ws)
{
    const auto in = pplns_inputs();
    // As the producer does (conn_job_producer.hpp): the tagged commitment ends
    // the coinbase scriptSig.
    ws.set_pplns_inputs_fn([in](const uint256&, const std::string&, const Bytes&,
                                const std::vector<std::pair<uint32_t, Bytes>>&, const Bytes& aux, const dgb::stratum::DGBWorkSource::JobBlock&)
                               -> std::optional<dgb::coin::ConnCoinbasePplnsInputs> {
        auto r = in;
        r.coinbase_script.insert(r.coinbase_script.end(), aux.begin(), aux.end());
        return r;
    });
}

std::string coinbase_hex(dgb::stratum::DGBWorkSource& ws)
{
    auto r = ws.build_connection_coinbase(uint256(std::vector<unsigned char>(32, 0x11)), "cafef00d",
                                          Bytes{0x76, 0xa9, 0x14, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x88, 0xac}, {});
    return r.coinb1 + r.coinb2;
}

std::string ssot_coinbase_hex()
{
    auto o = dgb::coin::build_connection_coinbase_from_pplns(pplns_inputs());
    return o.coinb1 + o.coinb2;
}

uint64_t sum(const Payouts& p)
{
    uint64_t s = 0;
    for (const auto& [_, v] : p)
        s += v;
    return s;
}

// The aux coinbase donation the provider splits to (#2346).
const Bytes& aux_donation() { return c2pool::merged::merged_donation_script(); }

const Bytes& combined_donation()
{
    static const Bytes d = dgb::PoolConfig::get_donation_script(36);
    return d;
}

} // namespace

// ── Fallback address: the single donation P2PKH c2pool-dash pays ───────────

TEST(DgbDogeMergedPayout, FallbackScriptIsTheDashDonationP2pkhNotTheP2sh)
{
    const Bytes h = {0x20, 0xcb, 0x5c, 0x22, 0xb1, 0xe4, 0xd5, 0x94, 0x7e, 0x5c,
                     0x11, 0x2c, 0x76, 0x96, 0xb5, 0x1a, 0xd9, 0xaf, 0x3c, 0x61};
    const Bytes script = dgb::coin::doge_fallback_payout_script();
    EXPECT_EQ(hex(script), "76a914" + hex(h) + "88ac");
    EXPECT_EQ(script, c2pool::merged::merged_donation_script()) << "a byte copy of its own";
    EXPECT_EQ(script, p2pkh(h));
    EXPECT_NE(script, combined_donation());
    EXPECT_NE(script, Bytes(core::donation::COMBINED_DONATION_SCRIPT.begin(),
                            core::donation::COMBINED_DONATION_SCRIPT.end()));
    // The same key is the DASH donation address c2pool-dash documents
    // (dash share_check.hpp DONATION_SCRIPT, DASH P2PKH 76 / P2SH 16).
    EXPECT_EQ(core::script_to_address(script, "", 76, 16), "XdgF55wEHBRWwbuBniNYH4GvvaoYMgL84u");
}

TEST(DgbDogeMergedPayout, FallbackAddressIsDogeP2pkhRecomputedFromHash160)
{
    const Bytes script = p2pkh(Bytes(core::donation::SINGLE_P2PKH_DONATION_SCRIPT.begin() + 3,
                                     core::donation::SINGLE_P2PKH_DONATION_SCRIPT.begin() + 23));
    // Recomputed from the bytes with DOGE's P2PKH versions (30 main, 113 test).
    const std::string main_addr = core::script_to_address(script, "", 30, 22);
    const std::string test_addr = core::script_to_address(script, "", 113, 196);
    EXPECT_EQ(main_addr, "D88Vn6Dyct7DKfVCfR3syHkjyNx9gEyyiv");
    EXPECT_EQ(test_addr, "nXBZW6xtYrZwCe4PhEhLDhM3DFLSd1pa1R");
    EXPECT_EQ(dgb::coin::doge_fallback_payout_address(false), main_addr);
    EXPECT_EQ(dgb::coin::doge_fallback_payout_address(true), test_addr);

    // A DOGE address of the right network that pays exactly that P2PKH.
    Bytes back;
    ASSERT_EQ(core::classify_address_for_coin(main_addr, {30}, {22}, {}, back), core::AddressCoinMatch::Own);
    EXPECT_EQ(back, script);
    back.clear();
    ASSERT_EQ(core::classify_address_for_coin(test_addr, {113}, {196}, {}, back), core::AddressCoinMatch::Own);
    EXPECT_EQ(back, script);

    // Never a placeholder / burn default.
    const auto* p = c2pool::merged::find_aux_chain_params("DOGE");
    ASSERT_NE(p, nullptr);
    EXPECT_NE(main_addr, std::string(p->default_main_address));
    EXPECT_NE(test_addr, std::string(p->default_test_address));
    EXPECT_NE(main_addr, "DDogepartyxxxxxxxxxxxxxxxxxxw1dfzr");
    EXPECT_NE(test_addr, "nUCAGGgZEPN1QyknmQe1oAku817bQAFKFt");
}

// ── Provider: the share chain's PPLNS with the shares' merged addresses ────

TEST(DgbDogeMergedPayout, ProviderFollowsMergedExpectedPayouts)
{
    ShareChain sc;
    FakeNode node(sc.tracker, sc.best);
    auto provider = dgb::coin::make_doge_payout_provider(&node);
    const uint64_t value = 4'000'000'000ULL;

    const Payouts got = provider(kDoge, value);
    ASSERT_FALSE(got.empty());

    // Oracle: the tracker's merged split at the same best share.
    uint256 block_target = chain::bits_to_target(0x1e0ffff0);
    auto m = sc.tracker.get_merged_expected_payouts(sc.best, block_target, value, kDoge, aux_donation(),
                                                    {}, {});
    Payouts oracle;   // map order: sorted by script
    for (auto& [s, v] : m)
        if (v >= 1)
            oracle.emplace_back(s, v);
    EXPECT_EQ(got, oracle);
    for (size_t i = 1; i < got.size(); ++i)
        EXPECT_NE(got[i - 1].first, got[i].first) << "one output per script";

    // The whole DOGE value is paid, nothing burned or invented.
    EXPECT_EQ(sum(got), value);

    // Known split (four equal-work shares, donation 0): A's two shares under
    // its explicit DOGE script X, B at its own P2PKH, C's P2WPKH key as a
    // DOGE P2PKH; the V36 >= 1 sat donation comes off the largest (X).
    std::map<Bytes, uint64_t> by(got.begin(), got.end());
    EXPECT_EQ(by.size(), 4u);
    EXPECT_EQ(by[kDogeX], 1'999'999'999ULL);
    EXPECT_EQ(by[p2pkh(kHashB)], 1'000'000'000ULL);
    EXPECT_EQ(by[p2pkh(kHashC)], 1'000'000'000ULL);
    EXPECT_EQ(by[aux_donation()], 1ULL);
    EXPECT_EQ(by.count(combined_donation()), 0u) << "the DOGE donation is still the combined P2SH";
    // A's parent key is not paid on DOGE: its explicit merged address is.
    EXPECT_EQ(by.count(p2pkh(kHashA)), 0u);
}

TEST(DgbDogeMergedPayout, ProviderEmptyWithoutBestShareOrWhileTrackerBusy)
{
    ShareChain sc;
    FakeNode none(sc.tracker, uint256());
    EXPECT_TRUE(dgb::coin::make_doge_payout_provider(&none)(kDoge, 1000).empty());

    FakeNode node(sc.tracker, sc.best);
    auto provider = dgb::coin::make_doge_payout_provider(&node);
    std::promise<void> locked, release;
    auto release_f = release.get_future().share();
    std::thread holder([&] {
        std::unique_lock<std::shared_mutex> lk(node.mtx);   // the compute thread's exclusive lock
        locked.set_value();
        release_f.wait();
    });
    locked.get_future().wait();
    EXPECT_TRUE(provider(kDoge, 1000).empty()) << "a busy tracker is never waited for";
    release.set_value();
    holder.join();
    EXPECT_FALSE(provider(kDoge, 1000).empty());
}

// ── Registered provider: non-empty commitment, spliced into the DGB coinbase ─

TEST(DgbDogeMergedPayout, WiredProviderGivesNonEmptyCommitmentInDgbCoinbase)
{
    ShareChain sc;
    FakeNode node(sc.tracker, sc.best);
    WsFixture fx;
    auto ws = fx.make();
    bind_inputs(*ws);

    boost::asio::io_context ioc;
    MergedMiningManager mm(ioc);
    add_doge(mm);
    ws->set_merged_mining_manager(&mm);

    ASSERT_TRUE(dgb::coin::wire_doge_merged_payouts(&mm, node, ws.get()));
    EXPECT_FALSE(static_cast<bool>(node.on_best)) << "the DOGE wiring leaves the single best-change slot alone";
    EXPECT_TRUE(mm.is_pplns_dirty()) << "initial dirty mark";
    // main_dgb's one best-change hook, with the DOGE dirty mark (as main_dgb binds it).
    boost::asio::io_context hook_ioc;
    auto cell = std::make_shared<dgb::BestShareCell>();
    dgb::wire_best_share(node, cell, ws.get(), hook_ioc, [&mm]() { mm.mark_pplns_dirty(); });
    ASSERT_TRUE(static_cast<bool>(node.on_best)) << "best-share change hook bound";
    EXPECT_EQ(cell->get(), sc.best);

    mm.refresh_aux_work();
    const auto snap = mm.get_cached_header_infos_and_commitment();
    const auto& commitment = snap.second;
    ASSERT_EQ(commitment.size(), 44u) << "DOGE commitment non-empty";
    EXPECT_EQ(hex(Bytes(commitment.begin(), commitment.begin() + 4)), "fabe6d6d");
    ASSERT_EQ(snap.first.size(), 1u);
    EXPECT_EQ(snap.first[0].chain_id, kDoge);

    // The DOGE coinbase pays exactly the provider's outputs.
    const Payouts expect = dgb::coin::make_doge_payout_provider(&node)(kDoge, 1000000000000ULL);
    ASSERT_FALSE(expect.empty());
    EXPECT_EQ(sum(expect), 1000000000000ULL);
    const std::string& doge_cb = snap.first[0].coinbase_hex;
    for (const auto& [script, amount] : expect)
        EXPECT_NE(doge_cb.find(le64_hex(amount) + hex(Bytes{static_cast<unsigned char>(script.size())}) + hex(script)),
                  std::string::npos)
            << "DOGE output " << hex(script) << " x " << amount;

    // The work-change hook re-pushes stratum jobs for the new commitment.
    ioc.poll();
    EXPECT_GT(ws->get_work_generation(), 0u);

    // The DGB coinbase carries [0x2c][commitment] and nothing else changed.
    const std::string cb = coinbase_hex(*ws);
    EXPECT_NE(cb.find("2c" + hex(Bytes(commitment.begin(), commitment.end()))), std::string::npos);
    EXPECT_NE(cb, ssot_coinbase_hex());

    // A best-share change marks the payouts dirty again (and bumps the work).
    ASSERT_FALSE(mm.is_pplns_dirty());
    const auto gen = ws->get_work_generation();
    node.on_best();
    EXPECT_TRUE(mm.is_pplns_dirty());
    EXPECT_GT(ws->get_work_generation(), gen);
}

// ── The V35 parent-key rule (operator 2026-11-29, as BTC/NMC) ────────────────
// While DGB is on V35 its shares vote 35 and carry no DOGE address. p2pool's
// merged weights count only shares voting 36 (MergedWeightsSkipList
// get_delta), so the node's own DOGE payouts count vote-35 shares at their DGB
// payout key: a P2PKH paid as is, a P2WPKH as the P2PKH of its hash, a P2SH
// split (half the owner's DOGE script, half the donation). A named DOGE
// address counts from V36. Node-local: the V36 merged commitment check and
// the merged payout hash keep p2pool's rule. Case names match btc_share_test.

// A share chain of V35 address-string shares voting `vote` (D, dgb1q and S
// recipients, equal work), optionally followed by V36 shares of D's key
// naming the DOGE script `named` (vote 36).
struct V35Chain {
    dgb::ShareTracker tracker;
    uint256 best;
    Bytes d_script, w_script, s_script;
    int n = 0;

    explicit V35Chain(uint64_t vote, int rounds = 1, bool with_w_s = true)
    {
        d_script = p2pkh(h160(0x41));
        w_script = Bytes{0x00, 0x14};
        w_script.insert(w_script.end(), 20, 0x42);
        s_script = Bytes{0xa9, 0x14};
        s_script.insert(s_script.end(), 20, 0x43);
        s_script.push_back(0x87);
        for (int round = 0; round < rounds; ++round)
            for (const Bytes* spk : {&d_script, &w_script, &s_script}) {
                if (!with_w_s && spk != &d_script)
                    continue;
                const std::string addr = core::script_to_address(*spk, "dgb", 0x1e, 0x3f);
                auto* s = new dgb::PaddingBugfixShare();
                fill(*s, vote);
                s->m_address.m_data.assign(addr.begin(), addr.end());
                add(s);
            }
    }
    // Vote-`vote` V35 shares paying `scripts`, in order.
    V35Chain(uint64_t vote, const std::vector<Bytes>& scripts)
    {
        for (const Bytes& spk : scripts) {
            const std::string addr = core::script_to_address(spk, "dgb", 0x1e, 0x3f);
            auto* s = new dgb::PaddingBugfixShare();
            fill(*s, vote);
            s->m_address.m_data.assign(addr.begin(), addr.end());
            add(s);
        }
    }
    template <class S>
    void fill(S& s, uint64_t vote)
    {
        std::vector<unsigned char> h(32, 0x60);   // unique per share for any n
        h[0] = static_cast<unsigned char>(n & 0xff);
        h[1] = static_cast<unsigned char>((n >> 8) & 0xff);
        s.m_hash = uint256(h);
        s.m_prev_hash = best;
        s.m_bits = 0x1e0fffff;
        s.m_max_bits = 0x1e0fffff;
        s.m_min_header.m_bits = 0x1e0ffff0;
        s.m_timestamp = 1790000000u + 15u * static_cast<uint32_t>(n);
        s.m_absheight = static_cast<uint32_t>(n);
        s.m_donation = 0;
        s.m_desired_version = vote;
    }
    template <class S>
    void add(S* s)
    {
        best = s->m_hash;
        dgb::ShareType st;
        st = s;
        tracker.add(st);
        ++n;
    }
    // A V35 share voting `vote` whose address string is `addr` as given.
    void add_v35_addr(uint64_t vote, const std::string& addr)
    {
        auto* s = new dgb::PaddingBugfixShare();
        fill(*s, vote);
        s->m_address.m_data.assign(addr.begin(), addr.end());
        add(s);
    }
    // A V36 share of key `fill_byte` (`type`: 0 P2PKH, 2 P2SH; D's key by
    // default), naming `named` for DOGE (none: empty).
    void add_v36(const Bytes& named, unsigned char fill_byte = 0x41, uint8_t type = 0)
    {
        auto* s = new dgb::MergedMiningShare();
        fill(*s, 36);
        s->m_pubkey_hash = as_uint160(h160(fill_byte));
        s->m_pubkey_type = type;
        if (!named.empty()) {
            dgb::MergedAddressEntry e;
            e.m_chain_id = kDoge;
            e.m_script.m_data = named;
            s->m_merged_addresses.push_back(e);
        }
        add(s);
    }
};

const Bytes kOwnerDoge = p2pkh(h160(0x0e));

template <class S>
constexpr bool kHasMergedCoinbaseInfo = requires(S s) { s.m_merged_coinbase_info; };

std::map<Bytes, uint64_t> v35_payouts(V35Chain& sc, uint64_t value, const dgb::coin::DogeP2shSplit* split,
                                      std::string* miss_out = nullptr)
{
    std::string miss;
    const auto got = dgb::coin::doge_merged_payouts(sc.tracker, sc.best, kDoge, value, miss, split);
    if (miss_out)
        *miss_out = miss;
    return std::map<Bytes, uint64_t>(got.begin(), got.end());
}

// The DOGE commitment the manager builds for `sc`'s window (empty: none).
std::vector<unsigned char> v35_commitment(V35Chain& sc, std::shared_ptr<const dgb::coin::DogeP2shSplit> split)
{
    FakeNode node(sc.tracker, sc.best);
    WsFixture fx;
    auto ws = fx.make();
    bind_inputs(*ws);
    boost::asio::io_context ioc;
    MergedMiningManager mm(ioc);
    add_doge(mm);
    ws->set_merged_mining_manager(&mm);
    EXPECT_TRUE(dgb::coin::wire_doge_merged_payouts(&mm, node, ws.get(), split));
    mm.refresh_aux_work();
    const auto snap = mm.get_cached_header_infos_and_commitment();
    return std::vector<unsigned char>(snap.second.begin(), snap.second.end());
}

TEST(AuxPre36ParentKey, Vote35WindowPaysNonEmpty)
{
    V35Chain sc(35);
    sc.tracker.set_pre_v36_parent_key_payouts(true);
    const dgb::coin::DogeP2shSplit split{kOwnerDoge};
    const auto by = v35_payouts(sc, 3'000'000'003ULL, &split);
    ASSERT_FALSE(by.empty());
    uint64_t total = 0;
    for (const auto& [_, v] : by)
        total += v;
    EXPECT_EQ(total, 3'000'000'003ULL) << "the whole DOGE value is paid";
    EXPECT_EQ(v35_commitment(sc, std::make_shared<const dgb::coin::DogeP2shSplit>(split)).size(), 44u)
        << "no DOGE commitment for a vote-35 window with the rule on";
}

TEST(AuxPre36ParentKey, P2pkhPaidAsIs)
{
    V35Chain sc(35);
    sc.tracker.set_pre_v36_parent_key_payouts(true);
    const dgb::coin::DogeP2shSplit split{kOwnerDoge};
    const auto by = v35_payouts(sc, 3'000'000'003ULL, &split);
    ASSERT_TRUE(by.count(sc.d_script));
    EXPECT_EQ(by.at(sc.d_script), 1'000'000'001ULL);
}

TEST(AuxPre36ParentKey, P2wpkhPaidAsP2pkh)
{
    V35Chain sc(35);
    sc.tracker.set_pre_v36_parent_key_payouts(true);
    const dgb::coin::DogeP2shSplit split{kOwnerDoge};
    const auto by = v35_payouts(sc, 3'000'000'003ULL, &split);
    ASSERT_TRUE(by.count(p2pkh(h160(0x42))));
    EXPECT_EQ(by.at(p2pkh(h160(0x42))), 1'000'000'001ULL);
    EXPECT_EQ(by.count(sc.w_script), 0u) << "a witness program paid on DOGE";
}

TEST(AuxPre36ParentKey, P2shSplitHalfOwnerHalfDonation)
{
    V35Chain sc(35);
    sc.tracker.set_pre_v36_parent_key_payouts(true);
    const dgb::coin::DogeP2shSplit split{kOwnerDoge};
    const auto by = v35_payouts(sc, 3'000'000'003ULL, &split);
    // S's amount 1'000'000'001: floor half to the owner, the odd sat with the
    // other half to the donation.
    ASSERT_TRUE(by.count(kOwnerDoge));
    EXPECT_EQ(by.at(kOwnerDoge), 500'000'000ULL);
    ASSERT_TRUE(by.count(aux_donation()));
    EXPECT_EQ(by.at(aux_donation()), 500'000'001ULL);
    EXPECT_EQ(by.count(sc.s_script), 0u) << "a P2SH key passed through";
}

TEST(AuxPre36ParentKey, P2shNoOwnerAllDonation)
{
    V35Chain sc(35);
    sc.tracker.set_pre_v36_parent_key_payouts(true);
    const dgb::coin::DogeP2shSplit split{};   // no owner DOGE script
    const auto by = v35_payouts(sc, 3'000'000'003ULL, &split);
    ASSERT_TRUE(by.count(aux_donation()));
    EXPECT_EQ(by.at(aux_donation()), 1'000'000'001ULL);
    EXPECT_EQ(by.count(sc.s_script), 0u);
}

TEST(AuxPre36ParentKey, P2shWithoutSplitGoesToDonation)
{
    V35Chain sc(35);
    sc.tracker.set_pre_v36_parent_key_payouts(true);
    const auto by = v35_payouts(sc, 3'000'000'003ULL, nullptr);
    EXPECT_EQ(by.count(sc.s_script), 0u) << "a P2SH key passed through without the split";
    ASSERT_TRUE(by.count(aux_donation()));
    EXPECT_GE(by.at(aux_donation()), 1'000'000'001ULL);
}

// Two P2SH keys are split each on its own (two placeholders, never merged
// before the split): one owner output of floor(a1/2) + floor(a2/2), the rest
// (each odd sat) to the donation.
TEST(AuxPre36ParentKey, TwoP2shKeysSplitSeparatelyOwnerSummed)
{
    Bytes s1{0xa9, 0x14}, s2{0xa9, 0x14};
    s1.insert(s1.end(), 20, 0x51);
    s2.insert(s2.end(), 20, 0x52);
    s1.push_back(0x87);
    s2.push_back(0x87);
    const Bytes d = p2pkh(h160(0x53));
    V35Chain sc(35, std::vector<Bytes>{s1, s2, s2, d});
    sc.tracker.set_pre_v36_parent_key_payouts(true);
    const dgb::coin::DogeP2shSplit split{kOwnerDoge};
    const auto by = v35_payouts(sc, 4'000'000'003ULL, &split);
    // a1 = 1'000'000'000, a2 = 2'000'000'001, D 1'000'000'000, remainder 2.
    ASSERT_TRUE(by.count(kOwnerDoge));
    EXPECT_EQ(by.at(kOwnerDoge), 500'000'000ULL + 1'000'000'000ULL);
    ASSERT_TRUE(by.count(aux_donation()));
    EXPECT_EQ(by.at(aux_donation()), 500'000'000ULL + 1'000'000'001ULL + 2ULL);
    EXPECT_EQ(by.at(d), 1'000'000'000ULL);
    EXPECT_EQ(by.count(s1) + by.count(s2), 0u) << "a P2SH key passed through";
    uint64_t total = 0;
    for (const auto& [_, v] : by)
        total += v;
    EXPECT_EQ(total, 4'000'000'003ULL);
}

// A miner's vote-35 shares stay at its parent key; its V36 share naming a DOGE
// address pays that address (no retroactive remap of the vote-35 weight).
TEST(AuxPre36ParentKey, V36NamedAddressWins)
{
    V35Chain sc(35, /*rounds=*/3, /*with_w_s=*/false);
    sc.add_v36(kDogeX);
    sc.tracker.set_pre_v36_parent_key_payouts(true);
    const dgb::coin::DogeP2shSplit split{kOwnerDoge};
    const auto by = v35_payouts(sc, 4'000'000'000ULL, &split);
    ASSERT_TRUE(by.count(kDogeX));
    EXPECT_EQ(by.at(kDogeX), 1'000'000'000ULL) << "the V36 share's named address";
    ASSERT_TRUE(by.count(sc.d_script));
    EXPECT_EQ(by.at(sc.d_script), 2'999'999'999ULL) << "the vote-35 shares at the parent key (less the 1 sat donation)";
    EXPECT_EQ(by.at(aux_donation()), 1ULL);
}

// The rule changes only the node's own DOGE payouts: the merged payout hash
// and the per-chain weights the V36 commitment check reads are the same with
// it on and off (two fresh chains, nothing memoised across), over vote-35 and
// vote-36 shares with and without a name and a vote-36 P2SH key.
TEST(AuxPre36ParentKey, ConsensusReadersIdenticalRuleOnOff)
{
    const uint256 target = chain::bits_to_target(0x1e0ffff0);
    uint288 unlimited;
    unlimited.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    auto mixed = [](V35Chain& c) {
        c.add_v36(kDogeX);
        c.add_v36({});
        c.add_v36({}, 0x46, /*P2SH=*/2);
    };
    V35Chain off(35, /*rounds=*/2), on(35, /*rounds=*/2);
    mixed(off);
    mixed(on);
    on.tracker.set_pre_v36_parent_key_payouts(true);
    ASSERT_EQ(off.best, on.best);
    EXPECT_EQ(off.tracker.compute_merged_payout_hash(off.best, target),
              on.tracker.compute_merged_payout_hash(on.best, target)) << "the merged payout hash moved";
    const auto w_off = off.tracker.get_merged_cumulative_weights(off.best, off.n, unlimited, kDoge);
    const auto w_on = on.tracker.get_merged_cumulative_weights(on.best, on.n, unlimited, kDoge);
    EXPECT_EQ(w_off.weights, w_on.weights) << "the per-chain merged weights moved";
    EXPECT_EQ(w_off.total_weight, w_on.total_weight);
    EXPECT_EQ(w_off.total_donation_weight, w_on.total_donation_weight);
    const auto pay_off = v35_payouts(off, 1'000'000'000ULL, nullptr);
    const auto pay_on = v35_payouts(on, 1'000'000'000ULL, nullptr);
    EXPECT_NE(pay_off, pay_on) << "the rule did not change the node's own payouts";
    EXPECT_TRUE(pay_on.count(on.d_script) && pay_on.count(p2pkh(h160(0x42))));
    // The payout weights do see the vote-35 keys.
    const auto pay_w = on.tracker.get_merged_cumulative_weights(on.best, on.n, unlimited, kDoge, /*for_payouts=*/true);
    EXPECT_TRUE(pay_w.weights.count(on.d_script) && pay_w.weights.count(on.w_script));

    // A V36-only window (a vote-36 P2SH key among them): the payouts and the
    // hash are the same with the rule on and off; the P2SH key keeps p2pool's
    // path (no resolver: paid as is).
    auto v36_only = [](V35Chain& c) {
        c.add_v36(kDogeX);
        c.add_v36({});
        c.add_v36({}, 0x46, /*P2SH=*/2);
    };
    V35Chain v_off(36, std::vector<Bytes>{}), v_on(36, std::vector<Bytes>{});
    v36_only(v_off);
    v36_only(v_on);
    v_on.tracker.set_pre_v36_parent_key_payouts(true);
    EXPECT_EQ(v_off.tracker.compute_merged_payout_hash(v_off.best, target),
              v_on.tracker.compute_merged_payout_hash(v_on.best, target));
    const auto p_off = v35_payouts(v_off, 1'000'000'000ULL, nullptr);
    const auto p_on = v35_payouts(v_on, 1'000'000'000ULL, nullptr);
    EXPECT_EQ(p_off, p_on);
    Bytes p2sh46{0xa9, 0x14};
    p2sh46.insert(p2sh46.end(), 20, 0x46);
    p2sh46.push_back(0x87);
    EXPECT_EQ(p_on.count(p2sh46), 1u) << "a vote-36 P2SH key lost p2pool's path";
}

// The node mints V36 (the version policy's mint version 36): the rule is off,
// a vote-35 window earns no DOGE weight again (p2pool's).
TEST(AuxPre36ParentKey, RuleOffOnceTheNodeMintsV36)
{
    V35Chain sc(35);
    sc.tracker.set_pre_v36_parent_key_payouts(true, []() { return false; });
    EXPECT_FALSE(sc.tracker.pre_v36_parent_key_rule_now());
    std::string miss;
    EXPECT_TRUE(v35_payouts(sc, 1'000'000'000ULL, nullptr, &miss).empty());
    EXPECT_EQ(miss, "empty");
    V35Chain still(35);
    still.tracker.set_pre_v36_parent_key_payouts(true, []() { return true; });
    EXPECT_FALSE(v35_payouts(still, 1'000'000'000ULL, nullptr).empty()) << "still minting V35: the rule";
}

// The rule is on only while the node mints V35, and a V35 share carries no
// merged_coinbase_info: no share minted under the rule commits to a DOGE
// coinbase a V36 peer re-derives. The version policy's mint version: held
// V35; with the ratchet VOTING V35, ACTIVATED V36.
TEST(AuxPre36ParentKey, RuleOnMintsNoMergedCoinbaseInfo)
{
    static_assert(!kHasMergedCoinbaseInfo<dgb::PaddingBugfixShare>, "a V35 share carries no merged_coinbase_info");
    static_assert(kHasMergedCoinbaseInfo<dgb::MergedMiningShare>);
    dgb::DgbVersionPolicy held(false, "");
    EXPECT_EQ(held.mint_version_peek(), 35);
    const auto dir = std::filesystem::temp_directory_path();
    for (const auto& [state, mint] : {std::pair<const char*, int64_t>{"voting", 35}, {"activated", 36}, {"confirmed", 36}}) {
        const auto path = (dir / ("dgb-pre36-ratchet-" + std::string(state) + ".json")).string();
        {
            std::ofstream f(path);
            f << "{\"state\":\"" << state << "\",\"min_distinct_origins\":2}";
        }
        dgb::DgbVersionPolicy ratchet(true, path);
        EXPECT_EQ(ratchet.mint_version_peek(), mint) << state;
        std::filesystem::remove(path);
    }
}

// The peek is the version the node's last step at a best minted; before the
// first (and after a step with no best share: the ratchet's bootstrap answer,
// an ACTIVATED ratchet's V35), the ratchet's state.
TEST(AuxPre36ParentKey, MintPeekFollowsTheLastMint)
{
    const auto dir = std::filesystem::temp_directory_path();
    dgb::ShareTracker empty;
    for (const auto& [state, before, after] :
         {std::tuple<const char*, int64_t, int64_t>{"activated", 36, 35}, {"confirmed", 36, 36}, {"voting", 35, 35}}) {
        // `after`: what a step returns with no best share.
        const auto path = (dir / ("dgb-pre36-peek-" + std::string(state) + ".json")).string();
        {
            std::ofstream f(path);
            f << "{\"state\":\"" << state << "\",\"min_distinct_origins\":2}";
        }
        dgb::DgbVersionPolicy policy(true, path);
        EXPECT_EQ(policy.mint_version_peek(), before) << state << " before the first job";
        const auto [mint, vote] = dgb_test::step_with_best(policy, empty, uint256());
        EXPECT_EQ(mint, after) << state;
        EXPECT_EQ(policy.mint_version_peek(), before) << state << ": a call with no best share moved the peek";
        std::filesystem::remove(path);
    }
    // A CONFIRMED ratchet on a full window the network votes 35 for follows
    // the network: it mints V35, so the rule is on.
    const auto path = (dir / "dgb-pre36-peek-confirmed-full.json").string();
    {
        std::ofstream f(path);
        f << "{\"state\":\"confirmed\",\"min_distinct_origins\":2}";
    }
    V35Chain full(35, std::vector<Bytes>{});
    const std::string addr = core::script_to_address(p2pkh(h160(0x41)), "", 0x1e, 0x3f);
    for (uint32_t i = 0; i <= dgb::PoolConfig::chain_length(); ++i)
        full.add_v35_addr(35, addr);
    dgb::DgbVersionPolicy policy(true, path);
    EXPECT_EQ(policy.mint_version_peek(), 36) << "before the first job";
    const auto [mint, vote] = dgb_test::step_with_best(policy, full.tracker, full.best);
    EXPECT_EQ(mint, 35) << "a CONFIRMED ratchet on a vote-35 window";
    EXPECT_EQ(policy.mint_version_peek(), 35);
    std::filesystem::remove(path);
}

// A share paying the donation's own key (the combined donation P2SH: a donate
// pick) folds into the merged donation, vote 35 or 36; it is never split half
// to the owner as a miner's P2SH is.
TEST(AuxPre36ParentKey, DonationP2shFoldsIntoTheDonation)
{
    const Bytes combined(core::donation::COMBINED_DONATION_SCRIPT.begin(),
                         core::donation::COMBINED_DONATION_SCRIPT.end());
    const Bytes d = p2pkh(h160(0x4f));
    const dgb::coin::DogeP2shSplit split{kOwnerDoge};
    {
        V35Chain sc(35, std::vector<Bytes>{combined, d});
        sc.tracker.set_pre_v36_parent_key_payouts(true);
        const auto by = v35_payouts(sc, 2'000'000'000ULL, &split);
        EXPECT_EQ(by.count(kOwnerDoge), 0u) << "the donation's key was split to the owner";
        // Equal halves; the 1 sat donation comes off the larger script (D).
        ASSERT_TRUE(by.count(aux_donation()));
        EXPECT_EQ(by.at(aux_donation()), 1'000'000'001ULL);
        EXPECT_EQ(by.at(d), 999'999'999ULL);
        EXPECT_EQ(by.count(combined), 0u);
    }
    {
        V35Chain sc(36, std::vector<Bytes>{});
        sc.add_v36({}, 0x4f, 0);
        auto* s = new dgb::MergedMiningShare();
        sc.fill(*s, 36);
        std::memcpy(s->m_pubkey_hash.data(), combined.data() + 2, 20);
        s->m_pubkey_type = 2;
        sc.add(s);
        sc.tracker.set_pre_v36_parent_key_payouts(true);
        const auto by = v35_payouts(sc, 2'000'000'000ULL, &split);
        EXPECT_EQ(by.count(kOwnerDoge), 0u) << "a vote-36 donation key was split to the owner";
        ASSERT_TRUE(by.count(aux_donation()));
        EXPECT_EQ(by.at(aux_donation()), 1'000'000'001ULL);
        EXPECT_EQ(by.count(combined), 0u);
    }
}

// A miner's vote-36 unnamed share takes its named address by the Tier-1.5
// lookup; its vote-35 shares stay at the parent key.
TEST(AuxPre36ParentKey, Vote36UnnamedTier15WhileVote35StaysAtParent)
{
    V35Chain sc(35, /*rounds=*/3, /*with_w_s=*/false);
    sc.add_v36(kDogeX);
    sc.add_v36({});
    sc.tracker.set_pre_v36_parent_key_payouts(true);
    const dgb::coin::DogeP2shSplit split{kOwnerDoge};
    const auto by = v35_payouts(sc, 5'000'000'000ULL, &split);
    ASSERT_TRUE(by.count(kDogeX));
    EXPECT_EQ(by.at(kDogeX), 2'000'000'000ULL) << "the named and the Tier-1.5 V36 share";
    ASSERT_TRUE(by.count(sc.d_script));
    EXPECT_EQ(by.at(sc.d_script), 2'999'999'999ULL) << "the vote-35 shares at the parent key (less the 1 sat)";
}

// The node owner's own P2SH on vote-35 shares (the split jobs' payout): wholly
// to the owner's DOGE script, else wholly to the donation; never halved.
TEST(AuxPre36ParentKey, OwnersOwnP2shOnVote35Shares)
{
    Bytes own{0xa9, 0x14};
    own.insert(own.end(), 20, 0x47);
    own.push_back(0x87);
    const Bytes d = p2pkh(h160(0x48));
    {
        V35Chain sc(35, std::vector<Bytes>{own, d});
        sc.tracker.set_pre_v36_parent_key_payouts(true);
        const dgb::coin::DogeP2shSplit split{kOwnerDoge, own};
        const auto by = v35_payouts(sc, 2'000'000'000ULL, &split);
        ASSERT_TRUE(by.count(kOwnerDoge));
        EXPECT_EQ(by.at(kOwnerDoge), 1'000'000'000ULL);
        EXPECT_EQ(by.at(d), 1'000'000'000ULL);
        EXPECT_EQ(by.count(own), 0u);
    }
    {
        V35Chain sc(35, std::vector<Bytes>{own, d});
        sc.tracker.set_pre_v36_parent_key_payouts(true);
        const dgb::coin::DogeP2shSplit split{Bytes{}, own};
        const auto by = v35_payouts(sc, 2'000'000'000ULL, &split);
        ASSERT_TRUE(by.count(aux_donation()));
        EXPECT_EQ(by.at(aux_donation()), 1'000'000'000ULL);
        EXPECT_EQ(by.count(own), 0u);
    }
}

// A P2PKH and a P2WPKH of the same hash160 are one DOGE output.
TEST(AuxPre36ParentKey, P2pkhAndP2wpkhOfOneHashMerge)
{
    Bytes w{0x00, 0x14};
    w.insert(w.end(), 20, 0x49);
    V35Chain sc(35, std::vector<Bytes>{p2pkh(h160(0x49)), w});
    sc.tracker.set_pre_v36_parent_key_payouts(true);
    const dgb::coin::DogeP2shSplit split{kOwnerDoge};
    const auto by = v35_payouts(sc, 2'000'000'000ULL, &split);
    ASSERT_TRUE(by.count(p2pkh(h160(0x49))));
    EXPECT_EQ(by.at(p2pkh(h160(0x49))), 1'999'999'999ULL) << "one output, less the 1 sat donation";
    EXPECT_EQ(by.count(w), 0u);
    EXPECT_EQ(by.at(aux_donation()), 1ULL);
}

// A vote-35 key DOGE cannot pay (P2WSH, P2TR, a malformed or unknown address)
// pays its amount to the donation (operator 2026-11-29), not spread over the
// others.
TEST(AuxPre36ParentKey, Vote35UnconvertibleGoesToDonation)
{
    Bytes wsh{0x00, 0x20}, tr{0x51, 0x20};
    wsh.insert(wsh.end(), 32, 0x4a);
    tr.insert(tr.end(), 32, 0x4b);
    const Bytes d = p2pkh(h160(0x4c));
    V35Chain sc(35, std::vector<Bytes>{d, wsh});
    sc.add_v35_addr(35, core::script_to_address(tr, "dgb", 0x1e, 0x3f));
    sc.add_v35_addr(35, "not-an-address");
    sc.tracker.set_pre_v36_parent_key_payouts(true);
    const dgb::coin::DogeP2shSplit split{kOwnerDoge};
    const auto by = v35_payouts(sc, 4'000'000'000ULL, &split);
    ASSERT_TRUE(by.count(d));
    EXPECT_EQ(by.at(d), 1'000'000'000ULL) << "the payable key's share was inflated by the unconvertible ones";
    ASSERT_TRUE(by.count(aux_donation()));
    EXPECT_EQ(by.at(aux_donation()), 3'000'000'000ULL);
    EXPECT_EQ(by.count(wsh) + by.count(tr), 0u);
}

// A vote-36 share's unconvertible key keeps p2pool's path: skipped, its weight
// spread over the payable keys (not the donation).
TEST(AuxPre36ParentKey, V36UnconvertibleUnchanged)
{
    Bytes wsh{0x00, 0x20};
    wsh.insert(wsh.end(), 32, 0x4d);
    const Bytes d = p2pkh(h160(0x4e));
    V35Chain sc(36, std::vector<Bytes>{d, wsh});
    sc.tracker.set_pre_v36_parent_key_payouts(true);
    const dgb::coin::DogeP2shSplit split{kOwnerDoge};
    const auto by = v35_payouts(sc, 2'000'000'000ULL, &split);
    ASSERT_TRUE(by.count(d));
    EXPECT_EQ(by.at(d), 1'999'999'999ULL) << "a vote-36 P2WSH weight left the pro-rata path";
    EXPECT_EQ(by.at(aux_donation()), 1ULL);
}

// Rule off (p2pool's): a vote-35 window earns no DOGE weight, the payouts are
// empty and the manager builds no DOGE commitment; voting 36 it earns weight
// at the parent keys and the commitment is built.
TEST(AuxPre36ParentKey, RuleOffVote35WindowEmpty)
{
    for (const uint64_t vote : {uint64_t{35}, uint64_t{36}}) {
        SCOPED_TRACE(vote);
        V35Chain sc(vote);
        ASSERT_FALSE(sc.tracker.pre_v36_parent_key_payouts()) << "the rule is off by default";
        std::string miss;
        const auto by = v35_payouts(sc, 1'000'000'000ULL, nullptr, &miss);
        const auto commitment = v35_commitment(sc, nullptr);
        if (vote == 35) {
            EXPECT_TRUE(by.empty());
            EXPECT_EQ(miss, "empty");
            EXPECT_TRUE(commitment.empty()) << "a DOGE commitment with no DOGE weight";
        } else {
            EXPECT_GT(by.count(sc.d_script) ? by.at(sc.d_script) : 0, 0u) << "a D key paid as is";
            EXPECT_GT(by.count(p2pkh(h160(0x42))) ? by.at(p2pkh(h160(0x42))) : 0, 0u)
                << "a dgb1q key paid as the P2PKH of its hash";
            EXPECT_EQ(commitment.size(), 44u) << "no DOGE commitment for a vote-36 window";
        }
    }
}

TEST(DgbDogeMergedPayout, WithoutProviderTheCommitmentStaysEmpty)
{
    // The pre-fix main_dgb state: manager with DOGE, no provider registered.
    WsFixture fx;
    auto ws = fx.make();
    bind_inputs(*ws);
    boost::asio::io_context ioc;
    MergedMiningManager mm(ioc);
    add_doge(mm);
    ws->set_merged_mining_manager(&mm);
    mm.mark_pplns_dirty();
    mm.refresh_aux_work();
    EXPECT_TRUE(mm.get_cached_header_infos_and_commitment().second.empty());
    EXPECT_EQ(coinbase_hex(*ws), ssot_coinbase_hex()) << "no fabe6d6d without a provider";
}

// ── No --merged: nothing bound, coinbase byte-identical ───────────────────

TEST(DgbDogeMergedPayout, StandaloneBindsNothingAndCoinbaseUnchanged)
{
    ShareChain sc;
    FakeNode node(sc.tracker, sc.best);
    WsFixture fx;
    auto ws = fx.make();
    bind_inputs(*ws);

    EXPECT_FALSE(dgb::coin::wire_doge_merged_payouts(nullptr, node, ws.get()));
    EXPECT_FALSE(static_cast<bool>(node.on_best)) << "no best-share hook without --merged";
    EXPECT_EQ(ws->get_work_generation(), 0u);
    EXPECT_FALSE(ws->has_merged_chain(kDoge));

    const std::string after = coinbase_hex(*ws);
    EXPECT_EQ(after, ssot_coinbase_hex());
    EXPECT_EQ(after.find("fabe6d6d"), std::string::npos);
}

// ── has_merged_chain() follows the manager; the stratum login path ────────

namespace {

struct Login {
    std::vector<core::merged_addr::ChainAddrInfo> table;
    std::vector<uint8_t> parent_versions;
    std::vector<std::string> hrps;
    std::function<bool(uint32_t)> configured;

    // The inputs stratum_server.cpp passes resolve_merged_login, from the DGB
    // work source's own StratumConfig, set up as main_dgb does (acceptance +
    // merged_parent_versions); `dgb_parent_versions=false` is the state
    // before main_dgb published DGB's versions.
    explicit Login(dgb::stratum::DGBWorkSource& ws, bool dgb_parent_versions = true)
    {
        const auto acc = dgb::address_acceptance(false, false);
        ws.set_payout_acceptance(acc.p2pkh_versions, acc.p2sh_versions, acc.bech32_hrps);
        if (dgb_parent_versions)
            ws.set_merged_parent_versions(dgb::merged_parent_versions());
        const auto& scfg = ws.get_stratum_config();
        table = core::merged_addr::merged_chain_table(false, scfg.merged_parent_versions);
        parent_versions = scfg.payout_p2pkh_versions;
        parent_versions.insert(parent_versions.end(), scfg.payout_p2sh_versions.begin(),
                               scfg.payout_p2sh_versions.end());
        hrps = scfg.payout_bech32_hrps;
        configured = [&ws](uint32_t id) { return ws.has_merged_chain(id); };
    }
    core::merged_addr::LoginResolution resolve(const std::string& primary, const std::string& merged,
                                               std::map<uint32_t, std::string> explicit_addrs = {}) const
    {
        return core::merged_addr::resolve_merged_login(primary, merged, std::move(explicit_addrs), table,
                                                       configured, parent_versions, hrps);
    }
    Bytes doge_script(const std::string& addr) const
    {
        return core::merged_addr::merged_payout_script(core::merged_addr::find_chain(table, kDoge), addr);
    }
};

// DGB mainnet addresses (P2PKH 30 "D...", bech32 "dgb") and DOGE addresses
// (functions, not globals: script_to_address is another TU's code).
std::string kDgbA() { return core::script_to_address(p2pkh(kHashA), "", 30, 63); }
std::string kDgbBech32C() { return core::script_to_address(p2wpkh(kHashC), "dgb", 30, 63); }
std::string kDogeY() { return core::script_to_address(p2pkh(h160(0x77)), "", 30, 22); }
std::string kDgbS()    // DGB P2SH "S..."
{
    Bytes s{0xa9, 0x14};
    const Bytes h = h160(0x99);
    s.insert(s.end(), h.begin(), h.end());
    s.push_back(0x87);
    return core::script_to_address(s, "", 30, 63);
}
std::string kDogeZ()   // DOGE P2SH "A..."
{
    Bytes s{0xa9, 0x14};
    const Bytes h = h160(0x66);
    s.insert(s.end(), h.begin(), h.end());
    s.push_back(0x87);
    return core::script_to_address(s, "", 30, 22);
}

} // namespace

TEST(DgbDogeMergedPayout, HasMergedChainFollowsTheManager)
{
    WsFixture fx;
    auto ws = fx.make();
    EXPECT_FALSE(ws->has_merged_chain(kDoge));

    boost::asio::io_context ioc;
    MergedMiningManager empty(ioc);
    ws->set_merged_mining_manager(&empty);
    EXPECT_FALSE(ws->has_merged_chain(kDoge)) << "manager without DOGE";

    MergedMiningManager mm(ioc);
    add_doge(mm);
    ws->set_merged_mining_manager(&mm);
    EXPECT_TRUE(ws->has_merged_chain(kDoge));
    EXPECT_FALSE(ws->has_merged_chain(1));      // NMC: not configured
    EXPECT_FALSE(ws->has_merged_chain(0x1AFE)); // DGB's own aux chain id
}

TEST(DgbDogeMergedPayout, LoginDgbCommaDogeReachesTheDogeChain)
{
    ASSERT_FALSE(kDgbA().empty());
    ASSERT_FALSE(kDogeZ().empty());
    WsFixture fx;
    auto ws = fx.make();
    Login off(*ws);
    EXPECT_EQ(off.resolve(kDgbA(), kDogeZ()).addresses.count(kDoge), 0u) << "merged off: DOGE not reached";

    boost::asio::io_context ioc;
    MergedMiningManager mm(ioc);
    add_doge(mm);
    ws->set_merged_mining_manager(&mm);
    Login on(*ws);
    for (const auto& doge : {kDogeZ(), kDogeY()}) {
        const auto r = on.resolve(kDgbA(), doge);
        EXPECT_EQ(r.primary, kDgbA());
        EXPECT_TRUE(r.usable_primary);
        ASSERT_EQ(r.addresses.count(kDoge), 1u) << doge;
        EXPECT_EQ(r.addresses.at(kDoge), doge);
    }
    EXPECT_EQ(on.doge_script(kDogeZ()).size(), 23u);   // a DOGE P2SH stays P2SH
}

TEST(DgbDogeMergedPayout, LoginWithoutDogeAddressAutoDerivesFromPrimaryKey)
{
    WsFixture fx;
    auto ws = fx.make();
    {
        Login off(*ws);
        EXPECT_TRUE(off.resolve(kDgbA(), "").addresses.empty()) << "merged off: nothing derived";
    }
    boost::asio::io_context ioc;
    MergedMiningManager mm(ioc);
    add_doge(mm);
    ws->set_merged_mining_manager(&mm);
    Login on(*ws);

    // DGB P2PKH primary: DOGE pays the same hash160 as P2PKH.
    auto r = on.resolve(kDgbA(), "");
    ASSERT_EQ(r.addresses.count(kDoge), 1u);
    EXPECT_EQ(on.doge_script(r.addresses.at(kDoge)), p2pkh(kHashA));

    // DGB bech32 P2WPKH primary (today's behaviour, pinned so a change is
    // deliberate): core::address_to_hash160 / address_to_script decode only
    // the tltc/ltc/bc/tb HRPs (core/address_utils.cpp), so the login gets no
    // derived DOGE address. Its DOGE payout is still its witness program as
    // a P2PKH, from the share chain (ProviderFollowsMergedExpectedPayouts,
    // miner C).
    ASSERT_FALSE(kDgbBech32C().empty());
    ASSERT_EQ(kDgbBech32C().rfind("dgb1", 0), 0u);
    r = on.resolve(kDgbBech32C(), "");
    EXPECT_EQ(r.addresses.count(kDoge), 0u);
}

TEST(DgbDogeMergedPayout, ExplicitSlashDogeAddressWinsOverDerived)
{
    WsFixture fx;
    auto ws = fx.make();
    boost::asio::io_context ioc;
    MergedMiningManager mm(ioc);
    add_doge(mm);
    ws->set_merged_mining_manager(&mm);
    Login on(*ws);

    // PRIMARY/98:DOGEADDR (and mining.set_merged_addresses) give explicit_addrs.
    const auto r = on.resolve(kDgbA(), "", {{kDoge, kDogeY()}});
    ASSERT_EQ(r.addresses.count(kDoge), 1u);
    EXPECT_EQ(r.addresses.at(kDoge), kDogeY());
    EXPECT_EQ(on.doge_script(r.addresses.at(kDoge)), p2pkh(h160(0x77)));
    EXPECT_NE(on.doge_script(r.addresses.at(kDoge)), p2pkh(kHashA)) << "not the derived key";
}

// ── merged_parent_versions: a DOGE login is identified by DOGE's own bytes ──

TEST(DgbDogeMergedPayout, MergedParentVersionsAreDgbsOnEveryNetwork)
{
    // mainnet P2PKH 30 "D", P2SH 63 "S"; testnet (and regtest) 126 / 140.
    EXPECT_EQ(dgb::merged_parent_versions(), (std::vector<uint8_t>{30, 63, 126, 140}));
    WsFixture fx;
    auto ws = fx.make();
    EXPECT_TRUE(ws->get_stratum_config().merged_parent_versions.empty());
    ws->set_merged_parent_versions(dgb::merged_parent_versions());
    EXPECT_EQ(ws->get_stratum_config().merged_parent_versions, dgb::merged_parent_versions());
}

TEST(DgbDogeMergedPayout, DogeLoginIdentifiedWithDogeVersionBytes)
{
    WsFixture fx;
    auto ws = fx.make();
    boost::asio::io_context ioc;
    MergedMiningManager mm(ioc);
    add_doge(mm);
    ws->set_merged_mining_manager(&mm);
    Login on(*ws);

    const auto* doge = core::merged_addr::find_chain(on.table, kDoge);
    ASSERT_NE(doge, nullptr);
    // DOGE is identified by its own bytes minus every DGB one: P2SH 22,
    // testnet P2PKH 113 / P2SH 196 — never 30, DGB's P2PKH.
    EXPECT_EQ(doge->versions, (std::vector<uint8_t>{22, 113, 196}));
    for (auto v : dgb::merged_parent_versions())
        EXPECT_EQ(std::count(doge->versions.begin(), doge->versions.end(), v), 0) << int(v);
    // The scripts it pays still use DOGE's mainnet versions.
    EXPECT_EQ(doge->p2pkh, (std::vector<uint8_t>{30}));
    EXPECT_EQ(doge->p2sh, (std::vector<uint8_t>{22}));

    EXPECT_TRUE(core::is_address_for_chain(kDogeZ(), doge->hrps, doge->versions));   // DOGE "A..."
    EXPECT_FALSE(core::is_address_for_chain(kDgbA(), doge->hrps, doge->versions));   // DGB "D..."
    EXPECT_FALSE(core::is_address_for_chain(kDgbS(), doge->hrps, doge->versions));   // DGB "S..."

    // DGB,DOGE(A...): the DOGE address goes to DOGE, the primary stays.
    auto r = on.resolve(kDgbA(), kDogeZ());
    EXPECT_EQ(r.primary, kDgbA());
    ASSERT_EQ(r.addresses.count(kDoge), 1u);
    EXPECT_EQ(r.addresses.at(kDoge), kDogeZ());
    EXPECT_EQ(on.doge_script(kDogeZ()).size(), 23u);

    // DGB,DOGE(D...): a "D..." is DGB's as much as DOGE's; with one merged
    // chain the second address still goes to DOGE (the single-chain rule),
    // paying that key as a DOGE P2PKH.
    r = on.resolve(kDgbA(), kDogeY());
    EXPECT_EQ(r.primary, kDgbA());
    ASSERT_EQ(r.addresses.count(kDoge), 1u);
    EXPECT_EQ(r.addresses.at(kDoge), kDogeY());
    EXPECT_EQ(on.doge_script(kDogeY()), p2pkh(h160(0x77)));
}

TEST(DgbDogeMergedPayout, DgbP2pkhPrimaryIsNeverTakenForDoge)
{
    // DGB "D...",DGB "S...": both DGB's. Without DGB's versions the "D..."
    // primary counted as a DOGE address, the pair read as swapped and the
    // DGB payout moved to the second address. With them it stays the first.
    boost::asio::io_context ioc;
    MergedMiningManager mm(ioc);
    add_doge(mm);

    WsFixture before_fx;
    auto before_ws = before_fx.make();
    before_ws->set_merged_mining_manager(&mm);
    Login before(*before_ws, /*dgb_parent_versions=*/false);
    EXPECT_EQ(before.resolve(kDgbA(), kDgbS()).primary, kDgbS()) << "the misread the rule removes";

    WsFixture fx;
    auto ws = fx.make();
    ws->set_merged_mining_manager(&mm);
    Login on(*ws);
    const auto r = on.resolve(kDgbA(), kDgbS());
    EXPECT_EQ(r.primary, kDgbA());
    EXPECT_TRUE(r.usable_primary);
}

// ── R3: the provider takes the tracker guard first and reads the best share
//    from the cell, never NodeImpl::best_share_hash off the IO thread ──────

namespace {

struct GuardNode {
    dgb::ShareTracker& tracker;
    uint256 best;
    std::shared_mutex mtx;
    bool held = false;
    int best_calls = 0;
    struct Guard {
        std::shared_lock<std::shared_mutex> lk;
        GuardNode* n;
        Guard(std::shared_lock<std::shared_mutex> l, GuardNode* node) : lk(std::move(l)), n(node)
        {
            if (lk.owns_lock())
                n->held = true;
        }
        Guard(Guard&& o) noexcept : lk(std::move(o.lk)), n(o.n) { o.n = nullptr; }
        ~Guard()
        {
            if (n && lk.owns_lock())
                n->held = false;
        }
        explicit operator bool() const { return lk.owns_lock(); }
        dgb::ShareTracker& operator*() { return n->tracker; }
    };
    GuardNode(dgb::ShareTracker& t, const uint256& b) : tracker(t), best(b) {}
    Guard read_tracker() { return Guard(std::shared_lock<std::shared_mutex>(mtx, std::try_to_lock), this); }
    uint256 best_share_hash()
    {
        ++best_calls;
        return best;
    }
};

// Holds the tracker exclusively on another thread (the compute thread).
struct HeldTracker {
    std::promise<void> locked, release;
    std::thread t;
    explicit HeldTracker(std::shared_mutex& m)
    {
        auto rel = release.get_future().share();
        t = std::thread([&m, this, rel] {
            std::unique_lock<std::shared_mutex> lk(m);
            locked.set_value();
            rel.wait();
        });
        locked.get_future().wait();
    }
    void done()
    {
        release.set_value();
        t.join();
    }
};

} // namespace

TEST(DgbDogeMergedPayout, ProviderTakesTheGuardFirstAndReadsBestFromTheCell)
{
    ShareChain sc;
    GuardNode node(sc.tracker, sc.best);
    int fn_calls = 0;
    bool fn_under_guard = false;
    int busy = 0;
    auto provider = dgb::coin::make_doge_payout_provider(
        &node, std::make_shared<const dgb::coin::DogeP2shSplit>(),
        [&]() {
            ++fn_calls;
            fn_under_guard = node.held;
            return sc.best;
        },
        [&]() { ++busy; });
    EXPECT_FALSE(provider(kDoge, 1000).empty());
    EXPECT_EQ(fn_calls, 1);
    EXPECT_TRUE(fn_under_guard) << "the best share was read without the tracker guard";
    EXPECT_EQ(node.best_calls, 0) << "NodeImpl::best_share_hash was called from the provider";

    HeldTracker held(node.mtx);
    EXPECT_TRUE(provider(kDoge, 1000).empty());
    EXPECT_EQ(busy, 1) << "a busy tracker is not reported";
    EXPECT_EQ(fn_calls, 1) << "the best share was read while the tracker was busy";
    held.done();
}

TEST(DgbDogeMergedPayout, ProviderSplitsAtTheGivenBestNotTheTip)
{
    ShareChain sc;
    const uint256 older(std::vector<unsigned char>(32, 0xd2));   // the tip's parent
    ASSERT_TRUE(sc.tracker.chain.contains(older));
    GuardNode node(sc.tracker, sc.best);
    auto provider = dgb::coin::make_doge_payout_provider(
        &node, std::make_shared<const dgb::coin::DogeP2shSplit>(), [older]() { return older; });
    const uint64_t value = 3'000'000'000ULL;
    const Payouts got = provider(kDoge, value);
    auto oracle_at = [&](const uint256& b) {
        Payouts o;
        for (auto& [scr, v] : sc.tracker.get_merged_expected_payouts(b, chain::bits_to_target(0x1e0ffff0), value,
                                                                     kDoge, aux_donation(), {}, {}))
            if (v >= 1)
                o.emplace_back(scr, v);
        return o;
    };
    EXPECT_EQ(got, oracle_at(older));
    EXPECT_NE(got, oracle_at(sc.best)) << "the provider split at the tip, not at the best share it was given";
}

TEST(DgbDogeMergedPayout, BusyTrackerReMarksThePayoutsDirty)
{
    ShareChain sc;
    FakeNode node(sc.tracker, sc.best);
    WsFixture fx;
    auto ws = fx.make();
    boost::asio::io_context ioc;
    MergedMiningManager mm(ioc);
    add_doge(mm);
    ASSERT_TRUE(dgb::coin::wire_doge_merged_payouts(&mm, node, ws.get(), nullptr,
                                                    [&sc]() { return sc.best; }));
    std::promise<void> locked, release;
    auto rel = release.get_future().share();
    std::thread holder([&] {
        std::unique_lock<std::shared_mutex> lk(node.mtx);
        locked.set_value();
        rel.wait();
    });
    locked.get_future().wait();
    mm.refresh_aux_work();   // the rebuild's provider finds the tracker busy
    EXPECT_TRUE(mm.is_pplns_dirty()) << "a busy tracker left the old split for the next poll";
    release.set_value();
    holder.join();
    mm.refresh_aux_work();
    EXPECT_FALSE(mm.is_pplns_dirty());
    EXPECT_EQ(mm.get_cached_header_infos_and_commitment().second.size(), 44u);
}

// Core gives DOGE the primary's hash160 when the login
// names no DOGE address, and types a DGB "S..." (version 63) as P2PKH, so an
// S... login's DOGE script was P2PKH(redeem-script hash): unspendable, and as
// the share's merged address it also hid the operator's P2SH split. The DGB
// job drops exactly that entry; a DOGE address the miner gave is kept, and a
// "D..." login's auto-derived DOGE key is kept.
TEST(DgbDogeMergedPayout, P2shLoginGetsNoAutoDerivedDogeAndTakesTheSplit)
{
    WsFixture fx;
    auto ws = fx.make();
    boost::asio::io_context ioc;
    MergedMiningManager mm(ioc);
    add_doge(mm);
    ws->set_merged_mining_manager(&mm);
    Login on(*ws);
    const auto own = dgb::address_acceptance(false, false);

    // What core resolves for a bare S... login, and the job's scripts.
    const auto r = on.resolve(kDgbS(), "");
    ASSERT_EQ(r.addresses.count(kDoge), 1u) << "core no longer auto-derives DOGE (re-check this KAT)";
    Bytes payout = core::accepted_payout_script(kDgbS(), own);
    ASSERT_EQ(payout.size(), 23u);
    std::vector<std::pair<uint32_t, Bytes>> merged{{kDoge, on.doge_script(r.addresses.at(kDoge))}};
    Bytes unspendable{0x76, 0xa9, 0x14};
    unspendable.insert(unspendable.end(), payout.begin() + 2, payout.begin() + 22);
    unspendable.push_back(0x88);
    unspendable.push_back(0xac);
    ASSERT_EQ(merged[0].second, unspendable) << "the auto-derived DOGE script is the P2PKH of the redeem hash";
    ws->decide_job_payout(payout, merged);
    EXPECT_TRUE(merged.empty()) << "an S... login's DOGE was paid to P2PKH(redeem hash): burned";
    EXPECT_EQ(payout.size(), 23u) << "the DGB payout is unchanged";

    // A DOGE address the miner gave is kept (P2PKH, and P2SH of any script).
    for (const auto& doge : {kDogeY(), kDogeZ()}) {
        SCOPED_TRACE(doge);
        const auto rg = on.resolve(kDgbS(), doge);
        ASSERT_EQ(rg.addresses.at(kDoge), doge);
        Bytes p = core::accepted_payout_script(kDgbS(), own);
        std::vector<std::pair<uint32_t, Bytes>> m{{kDoge, on.doge_script(doge)}};
        const auto before = m;
        ws->decide_job_payout(p, m);
        EXPECT_EQ(m, before);
    }
    // A P2PKH login's auto-derived DOGE key is spendable: kept.
    {
        const auto ra = on.resolve(kDgbA(), "");
        ASSERT_EQ(ra.addresses.count(kDoge), 1u);
        Bytes p = core::accepted_payout_script(kDgbA(), own);
        std::vector<std::pair<uint32_t, Bytes>> m{{kDoge, on.doge_script(ra.addresses.at(kDoge))}};
        const auto before = m;
        ws->decide_job_payout(p, m);
        EXPECT_EQ(m, before);
    }
    // The job's coinbase is built without a DOGE entry, so the S... share
    // carries none and the provider applies the P2SH split to it
    // (DgbDogeP2shSplit.P2shKeyIsSplitOwnerDonationOthersUnchanged).
}

// While the tracker is busy the DOGE provider declines
// and re-marks the payouts dirty, and every session's job build retried the
// rebuild inline. The inline rebuild runs at most once a second; the manager's
// poll rebuilds a dirty cache too.
TEST(DgbDogeMergedPayout, BusyPayoutsAreRebuiltInlineAtMostOnceASecond)
{
    WsFixture fx;
    auto ws = fx.make();
    bind_inputs(*ws);
    boost::asio::io_context ioc;
    MergedMiningManager mm(ioc);
    add_doge(mm);
    ws->set_merged_mining_manager(&mm);
    mm.refresh_aux_work();   // DOGE work in hand
    int calls = 0;
    mm.set_payout_provider([&](uint32_t, uint64_t) -> std::vector<std::pair<Bytes, uint64_t>> {
        ++calls;
        mm.mark_pplns_dirty();   // the tracker was busy: declined, dirty again
        return {};
    });
    mm.mark_pplns_dirty();
    for (int i = 0; i < 20; ++i)
        (void)coinbase_hex(*ws);
    EXPECT_EQ(calls, 1) << "every job build retried the busy rebuild (or none rebuilt)";
    EXPECT_TRUE(mm.is_pplns_dirty());
}
