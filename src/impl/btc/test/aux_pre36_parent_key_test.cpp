// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The NMC coinbase split on a V35 BTC share chain (operator, 2026-11-29: "V35
// by BTC key"), node-local. The same cases, under the same names, as the DGB
// lane's AuxPre36ParentKey suite (DOGE under DGB).
//
// With btc::ShareTracker::set_pre_v36_parent_key_payouts(true), a share voting
// < 36 earns NMC weight at its own BTC payout key on the payout skiplists that
// get_merged_expected_payouts reads while the version policy mints V35 shares
// (btc::pre_v36_parent_key_rule); its P2SH key is weighted under the shared
// placeholder, which the main_btc provider keeps and pays with
// apply_p2sh_split:
//   - P2PKH as is, P2WPKH as the P2PKH of the same hash160;
//   - a P2SH key half to the node owner's NMC script, half (the odd sat) to
//     the donation; all of it to the donation with no owner; without the
//     split resolver, all of it to the donation (never the same P2SH);
//   - a key with no NMC form (P2WSH, P2TR) pays its amount to the donation,
//     not pro-rata (a vote-36 one keeps p2pool's Tier 3);
//   - a V36 share's named NMC address wins over its parent key;
//   - once the chain is on V36 the rule is off: vote-35 shares earn nothing,
//     and a V35 share's ref carries no merged_coinbase_info.
// The consensus readers (compute_merged_payout_hash, the per-chain skiplists
// V36 verify_merged_coinbase_commitment reads) are identical with the rule on
// and off, on a mixed window; a V36 window's payouts are too.
// Folded into the allowlisted btc_share_test target.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <c2pool/merged/aux_p2sh_split.hpp>
#include <c2pool/merged/merged_donation.hpp>
#include <core/address_utils.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/share_check.hpp>
#include <impl/btc/share_tracker.hpp>
#include <impl/btc/auto_ratchet.hpp>
#include <impl/btc/coin/merged_backend.hpp>
#include <impl/btc/coin/nmc_payouts.hpp>
#include <boost/asio/io_context.hpp>
#include <nlohmann/json.hpp>
#include <memory>
#include <atomic>
#include <thread>
#include <impl/btc/config_pool.hpp>
#include <core/donation.hpp>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <vector>

namespace {

using Script = std::vector<unsigned char>;
using Payouts = std::map<Script, uint64_t>;

constexpr uint32_t kBits  = 0x1d00ffffu;
constexpr uint32_t kNmc   = 1;
constexpr uint64_t kValue = 50'0000'0000ULL + 12345;

Script p2pkh(uint8_t b)  { Script s{0x76, 0xa9, 0x14}; s.insert(s.end(), 20, b); s.push_back(0x88); s.push_back(0xac); return s; }
Script p2wpkh(uint8_t b) { Script s{0x00, 0x14}; s.insert(s.end(), 20, b); return s; }
Script p2sh(uint8_t b)   { Script s{0xa9, 0x14}; s.insert(s.end(), 20, b); s.push_back(0x87); return s; }

uint256 hx(unsigned n)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%x", 0xbe00 + n);
    uint256 v;
    v.SetHex(std::string(64 - std::strlen(buf), '0') + buf);
    return v;
}

// One share of the window: a real V35 share (PaddingBugfixShare, the payout
// is an address string) voting `vote`, or a V36 share (MergedMiningShare)
// with an optional named NMC address.
struct Spec {
    Script key;
    uint64_t vote{35};
    bool v36{false};
    Script named;   // V36 only: the share's merged address for NMC
};

void fill(auto* s, uint64_t vote, unsigned i)
{
    s->m_bits = kBits;
    s->m_max_bits = kBits;
    s->m_min_header.m_bits = kBits;
    s->m_donation = 655;
    s->m_desired_version = vote;
    s->m_timestamp = 1700000000u + i;
    s->m_absheight = i;
}

uint256 build(btc::ShareTracker& tracker, const std::vector<Spec>& specs)
{
    uint256 prev;
    prev.SetNull();
    for (unsigned i = 0; i < specs.size(); ++i) {
        const auto& sp = specs[i];
        const uint256 h = hx(i);
        const uint256 p = i == 0 ? uint256::ZERO : prev;
        if (sp.v36) {
            auto* s = new btc::MergedMiningShare(h, p);
            fill(s, sp.vote, i);
            s->m_pubkey_hash.SetNull();
            const bool is_p2sh = sp.key.size() == 23;
            const bool is_wpkh = sp.key.size() == 22;
            s->m_pubkey_type = is_p2sh ? 2 : is_wpkh ? 1 : 0;
            std::memcpy(s->m_pubkey_hash.begin(), sp.key.data() + (is_p2sh || is_wpkh ? 2 : 3), 20);
            if (!sp.named.empty()) {
                btc::MergedAddressEntry e;
                e.m_chain_id = kNmc;
                e.m_script.m_data = sp.named;
                s->m_merged_addresses.push_back(e);
            }
            tracker.add(s);
        } else {
            auto* s = new btc::PaddingBugfixShare(h, p);
            fill(s, sp.vote, i);
            const std::string addr = core::script_to_address(sp.key, "bc", 0x00, 0x05);
            EXPECT_FALSE(addr.empty());
            s->m_address.m_data.assign(addr.begin(), addr.end());
            tracker.add(s);
        }
        prev = h;
    }
    return prev;
}

const Script& donation() { return c2pool::merged::merged_donation_script(); }

template <class S>
constexpr bool kHasMergedCoinbaseInfo = requires(S s) { s.m_merged_coinbase_info; };

// main_btc's resolver while the shares are V35: a vote-35 placeholder is
// kept, a vote-36 raw P2SH key gets its own (p2sh_split_resolver), every
// other key resolves as before.
Script keep_placeholder(const Script& k)
{
    static const auto split_resolve = c2pool::merged::p2sh_split_resolver(
        [](const Script& x) { return btc::is_merged_key(x); },
        [](const Script& x) { return btc::resolve_merged_payout_script(x); });
    if (c2pool::merged::p2sh_split_detail::is_tagged(k))
        return k;
    if (c2pool::merged::is_merged_donation_output(k))
        return donation();
    return split_resolve(k);
}

// main_btc's provider (btc::nmc_merged_payouts) while the node mints V35.
Payouts provider_split(btc::ShareTracker& t, const uint256& tip, const c2pool::merged::AuxP2shSplit& rule)
{
    return btc::nmc_merged_payout_map(t, tip, kNmc, kValue, /*mint_version=*/35, rule);
}

// As main_btc's provider calls it once the chain is on V36: canonical.
Payouts canonical(btc::ShareTracker& t, const uint256& tip)
{
    return t.get_merged_expected_payouts(tip, chain::bits_to_target(kBits), kValue, kNmc, donation(), {}, {});
}

uint64_t sum(const Payouts& m)
{
    uint64_t s = 0;
    for (const auto& [_, v] : m) s += v;
    return s;
}

// Amount the window would pay `key` before any split: the same tracker with
// the key's placeholder kept, read before apply_p2sh_split.
uint64_t placeholder_amount(btc::ShareTracker& t, const uint256& tip, const Script& key)
{
    auto m = t.get_merged_expected_payouts(
        tip, chain::bits_to_target(kBits), kValue, kNmc, donation(), {}, {},
        keep_placeholder, c2pool::merged::p2sh_split_donation_sink(), /*pre_v36_parent_key=*/true);
    Script tagged{0xff, 'p', '2', 's', 'h', '-', 's', 'p', 'l', 'i', 't'};
    tagged.insert(tagged.end(), key.begin(), key.end());
    return m.count(tagged) ? m.at(tagged) : 0;
}

} // namespace

TEST(AuxPre36ParentKey, Vote35WindowPaysNonEmpty)
{
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    const auto tip = build(t, {{p2pkh(0x11)}, {p2pkh(0x12)}, {p2pkh(0x13)}});
    const auto m = provider_split(t, tip, {});
    ASSERT_FALSE(m.empty());
    EXPECT_EQ(sum(m), kValue);
    EXPECT_GE(m.count(donation()) ? m.at(donation()) : 0, 1u);
    EXPECT_EQ(m.size(), 4u);   // three miners + the donation
}

TEST(AuxPre36ParentKey, P2pkhPaidAsIs)
{
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    const auto tip = build(t, {{p2pkh(0x21)}, {p2pkh(0x21)}});
    const auto m = provider_split(t, tip, {});
    ASSERT_TRUE(m.count(p2pkh(0x21)));
    EXPECT_GT(m.at(p2pkh(0x21)), kValue * 98 / 100);
}

TEST(AuxPre36ParentKey, P2wpkhPaidAsP2pkh)
{
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    const auto tip = build(t, {{p2wpkh(0x31)}, {p2wpkh(0x31)}});
    const auto m = provider_split(t, tip, {});
    EXPECT_FALSE(m.count(p2wpkh(0x31))) << "never the BTC segwit script on NMC";
    ASSERT_TRUE(m.count(p2pkh(0x31))) << "the P2PKH of the same hash160";
    EXPECT_GT(m.at(p2pkh(0x31)), kValue * 98 / 100);
}

TEST(AuxPre36ParentKey, P2shSplitHalfOwnerHalfDonation)
{
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    const auto tip = build(t, {{p2sh(0x41)}, {p2pkh(0x42)}});
    const uint64_t a = placeholder_amount(t, tip, p2sh(0x41));
    ASSERT_GT(a, 1u);
    c2pool::merged::AuxP2shSplit rule;
    rule.owner_script = p2pkh(0x99);
    const auto m = provider_split(t, tip, rule);
    EXPECT_FALSE(m.count(p2sh(0x41))) << "never passed through";
    ASSERT_TRUE(m.count(p2pkh(0x99)));
    EXPECT_EQ(m.at(p2pkh(0x99)), a / 2);
    // The donation holds the other half (the odd sat) on top of its own part.
    const auto no_split = provider_split(t, tip, {});
    EXPECT_EQ(m.at(donation()), no_split.at(donation()) - a / 2);
    EXPECT_EQ(sum(m), kValue);
}

TEST(AuxPre36ParentKey, P2shNoOwnerAllDonation)
{
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    const auto tip = build(t, {{p2sh(0x51)}, {p2pkh(0x52)}});
    const uint64_t a = placeholder_amount(t, tip, p2sh(0x51));
    ASSERT_GT(a, 0u);
    const auto m = provider_split(t, tip, {});
    EXPECT_FALSE(m.count(p2sh(0x51)));
    EXPECT_EQ(m.size(), 2u);   // the P2PKH miner + the donation
    EXPECT_EQ(sum(m), kValue);
    EXPECT_GE(m.at(donation()), a);
}

TEST(AuxPre36ParentKey, P2shWithoutSplitGoesToDonation)
{
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    const auto tip = build(t, {{p2sh(0x61)}, {p2pkh(0x62)}});
    const auto m = t.get_merged_expected_payouts(tip, chain::bits_to_target(kBits), kValue, kNmc,
                                                 donation(), {}, {}, {}, {}, /*pre_v36_parent_key=*/true);
    EXPECT_FALSE(m.count(p2sh(0x61))) << "no resolver: the P2SH key still never passes through";
    ASSERT_TRUE(m.count(donation()));
    EXPECT_EQ(sum(m), kValue);
    EXPECT_GT(m.at(donation()), kValue / 3);
}

TEST(AuxPre36ParentKey, TwoP2shKeysSplitSeparatelyOwnerSummed)
{
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    const auto tip = build(t, {{p2sh(0x71)}, {p2sh(0x72)}, {p2sh(0x72)}, {p2pkh(0x73)}});
    const uint64_t a1 = placeholder_amount(t, tip, p2sh(0x71));
    const uint64_t a2 = placeholder_amount(t, tip, p2sh(0x72));
    ASSERT_GT(a1, 0u);
    ASSERT_GT(a2, a1) << "two keys, two placeholders, their own amounts";
    c2pool::merged::AuxP2shSplit rule;
    rule.owner_script = p2pkh(0x98);
    const auto m = provider_split(t, tip, rule);
    EXPECT_FALSE(m.count(p2sh(0x71)));
    EXPECT_FALSE(m.count(p2sh(0x72)));
    ASSERT_TRUE(m.count(p2pkh(0x98)));
    EXPECT_EQ(m.at(p2pkh(0x98)), a1 / 2 + a2 / 2) << "one owner output, the halves summed";
    EXPECT_EQ(sum(m), kValue);
}

TEST(AuxPre36ParentKey, V36NamedAddressWins)
{
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    Spec named{p2pkh(0x81), 36, true, p2pkh(0xa1)};
    const auto tip = build(t, {{p2pkh(0x82)}, named, named});
    const auto m = provider_split(t, tip, {});
    ASSERT_TRUE(m.count(p2pkh(0xa1))) << "the named NMC address is paid";
    EXPECT_FALSE(m.count(p2pkh(0x81))) << "not the V36 share's parent key";
    ASSERT_TRUE(m.count(p2pkh(0x82))) << "the vote-35 share keeps its own key";
    EXPECT_GT(m.at(p2pkh(0xa1)), m.at(p2pkh(0x82)));
}

TEST(AuxPre36ParentKey, ConsensusReadersIdenticalRuleOnOff)
{
    // Mixed window: vote-35 V35 shares (P2PKH, P2SH, P2WPKH) and vote-36
    // shares with and without a named address.
    const std::vector<Spec> window = {
        {p2pkh(0x91)}, {p2sh(0x92)}, {p2wpkh(0x93)},
        {p2pkh(0x94), 36, true, p2pkh(0xb4)}, {p2wpkh(0x95), 36, true, {}},
        {p2pkh(0x96)}, {p2pkh(0x94), 36, true, p2pkh(0xb4)},
    };
    btc::ShareTracker off, on;
    on.set_pre_v36_parent_key_payouts(true);
    const auto tip_off = build(off, window);
    const auto tip_on = build(on, window);
    ASSERT_EQ(tip_off, tip_on);
    // Fill the payout skiplist first: the consensus readers must not see it.
    ASSERT_FALSE(provider_split(on, tip_on, {}).empty());
    const uint256 target = chain::bits_to_target(kBits);
    EXPECT_EQ(off.compute_merged_payout_hash(tip_off, target), on.compute_merged_payout_hash(tip_on, target));

    uint288 unlimited;
    unlimited.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    const auto w_off = off.get_merged_cumulative_weights(tip_off, 7, unlimited, kNmc);
    const auto w_on = on.get_merged_cumulative_weights(tip_on, 7, unlimited, kNmc);
    EXPECT_EQ(w_off.weights, w_on.weights);
    EXPECT_EQ(w_off.total_weight, w_on.total_weight);
    EXPECT_EQ(w_off.total_donation_weight, w_on.total_donation_weight);

    // The payout skiplist does see the vote-35 shares.
    const auto p_on = on.get_merged_cumulative_weights(tip_on, 7, unlimited, kNmc, /*for_payouts=*/true);
    EXPECT_GT(p_on.weights.size(), w_on.weights.size());

    // A V36 window, a vote-36 P2SH key included, pays the same map with the
    // rule on and off (no resolver), on two fresh chains: the P2SH fallback
    // keys on the share's vote, not on the flag.
    const std::vector<Spec> v36 = {
        {p2pkh(0xc1), 36, true, {}}, {p2wpkh(0xc2), 36, true, {}}, {p2pkh(0xc3), 36, true, p2pkh(0xd3)},
        {p2sh(0xc4), 36, true, {}},
    };
    btc::ShareTracker v_off, v_on;
    v_on.set_pre_v36_parent_key_payouts(true);
    const auto vt_off = build(v_off, v36);
    const auto vt_on = build(v_on, v36);
    const auto pay_off = canonical(v_off, vt_off);
    EXPECT_EQ(pay_off, v_on.get_merged_expected_payouts(vt_on, target, kValue, kNmc, donation(), {}, {},
                                                        {}, {}, /*pre_v36_parent_key=*/true));
    EXPECT_TRUE(pay_off.count(p2sh(0xc4))) << "a vote-36 P2SH key is paid as is";
    EXPECT_EQ(v_off.compute_merged_payout_hash(vt_off, target), v_on.compute_merged_payout_hash(vt_on, target));
}

TEST(AuxPre36ParentKey, RuleOffVote35WindowEmpty)
{
    btc::ShareTracker t;   // rule off: today's behaviour
    const auto tip = build(t, {{p2pkh(0xe1)}, {p2wpkh(0xe2)}, {p2sh(0xe3)}});
    EXPECT_TRUE(t.get_merged_expected_payouts(tip, chain::bits_to_target(kBits), kValue, kNmc,
                                              donation(), {}, {}).empty());
}

TEST(AuxPre36ParentKey, RuleOffOnceTheNodeMintsV36)
{
    // Enabled, but the node mints V36 (the provider passes the rule off): a
    // vote-35 window pays nothing, a mixed one is the canonical split.
    {
        btc::ShareTracker t;
        t.set_pre_v36_parent_key_payouts(true);
        const auto tip = build(t, {{p2pkh(0xe5)}, {p2wpkh(0xe6)}});
        EXPECT_TRUE(t.get_merged_expected_payouts(tip, chain::bits_to_target(kBits), kValue, kNmc, donation(),
                                                  {}, {}, keep_placeholder,
                                                  c2pool::merged::p2sh_split_donation_sink(),
                                                  /*pre_v36_parent_key=*/false).empty());
    }
    const std::vector<Spec> window = {{p2pkh(0xf1)}, {p2sh(0xf2)}, {p2pkh(0xf3), 36, true, {}}};
    btc::ShareTracker on, off;
    on.set_pre_v36_parent_key_payouts(true);
    const auto tip_on = build(on, window);
    const auto tip_off = build(off, window);
    const auto m = on.get_merged_expected_payouts(tip_on, chain::bits_to_target(kBits), kValue, kNmc,
                                                  donation(), {}, {}, {}, {}, /*pre_v36_parent_key=*/false);
    EXPECT_EQ(m, canonical(off, tip_off));
    EXPECT_FALSE(m.count(p2pkh(0xf1))) << "a vote-35 share earns nothing on V36";
    EXPECT_TRUE(m.count(p2pkh(0xf3)));
    // The version policy's switch.
    EXPECT_TRUE(btc::pre_v36_parent_key_rule(35));
    EXPECT_FALSE(btc::pre_v36_parent_key_rule(36));
    // The setter is a no-op when unchanged and keeps the cached payout weights.
    const auto before = provider_split(on, tip_on, {});
    on.set_pre_v36_parent_key_payouts(true);
    EXPECT_EQ(provider_split(on, tip_on, {}), before);
}

TEST(AuxPre36ParentKey, RuleOnMintsNoMergedCoinbaseInfo)
{
    // The rule is on only while the node mints V35 shares, which have no
    // merged_coinbase_info field; the V36 share type does.
    static_assert(!kHasMergedCoinbaseInfo<btc::PaddingBugfixShare>);
    static_assert(kHasMergedCoinbaseInfo<btc::MergedMiningShare>);
    // The version policy's mint version, read without stepping the ratchet:
    // voting 35, activated / confirmed 36.
    {
        btc::AutoRatchet voting;
        EXPECT_EQ(voting.mint_version_peek(), 35);
        EXPECT_TRUE(btc::pre_v36_parent_key_rule(voting.mint_version_peek()));
        const char* dir = std::getenv("TMPDIR");
        for (const char* st : {"activated", "confirmed"}) {
            const std::string path = std::string(dir ? dir : "/tmp") + "/aux_pre36_ratchet_" + st + ".json";
            std::ofstream(path) << "{\"state\":\"" << st << "\",\"min_distinct_origins\":2}";
            btc::AutoRatchet r(path);
            EXPECT_EQ(r.mint_version_peek(), 36) << st;
            EXPECT_FALSE(btc::pre_v36_parent_key_rule(r.mint_version_peek())) << st;
            std::remove(path.c_str());
        }
    }
    // A V35 share's ref serializes no merged field: whatever
    // merged_coinbase_info the job froze, the ref (and so the share) is the same.
    ASSERT_TRUE(btc::pre_v36_parent_key_rule(35));
    btc::RefHashParams p;
    p.share_version = 35;
    p.desired_version = 35;
    p.prev_share = hx(1);
    p.address = core::script_to_address(p2pkh(0x01), "bc", 0x00, 0x05);
    p.coinbase_scriptSig = {0x01, 0x02};
    p.bits = kBits;
    p.max_bits = kBits;
    p.timestamp = 1700000000u;
    const auto without = btc::compute_ref_hash_for_work(p);
    btc::MergedCoinbaseEntry e;
    e.m_chain_id = kNmc;
    e.m_coinbase_value = kValue;
    e.m_block_header.m_data.assign(80, 0x5a);
    p.merged_coinbase_info.push_back(e);
    btc::MergedAddressEntry a;
    a.m_chain_id = kNmc;
    a.m_script.m_data = p2pkh(0x01);
    p.merged_addresses.push_back(a);
    EXPECT_EQ(btc::compute_ref_hash_for_work(p), without);
    // A V36 ref does carry it.
    p.share_version = 36;
    p.desired_version = 36;
    const auto v36_with = btc::compute_ref_hash_for_work(p);
    p.merged_coinbase_info.clear();
    EXPECT_NE(btc::compute_ref_hash_for_work(p), v36_with);
}

Script p2tr(uint8_t b)  { Script s{0x51, 0x20}; s.insert(s.end(), 32, b); return s; }
Script p2wsh(uint8_t b) { Script s{0x00, 0x20}; s.insert(s.end(), 32, b); return s; }

TEST(AuxPre36ParentKey, Vote35UnconvertibleGoesToDonation)
{
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    // One P2PKH share, one P2TR and one P2WSH share of equal work.
    const auto tip = build(t, {{p2pkh(0x11)}, {p2tr(0x12)}, {p2wsh(0x13)}});
    const auto m = provider_split(t, tip, {});
    ASSERT_TRUE(m.count(p2pkh(0x11)));
    ASSERT_TRUE(m.count(donation()));
    EXPECT_EQ(sum(m), kValue);
    // Not spread: the P2PKH miner gets about a third, the donation the rest.
    EXPECT_LT(m.at(p2pkh(0x11)), kValue / 3 + 1);
    EXPECT_GT(m.at(donation()), kValue * 2 / 3 - 1);
    EXPECT_FALSE(m.count(p2tr(0x12)));
    EXPECT_FALSE(m.count(p2wsh(0x13)));
}

TEST(AuxPre36ParentKey, V36UnconvertibleUnchanged)
{
    // A vote-36 P2WSH key keeps p2pool's Tier 3 (excluded from the accepted
    // weight, so spread pro-rata), rule on or off. (A V36 share carries a
    // 20-byte payout hash: the P2WSH key is a V35 share voting 36.)
    const std::vector<Spec> v36 = {{p2pkh(0x21), 36, false, {}}, {p2wsh(0x22), 36, false, {}}};
    btc::ShareTracker on, off;
    on.set_pre_v36_parent_key_payouts(true);
    const auto tip_on = build(on, v36);
    const auto tip_off = build(off, v36);
    const auto m = provider_split(on, tip_on, {});
    EXPECT_EQ(m, canonical(off, tip_off));
    EXPECT_GT(m.at(p2pkh(0x21)), kValue * 9 / 10) << "the P2WSH share's part is spread pro-rata";
}

TEST(AuxPre36ParentKey, Vote36UnnamedTier15WhileVote35StaysAtParent)
{
    // One miner key K: a vote-36 share naming N, an unnamed vote-36 share of
    // the same key (Tier 1.5: N), and a vote-35 share (its own key, K: a V35
    // share carries no merged address and a later named one does not remap it).
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    const Script k = p2pkh(0x51), n = p2pkh(0x5a);
    const auto tip = build(t, {{k, 36, true, n}, {k, 36, true, {}}, {k}});
    const auto m = provider_split(t, tip, {});
    ASSERT_TRUE(m.count(n));
    ASSERT_TRUE(m.count(k));
    // Equal work per share: N holds two shares' part, K one.
    EXPECT_GT(m.at(n), m.at(k) * 19 / 10);
    EXPECT_LT(m.at(n), m.at(k) * 21 / 10);
}

TEST(AuxPre36ParentKey, OwnersOwnP2shOnVote35Shares)
{
    // The node owner's own P2SH key (the split jobs' payout) on vote-35
    // shares: wholly to the owner's NMC address, else wholly to the donation;
    // a miner's P2SH key is halved.
    const Script own = p2sh(0x61), miner = p2sh(0x62);
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    const auto tip = build(t, {{own}, {miner}, {p2pkh(0x63)}});
    const uint64_t a_own = placeholder_amount(t, tip, own);
    const uint64_t a_miner = placeholder_amount(t, tip, miner);
    ASSERT_GT(a_own, 0u);
    ASSERT_GT(a_miner, 0u);
    c2pool::merged::AuxP2shSplit rule;
    rule.owner_script = p2pkh(0x6f);
    rule.owner_parent_script = own;
    const auto m = provider_split(t, tip, rule);
    EXPECT_EQ(m.at(p2pkh(0x6f)), a_own + a_miner / 2) << "own key wholly, the miner's halved";
    EXPECT_EQ(sum(m), kValue);
    // No owner NMC address: the own key goes wholly to the donation.
    c2pool::merged::AuxP2shSplit no_owner;
    no_owner.owner_parent_script = own;
    const auto d = provider_split(t, tip, no_owner);
    EXPECT_FALSE(d.count(p2pkh(0x6f)));
    EXPECT_EQ(sum(d), kValue);
    EXPECT_GE(d.at(donation()), a_own + a_miner);
}

TEST(AuxPre36ParentKey, P2pkhAndP2wpkhOfOneHashMerge)
{
    // A key used as P2PKH and as P2WPKH (one hash160) is one NMC output: the
    // P2PKH of that hash, the two amounts summed.
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    const auto tip = build(t, {{p2pkh(0x71)}, {p2wpkh(0x71)}, {p2pkh(0x72)}});
    const auto m = provider_split(t, tip, {});
    ASSERT_TRUE(m.count(p2pkh(0x71)));
    EXPECT_FALSE(m.count(p2wpkh(0x71)));
    ASSERT_TRUE(m.count(p2pkh(0x72)));
    EXPECT_GT(m.at(p2pkh(0x71)), m.at(p2pkh(0x72)) * 19 / 10);
    EXPECT_EQ(m.size(), 3u);   // two miners + the donation
    EXPECT_EQ(sum(m), kValue);
}

namespace {
// An AutoRatchet loaded from a state file {"state": st[, "activated_height": h]}
// written by a build with the distinct-origin guard (its marker set).
std::unique_ptr<btc::AutoRatchet> ratchet_in(const char* st, int activated_height = 0)
{
    const char* dir_env = std::getenv("TMPDIR");
    const std::string path = std::string(dir_env ? dir_env : "/tmp") + "/aux_pre36_peek_" + st + "_" +
                             std::to_string(activated_height) + ".json";
    {
        std::ofstream f(path);
        f << "{\"state\":\"" << st << "\",\"min_distinct_origins\":2";
        if (activated_height)
            f << ",\"activated_height\":" << activated_height;
        f << "}";
    }
    auto r = std::make_unique<btc::AutoRatchet>(path);
    std::remove(path.c_str());
    return r;
}
} // namespace

// The version policy's peek is the version get_share_version last returned
// for a best share in the chain: before the first such call, what the loaded
// state mints; a call with a null best share or one not in the chain (the
// start-up warm-up) leaves it; a real call stores its own answer (CONFIRMED
// mints V35 on a full window voting below 50 %), so the rule is on whenever
// the node mints V35.
TEST(AuxPre36ParentKey, MintPeekFollowsTheLastMint)
{
    btc::ShareTracker empty;
    {
        auto r = ratchet_in("activated");
        EXPECT_EQ(r->mint_version_peek(), 36);
        // A call with no best share (the start-up warm-up) mints nothing:
        // the peek keeps what the state mints.
        EXPECT_EQ(r->get_share_version(empty, uint256()).first, 35);
        EXPECT_EQ(r->mint_version_peek(), 36);
        // Nor does a call whose best share is not in the chain.
        EXPECT_EQ(r->get_share_version(empty, hx(999)).first, 35);
        EXPECT_EQ(r->mint_version_peek(), 36);
    }
    {
        auto r = ratchet_in("confirmed");
        EXPECT_EQ(r->mint_version_peek(), 36);
        EXPECT_EQ(r->get_share_version(empty, uint256()).first, 36);
        EXPECT_EQ(r->mint_version_peek(), 36);
    }
    {
        auto r = ratchet_in("voting");
        EXPECT_EQ(r->mint_version_peek(), 35);
        EXPECT_EQ(r->get_share_version(empty, uint256()).first, 35);
        EXPECT_EQ(r->mint_version_peek(), 35);
    }
    // CONFIRMED on a full window voting 35: it mints V35, the rule is on.
    {
        btc::ShareTracker t;
        std::vector<Spec> window(btc::PoolConfig::chain_length() + 1, Spec{p2pkh(0x81)});
        const auto tip = build(t, window);
        auto r = ratchet_in("confirmed");
        EXPECT_EQ(r->get_share_version(t, tip).first, 35);
        EXPECT_EQ(r->mint_version_peek(), 35);
        EXPECT_TRUE(btc::pre_v36_parent_key_rule(r->mint_version_peek()));
    }
}

TEST(AuxPre36ParentKey, DonationP2shFoldsIntoTheDonation)
{
    // A share paying the combined donation P2SH (a "donate"-mode share), on
    // vote 35 and on vote 36: wholly the donation, nothing to the owner, no
    // combined output.
    const Script combined(core::donation::COMBINED_DONATION_SCRIPT.begin(),
                          core::donation::COMBINED_DONATION_SCRIPT.end());
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    const auto tip = build(t, {{combined}, {combined, 36, false, {}}, {p2pkh(0x91)}});
    c2pool::merged::AuxP2shSplit rule;
    rule.owner_script = p2pkh(0x9f);
    const auto m = provider_split(t, tip, rule);
    EXPECT_FALSE(m.count(p2pkh(0x9f))) << "nothing to the owner";
    EXPECT_FALSE(m.count(combined)) << "no combined output";
    ASSERT_TRUE(m.count(p2pkh(0x91)));
    EXPECT_EQ(sum(m), kValue);
    EXPECT_GT(m.at(donation()), m.at(p2pkh(0x91)) * 19 / 10) << "two shares' part to the donation";
}

namespace {
// What main_btc's provider reads: the node's best share and a tracker read
// guard (a pointer here; null = the tracker is busy).
struct FakeNode {
    btc::ShareTracker* tracker{nullptr};
    uint256 best;
    uint256 best_share_hash() const { return best; }
    uint256 best_share_hash(btc::ShareTracker* /*held*/) const { return best; }
    btc::ShareTracker* read_tracker() const { return tracker; }
};
struct FakeWorkSource {
    int bumps{0};
    void bump_work_generation() { ++bumps; }
};
} // namespace

TEST(AuxPre36ParentKey, ProviderAnswerIsSortedWholeSatoshis)
{
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    const auto tip = build(t, {{p2pkh(0xa1)}, {p2wpkh(0xa2)}, {p2sh(0xa3)}, {p2pkh(0xa4)}});
    c2pool::merged::AuxP2shSplit rule;
    rule.owner_script = p2pkh(0xaf);
    const auto out = btc::nmc_merged_payouts(t, tip, kNmc, kValue, 35, rule);
    ASSERT_FALSE(out.empty());
    uint64_t total = 0;
    for (size_t i = 0; i < out.size(); ++i) {
        EXPECT_GE(out[i].second, 1u);
        if (i) EXPECT_LT(out[i - 1].first, out[i].first) << "sorted by script, each once";
        total += out[i].second;
    }
    EXPECT_EQ(total, kValue);
    const auto map = provider_split(t, tip, rule);
    EXPECT_EQ(out.size(), map.size());
}

TEST(AuxPre36ParentKey, WiredProviderBuildsTheNmcBlock)
{
    // main_btc's wiring (btc::wire_nmc_merged_payouts) on a real manager: the
    // provider it registers answers from the node's tracker, the manager
    // builds and commits an NMC block with it, and the work-change hook
    // reaches the work source.
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    FakeNode node{&t, build(t, {{p2pkh(0xb1)}, {p2wpkh(0xb2)}})};
    FakeWorkSource ws;
    boost::asio::io_context ioc;
    c2pool::merged::MergedMiningManager mm{ioc};
    ASSERT_TRUE(btc::wire_nmc_merged_payouts(&mm, &node, [] { return int64_t(35); },
                                             std::make_shared<const c2pool::merged::AuxP2shSplit>(), &ws));
    struct Backend : c2pool::merged::IAuxChainBackend {
        c2pool::merged::AuxChainConfig cfg;
        Backend() { cfg.symbol = "NMC"; cfg.chain_id = kNmc; cfg.multiaddress = true; }
        c2pool::merged::AuxWork get_work_template() override {
            c2pool::merged::AuxWork w;
            const std::string tip = std::string(63, '0') + "7";
            w.chain_id = kNmc; w.height = 200; w.coinbase_value = kValue;
            w.block_hash.SetHex(tip); w.prev_block_hash = tip;
            w.target.SetHex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
            w.block_template = {{"previousblockhash", tip}, {"height", 200}, {"bits", "207fffff"},
                                {"curtime", 1793210000}, {"version", 0x00010004},
                                {"coinbasevalue", static_cast<int64_t>(kValue)},
                                {"transactions", nlohmann::json::array()}};
            return w;
        }
        c2pool::merged::AuxWork create_aux_block(const std::string&) override { return get_work_template(); }
        bool connect() override { return true; }
        bool submit_block(const std::string&) override { return true; }
        bool submit_aux_block(const uint256&, const std::string&) override { return false; }
        std::string get_block_hex(const std::string&) override { return {}; }
        std::string get_best_block_hash() override { return {}; }
        std::vector<NetService> getpeerinfo() override { return {}; }
        const c2pool::merged::AuxChainConfig& config() const override { return cfg; }
    };
    auto b = std::make_unique<Backend>();
    auto cfg = b->cfg;
    mm.add_chain(cfg, std::move(b));
    mm.refresh_aux_work();
    const auto [infos, commitment] = mm.get_cached_header_infos_and_commitment();
    ASSERT_EQ(infos.size(), 1u) << "the provider's payouts built an NMC block";
    EXPECT_EQ(commitment.size(), 44u);
    ioc.poll();   // the manager posts the work-change hook on its io_context
    EXPECT_GT(ws.bumps, 0) << "the work-change hook reaches the work source";
    // A busy tracker: no payouts, no block for that rebuild.
    FakeNode busy{nullptr, node.best};
    const auto provider = btc::make_nmc_payout_provider(&busy, [] { return int64_t(35); },
                                                        std::make_shared<const c2pool::merged::AuxP2shSplit>());
    EXPECT_TRUE(provider(kNmc, kValue).empty());
}

TEST(AuxPre36ParentKey, ProviderForwardsTheMintVersion)
{
    // The registered provider splits at the version its mint_version() says
    // on each call: V35 pays the vote-35 shares at their parent keys, V36 is
    // the canonical split (the named V36 address only).
    btc::ShareTracker t;
    t.set_pre_v36_parent_key_payouts(true);
    FakeNode node{&t, build(t, {{p2pkh(0xd1)}, {p2wpkh(0xd2)}, {p2pkh(0xd3), 36, true, p2pkh(0xd4)}})};
    c2pool::merged::AuxP2shSplit rule;
    rule.owner_script = p2pkh(0xdf);
    const auto split = std::make_shared<const c2pool::merged::AuxP2shSplit>(rule);
    int64_t version = 35;
    const auto provider = btc::make_nmc_payout_provider(&node, [&version] { return version; }, split);
    const auto at35 = provider(kNmc, kValue);
    EXPECT_EQ(at35, btc::nmc_merged_payouts(t, node.best, kNmc, kValue, 35, rule));
    version = 36;
    const auto at36 = provider(kNmc, kValue);
    EXPECT_EQ(at36, btc::nmc_merged_payouts(t, node.best, kNmc, kValue, 36, rule));
    ASSERT_FALSE(at35.empty());
    ASSERT_FALSE(at36.empty());
    EXPECT_NE(at35, at36) << "the version is read per call, not fixed at wiring";
    auto pays = [](const btc::NmcPayouts& out, const Script& s) {
        for (const auto& [k, v] : out)
            if (k == s) return v > 0;
        return false;
    };
    EXPECT_TRUE(pays(at35, p2pkh(0xd1)));
    EXPECT_TRUE(pays(at35, p2pkh(0xd2)));
    EXPECT_FALSE(pays(at36, p2pkh(0xd1))) << "a vote-35 share earns nothing on V36";
    EXPECT_TRUE(pays(at36, p2pkh(0xd4)));
}

TEST(AuxPre36ParentKey, RatchetSafeAcrossJobThreads)
{
    // The job builds call get_share_version under the SHARED tracker lock,
    // several at once, while the merged-mining thread reads the peek and the
    // state: the ratchet serializes its own state (run under TSan on vm905).
    // An ACTIVATED ratchet (activated_height 1) on a window shorter than the
    // chain length stays ACTIVATED and writes its confirmation counters on
    // every call; a VOTING one below the threshold would write nothing.
    btc::ShareTracker t;
    std::vector<Spec> window(64, Spec{p2pkh(0xc1)});
    const auto tip = build(t, window);
    ASSERT_LT(window.size(), btc::PoolConfig::chain_length());
    auto rp = ratchet_in("activated", 1);
    auto& r = *rp;
    std::atomic<int> bad{0};
    std::vector<std::thread> threads;
    for (int k = 0; k < 4; ++k)
        threads.emplace_back([&] {
            for (int i = 0; i < 200; ++i)
                if (r.get_share_version(t, tip).first != 36) ++bad;
        });
    threads.emplace_back([&] {
        for (int i = 0; i < 2000; ++i)
            if (r.mint_version_peek() != 36 || r.state() != btc::RatchetState::ACTIVATED) ++bad;
    });
    for (auto& th : threads) th.join();
    EXPECT_EQ(bad.load(), 0);
}

namespace {
// An NMC aux chain whose template never changes (the same NMC tip on every
// poll): only a dirty split rebuilds its block.
struct FixedNmcBackend : c2pool::merged::IAuxChainBackend {
    c2pool::merged::AuxChainConfig cfg;
    FixedNmcBackend() { cfg.symbol = "NMC"; cfg.chain_id = kNmc; cfg.multiaddress = true; }
    c2pool::merged::AuxWork get_work_template() override {
        c2pool::merged::AuxWork w;
        const std::string tip = std::string(63, '0') + "7";
        w.chain_id = kNmc; w.height = 200; w.coinbase_value = kValue;
        w.block_hash.SetHex(tip); w.prev_block_hash = tip;
        w.target.SetHex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        w.block_template = {{"previousblockhash", tip}, {"height", 200}, {"bits", "207fffff"},
                            {"curtime", 1793210000}, {"version", 0x00010004},
                            {"coinbasevalue", static_cast<int64_t>(kValue)},
                            {"transactions", nlohmann::json::array()}};
        return w;
    }
    c2pool::merged::AuxWork create_aux_block(const std::string&) override { return get_work_template(); }
    bool connect() override { return true; }
    bool submit_block(const std::string&) override { return true; }
    bool submit_aux_block(const uint256&, const std::string&) override { return false; }
    std::string get_block_hex(const std::string&) override { return {}; }
    std::string get_best_block_hash() override { return {}; }
    std::vector<NetService> getpeerinfo() override { return {}; }
    const c2pool::merged::AuxChainConfig& config() const override { return cfg; }
};
} // namespace

TEST(AuxPre36ParentKey, BestChangeResplitsTheNmcBlock)
{
    // The NMC block pays the window at the node's best share: a new best
    // share (same NMC tip) rebuilds it at the next poll through main_btc's
    // best-share hook (btc::with_nmc_resplit), which also runs the node's own
    // tip-driven refresh. Without the hook the block keeps the old split.
    btc::ShareTracker t1, t2;
    t1.set_pre_v36_parent_key_payouts(true);
    t2.set_pre_v36_parent_key_payouts(true);
    FakeNode node{&t1, build(t1, {{p2pkh(0xe1)}, {p2pkh(0xe2)}})};
    const auto tip2 = build(t2, {{p2pkh(0xe1)}, {p2pkh(0xe2)}, {p2pkh(0xe3)}, {p2pkh(0xe3)}});
    FakeWorkSource ws;
    boost::asio::io_context ioc;
    c2pool::merged::MergedMiningManager mm{ioc};
    ASSERT_TRUE(btc::wire_nmc_merged_payouts(&mm, &node, [] { return int64_t(35); },
                                             std::make_shared<const c2pool::merged::AuxP2shSplit>(), &ws));
    auto b = std::make_unique<FixedNmcBackend>();
    auto cfg = b->cfg;
    mm.add_chain(cfg, std::move(b));
    mm.refresh_aux_work();
    const auto first = mm.get_cached_header_infos_and_commitment();
    ASSERT_EQ(first.first.size(), 1u);
    EXPECT_FALSE(mm.is_pplns_dirty());

    // The best share moves; no hook: the NMC block keeps the old split.
    node.tracker = &t2;
    node.best = tip2;
    mm.refresh_aux_work();
    EXPECT_EQ(mm.get_cached_header_infos_and_commitment().first.at(0).coinbase_hex,
              first.first.at(0).coinbase_hex);

    // The hook: the node's refresh runs, the split is marked, the next poll
    // rebuilds the block paying the new window (0xe3's key included).
    int refreshed = 0;
    const auto hook = btc::with_nmc_resplit([&refreshed] { ++refreshed; }, &mm);
    hook();
    EXPECT_EQ(refreshed, 1);
    EXPECT_TRUE(mm.is_pplns_dirty());
    mm.refresh_aux_work();
    const auto second = mm.get_cached_header_infos_and_commitment();
    ASSERT_EQ(second.first.size(), 1u);
    EXPECT_NE(second.first.at(0).coinbase_hex, first.first.at(0).coinbase_hex);
    EXPECT_NE(second.second, first.second) << "a new NMC block hash in the commitment";
    const auto e3 = p2pkh(0xe3);
    std::string e3_hex;
    for (unsigned char c : e3) {
        static const char* d = "0123456789abcdef";
        e3_hex += d[c >> 4];
        e3_hex += d[c & 15];
    }
    EXPECT_NE(second.first.at(0).coinbase_hex.find(e3_hex), std::string::npos);
    EXPECT_EQ(first.first.at(0).coinbase_hex.find(e3_hex), std::string::npos);

    // No manager (no --merged): the hook is the node's refresh alone.
    const auto plain = btc::with_nmc_resplit([&refreshed] { ++refreshed; }, nullptr);
    plain();
    EXPECT_EQ(refreshed, 2);
}

TEST(AuxPre36ParentKey, BusyTrackerMarksTheSplitDirty)
{
    // A rebuild that finds the tracker busy pays nothing this time and marks
    // the split dirty again, so the next poll retries.
    boost::asio::io_context ioc;
    c2pool::merged::MergedMiningManager mm{ioc};
    FakeNode busy{nullptr, hx(1)};
    const auto provider = btc::make_nmc_payout_provider(
        &busy, [] { return int64_t(35); }, std::make_shared<const c2pool::merged::AuxP2shSplit>(),
        [&mm] { mm.mark_pplns_dirty(); });
    EXPECT_FALSE(mm.is_pplns_dirty());
    EXPECT_TRUE(provider(kNmc, kValue).empty());
    EXPECT_TRUE(mm.is_pplns_dirty());
}

TEST(AuxPre36ParentKey, MintVersionFlipMarksTheSplitDirty)
{
    // The ratchet's mint-version hook fires once per change of the stored
    // version (here CONFIRMED minting V35 on a full window voting 35), not
    // on every call, and not for a call that stores nothing.
    btc::ShareTracker t;
    std::vector<Spec> window(btc::PoolConfig::chain_length() + 1, Spec{p2pkh(0x8a)});
    const auto tip = build(t, window);
    auto r = ratchet_in("confirmed");
    int flips = 0;
    r->set_on_mint_version_changed([&flips] { ++flips; });
    EXPECT_EQ(r->mint_version_peek(), 36);
    EXPECT_EQ(r->get_share_version(t, tip).first, 35);
    EXPECT_EQ(flips, 1);
    EXPECT_EQ(r->get_share_version(t, tip).first, 35);
    EXPECT_EQ(flips, 1) << "unchanged: no call";
    btc::ShareTracker empty;
    r->get_share_version(empty, uint256());
    EXPECT_EQ(flips, 1) << "a warm-up call stores nothing";
    r->set_on_mint_version_changed(nullptr);
    EXPECT_EQ(r->mint_version_peek(), 35);
}

TEST(AuxPre36ParentKey, WiredProviderRetriesABusyTracker)
{
    // main_btc's wiring (btc::wire_nmc_merged_payouts): a rebuild that finds
    // the tracker busy leaves the split dirty, so the next poll retries.
    FakeNode busy{nullptr, hx(1)};
    FakeWorkSource ws;
    boost::asio::io_context ioc;
    c2pool::merged::MergedMiningManager mm{ioc};
    ASSERT_TRUE(btc::wire_nmc_merged_payouts(&mm, &busy, [] { return int64_t(35); },
                                             std::make_shared<const c2pool::merged::AuxP2shSplit>(), &ws));
    auto b = std::make_unique<FixedNmcBackend>();
    auto cfg = b->cfg;
    mm.add_chain(cfg, std::move(b));
    mm.refresh_aux_work();   // rebuilds: clears the mark, the busy provider sets it again
    EXPECT_TRUE(mm.is_pplns_dirty());
}

TEST(AuxPre36ParentKey, NmcResplitBoundWithoutTheDashboard)
{
    // main_btc binds the NMC re-split to the node's best-share hook with the
    // merged-mining wiring, before (and whatever) the --http block, which
    // rebinds it chained to the dashboard refresh.
#ifndef BTC_MAIN_SRC
    GTEST_SKIP() << "BTC_MAIN_SRC not defined";
#else
    std::ifstream f(BTC_MAIN_SRC, std::ios::binary);
    const std::string src((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    ASSERT_FALSE(src.empty());
    const auto wire = src.find("btc::wire_nmc_merged_payouts(");
    const auto headless = src.find("p2p_node_raw->set_on_best_share_changed(btc::with_nmc_resplit(\n            core::push_jobs_then(ioc, job_push, {}), mm_manager.get()));");
    const auto http = src.find("if (http_port != 0) {");
    ASSERT_NE(wire, std::string::npos);
    ASSERT_NE(headless, std::string::npos) << "the re-split is bound without the dashboard";
    ASSERT_NE(http, std::string::npos);
    EXPECT_LT(wire, headless) << "with the merged-mining wiring";
    EXPECT_LT(headless, http) << "before the --http block";
#endif
}
