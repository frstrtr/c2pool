// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A job's coinbase is the coinbase the rebuild of its share gives
// (generate_share_transaction), at V36 and at V35, and its outputs sum to the
// coinbase value.
//
//   * A V36 job pays the PPLNS map of get_expected_payouts with no 1/200
//     finder amount, the donation output the residual: the outputs of
//     generate_share_transaction(v36_active=true) for a share on the job's
//     previous share, over a window of three payees (the finder one of them)
//     whose shares donate 66/65535 (a residual below coinbasevalue/200).
//   * A V35 job pays the V35 outputs (compute_v35_payouts): the outputs of
//     generate_share_transaction(v36_active=false).
//   * A V36 job is held when its PPLNS map cannot be read (the sharechain is
//     busy: main_btc's PPLNS callback throws), when its share fields come
//     back below V36, and its donation output is the script the map's step
//     set (the first job after the share version changed).
//   * A job whose outputs do not sum to the coinbase value is held and
//     counted; a V35 list cut to 3999 payouts sums to less, as the rebuild.
//   * A V36 job keeps the 4000 largest payouts, as the V36 rebuild, its
//     donation output the residual over the whole list; a V36 job with an
//     empty PPLNS map is held; a V36 window with no payout weight pays the
//     donation output the coinbase value; a node-fee V36 job pays the rebuild
//     of the owner's share.
//   * A V36 share minted here whose coinbase is not the rebuild's, or whose
//     rebuild throws, is not added to the tracker (create_local_share returns
//     no hash, so the caller does not broadcast it) and is counted.
// Lines "[V35-JOB-BYTES] <name> <sha256 of coinb1||coinb2>" let a run on
// another tree compare the V35 jobs byte for byte.
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <boost/log/core.hpp>

#include <core/author_fee.hpp>
#include <core/donation.hpp>
#include <core/hash.hpp>
#include <core/stratum_types.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/config_pool.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/share_check.hpp>
#include <impl/btc/share_tracker.hpp>
#include <impl/btc/stratum/work_source.hpp>
#include <impl/btc/v35_address.hpp>
#include <impl/btc/v35_payouts.hpp>

#include <btclibs/util/strencodings.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#ifndef BTC_MAIN_SRC
#error "BTC_MAIN_SRC must be defined to the path of src/c2pool/main_btc.cpp"
#endif

namespace {

using Script = std::vector<unsigned char>;
using Out = std::pair<Script, uint64_t>;
using V35JobOutputs = btc::stratum::BTCWorkSource::V35JobOutputs;

constexpr uint16_t kDonation = 66;   // a share donation, 66/65535 (0.1%)

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

Script p2pkh(unsigned char fill)
{
    Script s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

Script p2wpkh(unsigned char fill)
{
    Script s{0x00, 0x14};
    s.insert(s.end(), 20, fill);
    return s;
}

Script p2sh(unsigned char fill)
{
    Script s{0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.push_back(0x87);
    return s;
}

// The n-th of many distinct P2PKH scripts.
Script p2pkh_n(uint32_t n)
{
    Script s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 16, 0x44);
    for (int b = 3; b >= 0; --b) s.push_back(static_cast<unsigned char>(n >> (8 * b)));
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

Script combined_donation()
{
    return Script(core::donation::COMBINED_DONATION_SCRIPT.begin(), core::donation::COMBINED_DONATION_SCRIPT.end());
}

Script p2pk_donation()
{
    return Script(core::donation::DONATION_SCRIPT.begin(), core::donation::DONATION_SCRIPT.end());
}

uint256 share_hash(uint32_t n)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%x", 0x36c00000u + n);
    uint256 v;
    v.SetHex(std::string(64 - std::strlen(buf), '0') + buf);
    return v;
}

// A V36 share's payout identity (create_local_share's split of the script).
void set_payout(btc::MergedMiningShare& s, const Script& script)
{
    if (script.size() == 25) {
        std::memcpy(s.m_pubkey_hash.data(), script.data() + 3, 20);
        s.m_pubkey_type = 0;
    } else if (script.size() == 22) {
        std::memcpy(s.m_pubkey_hash.data(), script.data() + 2, 20);
        s.m_pubkey_type = 1;
    } else {
        ASSERT_EQ(script.size(), 23u);
        std::memcpy(s.m_pubkey_hash.data(), script.data() + 2, 20);
        s.m_pubkey_type = 2;
    }
}

// The outputs of a serialized (non-witness) transaction.
std::vector<Out> outputs_of(const std::vector<unsigned char>& tx, std::vector<size_t>* value_at = nullptr)
{
    size_t p = 0;
    auto skip = [&](uint64_t n) {
        if (n > tx.size() - p)
            throw std::runtime_error("short transaction");
        p += static_cast<size_t>(n);
    };
    auto le = [&](size_t n) {
        const size_t at = p;
        skip(n);
        uint64_t v = 0;
        for (size_t i = 0; i < n; ++i)
            v |= static_cast<uint64_t>(tx[at + i]) << (8 * i);
        return v;
    };
    auto varint = [&]() -> uint64_t {
        const uint64_t b = le(1);
        if (b < 0xfd) return b;
        return le(b == 0xfd ? 2 : b == 0xfe ? 4 : 8);
    };
    skip(4);
    const uint64_t n_in = varint();
    for (uint64_t i = 0; i < n_in; ++i) {
        skip(36);
        skip(varint());
        skip(4);
    }
    std::vector<Out> outs;
    const uint64_t n_out = varint();
    for (uint64_t i = 0; i < n_out; ++i) {
        if (value_at) value_at->push_back(p);
        const uint64_t value = le(8);
        const uint64_t len = varint();
        const size_t at = p;
        skip(len);
        outs.emplace_back(Script(tx.begin() + at, tx.begin() + p), value);
    }
    skip(4);
    EXPECT_EQ(p, tx.size());
    return outs;
}

// The job's coinbase with an 8-byte extranonce.
std::vector<unsigned char> coinbase_of(const core::stratum::CoinbaseResult& cb)
{
    std::vector<unsigned char> tx = ParseHex(cb.coinb1);
    tx.insert(tx.end(), 8, 0x00);
    const auto cb2 = ParseHex(cb.coinb2);
    tx.insert(tx.end(), cb2.begin(), cb2.end());
    return tx;
}

// The outputs that carry value or a payout: all but the 0-value OP_RETURNs
// (the witness commitment, the share's ref).
std::vector<Out> paying(const std::vector<Out>& outs)
{
    std::vector<Out> r;
    for (const auto& o : outs)
        if (o.first.empty() || o.first[0] != 0x6a)
            r.push_back(o);
    return r;
}

uint64_t sum_of(const std::vector<Out>& outs)
{
    uint64_t s = 0;
    for (const auto& o : outs) s += o.second;
    return s;
}

std::string digest_of(const core::stratum::CoinbaseResult& cb)
{
    const std::string both = cb.coinb1 + "|" + cb.coinb2;
    const uint256 h = Hash(std::span<const unsigned char>(
        reinterpret_cast<const unsigned char*>(both.data()), both.size()));
    return h.GetHex();
}

core::stratum::RefHashResult ref_at(int64_t version)
{
    core::stratum::RefHashResult r;
    r.ref_hash.SetHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff");
    r.share_version = version;
    r.desired_version = static_cast<uint64_t>(version);
    return r;
}

// A work source over a mainnet header chain at its genesis (the template:
// height 1, coinbasevalue 50 BTC), its share fields at `version`.
struct Rig {
    btc::coin::BTCChainParams params = btc::coin::BTCChainParams::mainnet();
    btc::coin::HeaderChain    chain{params};
    btc::coin::Mempool        pool;
    std::unique_ptr<btc::stratum::BTCWorkSource> ws;
    int64_t version;

    explicit Rig(int64_t share_version, const Script& donation)
        : version(share_version)
    {
        EXPECT_TRUE(chain.init());
        ws = std::make_unique<btc::stratum::BTCWorkSource>(
            chain, pool, /*is_testnet=*/false,
            [](const std::vector<unsigned char>&, uint32_t) { return true; });
        ws->set_donation_script(donation);
        ws->set_ref_hash_fn([this](const uint256&, const std::vector<unsigned char>&,
                                   const std::vector<unsigned char>&, uint64_t, uint32_t, uint32_t, bool,
                                   const std::vector<uint256>&, const uint256&,
                                   const std::vector<unsigned char>&,
                                   const btc::stratum::BTCWorkSource::MergedScripts&) {
            return ref_at(version);
        });
    }
    uint64_t coinbasevalue() const
    {
        return ws->get_current_work_template().at("coinbasevalue").get<uint64_t>();
    }
    uint32_t block_bits() const
    {
        const auto b = ParseHex(ws->get_current_work_template().at("bits").get<std::string>());
        uint32_t v = 0;
        for (auto c : b) v = (v << 8) | c;
        return v;
    }
    // The V36 author: the V35 outputs step finds the share not V35.
    void v36_author()
    {
        ws->set_v35_outputs_fn([](const uint256&, const uint256&, uint64_t, const Script&)
                                   -> std::optional<V35JobOutputs> { return std::nullopt; });
    }
};

// A V36 window: shares 0..n-1 on each other, paying `payees` in turn, at
// share bits `bits`.
uint256 v36_window(btc::ShareTracker& t, const std::vector<Script>& payees, uint32_t n, uint16_t donation,
                   uint32_t bits = 0x1d00ffffu)
{
    uint256 prev = uint256::ZERO;
    for (uint32_t i = 0; i < n; ++i) {
        auto* s = new btc::MergedMiningShare(share_hash(i), prev);
        s->m_bits = bits;
        s->m_max_bits = bits;
        s->m_min_header.m_bits = 0x1d00ffffu;
        s->m_subsidy = 5000000000ULL;
        s->m_donation = donation;
        s->m_desired_version = 36;
        s->m_timestamp = 1700000000u + i;
        s->m_absheight = i + 1;
        set_payout(*s, payees[i % payees.size()]);
        t.add(s);
        prev = share_hash(i);
    }
    return prev;
}

// A V35 window: shares 0..n-1 paying the V35 address strings of `payees`.
uint256 v35_window(btc::ShareTracker& t, const std::vector<Script>& payees, uint32_t n, uint16_t donation)
{
    const auto net = btc::v35_address_net(false);
    uint256 prev = uint256::ZERO;
    for (uint32_t i = 0; i < n; ++i) {
        auto* s = new btc::PaddingBugfixShare(share_hash(500 + i), prev);
        s->m_bits = 0x1d00ffffu;
        s->m_max_bits = 0x1d00ffffu;
        s->m_min_header.m_bits = 0x1d00ffffu;
        s->m_subsidy = 5000000000ULL;
        s->m_donation = donation;
        s->m_desired_version = 35;
        s->m_timestamp = 1700000000u + i;
        s->m_absheight = i + 1;
        const std::string a = btc::v35_share_address_for_script(payees[i % payees.size()], net);
        EXPECT_FALSE(a.empty());
        s->m_address.m_data.assign(a.begin(), a.end());
        t.add(s);
        prev = share_hash(500 + i);
    }
    return prev;
}

// The V36 rebuild's outputs for a share on `prev` paying `finder`.
std::vector<Out> v36_rebuild(btc::ShareTracker& t, const uint256& prev, const Script& finder, uint64_t subsidy,
                             uint32_t block_bits)
{
    btc::MergedMiningShare share(share_hash(9999), prev);
    share.m_min_header.m_bits = block_bits;
    share.m_coinbase.m_data = {0x01, 0x01};
    share.m_nonce = 0;
    share.m_subsidy = subsidy;
    share.m_donation = kDonation;
    share.m_desired_version = 36;
    share.m_bits = share.m_max_bits = 0x1d00ffffu;
    share.m_timestamp = 1700001000u;
    share.m_absheight = 1000;
    share.m_last_txout_nonce = 0;
    set_payout(share, finder);
    std::vector<unsigned char> gentx;
    btc::generate_share_transaction(share, t, /*dump_diag=*/false, /*v36_active=*/true, &gentx);
    return outputs_of(gentx);
}

std::string read_src(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

std::string squash_spaces(const std::string& s)
{
    std::string r;
    bool sp = false;
    for (char c : s) {
        if (c == ' ' || c == '\n' || c == '\t' || c == '\r') {
            sp = true;
            continue;
        }
        if (sp && !r.empty()) r.push_back(' ');
        sp = false;
        r.push_back(c);
    }
    return r;
}

} // namespace

// ---------------------------------------------------------------------------
// The V36 job is the V36 rebuild; its outputs sum to the coinbase value.
// ---------------------------------------------------------------------------
TEST(BtcV36JobCoinbase, V36JobPaysTheV36RebuildsOutputs)
{
    QuietLog quiet;
    btc::PoolConfig::is_testnet = false;
    const Script finder = p2pkh(0x11);
    const std::vector<Script> payees = {finder, p2wpkh(0x22), p2sh(0x33)};
    btc::ShareTracker tracker;
    const uint256 tip = v36_window(tracker, payees, 9, kDonation);

    Rig r(36, combined_donation());
    r.v36_author();
    r.ws->set_pplns_fn([&tracker](const uint256& prev, const uint256& target, uint64_t subsidy,
                                  const std::vector<unsigned char>& donation) {
        return tracker.get_expected_payouts(prev, target, subsidy, donation);
    });
    const uint64_t cbv = r.coinbasevalue();
    ASSERT_GT(cbv, 0u);
    const auto cb = r.ws->build_connection_coinbase(tip, "0a0b0c0d", finder, {});
    ASSERT_FALSE(cb.held) << cb.held_reason;

    const auto job = paying(outputs_of(coinbase_of(cb)));
    const auto rebuild = paying(v36_rebuild(tracker, tip, finder, cbv, r.block_bits()));
    // The scenario: three payees, the finder one of them; the donation
    // residual below coinbasevalue/200.
    ASSERT_EQ(rebuild.size(), 4u);
    ASSERT_EQ(rebuild.back().first, combined_donation());
    const uint64_t residual = rebuild.back().second;
    EXPECT_GT(residual, 0u);
    EXPECT_LT(residual, cbv / 200);
    bool finder_paid = false;
    for (const auto& o : rebuild) finder_paid = finder_paid || o.first == finder;
    EXPECT_TRUE(finder_paid);

    std::printf("[V36-JOB-SUM] job outputs sum %llu sat, coinbase value %llu, rebuild sum %llu, "
                "rebuild donation %llu, coinbasevalue/200 %llu, job donation %llu\n",
                static_cast<unsigned long long>(sum_of(job)), static_cast<unsigned long long>(cbv),
                static_cast<unsigned long long>(sum_of(rebuild)), static_cast<unsigned long long>(residual),
                static_cast<unsigned long long>(cbv / 200),
                static_cast<unsigned long long>(job.empty() ? 0 : job.back().second));
    EXPECT_EQ(job, rebuild);
    EXPECT_EQ(sum_of(rebuild), cbv);
    EXPECT_EQ(sum_of(job), cbv);
    EXPECT_EQ(cb.snapshot.frozen_ref.share_version, 36);
}

// ---------------------------------------------------------------------------
// The V35 job is the V35 rebuild (unchanged); its outputs sum to the coinbase
// value. Its bytes are printed for a comparison across trees.
// ---------------------------------------------------------------------------
TEST(BtcV36JobCoinbase, V35JobPaysTheV35RebuildsOutputs)
{
    QuietLog quiet;
    btc::PoolConfig::is_testnet = false;
    const auto net = btc::v35_address_net(false);
    const Script finder = p2pkh(0x11);
    const std::vector<Script> payees = {finder, p2wpkh(0x22), p2sh(0x33)};
    btc::ShareTracker tracker;
    const uint256 tip = v35_window(tracker, payees, 9, kDonation);

    Rig r(35, p2pk_donation());
    auto* ws = r.ws.get();
    // main_btc's V35 outputs callback below V36.
    r.ws->set_v35_outputs_fn([&tracker, ws, &net](const uint256& prev, const uint256& target, uint64_t subsidy,
                                                  const Script& payout) -> std::optional<V35JobOutputs> {
        V35JobOutputs out;
        out.donation_script = btc::PoolConfig::get_donation_script(35);
        ws->set_donation_script(out.donation_script);
        const std::string addr = btc::v35_share_address_for_script(payout, net);
        auto v35 = btc::compute_v35_payouts(tracker, prev, target, subsidy, btc::v35_weight_key(addr), true);
        out.payouts = std::move(v35.payouts);
        out.donation_amount = v35.donation_amount;
        return out;
    });
    r.ws->set_pplns_fn([](const uint256&, const uint256&, uint64_t, const std::vector<unsigned char>&)
                           -> std::map<std::vector<unsigned char>, double> {
        ADD_FAILURE() << "a V35 job takes the V35 outputs";
        return {};
    });
    const uint64_t cbv = r.coinbasevalue();
    const auto cb = r.ws->build_connection_coinbase(tip, "0a0b0c0d", finder, {});
    ASSERT_FALSE(cb.held) << cb.held_reason;

    btc::PaddingBugfixShare share(share_hash(9998), tip);
    share.m_min_header.m_bits = r.block_bits();
    share.m_coinbase.m_data = {0x01, 0x01};
    share.m_nonce = 0;
    share.m_subsidy = cbv;
    share.m_donation = kDonation;
    share.m_desired_version = 35;
    share.m_bits = share.m_max_bits = 0x1d00ffffu;
    share.m_timestamp = 1700001000u;
    share.m_absheight = 1000;
    share.m_last_txout_nonce = 0;
    const std::string faddr = btc::v35_share_address_for_script(finder, net);
    share.m_address.m_data.assign(faddr.begin(), faddr.end());
    std::vector<unsigned char> gentx;
    btc::generate_share_transaction(share, tracker, /*dump_diag=*/false, /*v36_active=*/false, &gentx);

    const auto job = paying(outputs_of(coinbase_of(cb)));
    const auto rebuild = paying(outputs_of(gentx));
    ASSERT_GE(rebuild.size(), 4u);
    EXPECT_EQ(rebuild.back().first, p2pk_donation());
    EXPECT_EQ(job, rebuild);
    EXPECT_EQ(sum_of(job), cbv);
    std::printf("[V35-JOB-BYTES] v35_outputs %s\n", digest_of(cb).c_str());

    // The same window through the PPLNS map (no V35 outputs callback): the
    // map plus the finder fee, below V36.
    Rig m(35, p2pk_donation());
    m.ws->set_pplns_fn([&tracker](const uint256& prev, const uint256& target, uint64_t subsidy,
                                  const std::vector<unsigned char>& donation) {
        return tracker.get_v35_expected_payouts(prev, target, subsidy, donation);
    });
    const auto mcb = m.ws->build_connection_coinbase(tip, "0a0b0c0d", finder, {});
    ASSERT_FALSE(mcb.held) << mcb.held_reason;
    const auto mouts = paying(outputs_of(coinbase_of(mcb)));
    EXPECT_EQ(sum_of(mouts), cbv);
    // Below V36 the finder's output is its map amount plus coinbasevalue/200.
    uint256 block_target;
    block_target.SetCompact(r.block_bits());
    const auto map = tracker.get_v35_expected_payouts(tip, block_target, cbv, p2pk_donation());
    ASSERT_TRUE(map.count(finder));
    const Out finder_out(finder, static_cast<uint64_t>(map.at(finder)) + cbv / 200);
    bool finder_fee = false;
    for (const auto& o : mouts) finder_fee = finder_fee || o == finder_out;
    EXPECT_TRUE(finder_fee) << "below V36 the finder output gets coinbasevalue/200 on top of its map amount";
    std::printf("[V35-JOB-BYTES] v35_map %s\n", digest_of(mcb).c_str());

    // A V35 job with no payout script (the PPLNS map path; no finder output).
    Rig e(35, p2pk_donation());
    e.ws->set_v35_outputs_fn([](const uint256&, const uint256&, uint64_t, const Script&)
                                 -> std::optional<V35JobOutputs> {
        ADD_FAILURE() << "no payout script: no V35 outputs";
        return std::nullopt;
    });
    e.ws->set_pplns_fn([&tracker](const uint256& prev, const uint256& target, uint64_t subsidy,
                                  const std::vector<unsigned char>& donation) {
        return tracker.get_v35_expected_payouts(prev, target, subsidy, donation);
    });
    const auto ecb = e.ws->build_connection_coinbase(tip, "0a0b0c0d", Script{}, {});
    ASSERT_FALSE(ecb.held) << ecb.held_reason;
    EXPECT_EQ(sum_of(paying(outputs_of(coinbase_of(ecb)))), cbv);
    std::printf("[V35-JOB-BYTES] v35_no_payout %s\n", digest_of(ecb).c_str());

    // A V35 job with no payout script while the sharechain is busy (main_btc:
    // an empty map below V36): the donation output takes the coinbase value.
    Rig b(35, p2pk_donation());
    b.ws->set_pplns_fn([](const uint256&, const uint256&, uint64_t, const std::vector<unsigned char>&) {
        return std::map<std::vector<unsigned char>, double>{};
    });
    const auto bcb = b.ws->build_connection_coinbase(tip, "0a0b0c0d", Script{}, {});
    ASSERT_FALSE(bcb.held) << bcb.held_reason;
    const auto bouts = paying(outputs_of(coinbase_of(bcb)));
    ASSERT_EQ(bouts.size(), 1u);
    EXPECT_EQ(bouts[0], Out(p2pk_donation(), cbv));
    std::printf("[V35-JOB-BYTES] v35_no_payout_busy %s\n", digest_of(bcb).c_str());

    // The node fee gives the job to the owner: the V35 outputs of the owner.
    Rig f(35, p2pk_donation());
    auto* fws = f.ws.get();
    f.ws->set_node_owner_fee(100.0, p2wpkh(0x22));
    f.ws->set_v35_outputs_fn([&tracker, fws, &net](const uint256& prev, const uint256& target, uint64_t subsidy,
                                                   const Script& payout) -> std::optional<V35JobOutputs> {
        V35JobOutputs out;
        out.donation_script = btc::PoolConfig::get_donation_script(35);
        fws->set_donation_script(out.donation_script);
        const std::string addr = btc::v35_share_address_for_script(payout, net);
        auto v35 = btc::compute_v35_payouts(tracker, prev, target, subsidy, btc::v35_weight_key(addr), true);
        out.payouts = std::move(v35.payouts);
        out.donation_amount = v35.donation_amount;
        return out;
    });
    const auto fcb = f.ws->build_connection_coinbase(tip, "0a0b0c0d", finder, {});
    ASSERT_FALSE(fcb.held) << fcb.held_reason;
    EXPECT_EQ(sum_of(paying(outputs_of(coinbase_of(fcb)))), cbv);
    std::printf("[V35-JOB-BYTES] v35_node_fee %s\n", digest_of(fcb).c_str());
}

// ---------------------------------------------------------------------------
// A V36 job while the sharechain is busy: no job, never the single-output
// coinbase.
// ---------------------------------------------------------------------------
TEST(BtcV36JobCoinbase, V36JobOnABusySharechainIsHeld)
{
    Rig r(36, combined_donation());
    r.v36_author();
    r.ws->set_pplns_fn([](const uint256&, const uint256&, uint64_t, const std::vector<unsigned char>&)
                           -> std::map<std::vector<unsigned char>, double> {
        throw std::runtime_error("the sharechain is busy");
    });
    const auto cb = r.ws->build_connection_coinbase(share_hash(1), "0a0b0c0d", p2pkh(0x11), {});
    EXPECT_TRUE(cb.held) << "served: " << cb.coinb1;
    EXPECT_NE(cb.held_reason.find("the sharechain is busy"), std::string::npos) << cb.held_reason;
    EXPECT_TRUE(cb.coinb1.empty());
}

// main_btc's PPLNS callback: a busy tracker throws when the version last
// minted is V36 (the job is held), and a V36 payout map that throws is not
// caught (the job is held); below V36 both stay an empty map.
TEST(BtcV36JobCoinbase, MainHoldsAV36JobOnABusySharechain)
{
    const std::string main = read_src(BTC_MAIN_SRC);
    ASSERT_FALSE(main.empty());
    const auto begin = main.find("work_source->set_pplns_fn(");
    ASSERT_NE(begin, std::string::npos);
    const auto end = main.find("work_source->set_v35_outputs_fn(", begin);
    ASSERT_NE(end, std::string::npos);
    const std::string fn = squash_spaces(main.substr(begin, end - begin));

    const auto busy = fn.find("if (!guard) {");
    ASSERT_NE(busy, std::string::npos);
    const auto busy_end = fn.find("}", busy);
    const std::string busy_block = fn.substr(busy, busy_end - busy);
    EXPECT_NE(busy_block.find("if (auto_ratchet->mint_version_peek() >= 36) throw std::runtime_error(\"the sharechain is busy\");"),
              std::string::npos) << busy_block;

    const auto v36 = fn.find("return guard->get_expected_payouts(");
    ASSERT_NE(v36, std::string::npos);
    EXPECT_EQ(fn.find("catch", v36), std::string::npos) << "a V36 payout map that throws is caught";
    const auto v35_try = fn.find("if (share_version < 36) { try { return guard->get_v35_expected_payouts(");
    ASSERT_NE(v35_try, std::string::npos);
    EXPECT_LT(v35_try, v36);
    EXPECT_EQ(fn.find("try {", v35_try + 30), std::string::npos) << "one try: the V35 map";
}

// The share donation with no --give-author follows the version of the share
// the job mints: main_btc's ref_hash takes core::author_fee_u16 at the job's
// share version, after the ratchet step set it, and the mint
// (deferred_mint_btc.hpp) at the version frozen on the job (the ref's: the work source freezes rh_result's, see
// V36JobPaysTheV36RebuildsOutputs). 66 on a V35 job, 328 on a V36 job;
// --give-author 0.3 is 197 on both.
TEST(BtcV36JobCoinbase, ShareDonationFollowsTheJobsVersionUnlessGiven)
{
    const std::string main = squash_spaces(read_src(BTC_MAIN_SRC));
    ASSERT_FALSE(main.empty());
    EXPECT_EQ(main.find("donation_u16"), std::string::npos) << "one donation for every share version";
    EXPECT_NE(main.find("std::optional<double> dev_donation;"), std::string::npos);

    const auto ref_fn = main.find("work_source->set_ref_hash_fn(");
    const auto mint_fn = main.find("work_source->set_create_share_fn(");
    ASSERT_NE(ref_fn, std::string::npos);
    ASSERT_NE(mint_fn, std::string::npos);
    ASSERT_LT(ref_fn, mint_fn);
    const std::string ref = main.substr(ref_fn, mint_fn - ref_fn);
    const std::string ref_don = "p.donation = core::author_fee_u16(dev_donation, p.share_version);";
    const auto step = ref.find("p.share_version = sv;");
    const auto don = ref.find(ref_don);
    const auto hash = ref.find("btc::compute_ref_hash_for_work(p);");
    ASSERT_NE(step, std::string::npos);
    ASSERT_NE(don, std::string::npos);
    ASSERT_NE(hash, std::string::npos);
    EXPECT_LT(step, don) << "the ref's donation is taken before the ratchet sets the version";
    EXPECT_LT(don, hash);
    EXPECT_EQ(ref.find(ref_don, don + 1), std::string::npos);
    EXPECT_EQ(ref.find("p.donation ="), don) << "another donation in the ref";

    EXPECT_NE(main.find("mint_deps.dev_donation = dev_donation;"), std::string::npos) << "the mint's --give-author";
    const std::string mint = squash_spaces(read_src(BTC_MINT_SRC));
    const auto voted = mint.find("const int64_t voted_ver = job.frozen_ref.share_version;");
    const auto mint_don = mint.find("/* donation */ core::author_fee_u16(deps.dev_donation, voted_ver),");
    const auto create = mint.find("share_hash = btc::create_local_share(");
    ASSERT_NE(voted, std::string::npos);
    ASSERT_NE(mint_don, std::string::npos);
    ASSERT_NE(create, std::string::npos);
    EXPECT_LT(voted, create);
    EXPECT_LT(create, mint_don);

    // What the two sites compute, at each version.
    const std::optional<double> unset;
    EXPECT_EQ(core::author_fee_u16(unset, 35), 66);
    EXPECT_EQ(core::author_fee_u16(unset, 36), 328);
    EXPECT_EQ(core::author_fee_u16(0.3, 35), 197);
    EXPECT_EQ(core::author_fee_u16(0.3, 36), 197);
}

// /local_stats shows the held jobs and the V36 shares not added.
TEST(BtcV36JobCoinbase, MainShowsTheCounts)
{
    const std::string main = read_src(BTC_MAIN_SRC);
    ASSERT_FALSE(main.empty());
    EXPECT_NE(main.find("out[\"jobs_held_output_sum\"] = ws->jobs_held_output_sum();"), std::string::npos);
    EXPECT_NE(main.find("out[\"minted_v36_gentx_mismatch\"] = btc::local_v36_gentx_mismatch();"), std::string::npos);
}

// The first V36 job after the share version changed: the donation output is
// the combined script the map's step set, not the one read before the map.
TEST(BtcV36JobCoinbase, FirstV36JobPaysTheDonationScriptTheMapSet)
{
    Rig r(36, p2pk_donation());
    r.v36_author();
    auto* ws = r.ws.get();
    r.ws->set_pplns_fn([ws](const uint256&, const uint256&, uint64_t subsidy, const std::vector<unsigned char>&) {
        ws->set_donation_script(combined_donation());
        return std::map<std::vector<unsigned char>, double>{
            {p2pkh(0x01), static_cast<double>(subsidy - subsidy / 10)},
            {combined_donation(), static_cast<double>(subsidy / 10)}};
    });
    const uint64_t cbv = r.coinbasevalue();
    const auto cb = r.ws->build_connection_coinbase(share_hash(1), "0a0b0c0d", p2pkh(0x11), {});
    ASSERT_FALSE(cb.held) << cb.held_reason;
    const auto outs = paying(outputs_of(coinbase_of(cb)));
    const std::vector<Out> want = {{p2pkh(0x01), cbv - cbv / 10}, {combined_donation(), cbv / 10}};
    EXPECT_EQ(outs, want);
}

// A V36 job whose share fields come back V35 (main_btc: the share-fields
// callback on a busy sharechain): no job.
TEST(BtcV36JobCoinbase, V36JobWhoseShareFieldsAreV35IsHeld)
{
    Rig r(35, combined_donation());
    r.v36_author();
    r.ws->set_pplns_fn([](const uint256&, const uint256&, uint64_t subsidy, const std::vector<unsigned char>&) {
        return std::map<std::vector<unsigned char>, double>{
            {p2pkh(0x01), static_cast<double>(subsidy / 2)},
            {combined_donation(), static_cast<double>(subsidy - subsidy / 2)}};
    });
    const auto cb = r.ws->build_connection_coinbase(share_hash(1), "0a0b0c0d", p2pkh(0x11), {});
    EXPECT_TRUE(cb.held) << "served: " << cb.coinb1;
    EXPECT_EQ(cb.held_reason, "the share fields of a V36 job are not V36 (the sharechain is busy)");
}

// ---------------------------------------------------------------------------
// The outputs sum to the coinbase value, or the job is held and counted.
// ---------------------------------------------------------------------------
TEST(BtcV36JobCoinbase, OutputsThatDoNotSumToTheCoinbaseValueHoldTheJob)
{
    QuietLog quiet;
    const std::string why = "the job's outputs do not sum to the coinbase value";
    {
        // A V36 map paying more than the coinbase value.
        Rig r(36, combined_donation());
        r.v36_author();
        r.ws->set_pplns_fn([](const uint256&, const uint256&, uint64_t subsidy, const std::vector<unsigned char>&) {
            return std::map<std::vector<unsigned char>, double>{
                {p2pkh(0x01), static_cast<double>(subsidy)}, {p2pkh(0x02), 1000.0}};
        });
        const auto cb = r.ws->build_connection_coinbase(share_hash(1), "0a0b0c0d", p2pkh(0x11), {});
        EXPECT_TRUE(cb.held) << "served: " << cb.coinb1;
        EXPECT_EQ(cb.held_reason, why);
        EXPECT_EQ(r.ws->jobs_held_output_sum(), 1u);
    }
    for (const int64_t off : {+1, -1}) {
        // V35 outputs whose donation is one satoshi off.
        SCOPED_TRACE(off);
        Rig r(35, p2pk_donation());
        r.ws->set_v35_outputs_fn([off](const uint256&, const uint256&, uint64_t subsidy, const Script&)
                                     -> std::optional<V35JobOutputs> {
            V35JobOutputs o;
            o.payouts = {{p2pkh(0x01), 1000}, {p2pkh(0x02), 2000}};
            o.donation_amount = static_cast<uint64_t>(static_cast<int64_t>(subsidy - 3000) + off);
            o.donation_script = p2pk_donation();
            return o;
        });
        const auto cb = r.ws->build_connection_coinbase(share_hash(1), "0a0b0c0d", p2pkh(0x11), {});
        EXPECT_TRUE(cb.held) << "served: " << cb.coinb1;
        EXPECT_EQ(cb.held_reason, why);
        EXPECT_EQ(r.ws->jobs_held_output_sum(), 1u);
    }
    {
        // The same V35 outputs summing to the coinbase value: served.
        Rig r(35, p2pk_donation());
        r.ws->set_v35_outputs_fn([](const uint256&, const uint256&, uint64_t subsidy, const Script&)
                                      -> std::optional<V35JobOutputs> {
            V35JobOutputs o;
            o.payouts = {{p2pkh(0x01), 1000}, {p2pkh(0x02), 2000}};
            o.donation_amount = subsidy - 3000;
            o.donation_script = p2pk_donation();
            return o;
        });
        const auto cb = r.ws->build_connection_coinbase(share_hash(1), "0a0b0c0d", p2pkh(0x11), {});
        ASSERT_FALSE(cb.held) << cb.held_reason;
        EXPECT_EQ(sum_of(paying(outputs_of(coinbase_of(cb)))), r.coinbasevalue());
        EXPECT_EQ(r.ws->jobs_held_output_sum(), 0u);
    }
}

// A V35 list cut to the reference's 3999 payouts pays less than the coinbase
// value (the donation was fixed before the cut, v35_payouts.hpp), as the
// rebuild: served.
TEST(BtcV36JobCoinbase, CutV35ListPaysLessAndIsServed)
{
    QuietLog quiet;
    Rig r(35, p2pk_donation());
    r.ws->set_v35_outputs_fn([](const uint256&, const uint256&, uint64_t subsidy, const Script&)
                                 -> std::optional<V35JobOutputs> {
        V35JobOutputs o;
        for (uint32_t i = 0; i < btc::V35_MAX_DESTS - 1; ++i) {
            Script s{0x76, 0xa9, 0x14};
            for (int b = 0; b < 4; ++b) s.push_back(static_cast<unsigned char>(i >> (8 * b)));
            s.insert(s.end(), 16, 0x5c);
            s.push_back(0x88);
            s.push_back(0xac);
            o.payouts.emplace_back(s, 1000);
        }
        o.donation_amount = subsidy / 2;   // the cut left out the rest
        o.donation_script = p2pk_donation();
        return o;
    });
    const auto cb = r.ws->build_connection_coinbase(share_hash(1), "0a0b0c0d", p2pkh(0x11), {});
    ASSERT_FALSE(cb.held) << cb.held_reason;
    EXPECT_LT(sum_of(paying(outputs_of(coinbase_of(cb)))), r.coinbasevalue());
}

// ---------------------------------------------------------------------------
// A V36 window of more than 4000 payees: the job keeps the 4000 largest
// payouts and the donation output the residual over all of them, as the V36
// rebuild; the outputs sum to the coinbase value less the payouts left out.
// ---------------------------------------------------------------------------
TEST(BtcV36JobCoinbase, V36JobKeepsTheRebuilds4000LargestPayouts)
{
    QuietLog quiet;
    btc::PoolConfig::is_testnet = false;
    constexpr uint32_t kPayees = 4003;
    std::vector<Script> payees;
    for (uint32_t i = 0; i < kPayees; ++i) payees.push_back(p2pkh_n(i));
    btc::ShareTracker tracker;
    const uint256 tip = v36_window(tracker, payees, kPayees, kDonation);
    const Script finder = payees.back();

    Rig r(36, combined_donation());
    r.v36_author();
    r.ws->set_pplns_fn([&tracker](const uint256& prev, const uint256& target, uint64_t subsidy,
                                  const std::vector<unsigned char>& donation) {
        return tracker.get_expected_payouts(prev, target, subsidy, donation);
    });
    const uint64_t cbv = r.coinbasevalue();
    const auto cb = r.ws->build_connection_coinbase(tip, "0a0b0c0d", finder, {});
    ASSERT_FALSE(cb.held) << cb.held_reason;

    const auto job = paying(outputs_of(coinbase_of(cb)));
    const auto rebuild = paying(v36_rebuild(tracker, tip, finder, cbv, r.block_bits()));
    ASSERT_EQ(rebuild.size(), 4001u) << "4000 payouts and the donation output";
    ASSERT_EQ(rebuild.back().first, combined_donation());

    // The payouts left out: the 3 smallest of the map, by (amount, script).
    uint256 block_target;
    block_target.SetCompact(r.block_bits());
    const auto map = tracker.get_expected_payouts(tip, block_target, cbv, combined_donation());
    std::vector<Out> paid;
    for (const auto& [script, amount] : map)
        if (script != combined_donation() && amount >= 1.0)
            paid.emplace_back(script, static_cast<uint64_t>(amount));
    ASSERT_EQ(paid.size(), kPayees);
    std::sort(paid.begin(), paid.end(), [](const Out& a, const Out& b) {
        if (a.second != b.second) return a.second < b.second;
        return a.first < b.first;
    });
    uint64_t left_out = 0;
    for (uint32_t i = 0; i < kPayees - 4000; ++i) left_out += paid[i].second;
    ASSERT_GT(left_out, 0u);

    EXPECT_EQ(job.size(), rebuild.size());
    EXPECT_EQ(job, rebuild);
    EXPECT_EQ(sum_of(rebuild), cbv - left_out);
    EXPECT_EQ(sum_of(job), cbv - left_out);
    EXPECT_EQ(r.ws->jobs_held_output_sum(), 0u);
}

// A V36 window of more than 4000 payees whose smallest payouts are equal: at
// share bits of 4 expected hashes the decayed weight of every share from
// about half the window down is 1, so those payouts are one amount. The cut
// keeps the last 4000 by (amount, script), as the V36 rebuild; the payees'
// scripts are in another order than their shares.
TEST(BtcV36JobCoinbase, V36JobCutsEqualPayoutsByScriptAsTheRebuild)
{
    QuietLog quiet;
    btc::PoolConfig::is_testnet = false;
    constexpr uint32_t kPayees = 4003;              // a prime: i -> i * 1237 % kPayees is a permutation
    constexpr uint32_t kFourHashesBits = 0x203fffffu;
    std::vector<Script> payees;
    for (uint32_t i = 0; i < kPayees; ++i) payees.push_back(p2pkh_n((i * 1237u) % kPayees));
    btc::ShareTracker tracker;
    const uint256 tip = v36_window(tracker, payees, kPayees, kDonation, kFourHashesBits);
    const Script finder = payees.back();

    Rig r(36, combined_donation());
    r.v36_author();
    r.ws->set_pplns_fn([&tracker](const uint256& prev, const uint256& target, uint64_t subsidy,
                                  const std::vector<unsigned char>& donation) {
        return tracker.get_expected_payouts(prev, target, subsidy, donation);
    });
    const uint64_t cbv = r.coinbasevalue();
    const auto cb = r.ws->build_connection_coinbase(tip, "0a0b0c0d", finder, {});
    ASSERT_FALSE(cb.held) << cb.held_reason;

    // The map: the payouts on both sides of the cut are one amount, and the
    // ones left out are not the deepest shares' payees.
    uint256 block_target;
    block_target.SetCompact(r.block_bits());
    const auto map = tracker.get_expected_payouts(tip, block_target, cbv, combined_donation());
    std::vector<Out> paid;
    for (const auto& [script, amount] : map)
        if (script != combined_donation() && amount >= 1.0)
            paid.emplace_back(script, static_cast<uint64_t>(amount));
    ASSERT_EQ(paid.size(), kPayees);
    std::sort(paid.begin(), paid.end(), [](const Out& a, const Out& b) {
        if (a.second != b.second) return a.second < b.second;
        return a.first < b.first;
    });
    constexpr uint32_t kLeftOut = kPayees - 4000;
    ASSERT_EQ(paid[kLeftOut - 1].second, paid[kLeftOut].second) << "the cut is between two equal payouts";
    bool deepest_left_out = true;
    for (uint32_t i = 0; i < kLeftOut; ++i) deepest_left_out = deepest_left_out && paid[i].first == payees[i];
    ASSERT_FALSE(deepest_left_out);
    uint64_t left_out = 0;
    for (uint32_t i = 0; i < kLeftOut; ++i) left_out += paid[i].second;

    const auto job = paying(outputs_of(coinbase_of(cb)));
    const auto rebuild = paying(v36_rebuild(tracker, tip, finder, cbv, r.block_bits()));
    ASSERT_EQ(rebuild.size(), 4001u) << "4000 payouts and the donation output";
    EXPECT_EQ(job, rebuild);
    EXPECT_EQ(sum_of(rebuild), cbv - left_out);
    EXPECT_EQ(sum_of(job), cbv - left_out);
}

// A V36 job whose PPLNS map is empty (the V36 map always holds the donation
// entry): no job, never the single output of the coinbase value. Below V36
// the single output stays (V35JobPaysTheV35RebuildsOutputs, v35_no_payout_busy).
TEST(BtcV36JobCoinbase, V36JobWithAnEmptyPplnsMapIsHeld)
{
    for (bool author : {true, false}) {
        Rig r(36, combined_donation());
        if (author) r.v36_author();
        r.ws->set_pplns_fn([](const uint256&, const uint256&, uint64_t, const std::vector<unsigned char>&) {
            return std::map<std::vector<unsigned char>, double>{};
        });
        const auto cb = r.ws->build_connection_coinbase(share_hash(1), "0a0b0c0d", p2pkh(0x11), {});
        EXPECT_TRUE(cb.held) << "author=" << author << " served: " << cb.coinb1;
        EXPECT_EQ(cb.held_reason, "no PPLNS payouts: the V36 map is empty") << "author=" << author;
        EXPECT_TRUE(cb.coinb1.empty());
    }
}

// A V36 job with no payout weight (no previous share; a window whose shares
// donate 65535/65535): the donation output takes the coinbase value, as the
// V36 rebuild.
TEST(BtcV36JobCoinbase, V36JobWithNoPayoutWeightPaysTheDonationAsTheRebuild)
{
    QuietLog quiet;
    btc::PoolConfig::is_testnet = false;
    const Script finder = p2pkh(0x11);
    btc::ShareTracker tracker;
    const uint256 tip = v36_window(tracker, {finder, p2wpkh(0x22), p2sh(0x33)}, 9, 65535);

    for (const uint256& prev : {uint256(), tip}) {
        Rig r(36, combined_donation());
        r.v36_author();
        r.ws->set_pplns_fn([&tracker](const uint256& p, const uint256& target, uint64_t subsidy,
                                      const std::vector<unsigned char>& donation) {
            return tracker.get_expected_payouts(p, target, subsidy, donation);
        });
        const uint64_t cbv = r.coinbasevalue();
        const auto cb = r.ws->build_connection_coinbase(prev, "0a0b0c0d", finder, {});
        ASSERT_FALSE(cb.held) << cb.held_reason;
        const auto job = paying(outputs_of(coinbase_of(cb)));
        const auto rebuild = paying(v36_rebuild(tracker, prev, finder, cbv, r.block_bits()));
        const std::vector<Out> want = {{combined_donation(), cbv}};
        EXPECT_EQ(rebuild, want) << "prev=" << prev.GetHex();
        EXPECT_EQ(job, rebuild) << "prev=" << prev.GetHex();
    }
}

// The node fee gives a V36 job to the owner: the job pays the V36 rebuild of
// a share paying the owner.
TEST(BtcV36JobCoinbase, V36NodeFeeJobPaysTheOwnersRebuild)
{
    QuietLog quiet;
    btc::PoolConfig::is_testnet = false;
    const Script miner = p2pkh(0x11);
    const Script owner = p2wpkh(0x44);
    btc::ShareTracker tracker;
    const uint256 tip = v36_window(tracker, {miner, p2wpkh(0x22), p2sh(0x33)}, 9, kDonation);

    Rig r(36, combined_donation());
    r.v36_author();
    r.ws->set_node_owner_fee(100.0, owner);
    r.ws->set_pplns_fn([&tracker](const uint256& prev, const uint256& target, uint64_t subsidy,
                                  const std::vector<unsigned char>& donation) {
        return tracker.get_expected_payouts(prev, target, subsidy, donation);
    });
    const uint64_t cbv = r.coinbasevalue();
    const auto cb = r.ws->build_connection_coinbase(tip, "0a0b0c0d", miner, {});
    ASSERT_FALSE(cb.held) << cb.held_reason;
    const auto job = paying(outputs_of(coinbase_of(cb)));
    const auto rebuild = paying(v36_rebuild(tracker, tip, owner, cbv, r.block_bits()));
    ASSERT_EQ(rebuild.back().first, combined_donation());
    EXPECT_EQ(job, rebuild);
    EXPECT_EQ(sum_of(job), cbv);
}

// ---------------------------------------------------------------------------
// The mint: a V36 share whose coinbase is not the rebuild's is not added.
// ---------------------------------------------------------------------------
namespace {

constexpr uint32_t kEasyBits = 0x207fffffu;

struct MintInputs {
    btc::coin::SmallBlockHeaderType hdr;
    BaseScript coinbase;
    uint64_t subsidy = 5000000000ULL;
    uint32_t timestamp = 1700002000u;
    uint32_t absheight = 77;
    uint128 abswork = uint128(123456789u);
};

// The share create_local_share builds from `in` on `prev` (has_frozen), but
// for the nonce of its OP_RETURN.
btc::MergedMiningShare model_share(const MintInputs& in, const uint256& prev, const Script& payout)
{
    btc::MergedMiningShare s(uint256(), prev);
    s.m_min_header = in.hdr;
    s.m_coinbase = in.coinbase;
    s.m_nonce = 0;
    s.m_subsidy = in.subsidy;
    s.m_donation = kDonation;
    s.m_stale_info = btc::StaleInfo::none;
    s.m_desired_version = 36;
    s.m_far_share_hash = uint256();
    s.m_max_bits = kEasyBits;
    s.m_bits = kEasyBits;
    s.m_timestamp = in.timestamp;
    s.m_absheight = in.absheight;
    s.m_abswork = in.abswork;
    s.m_merged_payout_hash = uint256();
    s.m_ref_merkle_link.m_branch.clear();
    s.m_ref_merkle_link.m_index = 0;
    s.m_last_txout_nonce = 0x0102030405060708ULL;
    set_payout(s, payout);
    return s;
}

// The share hash create_local_share computes for `coinbase` (no merkle
// branches: the root is the coinbase txid).
uint256 mint_hash(const btc::coin::SmallBlockHeaderType& hdr, const std::vector<unsigned char>& coinbase)
{
    const uint256 root = Hash(std::span<const unsigned char>(coinbase.data(), coinbase.size()));
    std::vector<unsigned char> h;
    auto u32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) h.push_back(static_cast<unsigned char>(v >> (8 * i))); };
    u32(static_cast<uint32_t>(hdr.m_version));
    h.insert(h.end(), hdr.m_previous_block.data(), hdr.m_previous_block.data() + 32);
    h.insert(h.end(), root.data(), root.data() + 32);
    u32(hdr.m_timestamp);
    u32(hdr.m_bits);
    u32(hdr.m_nonce);
    return Hash(std::span<const unsigned char>(h.data(), h.size()));
}

// A header nonce at which the share for `coinbase` meets kEasyBits.
bool meet_share_target(btc::coin::SmallBlockHeaderType& hdr, const std::vector<unsigned char>& coinbase)
{
    const uint256 target = chain::bits_to_target(kEasyBits);
    for (uint32_t n = 0; n < 256; ++n) {
        hdr.m_nonce = n;
        if (!(mint_hash(hdr, coinbase) > target))
            return true;
    }
    return false;
}

uint256 mint(btc::ShareTracker& t, const MintInputs& in, const uint256& prev, const Script& payout,
             const std::vector<unsigned char>& coinbase)
{
    return btc::create_local_share(
        t, in.hdr, in.coinbase, in.subsidy, prev, /*merkle_branches=*/{}, payout, kDonation,
        /*merged_addrs=*/{}, btc::StaleInfo::none, /*segwit_active=*/false, /*witness_commitment_hex=*/{},
        /*message_data=*/{}, coinbase, /*witness_root=*/uint256(), kEasyBits, kEasyBits, in.absheight,
        in.abswork, /*frozen_far_share_hash=*/uint256(), in.timestamp, /*frozen_merged_payout_hash=*/uint256(),
        /*has_frozen=*/true, /*frozen_merkle_branches=*/{}, /*frozen_witness_root=*/uint256(),
        /*frozen_merged_coinbase_info=*/{}, /*share_version=*/36, /*desired_version=*/36);
}

} // namespace

TEST(BtcV36Mint, ShareWhoseCoinbaseIsNotTheRebuildIsNotAdded)
{
    QuietLog quiet;
    btc::PoolConfig::is_testnet = false;
    const Script finder = p2pkh(0x11);
    btc::ShareTracker tracker;
    const uint256 tip = v36_window(tracker, {finder, p2wpkh(0x22), p2sh(0x33)}, 9, kDonation);

    MintInputs in;
    in.hdr.m_version = 0x20000000;
    in.hdr.m_previous_block.SetHex("00000000000000000001aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    in.hdr.m_timestamp = 1700002000u;
    in.hdr.m_bits = kEasyBits;
    in.coinbase.m_data = {0x03, 0x01, 0x02, 0x03};

    // The coinbase of the rebuild (the one the job pays at V36).
    std::vector<unsigned char> good;
    btc::generate_share_transaction(model_share(in, tip, finder), tracker, false, /*v36_active=*/true, &good);
    std::vector<size_t> value_at;
    const auto outs = outputs_of(good, &value_at);
    ASSERT_GE(outs.size(), 3u);

    // Another split of the same value: one satoshi from the donation output to
    // the first payout.
    std::vector<unsigned char> bad = good;
    auto put = [&bad](size_t at, uint64_t v) {
        for (int i = 0; i < 8; ++i) bad[at + i] = static_cast<unsigned char>(v >> (8 * i));
    };
    const size_t donation_i = outs.size() - 2;
    ASSERT_EQ(outs[donation_i].first, combined_donation());
    ASSERT_GT(outs[donation_i].second, 0u);
    put(value_at[0], outs[0].second + 1);
    put(value_at[donation_i], outs[donation_i].second - 1);

    const size_t before = tracker.chain.size();
    const uint64_t counted = btc::local_v36_gentx_mismatch();
    {
        MintInputs b = in;
        ASSERT_TRUE(meet_share_target(b.hdr, bad));
        const uint256 would = mint_hash(b.hdr, bad);
        const uint256 h = mint(tracker, b, tip, finder, bad);
        EXPECT_TRUE(h.IsNull()) << "a V36 share whose coinbase is not the rebuild's was minted: " << h.GetHex();
        EXPECT_FALSE(tracker.chain.contains(would));
        EXPECT_EQ(tracker.chain.size(), before);
        EXPECT_EQ(btc::local_v36_gentx_mismatch(), counted + 1);
    }
    {
        MintInputs g = in;
        ASSERT_TRUE(meet_share_target(g.hdr, good));
        const uint256 h = mint(tracker, g, tip, finder, good);
        ASSERT_FALSE(h.IsNull()) << "the rebuild's coinbase was not minted";
        EXPECT_EQ(h, mint_hash(g.hdr, good));
        EXPECT_TRUE(tracker.chain.contains(h));
        EXPECT_EQ(tracker.chain.size(), before + 1);
        EXPECT_EQ(btc::local_v36_gentx_mismatch(), counted + 1);
    }
}

// A V36 share whose rebuild throws (a window share whose address has no
// script): not added, no hash returned (not broadcast), counted.
TEST(BtcV36Mint, ShareWhoseRebuildThrowsIsNotAdded)
{
    QuietLog quiet;
    btc::PoolConfig::is_testnet = false;
    const Script finder = p2pkh(0x11);
    const std::vector<Script> payees = {finder, p2wpkh(0x22), p2sh(0x33)};

    MintInputs in;
    in.hdr.m_version = 0x20000000;
    in.hdr.m_previous_block.SetHex("00000000000000000001bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    in.hdr.m_timestamp = 1700002000u;
    in.hdr.m_bits = kEasyBits;
    in.coinbase.m_data = {0x03, 0x04, 0x05, 0x06};

    // A coinbase of the shape the mint takes, from a window that rebuilds.
    btc::ShareTracker ok;
    const uint256 ok_tip = v36_window(ok, payees, 9, kDonation);
    std::vector<unsigned char> coinbase;
    btc::generate_share_transaction(model_share(in, ok_tip, finder), ok, false, /*v36_active=*/true, &coinbase);

    // The same window and one share on top whose address has no script.
    btc::ShareTracker tracker;
    const uint256 below = v36_window(tracker, payees, 9, kDonation);
    auto* s = new btc::PaddingBugfixShare(share_hash(600), below);
    s->m_bits = 0x1d00ffffu;
    s->m_max_bits = 0x1d00ffffu;
    s->m_min_header.m_bits = 0x1d00ffffu;
    s->m_subsidy = 5000000000ULL;
    s->m_donation = kDonation;
    s->m_desired_version = 36;
    s->m_timestamp = 1700000100u;
    s->m_absheight = 10;
    const std::string no_script = "no-script-address";
    s->m_address.m_data.assign(no_script.begin(), no_script.end());
    tracker.add(s);
    const uint256 tip = share_hash(600);
    {
        std::vector<unsigned char> unused;
        EXPECT_ANY_THROW(btc::generate_share_transaction(model_share(in, tip, finder), tracker, false,
                                                         /*v36_active=*/true, &unused));
    }

    const size_t before = tracker.chain.size();
    const uint64_t counted = btc::local_v36_gentx_mismatch();
    MintInputs b = in;
    ASSERT_TRUE(meet_share_target(b.hdr, coinbase));
    const uint256 would = mint_hash(b.hdr, coinbase);
    uint256 h;
    EXPECT_NO_THROW(h = mint(tracker, b, tip, finder, coinbase));
    EXPECT_TRUE(h.IsNull()) << "a V36 share whose rebuild throws was minted: " << h.GetHex();
    EXPECT_FALSE(tracker.chain.contains(would));
    EXPECT_EQ(tracker.chain.size(), before);
    EXPECT_EQ(btc::local_v36_gentx_mismatch(), counted + 1);
}
