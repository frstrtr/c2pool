// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Cross-implementation vectors for the python DGB oracle (rides
// dgb_work_source_test).
//
// Mints a genesis-rooted chain of V35 shares the way a c2pool-dgb node does:
// the first two shares by create_local_share_v35 (the job producer builds on a
// non-empty PPLNS window only), every later one through the real
// producer (build_conn_job_inputs on the job template), a DGBWorkSource job, a
// miner's header, mining_submit and the frozen-field mint. The chain has more
// than TARGET_LOOKBEHIND shares, gaps over 300 s (R4), equal-amount ties
// between D/S/dgb1 payouts (#6) and a P2WPKH with a leading-zero program
// (#7); the spacing moves the pool rate so the +-10% clip binds, and easy
// block bits make the PPLNS cap bind. Every share must pass this node's full
// verification (verify_share) with its stored hash. Mutated copies (wrong
// max_bits, bits outside the clip range, timestamp, absheight, abswork,
// far_share_hash) must fail them on share_info. A fixed vector pins a share
// whose first nonce hashes above the share target: the next nonce mints it.
//
// With DGB_ORACLE_VECTORS=<file> it writes the packed shares, their hashes
// and generation transactions as JSON for scripts/dgb_oracle_harness/
// check_vectors.py, which runs them through the python oracle's
// Share.check / generate_transaction (python2 + twisted; not in CI).
// ---------------------------------------------------------------------------

#include <impl/dgb/coin/job_tx_set.hpp>
#include <impl/dgb/address_encoding.hpp>
#include <impl/dgb/coin/coinbase_scriptsig.hpp>
#include <impl/dgb/coin/header_chain.hpp>
#include <impl/dgb/coin/mempool.hpp>
#include <impl/dgb/config_coin.hpp>
#include <impl/dgb/config_pool.hpp>
#include <impl/dgb/conn_job_producer.hpp>
#include <impl/dgb/params.hpp>
#include <impl/dgb/run_loop_mint.hpp>
#include <impl/dgb/share.hpp>
#include <impl/dgb/share_check.hpp>
#include <impl/dgb/share_tracker.hpp>
#include <impl/dgb/stratum/work_source.hpp>

#include <btclibs/util/strencodings.h>
#include <core/author_fee.hpp>
#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include "oracle_txset.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <stdexcept>
#include <optional>
#include <set>
#include <string>
#include <type_traits>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

constexpr uint32_t kHeight = 20000000;   // the DGB block the jobs are for
constexpr int kShares = 130;

std::string hex(const Bytes& b) { return HexStr(Span<const unsigned char>(b.data(), b.size())); }

Bytes p2pkh(unsigned char f) { Bytes s{0x76, 0xa9, 0x14}; s.insert(s.end(), 20, f); s.push_back(0x88); s.push_back(0xac); return s; }
Bytes p2sh(unsigned char f) { Bytes s{0xa9, 0x14}; s.insert(s.end(), 20, f); s.push_back(0x87); return s; }
Bytes p2wpkh(const Bytes& prog) { Bytes s{0x00, 0x14}; s.insert(s.end(), prog.begin(), prog.end()); return s; }

// The payout of share i: D, S, dgb1q, and a dgb1q whose program starts 0x00.
Bytes payout_of(int i)
{
    switch (i % 4) {
    case 0: return p2pkh(0xa1);
    case 1: return p2sh(0xb2);
    case 2: return p2wpkh(Bytes(20, 0xc3));
    default: {
        Bytes prog(20, 0xd4);
        prog[0] = 0x00;
        return p2wpkh(prog);
    }
    }
}

// A nonce whose hash is above the job's share target (stratum error 23).
bool low_difficulty(const nlohmann::json& r)
{
    return r.is_array() && r.size() >= 2 && r[0].is_boolean() && !r[0].get<bool>() && r[1].is_array() &&
           !r[1].empty() && r[1][0].is_number_integer() && r[1][0].get<int>() == 23;
}
// Nonces per share: all eight above the target, 1 in 2^128.
constexpr uint32_t kNonceTries = 8;

// The gap before share i: mostly 1..9 s, so the pool rate over
// TARGET_LOOKBEHIND drives the target below MAX_TARGET and the +-10% clip of
// the previous max target binds both ways; two long gaps (R4: no V35 decay)
// push it back up.
uint32_t gap_before(int i) { return i == 60 ? 400u : i == 118 ? 5000u : 1u + static_cast<uint32_t>(i % 9); }

// The share donation of job i: a split job (32768) every third, donation 0
// every fifth, else none (--give-author's 66).
std::optional<uint16_t> donation_of(int i)
{
    if (i % 3 == 0)
        return uint16_t(32768);
    if (i % 5 == 0)
        return uint16_t(0);
    return std::nullopt;
}

// The block bits of share i's template: mostly the real-range 0x1b0404cb,
// some easy ones so the PPLNS cap 65535*SPREAD*attempts(block) binds inside
// the window (python's partial-last-share branch).
const char* block_bits_of(int i) { return (i % 11 == 0) ? "1f00ffff" : (i % 7 == 0) ? "1e3fffff" : "1b0404cb"; }

core::CoinParams oracle_params()
{
    auto p = dgb::make_coin_params(/*testnet=*/false);
    p.pow_func = [](std::span<const unsigned char>) { return uint256(); };   // PoW is not under test
    return p;
}

struct OracleRig {
    core::CoinParams params = oracle_params();
    dgb::ShareTracker tracker;
    c2pool::dgb::HeaderChain hc;
    dgb::coin::Mempool mempool;
    std::unique_ptr<dgb::stratum::DGBWorkSource> ws;
    uint32_t now = 0;
    std::string tip_bits = "1b0404cb";
    uint256 minted;
    std::vector<uint256> order;   // shares in chain order
    uint32_t above_target = 0;    // submits answered 23 (hash above the share target)

    OracleRig()
    {
        hc.set_base_height(kHeight);
        auto submit = [](const std::vector<unsigned char>&, uint32_t) -> bool { return false; };
        ws = std::make_unique<dgb::stratum::DGBWorkSource>(
            hc, mempool, false, submit, [](uint32_t h) -> uint64_t { return dgb::CoinParams::subsidy(h); });
        ws->set_gbt_tip_fn([this]() -> std::optional<dgb::stratum::DGBWorkSource::GbtTip> {
            return dgb::stratum::DGBWorkSource::GbtTip{std::string(56, '0') + "0badf00d", tip_bits, kHeight};
        });
        // main_dgb's producer, held at V35 (DgbVersionPolicy without --v36-ratchet).
        ws->set_pplns_inputs_fn([this](const uint256& prev, const std::string&, const Bytes& payout,
                                       const std::vector<std::pair<uint32_t, Bytes>>& merged, const Bytes& aux,
                                       const dgb::stratum::DGBWorkSource::JobBlock& block)
                                    -> std::optional<dgb::coin::ConnCoinbasePplnsInputs> {
            dgb::ConnJobRequest req;
            req.prev_share_hash = prev;
            req.payout_script = payout;
            req.merged_addrs = merged;
            req.next_block_height = block.height;
            req.segwit_data = dgb::coin::segwit_data_of(block.txs());   // main_dgb's producer
            req.block_bits = block.bits;
            req.block_value = block.value;
            req.local_hash_rate = block.local_hash_rate;
            req.share_difficulty = block.share_difficulty;
            req.now = now;
            // main_dgb's choice: a split job's own donation, else --give-author's.
            req.donation = core::job_share_donation(block.share_donation, 0.1);   // 0.1 % = 66
            req.aux_mm_scriptsig = aux;
            return dgb::build_conn_job_inputs(tracker, params, req, []() {
                return std::pair<int64_t, uint64_t>{35, 35};
            });
        });
        ws->set_mint_share_fn([this](const dgb::stratum::DGBWorkSource::MintShareInputs& in) -> uint256 {
            auto hdr = dgb::parse_min_header_80(in.header_bytes);
            if (!hdr)
                return uint256();
            minted = dgb::mint_local_share_at_frozen_version(in, *hdr, tracker, params, core::job_share_donation(in.donation, 0.1));
            return minted;
        });
    }

    uint32_t tip_ts()
    {
        uint32_t ts = 0;
        tracker.chain.get(order.back()).share.invoke([&](auto* s) { ts = s->m_timestamp; });
        return ts;
    }

    void genesis(uint32_t t0)
    {
        dgb::coin::SmallBlockHeaderType h;
        h.m_version = 0x20000202;
        h.m_previous_block.SetHex(std::string(56, '0') + "0badf00d");
        h.m_timestamp = t0;
        h.m_bits = 0x1b0404cb;
        h.m_nonce = 7;
        BaseScript cb;
        cb.m_data = dgb::coin::build_coinbase_scriptsig(kHeight);
        // V35 is segwit-activated: the genesis share carries the coinbase-only
        // segwit_data and the P2Pool witness commitment, as every V35 share.
        const auto commit = dgb::p2pool_witness_commitment_script(uint256());
        const uint256 g = dgb::create_local_share_v35(tracker, params, h, cb, dgb::CoinParams::subsidy(kHeight),
                                                      uint256(), {}, payout_of(0), 66, dgb::StaleInfo::none,
                                                      /*segwit_active=*/true, hex(commit), {}, uint256(), 0, 0, 0,
                                                      uint128(), uint256(), 0, false, {}, uint256(),
                                                      /*desired_version=*/35);
        ASSERT_FALSE(g.IsNull());
        order.push_back(g);
    }

    // A share made directly by create_local_share_v35 on the tip (no stratum
    // job): the second share of a new chain, which the job producer does not
    // build (its PPLNS walk starts at the grandparent: empty there).
    void direct(int i)
    {
        const uint32_t ts = tip_ts() + gap_before(i);
        dgb::coin::SmallBlockHeaderType h;
        h.m_version = 0x20000202;
        h.m_previous_block.SetHex(std::string(56, '0') + "0badf00d");
        h.m_timestamp = ts;
        h.m_bits = 0x1b0404cb;
        h.m_nonce = static_cast<uint32_t>(7 + i);
        BaseScript cb;
        cb.m_data = dgb::coin::build_coinbase_scriptsig(kHeight);
        const auto commit = dgb::p2pool_witness_commitment_script(uint256());
        const uint256 s = dgb::create_local_share_v35(tracker, params, h, cb, dgb::CoinParams::subsidy(kHeight),
                                                      order.back(), {}, payout_of(i), 66, dgb::StaleInfo::none,
                                                      /*segwit_active=*/true, hex(commit), {}, uint256(), 0, 0, 0,
                                                      uint128(), uint256(), 0, false, {}, uint256(),
                                                      /*desired_version=*/35);
        ASSERT_FALSE(s.IsNull());
        order.push_back(s);
    }

    // One share by the stratum path; returns false if it was not minted.
    bool mine(int i)
    {
        now = tip_ts() + gap_before(i);
        tip_bits = block_bits_of(i);
        // A new template: rebinding the tip seam drops the work source's TTL cache.
        // Every fourth job carries digibyted's body: the oracle's 3 legacy + 2
        // witness transactions with their fees, coinbasevalue = subsidy + fees.
        const bool with_txs = i % 4 == 1;
        ws->set_gbt_tip_fn([this, with_txs]() -> std::optional<dgb::stratum::DGBWorkSource::GbtTip> {
            dgb::stratum::DGBWorkSource::GbtTip t{std::string(56, '0') + "0badf00d", tip_bits, kHeight};
            if (with_txs) {
                uint64_t fees = 0;
                for (std::size_t k = 0; k < dgb_test::kOracleTxs.size(); ++k) {
                    t.transactions.push_back({{"data", dgb_test::kOracleTxs[k].data}, {"fee", 700 * (k + 1)}, {"sigops", 4}});
                    fees += 700 * (k + 1);
                }
                t.coinbasevalue = dgb::CoinParams::subsidy(kHeight) + fees;
            }
            return t;
        });
        // Split jobs (donation 32768) and donation-0 jobs
        // among the --give-author (66) ones, through the job's share donation
        // as the stratum server carries it.
        const std::optional<uint16_t> dn = donation_of(i);
        auto cbr = ws->build_connection_coinbase_for(core::stratum::PayoutKey{}, order.back(), "cafef00d",
                                                     payout_of(i), {}, dn);
        if (cbr.held || cbr.coinb1.empty())
            return false;
        core::stratum::JobSnapshot j;
        j.share_donation = dn;
        j.has_payout = true;
        j.payout_script = payout_of(i);
        j.coinb1 = cbr.coinb1;
        j.coinb2 = cbr.coinb2;
        j.gbt_prevhash = cbr.snapshot.gbt_prevhash;
        j.nbits = cbr.snapshot.block_nbits_hex;
        j.version = cbr.snapshot.header_version;
        j.share_bits = 0x2100ffffu;          // all but 1 hash in 65536 (see the submit)
        j.block_nbits = "03000001";          // never a block
        j.prev_share_hash = order.back();
        j.subsidy = cbr.snapshot.subsidy;
        j.frozen_ref = cbr.snapshot.frozen_ref;
        j.segwit_active = cbr.snapshot.segwit_active;     // as the stratum server copies them
        j.merkle_branches = cbr.snapshot.merkle_branches;
        j.tx_data = cbr.snapshot.tx_data;
        j.witness_root = cbr.snapshot.witness_root;
        char en2[9], ntime[9];
        std::snprintf(en2, sizeof en2, "%08x", static_cast<unsigned>(i));
        std::snprintf(ntime, sizeof ntime, "%08x", cbr.snapshot.frozen_ref.timestamp);
        minted = uint256();
        // The submit hashes the header with the real scrypt (only pow_func
        // is stubbed), and 0x2100ffff, the largest share target this
        // mantissa fits in 256 bits, leaves 1 hash in 65536 above it: answer
        // 23, nothing minted. A miner hashes on; so does this, with the
        // next nonce.
        // The job carries its payout (has_payout): the username only labels the log.
        nlohmann::json r;
        for (uint32_t k = 0; k < kNonceTries; ++k) {
            char nonce[9];
            std::snprintf(nonce, sizeof nonce, "%08x", 0x00c0ffeeu + k);
            r = ws->mining_submit("oracle-miner", "job", "cafef00d", en2, ntime, nonce, "rid", {}, &j);
            if (!low_difficulty(r))
                break;
            ++above_target;
        }
        if (!(r.is_boolean() && r.get<bool>()) || minted.IsNull())
            return false;
        order.push_back(minted);
        return true;
    }
};

// This node's full verification of one share, as a peer receiving it runs it
// (verify_share: the init phase, share_info, the generation transaction), and
// the recomputed hash against the stored one.
std::string own_check(OracleRig& rig, const dgb::PaddingBugfixShare& s)
{
    try {
        const uint256 h = dgb::verify_share(s, rig.tracker, rig.params);
        if (h != s.m_hash)
            return "hash mismatch: computed " + h.GetHex() + " stored " + s.m_hash.GetHex();
    } catch (const std::exception& e) {
        return e.what();
    }
    return {};
}

std::string packed_hex(const dgb::PaddingBugfixShare& s)
{
    dgb::ShareType st;
    st = new dgb::PaddingBugfixShare(s);
    auto ps = pack(st);
    Bytes b(reinterpret_cast<const unsigned char*>(ps.data()),
            reinterpret_cast<const unsigned char*>(ps.data()) + ps.size());
    return hex(b);
}

} // namespace

TEST(DgbOracleVectors, MintedChainPassesOwnChecksAndIsDumped)
{
    OracleRig rig;
    const uint32_t t0 = static_cast<uint32_t>(std::time(nullptr)) - 4u * 3600u;
    rig.genesis(t0);
    rig.direct(1);
    for (int i = 2; i < kShares; ++i)
        ASSERT_TRUE(rig.mine(i)) << "share " << i << " was not minted";
    ASSERT_EQ(rig.order.size(), static_cast<size_t>(kShares));

    nlohmann::json out;
    out["oracle"] = "frstrtr/p2pool-dgb-scrypt 22761e7";
    out["net"] = "digibyte";
    out["shares"] = nlohmann::json::array();
    out["negatives"] = nlohmann::json::array();
    for (size_t k = 0; k < rig.order.size(); ++k) {
        const uint256 h = rig.order[k];
        rig.tracker.chain.get(h).share.invoke([&](auto* s) {
            using S = std::remove_pointer_t<decltype(s)>;
            if constexpr (std::is_same_v<S, dgb::PaddingBugfixShare>) {
                // Own checks of the share against the chain before it.
                EXPECT_EQ(own_check(rig, *s), "") << "share " << k;
                dgb::coin::GentxCoinbase gentx;
                const uint256 txid = dgb::generate_share_transaction(*s, rig.tracker, rig.params, false, false, &gentx);
                nlohmann::json v;
                v["type"] = 35;
                v["contents"] = packed_hex(*s);
                v["hash"] = h.GetHex();
                v["gentx"] = hex(gentx.bytes);
                v["gentx_txid"] = txid.GetHex();
                v["address"] = std::string(s->m_address.m_data.begin(), s->m_address.m_data.end());
                out["shares"].push_back(v);
                // Mutated copies of later shares: both implementations must reject them.
                if (k == 105 || k == 120) {
                    struct Mut { const char* name; std::function<void(dgb::PaddingBugfixShare&)> f; };
                    // Each touches only share_info (python: ValueError('share_info invalid')).
                    const std::vector<Mut> muts = {
                        {"max_bits+1", [](auto& m) { m.m_max_bits += 1; }},
                        {"bits harder than pool/30", [](auto& m) {
                             m.m_bits = chain::target_to_bits_upper_bound(chain::bits_to_target(m.m_max_bits) / 64);
                         }},
                        {"timestamp = previous", [&](auto& m) {
                             rig.tracker.chain.get(m.m_prev_hash).share.invoke([&](auto* p) { m.m_timestamp = p->m_timestamp; });
                         }},
                        {"absheight+1", [](auto& m) { m.m_absheight += 1; }},
                        {"abswork+1", [](auto& m) { m.m_abswork = m.m_abswork + uint128(1); }},
                        {"far_share_hash", [](auto& m) { m.m_far_share_hash.SetHex("1234"); }},
                    };
                    for (const auto& mu : muts) {
                        auto m = *s;
                        mu.f(m);
                        const std::string why = own_check(rig, m);
                        EXPECT_NE(why.find("share_info invalid"), std::string::npos)
                            << mu.name << " at " << k << ": " << (why.empty() ? "passed this node's checks" : why);
                        nlohmann::json n;
                        n["name"] = mu.name;
                        n["before"] = k;   // checked with shares [0, k) in the tracker
                        n["type"] = 35;
                        n["contents"] = packed_hex(m);
                        out["negatives"].push_back(n);
                    }
                }
            } else {
                ADD_FAILURE() << "share " << k << " is not V35";
            }
        });
    }

    // Coverage: shares with transactions (segwit_data over a non-empty set)
    // are among the vectors.
    {
        int with_txs = 0;
        for (const auto& h : rig.order)
            rig.tracker.chain.get(h).share.invoke([&](auto* s) {
                if constexpr (requires { s->m_segwit_data; })
                    if (s->m_segwit_data && !s->m_segwit_data->m_txid_merkle_link.m_branch.empty())
                        ++with_txs;
            });
        EXPECT_GE(with_txs, 25) << "too few shares with transactions in the vectors";
    }
    // Coverage: the retarget and its +-10% clip move
    // max_bits inside the chain, and more than one block-bits value is used.
    {
        std::set<uint32_t> max_bits, header_bits;
        for (const auto& h : rig.order)
            rig.tracker.chain.get(h).share.invoke([&](auto* s) {
                max_bits.insert(s->m_max_bits);
                header_bits.insert(s->m_min_header.m_bits);
            });
        EXPECT_GT(max_bits.size(), 5u) << "max_bits barely moves: the retarget clip is not exercised";
        EXPECT_GE(header_bits.size(), 3u);
    }

    if (const char* path = std::getenv("DGB_ORACLE_VECTORS")) {
        std::ofstream f(path);
        ASSERT_TRUE(f.good()) << path;
        f << out.dump(1);
        std::printf("[oracle-vectors] wrote %zu shares + %zu negatives to %s\n", out["shares"].size(),
                    out["negatives"].size(), path);
    }
}

// A fixed vector for the nonce loop in mine(). At a fixed clock the chain
// differs between runs only in hashes: the first two shares draw their
// coinbase nonce at random, and every later share commits to its parent.
// With share 65 put in under a fixed hash, share 66 and the job for share
// 67 are fixed too. Share 67's first nonce hashes above the share target
// (scrypt digest ffff6279... over 0xffff << 240): answer 23, and the next
// nonce mints it.
TEST(DgbOracleVectors, AHashAboveTheShareTargetTakesTheNextNonce)
{
    constexpr uint32_t kT0 = 1798114665u;
    uint256 h65, h66, h67;
    h65.SetHex("4b16c5f9376903b2f72fcaee0faa634cf4d21b23e22a2545a7de39a3fb3b7d46");
    h66.SetHex("6f0ced353d5c95f93ec42c2ca5dbfa6198dcb9cc2aff2220c1340f19f8e4c4b6");
    h67.SetHex("c3863d5ebed175924bdc375d7bb652711cbeb97b01e49ea8385c8121343dd2df");

    OracleRig rig;
    rig.genesis(kT0);
    rig.direct(1);
    for (int i = 2; i <= 65; ++i)
        ASSERT_TRUE(rig.mine(i)) << "share " << i << " was not minted";

    // Share 65 again under the fixed hash, as the tip.
    dgb::ShareType st;
    rig.tracker.chain.get(rig.order.back()).share.invoke([&](auto* s) {
        auto* copy = new std::remove_pointer_t<decltype(s)>(*s);
        copy->m_hash = h65;
        st = copy;
    });
    rig.tracker.add(st);
    rig.order.back() = h65;

    const uint32_t above = rig.above_target;
    ASSERT_TRUE(rig.mine(66)) << "share 66 was not minted";
    EXPECT_EQ(rig.order.back(), h66);
    EXPECT_EQ(rig.above_target, above);           // its first nonce
    ASSERT_TRUE(rig.mine(67)) << "share 67 was not minted";
    EXPECT_EQ(rig.above_target, above + 1);       // 00c0ffee: answer 23
    EXPECT_EQ(rig.order.back(), h67);             // 00c0ffef
}

// The python -> c2pool direction: shares minted by the
// python oracle itself (scripts/dgb_oracle_harness/mint_vectors.py: its own
// generate_transaction / get_share on a genesis-rooted tracker, every payout
// case python accepts) must verify here with python's hash; the mutated ones
// python refuses (a whitespace address, the segwit_data none-value,
// far_share_hash / absheight / abswork, a share sent as type 34) must be
// refused here too. Runs only
// with DGB_ORACLE_PY_VECTORS=<file> (python 2.7 + twisted; not in CI).
TEST(DgbOracleReverse, PythonMintedSharesVerifyHere)
{
    const char* path = std::getenv("DGB_ORACLE_PY_VECTORS");
    if (!path)
        GTEST_SKIP() << "DGB_ORACLE_PY_VECTORS not set (scripts/dgb_oracle_harness/mint_vectors.py writes it)";
    std::ifstream f(path);
    ASSERT_TRUE(f.good()) << path;
    const nlohmann::json v = nlohmann::json::parse(f);
    const auto params = oracle_params();
    dgb::ShareTracker tracker;
    std::map<int, std::vector<nlohmann::json>> negatives;
    for (const auto& n : v["negatives"])
        negatives[n["before"].get<int>()].push_back(n);

    auto load = [](const nlohmann::json& rec) {
        Bytes c = ParseHex(rec["contents"].get<std::string>());
        PackStream ps(c);
        return dgb::load_share(rec["type"].get<int64_t>(), ps, NetService{"oracle", 0});
    };
    // The init phase (the hash), then the full verification a peer runs.
    auto verify = [&](dgb::ShareType& st) {
        uint256 h;
        st.invoke([&](auto* obj) {
            h = dgb::share_init_verify(*obj, params, /*check_pow=*/false);
            obj->m_hash = h;
            const uint256 again = dgb::verify_share(*obj, tracker, params);
            if (again != h)
                throw std::runtime_error("verify_share hash " + again.GetHex() + " != init " + h.GetHex());
        });
        return h;
    };
    int verified = 0, refused = 0, fails = 0;
    for (const auto& rec : v["shares"]) {
        const int i = rec["index"].get<int>();
        for (const auto& n : negatives[i]) {
            std::string why;
            try {
                auto st = load(n);
                verify(st);
            } catch (const std::exception& e) {
                why = e.what();
            }
            // The refusal is the one python gives.
            const std::string name = n["name"].get<std::string>();
            const char* want = name.find("address") != std::string::npos ? "address"
                               : name.find("segwit") != std::string::npos ? "segwit_data"
                               : name.find("obsolete") != std::string::npos ? "obsolete share version"
                                                                          : "share_info invalid";
            if (why.empty()) {
                ADD_FAILURE() << "negative '" << name << "' before share " << i
                              << " passed this node's checks (python: " << n["python_refusal"] << ")";
                ++fails;
            } else if (why.find(want) == std::string::npos) {
                ADD_FAILURE() << "negative '" << name << "' before share " << i << " refused for another reason: "
                              << why << " (want '" << want << "')";
                ++fails;
            } else {
                ++refused;
            }
        }
        try {
            auto st = load(rec);
            const uint256 h = verify(st);
            if (h.GetHex() != rec["hash"].get<std::string>())
                throw std::runtime_error("hash " + h.GetHex() + " != python's " + rec["hash"].get<std::string>());
            tracker.add(st);
            ++verified;
        } catch (const std::exception& e) {
            ADD_FAILURE() << "python share " << i << " (" << rec["address"].get<std::string>()
                          << ") refused here: " << e.what();
            ++fails;
            break;   // the rest build on it
        }
    }
    std::printf("[oracle-reverse] RESULT %s shares=%d/%zu negatives_refused=%d/%zu fails=%d oracle=%s\n",
                fails == 0 ? "PASS" : "FAIL", verified, v["shares"].size(), refused, v["negatives"].size(), fails,
                v.value("oracle", std::string("?")).c_str());
    EXPECT_EQ(fails, 0);
    EXPECT_EQ(static_cast<size_t>(verified), v["shares"].size());
}
