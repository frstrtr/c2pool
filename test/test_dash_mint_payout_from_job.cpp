// SPDX-License-Identifier: AGPL-3.0-or-later
// DASH stratum mint: a share carries the payout its JOB was built with.
//
// The stratum session builds each job's coinbase (and its OP_RETURN ref) for
// the payout the connection has at notify time, and freezes that payout with
// the job (JobEntry -> JobSnapshot::has_payout / payout_script). The login the
// session has at submit time can differ from it:
//   * the job sent on mining.subscribe is built before mining.authorize, with
//     an empty payout, and stays active after the authorize;
//   * a re-authorize between notify and submit changes the login, not the jobs
//     already sent.
// DASHWorkSource::mining_submit hands the mint the job's payout, never one
// re-derived from the submit's username. Rules pinned here:
//   1. a share-arm solve on a job built with an empty payout whose coinbase
//      commits no producer ref is not minted (logged, the submit is still
//      accepted); the block arm still dispatches the block from the job's
//      coinbase and still reaches the mint, with the job's empty payout;
//   2. a job built with an empty payout whose coinbase commits a producer ref
//      (the identity --redistribute froze with the job) still reaches the mint,
//      with the empty payout, so only that frozen identity can key the share;
//   3. a re-authorized connection's old job mints under the old job's payout,
//      and that share is the one its coinbase commits to (real producer job +
//      real mint rebuild: the X11 identity gate passes);
//   4. the normal path (authorize, notify, submit) hands the mint exactly the
//      inputs it got before: the payout is the login's DASH script;
//   5. a job that records no payout decision is not minted on the share arm;
//   6. #961: a foreign-coin login is refused at mining.authorize by DASH's own
//      version bytes, which the work source publishes when the caller does not;
//      a caller's set (at construction or via set_payout_acceptance) is kept
//      and enforced, and an empty set is refused;
//   7. main_dash's binding (fee policy resolved at job build, the identity
//      frozen with the ref kept) credits exactly what it did before: the share
//      is the RESOLVED identity the coinbase committed (owner + split donation
//      for a pre-authorize job; the owner for a --fee roll), whatever payout
//      the seam hands.
// Rules 1, 3 and 6 also run end to end through a real core::StratumServer on
// loopback (subscribe, notify, authorize, re-authorize, submit).
//
// Folded into the test_dash_stratum_work_source target (the #769 rule).

#include <impl/dash/stratum/work_source.hpp>
#include <impl/dash/coin/vendor/bls_mode_guard.hpp>  // one BLS mode per binary
#include <impl/dash/coin/block_producer.hpp>        // coinbase_txid, serialize_header80, target_from_nbits
#include <impl/dash/coinbase_builder.hpp>           // sha256d, be_hex_u32
#include <impl/dash/crypto/hash_x11.hpp>
#include <impl/dash/params.hpp>                     // address_acceptance, make_coin_params
#include <impl/dash/mint_runloop.hpp>               // build_producer_job, mint_from_inputs
#include <impl/dash/share_tracker.hpp>
#include <impl/dash/share_check.hpp>                // pubkey_hash_to_script2

#include <core/address_utils.hpp>
#include <core/stratum_server.hpp>
#include <core/stratum_types.hpp>
#include <core/stratum_username.hpp>           // a login's "/N"
#include <core/stratum_work_source.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>

#include <btclibs/base58.h>                 // EncodeBase58Check
#include <btclibs/util/strencodings.h>      // HexStr, ParseHex

#include <boost/asio.hpp>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace asio = boost::asio;
using tcp  = asio::ip::tcp;
using json = nlohmann::json;
using namespace std::chrono_literals;
using dash::coin::DashWorkData;
using dash::stratum::DASHWorkSource;
using MintShareInputs = DASHWorkSource::MintShareInputs;

std::vector<unsigned char> p2pkh(unsigned char fill)
{
    std::vector<unsigned char> s = {0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

// Base58Check address: version byte || 20 bytes of `fill`. 76 = DASH mainnet
// P2PKH, 16 = DASH mainnet P2SH, 140 = DASH testnet P2PKH, 0 = BTC P2PKH.
std::string address(unsigned char fill, uint8_t version = 76)
{
    std::vector<unsigned char> v = {version};
    v.insert(v.end(), 20, fill);
    return EncodeBase58Check(v);
}

bool contains(const std::vector<unsigned char>& hay, const std::vector<unsigned char>& needle)
{
    return std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end();
}

std::vector<unsigned char> reassemble(const std::string& coinb1, const std::string& en1,
                                      const std::string& en2, const std::string& coinb2)
{
    std::vector<unsigned char> out;
    for (const auto* h : {&coinb1, &en1, &en2, &coinb2}) {
        const auto b = ParseHex(*h);
        out.insert(out.end(), b.begin(), b.end());
    }
    return out;
}

const char* const kPrev = "000000000000000e5a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677b";
constexpr uint32_t kHardBits = 0x1c00ffffu;   // no test solve meets it
constexpr uint32_t kEasyBits = 0x207fffffu;   // about half of all hashes meet it

DashWorkData work_with_bits(uint32_t bits)
{
    DashWorkData w;
    w.m_version = 0x20000000;
    w.m_previous_block.SetHex(kPrev);
    w.m_height         = 2584600u;
    w.m_coinbase_value = 165000000ULL;
    w.m_bits           = bits;
    w.m_curtime        = 1796000000u;
    dash::coin::PackedPayment mn;
    {
        const auto s = p2pkh(0x22);
        mn.payee = "!" + HexStr(std::span<const unsigned char>(s.data(), s.size()));
    }
    mn.amount = 100000000ULL;
    w.m_packed_payments.push_back(mn);
    w.m_payment_amount = mn.amount;
    w.m_tx_data_hex = {"aa01", "bb02"};
    for (const auto& hex : w.m_tx_data_hex) {
        const auto b = ParseHex(hex);
        w.m_tx_hashes.push_back(dash::coinbase::sha256d(std::span<const unsigned char>(b.data(), b.size())));
    }
    return w;
}

// A DASHWorkSource over an unpopulated coin state whose dashd fallback serves
// whatever `work` holds (it may run on the stratum io thread).
struct Source {
    dash::coin::NodeCoinState coin_state;
    std::mutex   mu;
    DashWorkData work;

    void set(DashWorkData w)
    {
        std::lock_guard<std::mutex> lk(mu);
        work = std::move(w);
    }
    std::function<DashWorkData()> fallback()
    {
        return [this]() {
            std::lock_guard<std::mutex> lk(mu);
            return work;
        };
    }
};

// ── A job frozen exactly as core::StratumSession freezes it, plus the miner ─
struct JobView {
    Source src;                                // outlives ws (declared first)
    std::unique_ptr<DASHWorkSource> ws;
    core::stratum::JobSnapshot job;
    uint32_t ntime = 0;
    std::string en1 = "0000000a";
    std::string en2 = "00000002";

    // send_notify_work: build_connection_coinbase_for the connection's payout,
    // then JobEntry -> JobSnapshot (has_payout is set for every job a session
    // builds; payout_script is the payout the coinbase was built with). The
    // share bits are the job's own (a producer job's), else the live ones.
    // `share_diff` is the login's "/N", as send_notify_work hands it over.
    void freeze(const std::vector<unsigned char>& payout, bool has_payout = true,
                const std::optional<double>& share_diff = std::nullopt)
    {
        const auto cbr = ws->build_connection_coinbase_for(core::stratum::PayoutKey{}, uint256::ZERO, en1,
                                                           payout, {}, std::nullopt, share_diff);
        ASSERT_TRUE(cbr.snapshot.has_header);
        job = core::stratum::JobSnapshot{};
        job.coinb1          = cbr.coinb1;
        job.coinb2          = cbr.coinb2;
        job.gbt_prevhash    = cbr.snapshot.gbt_prevhash;
        job.nbits           = cbr.snapshot.block_nbits_hex;
        job.block_nbits     = cbr.snapshot.block_nbits_hex;
        job.version         = cbr.snapshot.header_version;
        job.merkle_branches = cbr.snapshot.merkle_branches;
        job.tx_data         = cbr.snapshot.tx_data;
        job.subsidy         = cbr.snapshot.subsidy;
        job.frozen_ref      = cbr.snapshot.frozen_ref;
        job.share_bits      = cbr.snapshot.frozen_ref.bits ? cbr.snapshot.frozen_ref.bits : kEasyBits;
        job.share_max_bits  = cbr.snapshot.frozen_ref.max_bits ? cbr.snapshot.frozen_ref.max_bits
                                                               : job.share_bits;
        job.has_payout      = has_payout;
        if (has_payout)
            job.payout_script = payout;
        ntime = cbr.snapshot.curtime;
    }

    std::vector<unsigned char> header_for(uint32_t nonce) const
    {
        const auto coinbase = reassemble(job.coinb1, en1, en2, job.coinb2);
        uint256 root = dash::coin::coinbase_txid(coinbase);
        for (const auto& hex : job.merkle_branches) {
            uint256 b;
            const auto bb = ParseHex(hex);
            if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
            unsigned char buf[64];
            std::memcpy(buf, root.data(), 32);
            std::memcpy(buf + 32, b.data(), 32);
            root = dash::coinbase::sha256d(std::span<const unsigned char>(buf, 64));
        }
        uint256 prev;
        prev.SetHex(job.gbt_prevhash.c_str());
        unsigned char hdr[80];
        dash::coin::serialize_header80(hdr, static_cast<int32_t>(job.version), prev, root, ntime,
                                       static_cast<uint32_t>(std::stoul(job.nbits, nullptr, 16)), nonce);
        return std::vector<unsigned char>(hdr, hdr + 80);
    }

    uint256 pow_for(uint32_t nonce) const
    {
        const auto h = header_for(nonce);
        return dash::crypto::hash_x11(h.data(), h.size());
    }

    template <typename Pred>
    uint32_t find_nonce(Pred pred, uint32_t limit = 20000) const
    {
        for (uint32_t n = 0; n < limit; ++n)
            if (pred(pow_for(n))) return n;
        ADD_FAILURE() << "no nonce satisfying the predicate in [0," << limit << ") (share_bits=0x"
                      << std::hex << job.share_bits << " block_nbits=" << job.block_nbits
                      << " frozen_bits=0x" << job.frozen_ref.bits << std::dec << ")";
        return 0;
    }

    // A share-target solve that is not a block (hard block bits).
    uint32_t share_nonce() const
    {
        const uint256 share_t = dash::coin::target_from_nbits(job.share_bits);
        const uint256 block_t = dash::coin::target_from_nbits(
            static_cast<uint32_t>(std::stoul(job.block_nbits, nullptr, 16)));
        // A real producer job's genesis share target can take ~1e5 hashes
        // (test_dash_mint_runloop searches up to 2e6, as here).
        return find_nonce([&](const uint256& p) { return p <= share_t && p > block_t; }, 2000000);
    }

    nlohmann::json submit(const std::string& username, uint32_t nonce)
    {
        return ws->mining_submit(username, "job_1", en1, en2,
                                 dash::coinbase::be_hex_u32(ntime),
                                 dash::coinbase::be_hex_u32(nonce), "rid", {}, &job);
    }
};

// ── Work-source rig: a stub mint that records what the seam hands it ────────
struct Rig : JobView {
    bool block_submitted = false;
    std::vector<unsigned char> block;
    std::vector<MintShareInputs> mints;

    explicit Rig(uint32_t block_bits)
    {
        src.set(work_with_bits(block_bits));
        ws = std::make_unique<DASHWorkSource>(
            src.coin_state, src.fallback(),
            [this](const std::vector<unsigned char>& b, uint32_t, bool) {
                block_submitted = true;
                block = b;
                return true;
            });
        ws->set_mint_share_fn([this](const MintShareInputs& in) -> uint256 {
            mints.push_back(in);
            uint256 h;
            h.SetHex("5151515151515151515151515151515151515151515151515151515151515151");
            return h;
        });
    }
};

// A producer job (the run loop's) whose coinbase commits `ref` and pays
// `identity`: the coinbase another work source builds for that identity, with
// the ref spliced into the OP_RETURN (the 32 bytes before the nonce64 slot).
std::optional<DASHWorkSource::ProducerJob> producer_job_for(
    const DASHWorkSource& side, const std::vector<unsigned char>& identity, const uint256& ref)
{
    const auto cbr = side.build_connection_coinbase(uint256::ZERO, "00000000", identity, {});
    auto b1 = ParseHex(cbr.coinb1);
    const auto b2 = ParseHex(cbr.coinb2);
    if (b1.size() < 32) return std::nullopt;
    std::memcpy(b1.data() + b1.size() - 32, ref.data(), 32);
    DASHWorkSource::ProducerJob pj;
    pj.gentx_bytes = b1;
    pj.nonce64_offset = b1.size();
    pj.gentx_bytes.insert(pj.gentx_bytes.end(), 8, 0x00);
    pj.gentx_bytes.insert(pj.gentx_bytes.end(), b2.begin(), b2.end());
    pj.ref_hash       = ref;
    pj.share_bits     = kEasyBits;
    pj.share_max_bits = kEasyBits;
    return pj;
}

}  // namespace

// ═════════════════════════════════════════════════════════════════════════════
// Rule 1: a job sent before mining.authorize (empty payout, no producer ref),
// submitted after the authorize.
// ═════════════════════════════════════════════════════════════════════════════

TEST(DashMintPayoutFromJob, PreAuthorizeJobShareIsNotMintedUnderTheLogin)
{
    Rig rig(kHardBits);
    rig.freeze({});                                  // notify on subscribe: no login yet
    ASSERT_TRUE(rig.job.has_payout);
    ASSERT_TRUE(rig.job.payout_script.empty());
    const auto login = address(0xaa);                // mining.authorize came after
    ASSERT_FALSE(contains(reassemble(rig.job.coinb1, rig.en1, rig.en2, rig.job.coinb2), p2pkh(0xaa)))
        << "premise: the job's coinbase was built before the login and does not pay it";

    const auto r = rig.submit(login, rig.share_nonce());
    ASSERT_TRUE(r.is_boolean());
    EXPECT_TRUE(r.get<bool>()) << "the submit itself is still accepted";
    EXPECT_FALSE(rig.block_submitted);
    EXPECT_TRUE(rig.mints.empty())
        << "a share minted under the login would not match the job's coinbase commitment";
}

TEST(DashMintPayoutFromJob, PreAuthorizeJobBlockIsSubmittedAndItsShareKeysNoLogin)
{
    Rig rig(kEasyBits);                              // a trivial block target
    rig.freeze({});
    const uint256 block_t = dash::coin::target_from_nbits(kEasyBits);
    const uint32_t nonce = rig.find_nonce([&](const uint256& p) { return p <= block_t; });

    const auto r = rig.submit(address(0xaa), nonce);
    ASSERT_TRUE(r.is_boolean());
    EXPECT_TRUE(r.get<bool>());
    // The block path is unchanged: the block is the job's frozen coinbase.
    ASSERT_TRUE(rig.block_submitted);
    const auto coinbase = reassemble(rig.job.coinb1, rig.en1, rig.en2, rig.job.coinb2);
    ASSERT_GT(rig.block.size(), 81u + coinbase.size());
    EXPECT_TRUE(std::equal(coinbase.begin(), coinbase.end(), rig.block.begin() + 81));
    // The block-winning share still reaches the mint (#887/#889), after the
    // dispatch, with the job's payout: empty, never the login's.
    ASSERT_EQ(rig.mints.size(), 1u);
    EXPECT_TRUE(rig.mints[0].won_block);
    EXPECT_TRUE(rig.mints[0].payout_script.empty());
    EXPECT_NE(rig.mints[0].payout_script, p2pkh(0xaa));
}

// ═════════════════════════════════════════════════════════════════════════════
// Rule 2: an empty-payout job whose coinbase commits a producer ref (the
// --redistribute identity the run loop froze with the job) still mints, keyed
// only on that frozen identity.
// ═════════════════════════════════════════════════════════════════════════════

TEST(DashMintPayoutFromJob, PreAuthorizeProducerJobReachesTheMintWithItsOwnEmptyPayout)
{
    Rig rig(kHardBits);
    DASHWorkSource side(rig.src.coin_state, rig.src.fallback(), {});
    uint256 ref;
    ref.SetHex("7e57000000000000000000000000000000000000000000000000000000000001");
    const auto owner = p2pkh(0x99);                  // the identity --redistribute chose
    rig.ws->set_producer_job_fn(
        [&](const uint256&, const std::vector<unsigned char>& payout, const DashWorkData&,
            const std::optional<double>&) -> std::optional<DASHWorkSource::ProducerJob> {
            if (!payout.empty()) return std::nullopt;
            return producer_job_for(side, owner, ref);
        });
    rig.freeze({});
    const auto coinbase = reassemble(rig.job.coinb1, rig.en1, rig.en2, rig.job.coinb2);
    ASSERT_TRUE(contains(coinbase, owner)) << "premise: the job pays the frozen identity";

    const auto r = rig.submit(address(0xaa), rig.share_nonce());
    ASSERT_TRUE(r.is_boolean());
    EXPECT_TRUE(r.get<bool>());
    ASSERT_EQ(rig.mints.size(), 1u) << "a job that committed an identity is credited, not dropped";
    EXPECT_FALSE(rig.mints[0].won_block);
    EXPECT_EQ(rig.mints[0].ref_hash, ref);
    EXPECT_TRUE(rig.mints[0].payout_script.empty())
        << "only the identity frozen with the ref may key the share, never the login";
}

// ═════════════════════════════════════════════════════════════════════════════
// Rule 3: re-authorize between notify and submit.
// ═════════════════════════════════════════════════════════════════════════════

TEST(DashMintPayoutFromJob, ReauthorizedLoginDoesNotMoveTheOldJobsPayout)
{
    Rig rig(kHardBits);
    rig.freeze(p2pkh(0xaa));                         // authorized as A, job notified
    const auto coinbase = reassemble(rig.job.coinb1, rig.en1, rig.en2, rig.job.coinb2);
    ASSERT_TRUE(contains(coinbase, p2pkh(0xaa)));
    ASSERT_FALSE(contains(coinbase, p2pkh(0xbb)));

    const auto r = rig.submit(address(0xbb), rig.share_nonce());   // re-authorized as B
    ASSERT_TRUE(r.is_boolean());
    EXPECT_TRUE(r.get<bool>());
    ASSERT_EQ(rig.mints.size(), 1u);
    EXPECT_EQ(rig.mints[0].payout_script, p2pkh(0xaa)) << "the share carries the job's payout";
    EXPECT_EQ(rig.mints[0].coinbase_bytes, coinbase);
    uint256 tail;
    const auto b1 = ParseHex(rig.job.coinb1);
    std::memcpy(tail.begin(), b1.data() + b1.size() - 32, 32);
    EXPECT_EQ(rig.mints[0].ref_hash, tail) << "and the job's own ref commitment";
}

// The same, through a REAL producer job and the REAL mint rebuild: the share
// minted for the old job is the share its coinbase commits to (share_info,
// ref and X11 identity all consistent). The binding keys the share on the
// payout the seam hands it (the frozen identity cleared), which is what the
// v37 carrier does and what build_mint_share falls back to.
namespace {

core::CoinParams easy_params()
{
    core::CoinParams p = dash::make_coin_params(false);
    p.max_target.SetHex("00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    return p;
}

DashWorkData real_work()
{
    DashWorkData w;
    w.m_version = 536870912;
    w.m_previous_block.SetHex("5a000000000000000000000000000000000000000000000000000000000000a1");
    w.m_height         = 1000;
    w.m_coinbase_value = 500000000;
    w.m_bits           = 0x1b00ffffu;   // block target far harder than the share target
    w.m_curtime        = 1700000005;
    return w;
}

struct RealMintRig : JobView {
    dash::ShareTracker tracker;
    core::CoinParams params = easy_params();
    std::map<uint256, dash::stratum::FrozenMintJob> registry;   // ref -> frozen job
    std::optional<dash::producer::BuiltShare> minted;
    uint256 seen_ref;
    std::vector<unsigned char> seen_payout;
    int mint_calls = 0;
    uint32_t next_share_nonce = 101;
    // main_dash's wiring when set: the producer job resolves the session
    // payout through the fee policy (roll 0) and the mint keeps the identity
    // frozen with the ref. Unset: no policy, and the mint keys the share on
    // the payout the seam hands it (the frozen identity cleared).
    std::optional<dash::mint::MintFeePolicy> policy;

    RealMintRig()
    {
        tracker.m_coin_params = params;
        src.set(real_work());
        ws = std::make_unique<DASHWorkSource>(src.coin_state, src.fallback(), DASHWorkSource::SubmitBlockFn{});
        ws->set_producer_job_fn(
            [this](const uint256& prev, const std::vector<unsigned char>& payout, const DashWorkData& wd,
                   const std::optional<double>&) -> std::optional<DASHWorkSource::ProducerJob> {
                std::vector<unsigned char> identity = payout;
                uint16_t donation = 0;
                if (policy) {
                    auto id = dash::mint::resolve_mint_identity(*policy, payout, /*roll_x100=*/0);
                    if (!id) return std::nullopt;
                    identity = id->payout_script;
                    donation = id->donation_u16;
                }
                auto built = dash::mint::build_producer_job(tracker.chain, params, prev, identity, wd,
                                                            wd.m_curtime, next_share_nonce++, donation,
                                                            "c2pool");
                if (!built) return std::nullopt;
                registry[built->job.ref_hash] = built->frozen;
                return built->job;
            });
        ws->set_mint_share_fn([this](const MintShareInputs& in) -> uint256 {
            ++mint_calls;
            seen_ref = in.ref_hash;
            seen_payout = in.payout_script;
            auto it = registry.find(in.ref_hash);
            if (it == registry.end()) return uint256();
            dash::stratum::FrozenMintJob frozen = it->second;
            if (!policy)
                frozen.payout_script_override.clear();
            minted = dash::mint::mint_from_inputs(tracker.chain, params, in, frozen);
            return minted ? minted->share.m_hash : uint256();
        });
    }

    // The session's job for `payout`, solved at its share target (not a block).
    uint32_t freeze_and_solve(const std::vector<unsigned char>& payout)
    {
        freeze(payout);
        EXPECT_NE(job.frozen_ref.bits, 0u) << "premise: a producer job";
        return share_nonce();
    }
};

std::vector<unsigned char> pkh_script(unsigned char fill)
{
    return dash::pubkey_hash_to_script2(uint160(std::vector<unsigned char>(20, fill)));
}

// main_dash's fee policy with a node owner: --redistribute split (default),
// and --fee PCT (roll 0 always substitutes when PCT > 0).
dash::mint::MintFeePolicy owner_policy(unsigned char owner_fill, double fee_pct = 0.0)
{
    dash::mint::MintFeePolicy p;
    p.donation_u16       = 66;
    p.node_owner_fee_pct = fee_pct;
    p.node_owner_script  = pkh_script(owner_fill);
    return p;
}

uint160 pkh_of(const std::vector<unsigned char>& p2pkh_script)
{
    return uint160(std::vector<unsigned char>(p2pkh_script.begin() + 3, p2pkh_script.begin() + 23));
}

}  // namespace

TEST(DashMintPayoutFromJob, ReauthorizedConnectionMintsTheShareItsOldJobCommits)
{
    RealMintRig rig;
    const auto a = dash::pubkey_hash_to_script2(uint160(std::vector<unsigned char>(20, 0xaa)));
    const uint32_t nonce = rig.freeze_and_solve(a);  // authorized as A, job notified

    const auto r = rig.submit(address(0xbb), nonce);  // re-authorized as B, then submit
    ASSERT_TRUE(r.is_boolean());
    EXPECT_TRUE(r.get<bool>());
    ASSERT_EQ(rig.mint_calls, 1);
    ASSERT_TRUE(rig.minted.has_value())
        << "the share rebuilt under the login's payout does not reproduce the solved header";
    EXPECT_EQ(rig.minted->share.m_pubkey_hash, pkh_of(a)) << "credited to the job's payout";
    EXPECT_EQ(rig.minted->ref_hash, rig.seen_ref) << "share_info matches the coinbase ref";
    EXPECT_EQ(rig.minted->share.m_hash, rig.pow_for(nonce));
}

// ═════════════════════════════════════════════════════════════════════════════
// Rule 4: the normal path (authorize, notify, submit) is unchanged.
// ═════════════════════════════════════════════════════════════════════════════

TEST(DashMintPayoutFromJob, NormalPathMintInputsAreThoseOfTheLoginDerivation)
{
    for (const uint8_t version : {uint8_t{76}, uint8_t{16}}) {   // DASH P2PKH, DASH P2SH
        Rig rig(kHardBits);
        const auto login = address(0xaa, version);
        // The payout the session builds the job with (send_notify_work).
        const auto& cfg = rig.ws->get_stratum_config();
        const core::CoinAddressAcceptance own{cfg.payout_p2pkh_versions, cfg.payout_p2sh_versions,
                                              cfg.payout_bech32_hrps};
        const auto job_payout = core::accepted_payout_script(login, own);
        // The payout mining_submit derived from the username before this change.
        std::vector<unsigned char> before;
        ASSERT_EQ(core::classify_address_for_coin(login, dash::address_acceptance(false, false), before),
                  core::AddressCoinMatch::Own);
        ASSERT_EQ(job_payout, before) << "the session's job payout is the old submit-time payout";

        rig.freeze(job_payout);
        const uint32_t nonce = rig.share_nonce();
        const auto r = rig.submit(login, nonce);
        ASSERT_TRUE(r.is_boolean());
        EXPECT_TRUE(r.get<bool>());
        ASSERT_EQ(rig.mints.size(), 1u) << "version " << int(version);
        const auto& in = rig.mints[0];
        EXPECT_EQ(in.payout_script, before);
        EXPECT_EQ(in.header_bytes, rig.header_for(nonce));
        EXPECT_EQ(in.coinbase_bytes, reassemble(rig.job.coinb1, rig.en1, rig.en2, rig.job.coinb2));
        EXPECT_EQ(in.subsidy, rig.job.subsidy);
        EXPECT_EQ(in.prev_share_hash, rig.job.prev_share_hash);
        EXPECT_EQ(in.pow_hash, rig.pow_for(nonce));
        ASSERT_EQ(in.merkle_branches.size(), rig.job.merkle_branches.size());
        for (size_t i = 0; i < in.merkle_branches.size(); ++i)
            EXPECT_EQ(HexStr(std::span<const unsigned char>(in.merkle_branches[i].data(), 32)),
                      rig.job.merkle_branches[i]);
        uint256 tail;
        const auto b1 = ParseHex(rig.job.coinb1);
        std::memcpy(tail.begin(), b1.data() + b1.size() - 32, 32);
        EXPECT_EQ(in.ref_hash, tail);
        EXPECT_EQ(in.last_txout_nonce, 0x020000000a000000ULL);   // LE u64 of en1 || en2
        EXPECT_EQ(in.tx_data.get(), rig.job.tx_data.get());
        EXPECT_FALSE(in.won_block);
    }
}

TEST(DashMintPayoutFromJob, NormalPathMintsTheShareTheJobCommits)
{
    RealMintRig rig;
    const auto a = dash::pubkey_hash_to_script2(uint160(std::vector<unsigned char>(20, 0xaa)));
    const uint32_t nonce = rig.freeze_and_solve(a);
    const auto r = rig.submit(address(0xaa), nonce);
    ASSERT_TRUE(r.is_boolean());
    EXPECT_TRUE(r.get<bool>());
    ASSERT_TRUE(rig.minted.has_value());
    EXPECT_EQ(rig.minted->share.m_pubkey_hash, pkh_of(a));
    EXPECT_EQ(rig.minted->ref_hash, rig.seen_ref);
}

// ═════════════════════════════════════════════════════════════════════════════
// main_dash's binding (fee policy resolved at job build, the identity frozen
// with the ref kept at mint): its credits do not change. The seam hands the
// job's session payout; the share is keyed on the RESOLVED identity the
// coinbase committed, which a --fee roll or --redistribute can make the owner.
// ═════════════════════════════════════════════════════════════════════════════

TEST(DashMintPayoutFromJob, MainDashPreAuthorizeSplitJobMintsTheOwnerWithTheSplitDonation)
{
    RealMintRig rig;
    rig.policy = owner_policy(0x99);                    // --redistribute split, owner set
    const uint32_t nonce = rig.freeze_and_solve({});    // the job sent on mining.subscribe
    const auto r = rig.submit(address(0xaa), nonce);    // submitted after authorizing as A
    ASSERT_TRUE(r.is_boolean());
    EXPECT_TRUE(r.get<bool>());
    ASSERT_EQ(rig.mint_calls, 1);
    EXPECT_TRUE(rig.seen_payout.empty()) << "the seam hands the job's session payout, not the login";
    ASSERT_TRUE(rig.minted.has_value()) << "the split job's work is credited";
    EXPECT_EQ(rig.minted->share.m_pubkey_hash, pkh_of(pkh_script(0x99)));
    EXPECT_EQ(rig.minted->share.m_donation, core::kSplitShareDonation);
    EXPECT_EQ(rig.minted->ref_hash, rig.seen_ref);
}

TEST(DashMintPayoutFromJob, MainDashReauthorizeMintsTheJobsResolvedIdentity)
{
    {   // no substitution: A's job, submitted after re-authorizing as B, is A's share
        RealMintRig rig;
        rig.policy = owner_policy(0x99);
        const uint32_t nonce = rig.freeze_and_solve(pkh_script(0xaa));
        const auto r = rig.submit(address(0xbb), nonce);
        ASSERT_TRUE(r.is_boolean());
        EXPECT_TRUE(r.get<bool>());
        EXPECT_EQ(rig.seen_payout, pkh_script(0xaa));
        ASSERT_TRUE(rig.minted.has_value());
        EXPECT_EQ(rig.minted->share.m_pubkey_hash, pkh_of(pkh_script(0xaa)));
        EXPECT_EQ(rig.minted->share.m_donation, 66);
    }
    {   // --fee substitution: A's job resolved to the owner. The seam still hands
        // A (the session payout); the share is the owner's, as the coinbase committed.
        RealMintRig rig;
        rig.policy = owner_policy(0x99, /*fee_pct=*/100.0);
        const uint32_t nonce = rig.freeze_and_solve(pkh_script(0xaa));
        const auto r = rig.submit(address(0xbb), nonce);
        ASSERT_TRUE(r.is_boolean());
        EXPECT_TRUE(r.get<bool>());
        EXPECT_EQ(rig.seen_payout, pkh_script(0xaa))
            << "in.payout_script is the session payout, not the resolved identity";
        ASSERT_TRUE(rig.minted.has_value()) << "the binding keys on the frozen identity";
        EXPECT_EQ(rig.minted->share.m_pubkey_hash, pkh_of(pkh_script(0x99)));
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Rule 5: a job snapshot that records no payout decision.
// ═════════════════════════════════════════════════════════════════════════════

TEST(DashMintPayoutFromJob, JobWithoutPayoutDecisionIsNotMintedOnTheShareArm)
{
    Rig rig(kHardBits);
    rig.freeze(p2pkh(0xaa), /*has_payout=*/false);
    const auto r = rig.submit(address(0xaa), rig.share_nonce());
    ASSERT_TRUE(r.is_boolean());
    EXPECT_TRUE(r.get<bool>());
    EXPECT_TRUE(rig.mints.empty()) << "the payout is never re-derived from the username";
}

// ═════════════════════════════════════════════════════════════════════════════
// End to end: a real core::StratumServer on loopback.
// ═════════════════════════════════════════════════════════════════════════════
namespace {

struct Loopback {
    asio::io_context ioc;
    Source src;
    std::shared_ptr<DASHWorkSource> ws;
    std::unique_ptr<core::StratumServer> server;
    uint16_t port = 0;
    std::mutex mu;
    std::vector<MintShareInputs> mints;

    // The vardiff floor (and the start difficulty) is set below the difficulty
    // of any hash, so the session's vardiff gate never refuses a test solve.
    // `cfg` is the StratumConfig the work source is constructed with;
    // `after_construct` runs before the server starts (a main's wiring).
    bool start(core::stratum::StratumConfig cfg = {},
               const std::function<void(DASHWorkSource&)>& after_construct = {})
    {
        src.set(work_with_bits(kHardBits));
        cfg.min_difficulty = 1e-12;
        ws = std::make_shared<DASHWorkSource>(
            src.coin_state, src.fallback(),
            [](const std::vector<unsigned char>&, uint32_t, bool) { return true; }, cfg, false);
        if (after_construct) after_construct(*ws);
        ws->set_share_target(kEasyBits, kEasyBits);   // the pool-share gate of non-producer jobs
        ws->set_mint_share_fn([this](const MintShareInputs& in) -> uint256 {
            std::lock_guard<std::mutex> lk(mu);
            mints.push_back(in);
            uint256 h;
            h.SetHex("6161616161616161616161616161616161616161616161616161616161616161");
            return h;
        });
        for (uint16_t p = 39911; p < 40011; ++p) {
            auto s = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", p, ws);
            if (s->start()) {
                server = std::move(s);
                port = p;
                break;
            }
        }
        if (!server) return false;
        guard_.emplace(asio::make_work_guard(ioc));
        th_ = std::thread([this] { ioc.run(); });
        return true;
    }

    std::vector<MintShareInputs> minted()
    {
        std::lock_guard<std::mutex> lk(mu);
        return mints;
    }

    ~Loopback()
    {
        if (server) {
            std::promise<void> done;
            asio::post(ioc, [&] { server->stop(); done.set_value(); });
            done.get_future().wait();
        }
        guard_.reset();
        ioc.stop();
        if (th_.joinable()) th_.join();
    }

private:
    std::optional<asio::executor_work_guard<asio::io_context::executor_type>> guard_;
    std::thread th_;
};

class Client {
public:
    Client() : sock_(io_) {}

    bool connect(uint16_t port)
    {
        boost::system::error_code ec;
        sock_.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"), port), ec);
        return !ec;
    }

    void send(const json& j)
    {
        const std::string line = j.dump() + "\n";
        boost::system::error_code ec;
        asio::write(sock_, asio::buffer(line), ec);
    }

    std::optional<json> wait_response(int id, std::chrono::milliseconds timeout = 5000ms)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            auto line = read_line(500ms);
            if (!line) continue;
            json j = json::parse(*line, nullptr, false);
            if (j.is_discarded()) continue;
            record(j);
            if (j.contains("id") && !j["id"].is_null() && j["id"] == id) return j;
        }
        return std::nullopt;
    }

    bool subscribe()
    {
        send({{"id", 1}, {"method", "mining.subscribe"}, {"params", json::array()}});
        auto r = wait_response(1);
        if (!r || !(*r)["result"].is_array() || (*r)["result"].size() < 2) return false;
        extranonce1 = (*r)["result"][1].get<std::string>();
        return true;
    }

    std::optional<json> authorize(int id, const std::string& user, const std::string& password = "x")
    {
        send({{"id", id}, {"method", "mining.authorize"}, {"params", json::array({user, password})}});
        return wait_response(id);
    }

    static bool accepted(const std::optional<json>& r)
    {
        return r && r->contains("result") && r->at("result").is_boolean()
               && r->at("result").get<bool>();
    }

    bool collect_notifies(size_t count, std::chrono::milliseconds timeout = 10000ms)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (notifies.size() < count && std::chrono::steady_clock::now() < deadline) {
            auto line = read_line(500ms);
            if (!line) continue;
            json j = json::parse(*line, nullptr, false);
            if (!j.is_discarded()) record(j);
        }
        return notifies.size() >= count;
    }

    std::optional<json> submit(int id, const json& notify, const std::string& en2, const std::string& nonce)
    {
        send({{"id", id}, {"method", "mining.submit"},
              {"params", json::array({"w", notify[0], en2, notify[7], nonce})}});
        return wait_response(id);
    }

    std::string extranonce1;
    std::vector<json> notifies;   // mining.notify params, in order

private:
    std::optional<std::string> read_line(std::chrono::milliseconds timeout)
    {
        std::optional<std::string> out;
        bool finished = false;
        asio::async_read_until(sock_, buf_, '\n', [&](boost::system::error_code ec, std::size_t) {
            finished = true;
            if (!ec) {
                std::istream is(&buf_);
                std::string line;
                std::getline(is, line);
                out = line;
            }
        });
        io_.restart();
        io_.run_for(timeout);
        if (!finished) {
            boost::system::error_code ec;
            sock_.cancel(ec);
            io_.restart();
            io_.run();
        }
        return out;
    }

    void record(const json& j)
    {
        if (j.contains("method") && j["method"] == "mining.notify" && j.contains("params")
            && j["params"].is_array() && j["params"].size() >= 9)
            notifies.push_back(j["params"]);
    }

    asio::io_context io_;
    tcp::socket sock_;
    asio::streambuf buf_;
};

// A nonce for `notify` whose X11 difficulty clears the pool-share gate (the
// job's share bits, kEasyBits) and not the block target, computed exactly as
// the session's gate does (compute_share_difficulty).
std::string share_solve(const DASHWorkSource& ws, const json& notify, const std::string& en1,
                        const std::string& en2)
{
    std::vector<std::string> branches;
    for (const auto& b : notify[4]) branches.push_back(b.get<std::string>());
    const auto version = static_cast<uint32_t>(std::stoul(notify[5].get<std::string>(), nullptr, 16));
    const double pool  = chain::target_to_difficulty(chain::bits_to_target(kEasyBits));
    const double block = chain::target_to_difficulty(chain::bits_to_target(kHardBits));
    for (uint32_t n = 0; n < 20000; ++n) {
        const std::string nh = dash::coinbase::be_hex_u32(n);
        const double d = ws.compute_share_difficulty(notify[2].get<std::string>(), notify[3].get<std::string>(),
                                                     en1, en2, notify[7].get<std::string>(), nh, version,
                                                     kPrev, notify[6].get<std::string>(), branches);
        if (d >= 4.0 * pool && d < block) return nh;
    }
    ADD_FAILURE() << "no share-target nonce found";
    return {};
}

}  // namespace

// Rule 1 end to end: the job the session sends on mining.subscribe, submitted
// after mining.authorize, mints nothing under the login; the job sent after
// the authorize mints under it.
TEST(DashMintPayoutFromJobStratum, SubscribeJobSubmittedAfterAuthorizeIsNotMintedUnderTheLogin)
{
    Loopback lb;
    ASSERT_TRUE(lb.start());
    Client c;
    ASSERT_TRUE(c.connect(lb.port));
    ASSERT_TRUE(c.subscribe());
    ASSERT_TRUE(c.collect_notifies(1)) << "the session sends work on mining.subscribe";
    const json pre = c.notifies[0];
    ASSERT_TRUE(Client::accepted(c.authorize(2, address(0xaa))));
    ASSERT_TRUE(c.collect_notifies(2)) << "and again after mining.authorize";
    const json post = c.notifies.back();
    ASSERT_NE(pre[0], post[0]);
    ASSERT_FALSE(contains(reassemble(pre[2].get<std::string>(), c.extranonce1, "00000002",
                                     pre[3].get<std::string>()),
                          p2pkh(0xaa)))
        << "premise: the subscribe job was built before the login and does not pay it";

    const auto r1 = c.submit(10, pre, "00000002", share_solve(*lb.ws, pre, c.extranonce1, "00000002"));
    ASSERT_TRUE(Client::accepted(r1)) << (r1 ? r1->dump() : std::string("no reply"));
    EXPECT_TRUE(lb.minted().empty())
        << "the subscribe job's share was minted under the login it was never built for";

    const auto r2 = c.submit(11, post, "00000003", share_solve(*lb.ws, post, c.extranonce1, "00000003"));
    ASSERT_TRUE(Client::accepted(r2)) << (r2 ? r2->dump() : std::string("no reply"));
    const auto m = lb.minted();
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].payout_script, p2pkh(0xaa));
    EXPECT_TRUE(contains(m[0].coinbase_bytes, p2pkh(0xaa)));
}

// Rule 3 end to end: authorize A, job; re-authorize B, job; the A job's share
// carries A (the payout its coinbase pays), the B job's carries B.
TEST(DashMintPayoutFromJobStratum, ReauthorizeKeepsEachJobsOwnPayout)
{
    Loopback lb;
    ASSERT_TRUE(lb.start());
    Client c;
    ASSERT_TRUE(c.connect(lb.port));
    ASSERT_TRUE(c.subscribe());
    ASSERT_TRUE(c.collect_notifies(1));
    ASSERT_TRUE(Client::accepted(c.authorize(2, address(0xaa))));
    ASSERT_TRUE(c.collect_notifies(2));
    const json job_a = c.notifies.back();
    ASSERT_TRUE(Client::accepted(c.authorize(3, address(0xbb))));
    ASSERT_TRUE(c.collect_notifies(3)) << "a re-authorize to another login gets new work";
    const json job_b = c.notifies.back();
    ASSERT_NE(job_a[0], job_b[0]);

    const auto ra = c.submit(10, job_a, "00000002", share_solve(*lb.ws, job_a, c.extranonce1, "00000002"));
    ASSERT_TRUE(Client::accepted(ra)) << (ra ? ra->dump() : std::string("no reply"));
    const auto rb = c.submit(11, job_b, "00000003", share_solve(*lb.ws, job_b, c.extranonce1, "00000003"));
    ASSERT_TRUE(Client::accepted(rb)) << (rb ? rb->dump() : std::string("no reply"));

    const auto m = lb.minted();
    ASSERT_EQ(m.size(), 2u);
    EXPECT_EQ(m[0].payout_script, p2pkh(0xaa)) << "the old job's share follows the old job";
    EXPECT_TRUE(contains(m[0].coinbase_bytes, p2pkh(0xaa)));
    EXPECT_FALSE(contains(m[0].coinbase_bytes, p2pkh(0xbb)));
    EXPECT_EQ(m[1].payout_script, p2pkh(0xbb));
    EXPECT_TRUE(contains(m[1].coinbase_bytes, p2pkh(0xbb)));
}

// Rule 6 (#961): the payout is set at mining.authorize, so that is where a
// foreign-coin address is refused, by DASH's own version bytes, which the work
// source publishes when its caller passes none.
TEST(DashMintPayoutFromJobStratum, ForeignCoinLoginIsRefusedAtAuthorize)
{
    Loopback lb;
    ASSERT_TRUE(lb.start());
    const auto& cfg = lb.ws->get_stratum_config();
    const auto dash_mainnet = dash::address_acceptance(false, false);
    EXPECT_EQ(cfg.payout_p2pkh_versions, dash_mainnet.p2pkh_versions);
    EXPECT_EQ(cfg.payout_p2sh_versions, dash_mainnet.p2sh_versions);
    EXPECT_TRUE(cfg.payout_bech32_hrps.empty());

    Client c;
    ASSERT_TRUE(c.connect(lb.port));
    ASSERT_TRUE(c.subscribe());
    for (const auto& [id, foreign] : std::vector<std::pair<int, std::string>>{
             {2, address(0xaa, 0)},      // a BTC P2PKH
             {3, address(0xaa, 140)}}) { // a DASH testnet P2PKH on a mainnet node
        const auto r = c.authorize(id, foreign);
        ASSERT_TRUE(r.has_value());
        EXPECT_FALSE(Client::accepted(r)) << foreign << " was authorized";
        ASSERT_TRUE(r->contains("error") && r->at("error").is_array()) << r->dump();
        EXPECT_EQ(r->at("error").at(0).get<int>(), 24);
    }
    EXPECT_TRUE(Client::accepted(c.authorize(4, address(0xaa)))) << "a DASH address is accepted";
}

namespace {

// One session's authorize verdicts for a DASH mainnet P2PKH and P2SH login.
struct DoorVerdicts {
    bool p2pkh = false;
    bool p2sh  = false;
    bool btc   = false;
};

DoorVerdicts door_verdicts(Loopback& lb)
{
    DoorVerdicts v;
    Client c;
    if (!c.connect(lb.port) || !c.subscribe()) {
        ADD_FAILURE() << "no stratum session";
        return v;
    }
    v.p2sh  = Client::accepted(c.authorize(2, address(0xaa, 16)));
    v.btc   = Client::accepted(c.authorize(3, address(0xaa, 0)));
    v.p2pkh = Client::accepted(c.authorize(4, address(0xaa, 76)));
    return v;
}

}  // namespace

// A set the caller passes at construction is kept, not replaced by the network
// default: a mainnet work source given P2PKH-only acceptance refuses a DASH
// P2SH login the default set would take.
TEST(DashMintPayoutFromJobStratum, ConstructionAcceptanceSetIsKeptAndEnforced)
{
    core::stratum::StratumConfig given;
    given.payout_p2pkh_versions = {76};
    Loopback lb;
    ASSERT_TRUE(lb.start(given));
    EXPECT_EQ(lb.ws->get_stratum_config().payout_p2pkh_versions, std::vector<uint8_t>{76});
    EXPECT_TRUE(lb.ws->get_stratum_config().payout_p2sh_versions.empty());
    const auto v = door_verdicts(lb);
    EXPECT_FALSE(v.p2sh) << "the caller's set was replaced by the default";
    EXPECT_FALSE(v.btc);
    EXPECT_TRUE(v.p2pkh);
}

// set_payout_acceptance after construction (a main's wiring) overrides the
// constructor's default.
TEST(DashMintPayoutFromJobStratum, SetPayoutAcceptanceOverridesTheDefault)
{
    Loopback lb;
    bool applied = false;
    ASSERT_TRUE(lb.start({}, [&](DASHWorkSource& ws) {
        ASSERT_EQ(ws.get_stratum_config().payout_p2sh_versions, std::vector<uint8_t>{16})
            << "premise: the default takes a DASH P2SH login";
        applied = ws.set_payout_acceptance({76}, {}, {});
    }));
    EXPECT_TRUE(applied);
    EXPECT_TRUE(lb.ws->get_stratum_config().payout_p2sh_versions.empty());
    const auto v = door_verdicts(lb);
    EXPECT_FALSE(v.p2sh) << "set_payout_acceptance did not replace the default";
    EXPECT_TRUE(v.p2pkh);
}

// An empty set is refused and the current one kept: the door can never fall
// back to the chain-agnostic build that accepts any coin's address.
TEST(DashMintPayoutFromJobStratum, SetPayoutAcceptanceRefusesAnEmptySet)
{
    Loopback lb;
    bool applied = true;
    ASSERT_TRUE(lb.start({}, [&](DASHWorkSource& ws) {
        applied = ws.set_payout_acceptance({}, {}, {});
    }));
    EXPECT_FALSE(applied);
    const auto dash_mainnet = dash::address_acceptance(false, false);
    EXPECT_EQ(lb.ws->get_stratum_config().payout_p2pkh_versions, dash_mainnet.p2pkh_versions);
    EXPECT_EQ(lb.ws->get_stratum_config().payout_p2sh_versions, dash_mainnet.p2sh_versions);
    const auto v = door_verdicts(lb);
    EXPECT_FALSE(v.btc) << "an emptied acceptance set let a BTC address through the door";
    EXPECT_TRUE(v.p2pkh);
    EXPECT_TRUE(v.p2sh);
}

// ═════════════════════════════════════════════════════════════════════════════
// The header time of a job (DASHWorkSource::job_time, StratumConfig::
// new_time_per_job). Every job over one template and one best share has the
// same coinbase; only its time can make it new work for a miner that starts
// each job's search from the beginning. Rules pinned here:
//   1. through a real StratumServer, no two jobs of a connection share a
//      header, whoever sent them: refreshes within one second, a job after a
//      difficulty change, the idle repeat;
//   2. the time is all that changes: coinbase, ref and branches of a repeated
//      job are the first one's, as long as the producer job is the same;
//   3. a share found on an earlier job, and a share and a block at a raised
//      time, are accepted, minted and dispatched as the miner solved them;
//   4. mainnet: the clock, never below the template's time or mintime; testnet:
//      never past the last time the template's bits are known to hold for;
//   5. over 40 minutes of sends, a miner that starts over at each job repeats no
//      work; at the template's time it does part of its work twice.
// ═════════════════════════════════════════════════════════════════════════════
namespace {

// The 80-byte header a miner hashes for `notify` at one extranonce2 and nonce.
std::string header_hex(const json& notify, const std::string& en1)
{
    const auto coinbase = reassemble(notify[2].get<std::string>(), en1, "00000002", notify[3].get<std::string>());
    uint256 root = dash::coin::coinbase_txid(coinbase);
    for (const auto& branch : notify[4]) {
        const auto b = ParseHex(branch.get<std::string>());
        unsigned char buf[64];
        std::memcpy(buf, root.data(), 32);
        std::memcpy(buf + 32, b.data(), 32);
        root = dash::coinbase::sha256d(std::span<const unsigned char>(buf, 64));
    }
    uint256 prev;
    prev.SetHex(kPrev);
    const auto u32 = [&](int i) { return static_cast<uint32_t>(std::stoul(notify[i].get<std::string>(), nullptr, 16)); };
    unsigned char hdr[80];
    dash::coin::serialize_header80(hdr, static_cast<int32_t>(u32(5)), prev, root, u32(7), u32(6), 7u);
    return HexStr(std::span<const unsigned char>(hdr, 80));
}

uint32_t ntime_of(const json& notify)
{
    return static_cast<uint32_t>(std::stoul(notify[7].get<std::string>(), nullptr, 16));
}

uint32_t wall_clock() { return static_cast<uint32_t>(std::time(nullptr)); }

}  // namespace

TEST(DashJobTime, NoTwoJobsOfAConnectionShareAHeader)
{
    Loopback lb;
    // The idle repeat every second instead of every 25.
    ASSERT_TRUE(lb.start({}, [](DASHWorkSource& ws) {
        const_cast<core::stratum::StratumConfig&>(ws.get_stratum_config()).keepalive_notify_sec = 1;
    }));
    EXPECT_TRUE(lb.ws->get_stratum_config().new_time_per_job);
    // A pool-share difficulty of 2^-24: the session's difficulty has room to
    // rise from the lowest one that can be sent (2^-32).
    lb.ws->set_share_target(0x1f00ffffu, 0x1f00ffffu);
    Client c;
    ASSERT_TRUE(c.connect(lb.port));
    ASSERT_TRUE(c.subscribe());
    // The lowest start difficulty: a few quick results will raise it.
    ASSERT_TRUE(Client::accepted(c.authorize(2, address(0xaa), "d=0.00000000001")));
    ASSERT_TRUE(c.collect_notifies(2));
    const size_t first = c.notifies.size() - 1;      // the login's first job

    // Refreshes that change nothing, all within one second.
    {
        std::promise<void> done;
        asio::post(lb.ioc, [&] {
            for (int i = 0; i < 4; ++i) lb.server->notify_all();
            done.set_value();
        });
        done.get_future().wait();
    }
    ASSERT_TRUE(c.collect_notifies(first + 5));

    // Difficulty changes: quick results, each on the newest job.
    size_t after_difficulty = 0;
    for (int id = 100; id < 180 && after_difficulty < 1; ++id) {
        const size_t n = c.notifies.size();
        c.submit(id, c.notifies.back(), "00000" + std::to_string(id), "00000001");
        if (c.notifies.size() > n) ++after_difficulty;
    }
    EXPECT_GE(after_difficulty, 1u) << "premise: a difficulty change sent a job";

    // The idle repeat.
    const size_t busy = c.notifies.size();
    ASSERT_TRUE(c.collect_notifies(busy + 3)) << "premise: the idle repeat runs";

    std::set<std::string> headers;
    std::set<std::string> works;
    for (size_t i = first; i < c.notifies.size(); ++i) {
        const json& n = c.notifies[i];
        EXPECT_TRUE(headers.insert(header_hex(n, c.extranonce1)).second)
            << "job " << i - first << " of " << c.notifies.size() - first << " repeats an earlier job's work";
        works.insert(n[1].dump() + n[2].dump() + n[3].dump() + n[4].dump() + n[5].dump() + n[6].dump());
        EXPECT_LE(ntime_of(n), wall_clock() + core::stratum::MAX_JOB_TIME_AHEAD);
        if (i > first) EXPECT_GT(ntime_of(n), ntime_of(c.notifies[i - 1]));
    }
    EXPECT_EQ(works.size(), 1u) << "premise: all of them are one work, but for the time";
}

TEST(DashJobTime, AnEarlierJobsShareIsMintedAfterTwoRepeats)
{
    Loopback lb;
    ASSERT_TRUE(lb.start());
    Client c;
    ASSERT_TRUE(c.connect(lb.port));
    ASSERT_TRUE(c.subscribe());
    ASSERT_TRUE(Client::accepted(c.authorize(2, address(0xaa))));
    ASSERT_TRUE(c.collect_notifies(2));
    const json job = c.notifies.back();
    const size_t n = c.notifies.size();
    {
        std::promise<void> done;
        asio::post(lb.ioc, [&] { lb.server->notify_all(); lb.server->notify_all(); done.set_value(); });
        done.get_future().wait();
    }
    ASSERT_TRUE(c.collect_notifies(n + 2));
    const json last = c.notifies.back();
    ASSERT_GT(ntime_of(last), ntime_of(job));
    int id = 10;
    for (const json& j : {job, last}) {
        const auto r = c.submit(id++, j, "00000002", share_solve(*lb.ws, j, c.extranonce1, "00000002"));
        ASSERT_TRUE(Client::accepted(r)) << (r ? r->dump() : std::string("no reply"));
    }
    const auto m = lb.minted();
    ASSERT_EQ(m.size(), 2u);
    const auto time_in = [](const DASHWorkSource::MintShareInputs& in) {
        uint32_t t = 0;
        if (in.header_bytes.size() == 80) std::memcpy(&t, in.header_bytes.data() + 68, 4);
        return t;
    };
    EXPECT_EQ(time_in(m[0]), ntime_of(job)) << "each share has its own job's time";
    EXPECT_EQ(time_in(m[1]), ntime_of(last));
    EXPECT_EQ(m[0].coinbase_bytes, m[1].coinbase_bytes);
}

// StratumConfig::reject_duplicate_submits, on for DASH: a result sent twice on
// one job is refused the second time [22], counted once and minted once. The
// same extranonce2 and nonce on the connection's next job are another header
// (its time is later) and are taken.
TEST(DashRepeatedResult, TheSecondCopyIsRefusedAndNotMinted)
{
    Loopback lb;
    ASSERT_TRUE(lb.start());
    EXPECT_TRUE(lb.ws->get_stratum_config().reject_duplicate_submits);
    Client c;
    ASSERT_TRUE(c.connect(lb.port));
    ASSERT_TRUE(c.subscribe());
    ASSERT_TRUE(Client::accepted(c.authorize(2, address(0xaa))));
    ASSERT_TRUE(c.collect_notifies(2));
    const json job = c.notifies.back();
    const std::string en2 = "00000002";
    const std::string nonce = share_solve(*lb.ws, job, c.extranonce1, en2);

    const auto first = c.submit(10, job, en2, nonce);
    ASSERT_TRUE(Client::accepted(first)) << (first ? first->dump() : std::string("no reply"));
    ASSERT_EQ(lb.minted().size(), 1u) << "premise: the result makes a share";

    const auto again = c.submit(11, job, en2, nonce);
    ASSERT_TRUE(again.has_value());
    EXPECT_FALSE(Client::accepted(again)) << again->dump();
    ASSERT_TRUE(again->contains("error") && again->at("error").is_array()) << again->dump();
    EXPECT_EQ(again->at("error")[0].get<int>(), 22);
    EXPECT_EQ(lb.minted().size(), 1u) << "the repeat was minted";

    const auto other = c.submit(12, job, "00000003", nonce);
    EXPECT_TRUE(Client::accepted(other)) << "another extranonce2 is another header";

    const size_t n = c.notifies.size();
    {
        std::promise<void> done;
        asio::post(lb.ioc, [&] { lb.server->notify_all(); done.set_value(); });
        done.get_future().wait();
    }
    ASSERT_TRUE(c.collect_notifies(n + 1));
    const json next = c.notifies.back();
    ASSERT_NE(header_hex(next, c.extranonce1), header_hex(job, c.extranonce1));
    const auto on_next = c.submit(13, next, en2, nonce);
    EXPECT_TRUE(Client::accepted(on_next)) << (on_next ? on_next->dump() : std::string("no reply"));
}

// RealMintRig with main_dash's producer job cache: a job is built once per
// (prev share, payout, login "/N") and served again for 30 s.
namespace {

struct CachedMintRig : RealMintRig {
    dash::mint::ProducerJobCache cache;
    int hits = 0, builds = 0;

    CachedMintRig()
    {
        ws->set_producer_job_fn(
            [this](const uint256& prev, const std::vector<unsigned char>& payout, const DashWorkData& wd,
                   const std::optional<double>& share_diff) -> std::optional<DASHWorkSource::ProducerJob> {
                const auto now = std::chrono::steady_clock::now();
                const dash::mint::ProducerJobCache::Key key{prev, payout, share_diff};
                const auto hit = cache.find(key, wd, now);
                if (hit.outcome == dash::mint::ProducerJobCache::Outcome::hit) {
                    ++hits;
                    return hit.build->job;
                }
                ++builds;
                auto built = dash::mint::build_producer_job(tracker.chain, params, prev, payout, wd, wall_clock(),
                                                            next_share_nonce++, 0, "c2pool",
                                                            /*local_hash_rate=*/0.0, /*message_data=*/{}, share_diff);
                if (!built) return std::nullopt;
                registry[built->job.ref_hash] = built->frozen;
                auto shared = std::make_shared<const dash::mint::ProducerJobBuild>(std::move(*built));
                cache.store(key, shared, wd.m_previous_block, wd.m_height, now);
                return shared->job;
            });
    }
};

}  // namespace

// Two jobs out of one producer job (main_dash's cache, within its 30 s), at
// least one second apart: everything but the time is equal, and both mint the
// share their coinbase commits to.
TEST(DashJobTime, OnlyTheTimeOfARepeatedJobChanges)
{
    CachedMintRig rig;
    const auto a = pkh_script(0xaa);
    rig.freeze(a);
    const auto first = rig.job;
    const uint32_t t1 = rig.ntime;
    while (wall_clock() <= t1) std::this_thread::sleep_for(20ms);
    rig.freeze(a);
    const uint32_t t2 = rig.ntime;
    ASSERT_EQ(rig.builds, 1);
    ASSERT_EQ(rig.hits, 1) << "premise: the second job is the cached one";
    EXPECT_GT(t2, t1);
    EXPECT_EQ(rig.job.coinb1, first.coinb1);
    EXPECT_EQ(rig.job.coinb2, first.coinb2);
    EXPECT_EQ(rig.job.frozen_ref.ref_hash, first.frozen_ref.ref_hash);
    EXPECT_EQ(rig.job.merkle_branches, first.merkle_branches);
    EXPECT_EQ(rig.job.share_bits, first.share_bits);

    uint256 hash[2];
    uint32_t share_time[2] = {0, 0};
    for (int i = 0; i < 2; ++i) {
        rig.ntime = i == 0 ? t1 : t2;
        rig.minted.reset();
        const uint32_t nonce = rig.share_nonce();
        const auto r = rig.submit(address(0xaa), nonce);
        ASSERT_TRUE(r.is_boolean() && r.get<bool>());
        ASSERT_TRUE(rig.minted.has_value()) << "the rebuilt share does not reproduce the solved header";
        hash[i] = dash::share_init_verify(rig.minted->share, rig.params, /*check_pow=*/true);
        EXPECT_EQ(hash[i], rig.pow_for(nonce));
        EXPECT_EQ(rig.minted->share.m_min_header.m_timestamp, rig.ntime) << "the header carries the job's time";
        share_time[i] = rig.minted->share.m_timestamp;
    }
    EXPECT_NE(hash[0], hash[1]);
    EXPECT_EQ(share_time[0], share_time[1]) << "the share's own time is committed in the ref and stays";
}

// The same for a login with its own share difficulty ("ADDR/N"): the later time
// and the "/N" do not touch each other. A repeated job is the cached one, with
// the login's share bits and a later time; a login that comes back with another
// N gets a job of its own, and every result, before and after, mints at the
// share bits of the job it was found on.
TEST(DashJobTime, ALoginsShareDifficultyStaysWithItsJobs)
{
    CachedMintRig rig;
    const auto a = pkh_script(0xaa);
    // An easiest share of difficulty 2^-24 (256 hashes), so that a solve takes
    // a few thousand. Both N are inside the band of 30 the chain allows below
    // it: 4 and 8 times as hard.
    rig.params.max_target.SetHex("00" + std::string(62, 'f'));
    rig.tracker.m_coin_params = rig.params;
    const auto n_of = [](std::string login) {
        return core::stratum_username::parse_login(std::move(login)).slash.share_diff;
    };
    const auto n1 = n_of(address(0xaa) + "/2.384185791015625e-07");
    const auto n2 = n_of(address(0xaa) + "/4.76837158203125e-07");
    ASSERT_TRUE(n1.has_value());
    ASSERT_TRUE(n2.has_value());

    rig.freeze(a);
    const uint32_t bits_without = rig.job.share_bits;
    ASSERT_EQ(rig.builds, 1);

    struct Sent {
        core::stratum::JobSnapshot job;
        uint32_t ntime;
    };
    std::vector<Sent> sent;
    const auto send = [&](const std::optional<double>& n) {
        rig.freeze(a, /*has_payout=*/true, n);
        sent.push_back({rig.job, rig.ntime});
    };
    send(n1);
    while (wall_clock() <= sent[0].ntime) std::this_thread::sleep_for(20ms);
    send(n1);
    EXPECT_EQ(rig.builds, 2) << "a \"/N\" login is not served the job of one without it";
    EXPECT_EQ(rig.hits, 1) << "the repeated job is the cached one";
    ASSERT_NE(sent[0].job.share_bits, bits_without) << "premise: the login's \"/N\" sets its job's share bits";
    EXPECT_EQ(sent[1].job.share_bits, sent[0].job.share_bits);
    EXPECT_EQ(sent[1].job.frozen_ref.ref_hash, sent[0].job.frozen_ref.ref_hash);
    EXPECT_EQ(sent[1].job.coinb1, sent[0].job.coinb1);
    EXPECT_EQ(sent[1].job.coinb2, sent[0].job.coinb2);
    EXPECT_GT(sent[1].ntime, sent[0].ntime);

    const auto mint = [&](const Sent& s) {
        rig.job   = s.job;
        rig.ntime = s.ntime;
        rig.minted.reset();
        const uint32_t nonce = rig.share_nonce();
        const auto r = rig.submit(address(0xaa), nonce);
        ASSERT_TRUE(r.is_boolean() && r.get<bool>());
        ASSERT_TRUE(rig.minted.has_value()) << "the rebuilt share does not reproduce the solved header";
        EXPECT_EQ(dash::share_init_verify(rig.minted->share, rig.params, /*check_pow=*/true), rig.pow_for(nonce));
        EXPECT_EQ(rig.minted->share.m_bits, s.job.share_bits) << "the share has its own job's bits";
        EXPECT_EQ(rig.minted->share.m_min_header.m_timestamp, s.ntime) << "and its own job's time";
    };
    {
        SCOPED_TRACE("before the login changes its N");
        mint(sent[0]);
    }

    send(n2);   // the same address logs in again with another N
    EXPECT_EQ(rig.builds, 3) << "another N is another job";
    EXPECT_NE(sent[2].job.share_bits, sent[0].job.share_bits);
    EXPECT_NE(sent[2].job.share_bits, bits_without);
    EXPECT_NE(sent[2].job.frozen_ref.ref_hash, sent[0].job.frozen_ref.ref_hash);
    {
        SCOPED_TRACE("after it, on the job sent before");
        mint(sent[1]);
    }
    {
        SCOPED_TRACE("after it, on the new job");
        mint(sent[2]);
    }
}

TEST(DashJobTime, ABlockAtARaisedTimeIsDispatchedAsSolved)
{
    Rig rig(kEasyBits);                              // a trivial block target
    rig.freeze(p2pkh(0xaa));
    const uint32_t tmpl_time = work_with_bits(kEasyBits).m_curtime;
    ASSERT_GT(rig.ntime, tmpl_time) << "premise: the clock is past the template's time";
    rig.ntime += 3;                                  // the third job within one second
    const uint256 block_t = dash::coin::target_from_nbits(kEasyBits);
    const uint32_t nonce = rig.find_nonce([&](const uint256& p) { return p <= block_t; });
    const auto r = rig.submit(address(0xaa), nonce);
    ASSERT_TRUE(r.is_boolean() && r.get<bool>());
    ASSERT_TRUE(rig.block_submitted);
    // Header || tx count || coinbase || the template's transactions.
    std::vector<unsigned char> want = rig.header_for(nonce);
    const auto txs = work_with_bits(kEasyBits).m_tx_data_hex;
    want.push_back(static_cast<unsigned char>(1 + txs.size()));
    const auto coinbase = reassemble(rig.job.coinb1, rig.en1, rig.en2, rig.job.coinb2);
    want.insert(want.end(), coinbase.begin(), coinbase.end());
    for (const auto& hex : txs) {
        const auto b = ParseHex(hex);
        want.insert(want.end(), b.begin(), b.end());
    }
    EXPECT_EQ(HexStr(rig.block), HexStr(want));
    uint32_t t = 0;
    std::memcpy(&t, rig.block.data() + 68, 4);
    EXPECT_EQ(t, rig.ntime);
}

TEST(DashJobTime, TheClockAndItsLimits)
{
    DashWorkData w;
    w.m_curtime = 1800000000u;
    w.m_mintime = 1799999000u;
    const auto at = [&](uint32_t now, bool testnet) { return DASHWorkSource::job_time(w, now, testnet); };
    // Mainnet: the clock, not below the template's time; no limit.
    EXPECT_EQ(at(1800000025u, false).time, 1800000025u);
    EXPECT_EQ(at(1799999990u, false).time, 1800000000u) << "a clock set back";
    EXPECT_EQ(at(1800009999u, false).bits_hold_until, 0u);
    w.m_mintime = 1800000050u;
    EXPECT_EQ(at(1800000025u, false).time, 1800000050u) << "never below mintime";
    w.m_mintime = 1799999000u;
    // Testnet, bits known for another 90 s.
    w.m_bits_hold_until = 1800000090u;
    EXPECT_EQ(at(1800000025u, true).time, 1800000025u);
    EXPECT_EQ(at(1800000025u, true).bits_hold_until, 1800000090u);
    EXPECT_EQ(at(1800000120u, true).time, 1800000090u);
    EXPECT_EQ(at(1800000120u, false).time, 1800000120u) << "mainnet does not read the limit";
    // Testnet, not known (dashd's template): the template's time.
    w.m_bits_hold_until = 0;
    EXPECT_EQ(at(1800000025u, true).time, 1800000000u);
    EXPECT_EQ(at(1800000025u, true).bits_hold_until, 1800000000u);
}

// 40 minutes of sends to one connection, in tenths of a second, built from the
// rules that cause them: a new best share after 1 to 40 s, else the idle repeat
// 25 s after the last send; a template is kept for up to 30 s. A miner that
// starts every job from the beginning covers the same headers again whenever
// work and time are those of an earlier job.
TEST(DashJobTime, APatternOfSendsRepeatsNoWork)
{
    struct Send { int at_ds; int tmpl_time; int best; };
    std::vector<Send> sends;
    {
        uint32_t x = 1;
        const auto wait = [&] { x = x * 1103515245u + 12345u; return 10 + static_cast<int>((x >> 16) % 391u); };
        int best = 0, tmpl = 0, next_best = wait();
        for (int at = 0; at < 24000;) {
            if (at == next_best) { ++best; tmpl = at; next_best = at + wait(); }
            else if (at - tmpl > 300) tmpl = at;
            sends.push_back({at, tmpl / 10, best});
            at = std::min(next_best, at + 250);
        }
    }
    constexpr uint32_t base = 1800000000u;
    const auto repeated = [&](bool rule) {
        std::map<std::pair<int, uint32_t>, int> covered;   // (best share, time) -> tenths of a second searched
        uint32_t last = 0;
        long total = 0, again = 0;
        for (size_t i = 0; i + 1 < sends.size(); ++i) {
            const uint32_t now = base + static_cast<uint32_t>(sends[i].at_ds / 10);
            DashWorkData w;
            w.m_curtime = base + sends[i].tmpl_time;
            uint32_t t = w.m_curtime;
            if (rule) {
                const auto jt = DASHWorkSource::job_time(w, now, false);
                t = core::stratum::next_job_time(jt.time, last, now, jt.bits_hold_until);
                last = std::max(last, t);
                EXPECT_LE(t, now + core::stratum::MAX_JOB_TIME_AHEAD);
            }
            const int span = sends[i + 1].at_ds - sends[i].at_ds;
            int& have = covered[{sends[i].best, t}];
            total += span;
            again += std::min(span, have);
            have = std::max(have, span);
        }
        return static_cast<double>(again) / static_cast<double>(total);
    };
    EXPECT_GT(repeated(false), 0.1) << "premise: at the template's time part of the work is done twice";
    EXPECT_EQ(repeated(true), 0.0);
}
