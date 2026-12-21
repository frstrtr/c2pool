// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A local DGB share is credited: producer -> job -> submit -> mint round trip
// (rides dgb_work_source_test).
//
// The real producer (build_conn_job_inputs, lifted from main_dgb) builds the
// job's PPLNS inputs at the tracker's tip; the real DGBWorkSource turns them
// into coinb1/coinb2 and freezes the share fields on the job; the miner hashes
// coinb1||en1||en2||coinb2; the real mining_submit hands the mint the mined
// coinbase and the frozen fields; the real mint (mint_local_share_at_frozen_
// version -> create_local_share) records the share. Before the fix the mint
// got neither: it rebuilt the gentx without the miner's extranonce and with a
// submit-time timestamp, so the share never matched the header the miner
// hashed and nothing was credited.
// Pinned:
//   - the minted share hash IS sha256d of the miner's 80-byte header;
//   - a peer re-deriving the share's generation transaction from the share
//     (generate_share_transaction, the verifier) gets the txid of the coinbase
//     the miner hashed, and the share carries the job's frozen fields;
//   - the job classifies with the tracker's share target (frozen bits), not a
//     fallback diff-1, so a submit above it is rejected as low difficulty.
// PoW: classification uses a maximal share target here (a scrypt fixture is
// not steerable) and the mint's self-check runs with an all-zero digest
// (kat_params); everything else is the production path.
// ---------------------------------------------------------------------------

#include <impl/dgb/coin/job_tx_set.hpp>
#include <impl/dgb/conn_job_producer.hpp>
#include <impl/dgb/coin/aux_doge_payout_provider.hpp>
#include "doge_backend_fixture.hpp"
#include "oracle_txset.hpp"
#include <impl/dgb/run_loop_mint.hpp>
#include <impl/dgb/coin/reconstruct_closure.hpp>
#include <impl/dgb/coin/template_capture.hpp>
#include <impl/dgb/coin/template_other_txs.hpp>
#include <impl/dgb/share.hpp>
#include <impl/dgb/share_check.hpp>
#include <impl/dgb/share_tracker.hpp>
#include <impl/dgb/params.hpp>
#include <impl/dgb/config_coin.hpp>
#include <impl/dgb/coin/header_chain.hpp>
#include <impl/dgb/coin/mempool.hpp>
#include <impl/dgb/stratum/work_source.hpp>

#include <core/address_utils.hpp>
#include <core/author_fee.hpp>
#include <core/hash.hpp>
#include <core/stratum_types.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>

#include <btclibs/util/strencodings.h>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <functional>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <span>
#include <stdexcept>
#include <string>
#include <cstring>
#include <type_traits>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

core::CoinParams rt_params()
{
    auto p = dgb::make_coin_params(/*testnet=*/false);
    p.pow_func = [](std::span<const unsigned char>) { return uint256(); };
    return p;
}

const core::SubsidyFunc kRtSubsidy = [](uint32_t h) -> uint64_t { return dgb::CoinParams::subsidy(h); };
constexpr uint32_t kRtBlockHeight = 20000000;

// A genesis-rooted V36 chain of `n` shares, one miner each in turn.
struct RtChain {
    dgb::ShareTracker tracker;
    uint256 tip;
    uint32_t tip_ts = 0;
    explicit RtChain(int n, uint32_t t0)
    {
        uint128 abswork;
        for (int i = 0; i < n; ++i) {
            auto* s = new dgb::MergedMiningShare();
            s->m_hash = uint256(std::vector<unsigned char>(32, static_cast<unsigned char>(0x40 + i)));
            if (i == 0)
                s->m_prev_hash.SetNull();
            else
                s->m_prev_hash = tip;
            s->m_pubkey_hash = uint160(base_uint<160>(Bytes(20, static_cast<unsigned char>(0xa1 + (i % 3)))));
            s->m_pubkey_type = 0;
            s->m_donation = 66;
            s->m_desired_version = 36;
            s->m_bits = 0x1e0fffff;
            s->m_max_bits = 0x1e0fffff;
            s->m_timestamp = t0 + 15u * static_cast<uint32_t>(i);
            s->m_min_header.m_bits = 0x1b0404cb;
            s->m_min_header.m_timestamp = s->m_timestamp;
            s->m_absheight = static_cast<uint32_t>(i + 1);
            abswork = abswork + uint128(chain::target_to_average_attempts(chain::bits_to_target(s->m_bits)).GetLow64());
            s->m_abswork = abswork;
            s->m_subsidy = dgb::CoinParams::subsidy(kRtBlockHeight - 1);
            tip = s->m_hash;
            tip_ts = s->m_timestamp;
            dgb::ShareType st;
            st = s;
            tracker.add(st);
        }
    }
};

Bytes miner_script()
{
    Bytes s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, 0xa1);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

// The miner's login (a DGB mainnet P2PKH "D...") and the job payout script the
// core stratum server builds from it (stratum_server.cpp send_notify_work:
// address_to_script(username_)); mining_submit gets the same username_.
std::string miner_login() { return core::script_to_address(miner_script(), "", 30, 63); }
Bytes stratum_payout(const std::string& login) { return core::address_to_script(login); }

struct RtRig {
    core::CoinParams params = rt_params();
    RtChain chain;
    uint32_t now = 0;   // the producer's clock; 0: 15 s after the tip
    c2pool::dgb::HeaderChain hc;
    dgb::coin::Mempool mempool;
    std::unique_ptr<dgb::stratum::DGBWorkSource> ws;
    int64_t mint_version = 36;
    std::optional<dgb::coin::ConnCoinbasePplnsInputs> last_inputs;
    dgb::stratum::DGBWorkSource::JobBlock last_block;   // what the producer was handed
    std::string tip_bits = "1b0404cb";                   // the template's block bits
    Bytes won_block;                                     // the last won block sent
    nlohmann::json gbt_transactions = nlohmann::json::array();   // digibyted's body
    std::optional<uint64_t> gbt_coinbasevalue;
    Bytes last_payout;                                   // what the producer was handed
    std::vector<std::pair<uint32_t, Bytes>> last_merged;
    uint256 minted;
    std::string gbt_prev = std::string(56, '0') + "0badf00d";   // digibyted's previous block
    uint8_t job_stale_info = 0;                          // the producer's stale_info byte (#2250)
    std::function<uint8_t(const uint256&)> pick_stale_info;   // set: main_dgb's pick, at the job's prev share
    std::optional<dgb::stratum::DGBWorkSource::MintShareInputs> last_mint_in;   // what the mint was handed
    // main_dgb_donation: the producer and the mint take the share donation as
    // main_dgb does (the job's split donation, give_author, the job's mint
    // version: core::job_share_donation); else a fixed 66 on both sides.
    bool main_dgb_donation = false;
    std::optional<double> give_author;                   // --give-author (unset: by share version)

    explicit RtRig(uint32_t t0 = 1795600000u) : chain(12, t0)
    {
        auto submit = [this](const std::vector<unsigned char>& block, uint32_t) -> bool {
            won_block = block;    // a won block's wire bytes
            return false;
        };
        // The DGB block the jobs are for: height 20,000,000 (the coinbase's
        // BIP34 height and its subsidy), header bits 0x1b0404cb.
        hc.set_base_height(kRtBlockHeight);
        ws = std::make_unique<dgb::stratum::DGBWorkSource>(hc, mempool, false, submit, kRtSubsidy);
        ws->set_gbt_tip_fn(gbt_fn());
        ws->set_pplns_inputs_fn([this](const uint256& prev, const std::string&, const Bytes& payout,
                                       const std::vector<std::pair<uint32_t, Bytes>>& merged, const Bytes& aux, const dgb::stratum::DGBWorkSource::JobBlock& block)
                                    -> std::optional<dgb::coin::ConnCoinbasePplnsInputs> {
            dgb::ConnJobRequest req;
            req.prev_share_hash = prev;
            req.payout_script = payout;
            req.merged_addrs = merged;
            req.next_block_height = block.height;   // main_dgb's producer
            req.segwit_data = dgb::coin::segwit_data_of(block.txs());
            req.block_bits = block.bits;
            req.block_value = block.value;
            req.local_hash_rate = block.local_hash_rate;
            req.share_difficulty = block.share_difficulty;
            last_block = block;
            req.now = now ? now : chain.tip_ts + 15;
            if (main_dgb_donation) {   // main_dgb's producer
                req.donation = block.share_donation;
                req.give_author_pct = give_author;
            } else {
                req.donation = 66;
            }
            req.aux_mm_scriptsig = aux;
            req.stale_info = pick_stale_info ? pick_stale_info(prev) : job_stale_info;
            last_payout = payout;
            last_merged = merged;
            last_inputs = dgb::build_conn_job_inputs(chain.tracker, params, req, [this]() {
                return std::pair<int64_t, uint64_t>{mint_version, 36};
            });
            return last_inputs;
        });
        // main_dgb's mint closure: parse the header, mint at the job's frozen fields.
        ws->set_mint_share_fn([this](const dgb::stratum::DGBWorkSource::MintShareInputs& in) -> uint256 {
            last_mint_in = in;
            auto hdr = dgb::parse_min_header_80(in.header_bytes);
            if (!hdr)
                return uint256();
            const uint16_t donation = main_dgb_donation   // main_dgb's mint
                ? core::job_share_donation(in.donation, give_author, in.share_version)
                : uint16_t(66);
            minted = dgb::mint_local_share_at_frozen_version(in, *hdr, chain.tracker, params, donation);
            return minted;
        });
    }

    // digibyted's template: gbt_prev, tip_bits, the body.
    dgb::stratum::DGBWorkSource::GbtTipFn gbt_fn()
    {
        return [this]() -> std::optional<dgb::stratum::DGBWorkSource::GbtTip> {
            dgb::stratum::DGBWorkSource::GbtTip t{gbt_prev, tip_bits, kRtBlockHeight};
            t.transactions = gbt_transactions;
            t.coinbasevalue = gbt_coinbasevalue;
            return t;
        };
    }

    // A new DGB block: digibyted's template is for the block after `prev`
    // (the rebind drops the cached template).
    void new_dgb_block(const std::string& prev)
    {
        gbt_prev = prev;
        ws->set_gbt_tip_fn(gbt_fn());
    }

    // The job core::StratumServer would freeze from this coinbase result
    // (with `payout`: the payout the stratum server committed the job to).
    core::stratum::JobSnapshot job(const core::stratum::CoinbaseResult& cbr, uint32_t share_bits,
                                   const Bytes* payout = nullptr)
    {
        core::stratum::JobSnapshot j;
        if (payout) {
            j.has_payout = true;
            j.payout_script = *payout;
        }
        j.coinb1 = cbr.coinb1;
        j.coinb2 = cbr.coinb2;
        // The header the job carries: the coinbase's own template
        // (snapshot.has_header), as core::StratumServer takes it.
        EXPECT_TRUE(cbr.snapshot.has_header);
        j.gbt_prevhash = cbr.snapshot.gbt_prevhash;
        j.nbits = cbr.snapshot.block_nbits_hex;   // the header's block bits
        j.version = cbr.snapshot.header_version;
        j.share_bits = share_bits;
        j.block_nbits = "03000001";     // no digest is a block: ShareAccept, never WonBlock
        j.prev_share_hash = chain.tip;
        j.subsidy = cbr.snapshot.subsidy;
        j.segwit_active = cbr.snapshot.segwit_active;   // as core copies it to the job
        j.frozen_ref = cbr.snapshot.frozen_ref;
        j.merkle_branches = cbr.snapshot.merkle_branches;   // the job's transactions
        j.tx_data = cbr.snapshot.tx_data;
        j.witness_root = cbr.snapshot.witness_root;
        return j;
    }
};

// The 80-byte header the miner hashed (same assembly as mining_submit).
Bytes miner_header(const core::stratum::JobSnapshot& j, const std::string& en1, const std::string& en2,
                   const std::string& ntime, const std::string& nonce, Bytes* coinbase_out)
{
    Bytes cb = ParseHex(j.coinb1 + en1 + en2 + j.coinb2);
    if (coinbase_out)
        *coinbase_out = cb;
    uint256 txid = Hash(std::span<const unsigned char>(cb.data(), cb.size()));
    for (const auto& b_hex : j.merkle_branches) {   // the job's branches, as the miner ascends them
        uint256 b;
        const auto bb = ParseHex(b_hex);
        std::memcpy(b.begin(), bb.data(), 32);
        txid = Hash(txid, b);
    }
    Bytes h;
    auto u32 = [&h](uint32_t v) { for (int i = 0; i < 4; ++i) h.push_back(static_cast<unsigned char>(v >> (8 * i))); };
    auto be = [](const std::string& s) { return static_cast<uint32_t>(std::stoul(s, nullptr, 16)); };
    u32(j.version);
    auto prev_be = ParseHex(j.gbt_prevhash);
    h.insert(h.end(), prev_be.rbegin(), prev_be.rend());
    h.insert(h.end(), txid.data(), txid.data() + 32);
    u32(be(ntime));
    u32(be(j.nbits));
    u32(be(nonce));
    return h;
}

} // namespace

TEST(DgbMintRoundTrip, JobClassifiesWithTheTrackerShareTarget)
{
    RtRig rig;
    ASSERT_EQ(stratum_payout(miner_login()), miner_script());
    auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(cbr.held);
    ASSERT_FALSE(cbr.coinb1.empty());
    ASSERT_TRUE(rig.last_inputs.has_value());
    // The job freezes the producer's share bits, which are the tracker's
    // share target for the next share at the job's timestamp (no local rate:
    // the job asks for 2**256-1, clipped to the pool target).
    const auto st = rig.chain.tracker.compute_share_target(
        rig.chain.tip, rig.last_inputs->frozen_timestamp, dgb::job_desired_share_target(0.0, 15), rig.mint_version);
    EXPECT_EQ(cbr.snapshot.frozen_ref.bits, st.bits);
    EXPECT_EQ(cbr.snapshot.frozen_ref.max_bits, st.max_bits);
    EXPECT_NE(cbr.snapshot.frozen_ref.bits, 0u) << "a job without frozen bits classifies at diff-1";
    EXPECT_EQ(core::stratum::pool_share_bits(cbr.snapshot.frozen_ref.bits, rig.ws->get_share_bits()), st.bits);

    // At that target a submit whose digest is above it is low difficulty: no mint.
    auto j = rig.job(cbr, core::stratum::pool_share_bits(cbr.snapshot.frozen_ref.bits, 0));
    int rejected = 0;
    for (uint32_t n = 0; n < 4 && rejected == 0; ++n) {
        char nonce[9];
        std::snprintf(nonce, sizeof nonce, "%08x", n);
        auto r = rig.ws->mining_submit(miner_login(), "job", "00000001", "00000002", "6a1b2c3d", nonce, "rid", {}, &j);
        if (r.is_array() && !r.empty() && r[0].is_boolean() && !r[0].get<bool>())
            ++rejected;
    }
    EXPECT_GT(rejected, 0) << "a digest above the real share target was accepted";
    EXPECT_TRUE(rig.minted.IsNull());
}

TEST(DgbMintRoundTrip, MintedShareIsTheHeaderTheMinerHashed)
{
    for (int64_t ver : {int64_t(35), int64_t(36)}) {
        SCOPED_TRACE(ver);
        RtRig rig;
        rig.mint_version = ver;
        auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
        ASSERT_FALSE(cbr.held);
        ASSERT_FALSE(cbr.coinb1.empty());
        EXPECT_EQ(cbr.snapshot.frozen_ref.share_version, ver);

        // Classified as a share (maximal share target; no scrypt fixture).
        auto j = rig.job(cbr, 0x2100ffffu);
        const std::string en1 = "cafef00d", en2 = "0000002a", ntime = "6a1b2c3d", nonce = "00c0ffee";
        Bytes coinbase;
        const Bytes header = miner_header(j, en1, en2, ntime, nonce, &coinbase);
        auto r = rig.ws->mining_submit(miner_login(), "job", en1, en2, ntime, nonce, "rid", {}, &j);
        ASSERT_TRUE(r.is_boolean() && r.get<bool>()) << r.dump();

        // The minted share IS the header the miner hashed.
        ASSERT_FALSE(rig.minted.IsNull()) << "the local share was not credited";
        const uint256 header_hash = Hash(std::span<const unsigned char>(header.data(), header.size()));
        EXPECT_EQ(rig.minted, header_hash);
        ASSERT_TRUE(rig.chain.tracker.chain.contains(rig.minted));

        // A peer re-derives the generation transaction from the share alone and
        // gets the coinbase the miner hashed; the share carries the job's frozen
        // fields.
        const uint256 cb_txid = Hash(std::span<const unsigned char>(coinbase.data(), coinbase.size()));
        rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* s) {
            EXPECT_EQ(s->m_prev_hash, rig.chain.tip);
            EXPECT_EQ(s->m_timestamp, j.frozen_ref.timestamp);
            EXPECT_EQ(s->m_bits, j.frozen_ref.bits);
            EXPECT_EQ(s->m_max_bits, j.frozen_ref.max_bits);
            EXPECT_EQ(s->m_absheight, j.frozen_ref.absheight);
            EXPECT_EQ(s->m_far_share_hash, j.frozen_ref.far_share_hash);
            const uint256 expect_txid = dgb::generate_share_transaction(
                *s, rig.chain.tracker, rig.params, false, core::version_gate::is_v36_active(ver));
            EXPECT_EQ(expect_txid, cb_txid) << "a peer would reject this share (gentx mismatch)";
        });
    }
}

// The pre-fix mint (no mined coinbase, no frozen fields: has_frozen=false) on
// the same submit: the share it records is not the header the miner hashed.
// The job's coinbase claims the subsidy of the BLOCK
// it is for (the template's height), and the PPLNS walk takes that block's
// bits (the share's own header bits, which the verifier and p2pool
// generate_transaction read). Before, the value was subsidy(share absheight)
// (a share height ~20M below the block's: 72,000 DGB claimed on a block worth
// far less, every won block bad-cb-amount) and the walk used the PREV share's
// header bits. Easy template bits make the walk's cap (65535*SPREAD*
// att(block)) bind inside this chain, so a walk at any other bits pays other
// outputs and a peer's re-derived gentx differs.
TEST(DgbMintRoundTrip, CoinbaseClaimsTheBlockSubsidyAndWalksTheJobsBlockBits)
{
    for (int64_t ver : {int64_t(35), int64_t(36)}) {
        SCOPED_TRACE(ver);
        RtRig rig;
        rig.mint_version = ver;
        rig.tip_bits = "207fffff";
        auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
        ASSERT_FALSE(cbr.held);
        ASSERT_TRUE(rig.last_inputs.has_value());
        EXPECT_EQ(rig.last_block.height, kRtBlockHeight);
        EXPECT_EQ(rig.last_block.bits, 0x207fffffu);
        const uint64_t block_subsidy = dgb::CoinParams::subsidy(kRtBlockHeight);
        EXPECT_EQ(cbr.snapshot.subsidy, block_subsidy);
        EXPECT_EQ(rig.last_inputs->subsidy, block_subsidy);
        EXPECT_NE(cbr.snapshot.subsidy, dgb::CoinParams::subsidy(rig.last_inputs->frozen_absheight))
            << "the coinbase claims the subsidy of the share-chain height";
        EXPECT_EQ(cbr.snapshot.block_nbits_hex, "207fffff");

        auto j = rig.job(cbr, 0x2100ffffu);
        const std::string en1 = "cafef00d", en2 = "0000002b", ntime = "6a1b2c3d", nonce = "00c0ffee";
        Bytes coinbase;
        const Bytes header = miner_header(j, en1, en2, ntime, nonce, &coinbase);
        auto r = rig.ws->mining_submit(miner_login(), "job", en1, en2, ntime, nonce, "rid", {}, &j);
        ASSERT_TRUE(r.is_boolean() && r.get<bool>()) << r.dump();
        ASSERT_FALSE(rig.minted.IsNull()) << "the local share was not credited";
        const uint256 cb_txid = Hash(std::span<const unsigned char>(coinbase.data(), coinbase.size()));
        rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* s) {
            EXPECT_EQ(s->m_subsidy, block_subsidy);
            EXPECT_EQ(s->m_min_header.m_bits, 0x207fffffu);
            const uint256 expect_txid = dgb::generate_share_transaction(
                *s, rig.chain.tracker, rig.params, false, core::version_gate::is_v36_active(ver));
            EXPECT_EQ(expect_txid, cb_txid) << "the walk used other block bits than the share's header";
        });
    }
}

TEST(DgbMintRoundTrip, MintWithoutTheMinedCoinbaseAndFrozenFieldsDoesNotCredit)
{
    RtRig rig;
    rig.ws->set_mint_share_fn([&rig](const dgb::stratum::DGBWorkSource::MintShareInputs& got) -> uint256 {
        auto in = got;
        in.actual_coinbase.clear();
        in.has_frozen = false;
        auto hdr = dgb::parse_min_header_80(in.header_bytes);
        if (!hdr)
            return uint256();
        rig.minted = dgb::mint_local_share_at_frozen_version(in, *hdr, rig.chain.tracker, rig.params, 66);
        return rig.minted;
    });
    auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(cbr.coinb1.empty());
    auto j = rig.job(cbr, 0x2100ffffu);
    const std::string en1 = "cafef00d", en2 = "0000002a", ntime = "6a1b2c3d", nonce = "00c0ffee";
    const Bytes header = miner_header(j, en1, en2, ntime, nonce, nullptr);
    (void)rig.ws->mining_submit(miner_login(), "job", en1, en2, ntime, nonce, "rid", {}, &j);
    const uint256 header_hash = Hash(std::span<const unsigned char>(header.data(), header.size()));
    EXPECT_NE(rig.minted, header_hash) << "the old mint path matched the miner's header";
}

// A DGB P2SH "S..." and a "dgb1..." miner are credited: the job payout script
// (core accepted_payout_script, as the stratum server builds it) is the one
// the mint derives from the username, so the round trip matches.
TEST(DgbMintRoundTrip, P2shAndBech32MinersAreCredited)
{
    Bytes key(20, 0x66);
    Bytes p2sh{0xa9, 0x14};
    p2sh.insert(p2sh.end(), key.begin(), key.end());
    p2sh.push_back(0x87);
    Bytes wpkh{0x00, 0x14};
    wpkh.insert(wpkh.end(), key.begin(), key.end());
    const auto acc = dgb::address_acceptance(false, false);
    for (const auto& script : {p2sh, wpkh}) {
        const std::string login = core::script_to_address(script, script.size() == 23 ? "" : "dgb", 30, 63);
        SCOPED_TRACE(login);
        ASSERT_EQ(core::accepted_payout_script(login, acc), script);
        for (int64_t ver : {int64_t(35), int64_t(36)}) {
            SCOPED_TRACE(ver);
            RtRig rig;
            rig.mint_version = ver;
            auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d",
                                                         core::accepted_payout_script(login, acc), {});
            ASSERT_FALSE(cbr.coinb1.empty());
            auto j = rig.job(cbr, 0x2100ffffu);
            const std::string en1 = "cafef00d", en2 = "0000002a", ntime = "6a1b2c3d", nonce = "00c0ffee";
            Bytes coinbase;
            const Bytes header = miner_header(j, en1, en2, ntime, nonce, &coinbase);
            auto r = rig.ws->mining_submit(login, "job", en1, en2, ntime, nonce, "rid", {}, &j);
            ASSERT_TRUE(r.is_boolean() && r.get<bool>()) << r.dump();
            ASSERT_FALSE(rig.minted.IsNull());
            EXPECT_EQ(rig.minted, Hash(std::span<const unsigned char>(header.data(), header.size())));
            const uint256 cb_txid = Hash(std::span<const unsigned char>(coinbase.data(), coinbase.size()));
            rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* s) {
                EXPECT_EQ(dgb::generate_share_transaction(*s, rig.chain.tracker, rig.params, false,
                                                          core::version_gate::is_v36_active(ver)),
                          cb_txid) << "a peer would reject this share (gentx mismatch)";
            });
        }
    }
}

// A v34/v35 share carries its payout as an address string; the verifier reads
// it back with the DGB network's versions, as the oracle does
// (address_to_script2(address, net.PARENT)): "S..." is the P2SH, "dgb1..." the
// witness program, "D..." the P2PKH.
TEST(DgbMintRoundTrip, V35ShareAddressDecodesWithTheDgbNetworkVersions)
{
    Bytes key(20, 0x66);
    Bytes p2pkh{0x76, 0xa9, 0x14};
    p2pkh.insert(p2pkh.end(), key.begin(), key.end());
    p2pkh.push_back(0x88);
    p2pkh.push_back(0xac);
    Bytes p2sh{0xa9, 0x14};
    p2sh.insert(p2sh.end(), key.begin(), key.end());
    p2sh.push_back(0x87);
    Bytes wpkh{0x00, 0x14};
    wpkh.insert(wpkh.end(), key.begin(), key.end());
    for (const auto& script : {p2pkh, p2sh, wpkh}) {
        const std::string addr = core::script_to_address(script, script.size() == 22 ? "dgb" : "", 30, 63);
        SCOPED_TRACE(addr);
        dgb::PaddingBugfixShare s;
        s.m_address.m_data.assign(addr.begin(), addr.end());
        EXPECT_EQ(dgb::get_share_script(&s), script);
    }
}

namespace {

// dgb::NodeImpl's surface for the DOGE payout provider, over the rig's tracker.
struct RtNode {
    dgb::ShareTracker& tracker;
    uint256 best;
    std::shared_mutex mtx;
    struct Guard {
        std::shared_lock<std::shared_mutex> lk;
        dgb::ShareTracker* t;
        explicit operator bool() const { return lk.owns_lock(); }
        dgb::ShareTracker& operator*() { return *t; }
    };
    Guard read_tracker() { return Guard{std::shared_lock<std::shared_mutex>(mtx, std::try_to_lock), &tracker}; }
    uint256 best_share_hash() { return best; }
};

std::string to_hex(const std::vector<unsigned char>& b)
{
    static const char* H = "0123456789abcdef";
    std::string out;
    for (auto c : b) { out += H[c >> 4]; out += H[c & 0xf]; }
    return out;
}

} // namespace

// --merged DOGE on: the DOGE commitment is in the coinbase scriptSig the ref
// commits to, so the local share is still credited and the verifier rebuilds
// the mined coinbase. Before, the commitment was appended after the ref: every
// local share was declined once DOGE was on (the mutant below).
TEST(DgbMintRoundTrip, MergedDogeCommitmentIsInTheRefAndTheShareIsCredited)
{
    for (int64_t ver : {int64_t(35), int64_t(36)}) {
        SCOPED_TRACE(ver);
        RtRig rig;
        rig.mint_version = ver;
        RtNode node{rig.chain.tracker, rig.chain.tip};
        boost::asio::io_context ioc;
        dgb_test::MergedMiningManager mm(ioc);
        dgb_test::add_doge(mm);
        rig.ws->set_merged_mining_manager(&mm);
        ASSERT_TRUE(dgb::coin::wire_doge_merged_payouts(&mm, node, rig.ws.get()));
        mm.refresh_aux_work();
        const auto commitment = mm.get_cached_header_infos_and_commitment().second;
        ASSERT_EQ(commitment.size(), 44u);

        auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
        ASSERT_FALSE(cbr.coinb1.empty());
        EXPECT_NE((cbr.coinb1 + cbr.coinb2).find("2c" + to_hex(std::vector<unsigned char>(commitment.begin(), commitment.end()))),
                  std::string::npos) << "the DGB coinbase does not commit to the DOGE block";
        ASSERT_TRUE(rig.last_inputs.has_value());

        auto j = rig.job(cbr, 0x2100ffffu);
        const std::string en1 = "cafef00d", en2 = "0000002a", ntime = "6a1b2c3d", nonce = "00c0ffee";
        Bytes coinbase;
        const Bytes header = miner_header(j, en1, en2, ntime, nonce, &coinbase);
        auto r = rig.ws->mining_submit(miner_login(), "job", en1, en2, ntime, nonce, "rid", {}, &j);
        ASSERT_TRUE(r.is_boolean() && r.get<bool>()) << r.dump();
        ASSERT_FALSE(rig.minted.IsNull()) << "the local share was not credited with DOGE on";
        EXPECT_EQ(rig.minted, Hash(std::span<const unsigned char>(header.data(), header.size())));
        const uint256 cb_txid = Hash(std::span<const unsigned char>(coinbase.data(), coinbase.size()));
        rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* s) {
            EXPECT_EQ(dgb::generate_share_transaction(*s, rig.chain.tracker, rig.params, false,
                                                      core::version_gate::is_v36_active(ver)),
                      cb_txid) << "a peer would reject this share (gentx mismatch)";
        });
    }
}

// The pre-fix order: the producer builds the ref without the commitment and
// the commitment is appended to the scriptSig afterwards. The share does not
// match the coinbase the miner hashed.
TEST(DgbMintRoundTrip, CommitmentAppendedAfterTheRefIsNotCredited)
{
    RtRig rig;
    RtNode node{rig.chain.tracker, rig.chain.tip};
    boost::asio::io_context ioc;
    dgb_test::MergedMiningManager mm(ioc);
    dgb_test::add_doge(mm);
    ASSERT_TRUE(dgb::coin::wire_doge_merged_payouts(&mm, node, rig.ws.get()));
    mm.refresh_aux_work();
    const auto commitment = mm.get_cached_header_infos_and_commitment().second;
    ASSERT_EQ(commitment.size(), 44u);
    Bytes tagged{0x2c};
    tagged.insert(tagged.end(), commitment.begin(), commitment.end());
    // Producer without the commitment, then the old late splice.
    rig.ws->set_pplns_inputs_fn([&rig, tagged](const uint256& prev, const std::string&, const Bytes& payout,
                                               const std::vector<std::pair<uint32_t, Bytes>>& merged, const Bytes&, const dgb::stratum::DGBWorkSource::JobBlock& block)
                                    -> std::optional<dgb::coin::ConnCoinbasePplnsInputs> {
        dgb::ConnJobRequest req;
        req.prev_share_hash = prev;
        req.payout_script = payout;
        req.merged_addrs = merged;
        req.next_block_height = block.height;   // the job template's block
        req.segwit_data = dgb::coin::segwit_data_of(block.txs());   // main_dgb's producer
        req.block_bits = block.bits;
        req.block_value = block.value;
        req.local_hash_rate = block.local_hash_rate;
        req.share_difficulty = block.share_difficulty;
        req.now = rig.chain.tip_ts + 15;
        req.donation = 66;
        auto in = dgb::build_conn_job_inputs(rig.chain.tracker, rig.params, req, []() {
            return std::pair<int64_t, uint64_t>{36, 36};
        });
        if (in)
            in->aux_mm_commitment = tagged;
        return in;
    });
    auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(cbr.coinb1.empty());
    auto j = rig.job(cbr, 0x2100ffffu);
    const std::string en1 = "cafef00d", en2 = "0000002a", ntime = "6a1b2c3d", nonce = "00c0ffee";
    Bytes coinbase;
    (void)miner_header(j, en1, en2, ntime, nonce, &coinbase);
    (void)rig.ws->mining_submit(miner_login(), "job", en1, en2, ntime, nonce, "rid", {}, &j);
    const uint256 cb_txid = Hash(std::span<const unsigned char>(coinbase.data(), coinbase.size()));
    bool matched = false;
    if (!rig.minted.IsNull() && rig.chain.tracker.chain.contains(rig.minted))
        rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* s) {
            matched = dgb::generate_share_transaction(*s, rig.chain.tracker, rig.params, false, true) == cb_txid;
        });
    EXPECT_FALSE(matched) << "the late splice matched the share's ref";
}

namespace {

// Submits one share on `j` for `login`; returns the minted share's merged
// addresses and payout script (the share must exist).
struct Minted {
    bool ok = false;
    std::vector<std::pair<uint32_t, Bytes>> merged;
    bool gentx_ok = false;
};

Minted submit_and_read(RtRig& rig, core::stratum::JobSnapshot& j, const std::string& login,
                       const std::map<uint32_t, Bytes>& job_merged, int64_t ver)
{
    Minted m;
    const std::string en1 = "cafef00d", en2 = "0000002a", ntime = "6a1b2c3d", nonce = "00c0ffee";
    Bytes coinbase;
    const Bytes header = miner_header(j, en1, en2, ntime, nonce, &coinbase);
    auto r = rig.ws->mining_submit(login, "job", en1, en2, ntime, nonce, "rid", job_merged, &j);
    if (!(r.is_boolean() && r.get<bool>()) || rig.minted.IsNull())
        return m;
    if (rig.minted != Hash(std::span<const unsigned char>(header.data(), header.size())))
        return m;
    m.ok = true;
    const uint256 cb_txid = Hash(std::span<const unsigned char>(coinbase.data(), coinbase.size()));
    rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* s) {
        if constexpr (requires { s->m_merged_addresses; })
            for (const auto& e : s->m_merged_addresses)
                m.merged.emplace_back(e.m_chain_id, e.m_script.m_data);
        m.gentx_ok = dgb::generate_share_transaction(*s, rig.chain.tracker, rig.params, false,
                                                     core::version_gate::is_v36_active(ver)) == cb_txid;
    });
    return m;
}

Bytes doge_x() { Bytes s{0x76, 0xa9, 0x14}; s.insert(s.end(), 20, 0x5c); s.push_back(0x88); s.push_back(0xac); return s; }

} // namespace

// An explicit DOGE address reaches the share: the job's merged scripts are the
// ones the mint stamps (V36 merged_addresses), and the share still matches.
TEST(DgbMintRoundTrip, ExplicitDogeAddressReachesTheShare)
{
    for (int64_t ver : {int64_t(35), int64_t(36)}) {
        SCOPED_TRACE(ver);
        RtRig rig;
        rig.mint_version = ver;
        const Bytes payout = stratum_payout(miner_login());
        const std::vector<std::pair<uint32_t, Bytes>> merged{{98, doge_x()}};
        auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", payout, merged);
        ASSERT_FALSE(cbr.coinb1.empty());
        EXPECT_EQ(rig.last_merged, merged);
        auto j = rig.job(cbr, 0x2100ffffu, &payout);
        const auto m = submit_and_read(rig, j, miner_login(), {{98, doge_x()}}, ver);
        ASSERT_TRUE(m.ok) << "the local share was not credited";
        EXPECT_TRUE(m.gentx_ok) << "a peer would reject this share";
        if (ver >= 36)
            EXPECT_EQ(m.merged, merged) << "the explicit DOGE address did not reach the share";
    }
}

// A node-fee job (the owner's payout substituted) carries the owner's merged
// scripts, never the miner's: else the tracker would tie the owner's parent
// script to the miner's DOGE script for every owner share.
TEST(DgbMintRoundTrip, NodeFeeJobCarriesTheOwnersMergedScripts)
{
    Bytes owner{0x76, 0xa9, 0x14};
    owner.insert(owner.end(), 20, 0x0e);
    owner.push_back(0x88);
    owner.push_back(0xac);
    const Bytes owner_doge = owner;   // the owner's key as a DOGE P2PKH
    for (bool with_owner_merged : {true, false}) {
        SCOPED_TRACE(with_owner_merged);
        RtRig rig;
        rig.ws->set_node_owner_fee(100.0, owner);
        if (with_owner_merged)
            rig.ws->set_owner_merged_scripts({{98, owner_doge}});
        const Bytes payout = stratum_payout(miner_login());
        const std::vector<std::pair<uint32_t, Bytes>> miner_merged{{98, doge_x()}};
        auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", payout, miner_merged);
        ASSERT_FALSE(cbr.coinb1.empty());
        ASSERT_EQ(rig.last_payout, owner) << "not a node-fee job";
        const std::vector<std::pair<uint32_t, Bytes>> want =
            with_owner_merged ? std::vector<std::pair<uint32_t, Bytes>>{{98, owner_doge}}
                              : std::vector<std::pair<uint32_t, Bytes>>{};
        EXPECT_EQ(rig.last_merged, want);
        auto j = rig.job(cbr, 0x2100ffffu, &payout);
        const auto m = submit_and_read(rig, j, miner_login(), {{98, doge_x()}}, 36);
        ASSERT_TRUE(m.ok);
        EXPECT_TRUE(m.gentx_ok);
        EXPECT_EQ(m.merged, want) << "the miner's DOGE address landed on the owner's share";
    }
}

// A login whose primary is a configured merged chain's address (Case 5, a
// DOGE "A..."): the job pays its key on DGB, and the mint now uses the job's
// payout, so the share is credited (DGB's own classification rejected it).
TEST(DgbMintRoundTrip, DogePrimaryLoginIsCreditedFromTheJobPayout)
{
    Bytes doge_p2sh{0xa9, 0x14};
    doge_p2sh.insert(doge_p2sh.end(), 20, 0x2d);
    doge_p2sh.push_back(0x87);
    const std::string login = core::script_to_address(doge_p2sh, "", 30, 22);
    const Bytes payout = core::address_to_script(login);   // what the stratum server builds for it
    ASSERT_EQ(payout, doge_p2sh);
    RtRig rig;
    auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", payout, {});
    ASSERT_FALSE(cbr.coinb1.empty());
    auto j = rig.job(cbr, 0x2100ffffu, &payout);
    const auto m = submit_and_read(rig, j, login, {}, 36);
    ASSERT_TRUE(m.ok) << "the DOGE-primary login was not credited";
    EXPECT_TRUE(m.gentx_ok);
}

// Reviving a dormant chain: the first share minted on a ~90-day-old tip. The
// producer's clock is today; the share's timestamp is "now" (after the old
// tip, so no clip), absheight/abswork follow the tip, and the share target
// moves at most 10% from the tip's max target (p2pool's retarget clamp) and
// never above the network's maximum. The round trip still matches.
TEST(DgbMintRoundTrip, FirstShareOnANinetyDayOldTip)
{
    const uint32_t today = static_cast<uint32_t>(std::time(nullptr));
    for (int64_t ver : {int64_t(35), int64_t(36)}) {
        SCOPED_TRACE(ver);
        RtRig rig(today - 90u * 86400u);
        rig.mint_version = ver;
        rig.now = today;
        const Bytes payout = stratum_payout(miner_login());
        auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", payout, {});
        ASSERT_FALSE(cbr.coinb1.empty());
        const auto& f = cbr.snapshot.frozen_ref;
        EXPECT_EQ(f.timestamp, today);
        uint32_t tip_absheight = 0, tip_max_bits = 0;
        uint128 tip_abswork;
        rig.chain.tracker.chain.get(rig.chain.tip).share.invoke([&](auto* s) {
            tip_absheight = s->m_absheight;
            tip_abswork = s->m_abswork;
            tip_max_bits = s->m_max_bits;
        });
        EXPECT_EQ(f.absheight, tip_absheight + 1);
        EXPECT_GT(f.abswork, tip_abswork);
        const uint256 prev_max = chain::bits_to_target(tip_max_bits);
        const uint256 new_max = chain::bits_to_target(f.max_bits);
        EXPECT_LE(new_max, prev_max * 11 / 10) << "the share target jumped more than the clamp";
        EXPECT_GE(new_max, prev_max * 9 / 10);
        EXPECT_LE(new_max, rig.params.max_target) << "above the network's maximum share target";
        EXPECT_LE(chain::bits_to_target(f.bits), new_max);

        auto j = rig.job(cbr, 0x2100ffffu, &payout);
        const auto m = submit_and_read(rig, j, miner_login(), {}, ver);
        ASSERT_TRUE(m.ok) << "the first share on the old tip was not credited";
        EXPECT_TRUE(m.gentx_ok) << "a peer would reject it";
    }
}

// V35 is segwit-activated on the python network
// (SEGWIT_ACTIVATION_VERSION 35). Every V35 share carries segwit_data and its
// generation transaction starts with the P2Pool witness commitment; a DGB job
// carries no transactions, so segwit_data is {[], 0, root 0} and the
// commitment is SHA256d(0^32 || '[P2Pool]'*4). The literal below was computed
// independently (hashlib). Before, c2pool's V35 job had no commitment and its
// share serialized {[], 0, 0}, which python reads as PRESENT (its none-value
// root is 2**256-1) and then expects the commitment: every share failed.
TEST(DgbMintRoundTrip, V35JobCarriesTheP2PoolWitnessCommitment)
{
    const std::string kCommit = "6a24aa21a9ed92ac07c7b9e008effde0e4753064f2328b1c8cd3d0b488f4bf1bba8cb9338c36";
    RtRig rig;
    rig.mint_version = 35;
    auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(cbr.held);
    const std::string cb = cbr.coinb1 + cbr.coinb2;
    const auto at = cb.find(std::string("0000000000000000") + "26" + kCommit);
    ASSERT_NE(at, std::string::npos) << "the V35 coinbase has no P2Pool witness commitment";
    const auto miner = cb.find(HexStr(Span<const unsigned char>(miner_script().data(), miner_script().size())));
    ASSERT_NE(miner, std::string::npos);
    EXPECT_LT(at, miner) << "the commitment is not the first output";

    auto j = rig.job(cbr, 0x2100ffffu);
    const std::string en1 = "cafef00d", en2 = "0000002c", ntime = "6a1b2c3d", nonce = "00c0ffee";
    Bytes coinbase;
    (void)miner_header(j, en1, en2, ntime, nonce, &coinbase);
    auto r = rig.ws->mining_submit(miner_login(), "job", en1, en2, ntime, nonce, "rid", {}, &j);
    ASSERT_TRUE(r.is_boolean() && r.get<bool>()) << r.dump();
    ASSERT_FALSE(rig.minted.IsNull());
    const uint256 cb_txid = Hash(std::span<const unsigned char>(coinbase.data(), coinbase.size()));
    rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* s) {
        using S = std::remove_pointer_t<decltype(s)>;
        if constexpr (S::version == 35) {
            ASSERT_TRUE(s->m_segwit_data.has_value()) << "a V35 share without segwit_data fails in python";
            EXPECT_TRUE(s->m_segwit_data->m_txid_merkle_link.m_branch.empty());
            EXPECT_TRUE(s->m_segwit_data->m_wtxid_merkle_root.IsNull());
            // It survives the wire: present, not python's none-value.
            dgb::ShareType st;
            st = new S(*s);
            auto ps = pack(st);
            auto back = dgb::ShareType::load(35, ps);
            back.invoke([&](auto* b) {
                if constexpr (requires { b->m_segwit_data; })
                    EXPECT_TRUE(b->m_segwit_data.has_value()) << "segwit_data read back as absent";
            });
            EXPECT_EQ(dgb::generate_share_transaction(*s, rig.chain.tracker, rig.params, false, false), cb_txid)
                << "the share's generation transaction is not the coinbase the miner hashed";
        } else {
            ADD_FAILURE() << "not a V35 share";
        }
    });
}

TEST(DgbMintRoundTrip, V35ShareWithoutSegwitDataIsRejected)
{
    const auto params = rt_params();
    dgb::PaddingBugfixShare s;
    s.m_coinbase.m_data = {0x03, 0x01, 0x02, 0x03};
    const std::string a = miner_login();
    s.m_address.m_data.assign(a.begin(), a.end());
    s.m_segwit_data.reset();
    EXPECT_THROW(dgb::share_init_verify(s, params, /*check_pow=*/false), std::invalid_argument);
}

// #5, the won block: a V35 coinbase carries the P2Pool witness commitment, so
// its won block is sent in witness form, and Core's CheckWitnessMalleation
// must accept it: the coinbase witness is one 32-byte item, and SHA256d(the
// block's witness merkle root || that item) equals the commitment output's 32
// bytes. Recomputed here from the serialized block the work source sent (a
// coinbase-only block: its witness root is the coinbase's wtxid, 0).
TEST(DgbMintRoundTrip, WonV35BlockPassesTheWitnessCommitmentCheck)
{
    RtRig rig;
    rig.mint_version = 35;
    auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(cbr.held);
    EXPECT_TRUE(cbr.snapshot.segwit_active) << "a committed coinbase must be served as a segwit coinbase";
    auto j = rig.job(cbr, 0x2100ffffu);
    j.block_nbits = "2100ffff";   // every hash is a block
    const std::string en1 = "cafef00d", en2 = "0000002d", ntime = "6a1b2c3d", nonce = "00c0ffee";
    (void)rig.ws->mining_submit(miner_login(), "job", en1, en2, ntime, nonce, "rid", {}, &j);
    const Bytes& b = rig.won_block;
    ASSERT_GT(b.size(), 80u + 1u + 4u + 2u + 34u + 4u) << "no won block was sent";
    ASSERT_EQ(b[80], 0x01) << "a coinbase-only block";
    const size_t cb = 81;
    ASSERT_EQ(b[cb + 4], 0x00) << "not in witness form (marker)";
    ASSERT_EQ(b[cb + 5], 0x01) << "not in witness form (flag)";
    // The coinbase witness: one 32-byte item right before the locktime.
    const size_t wit = b.size() - 4 - 34;
    ASSERT_EQ(b[wit], 0x01);
    ASSERT_EQ(b[wit + 1], 0x20);
    const Bytes reserved(b.begin() + static_cast<std::ptrdiff_t>(wit + 2),
                         b.begin() + static_cast<std::ptrdiff_t>(wit + 34));
    // The commitment output.
    const Bytes prefix{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
    auto it = std::search(b.begin() + static_cast<std::ptrdiff_t>(cb), b.end(), prefix.begin(), prefix.end());
    ASSERT_NE(it, b.end()) << "no witness commitment output";
    const Bytes commitment(it + 6, it + 38);
    // CheckWitnessMalleation: SHA256d(witness root || reserved value).
    auto recompute = [](const Bytes& reserved_value) {
        Bytes pre(32, 0x00);   // the witness merkle root of a coinbase-only block
        pre.insert(pre.end(), reserved_value.begin(), reserved_value.end());
        const uint256 h = Hash(std::span<const unsigned char>(pre.data(), pre.size()));
        return Bytes(h.data(), h.data() + 32);
    };
    EXPECT_EQ(recompute(reserved), commitment) << "the witness commitment does not verify";
    EXPECT_NE(recompute(Bytes(32, 0x00)), commitment) << "the check cannot tell the reserved values apart";
}

// VARDIFF item 1 (C2POOL, vs kr1z1s p2pool-dgb-scrypt work.py get_work): a
// job asks for the share target 2**256-1, capped so one address makes at most
// ~1.67% of the pool's shares (its local rate * SHARE_PERIOD / 0.0167
// attempts); compute_share_target clips it to [pool/30, pool]. Before, the
// job asked for the BLOCK target: pool/30 whenever the block was more than 30x
// harder, every share 30x heavier than python's. The rate is the login key's
// (build_connection_coinbase_for), not the job payout's.
TEST(DgbMintRoundTrip, ShareTargetIsThePoolTargetCappedPerAddress)
{
    RtRig rig;
    rig.tip_bits = "1a00ffff";   // a hard block: the old desired clipped to pool/30
    auto plain = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(plain.held);
    EXPECT_EQ(rig.last_block.local_hash_rate, 0.0);
    const uint32_t ts = rig.last_inputs->frozen_timestamp;
    const auto pool = rig.chain.tracker.compute_share_target(rig.chain.tip, ts, dgb::job_desired_share_target(0.0, 15), 36);
    EXPECT_EQ(plain.snapshot.frozen_ref.bits, plain.snapshot.frozen_ref.max_bits)
        << "with no local rate the share target is the pool target";
    EXPECT_EQ(plain.snapshot.frozen_ref.bits, pool.bits);
    const auto old = rig.chain.tracker.compute_share_target(rig.chain.tip, ts, chain::bits_to_target(0x1a00ffff), 36);
    EXPECT_NE(plain.snapshot.frozen_ref.bits, old.bits) << "still the block-target (pool/30) share";

    // A login with a local rate: the 1.67% cap, inside [pool/30, pool].
    core::stratum::PayoutKey key{};
    key.fill(0xa1);
    const double rate = 4670.0;   // attempts/s: cap ~ 2**256 / (rate*15/0.0167) ~ pool/4
    rig.ws->set_local_rate_fn([key, rate](const core::stratum::PayoutKey& k) { return k == key ? rate : 0.0; });
    auto capped = rig.ws->build_connection_coinbase_for(key, rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(capped.held);
    EXPECT_EQ(rig.last_block.local_hash_rate, rate) << "the login's rate did not reach the producer";
    const uint256 cap = dgb::average_attempts_to_target(rate * 15 / 0.0167);
    const auto want = rig.chain.tracker.compute_share_target(rig.chain.tip, rig.last_inputs->frozen_timestamp, cap, 36);
    EXPECT_EQ(capped.snapshot.frozen_ref.bits, want.bits);
    EXPECT_NE(capped.snapshot.frozen_ref.bits, plain.snapshot.frozen_ref.bits) << "the cap did not apply";
    EXPECT_EQ(capped.snapshot.frozen_ref.max_bits, plain.snapshot.frozen_ref.max_bits);

    // Another login (no rate) keeps the pool target.
    core::stratum::PayoutKey other{};
    other.fill(0x07);
    auto other_job = rig.ws->build_connection_coinbase_for(other, rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    EXPECT_EQ(other_job.snapshot.frozen_ref.bits, plain.snapshot.frozen_ref.bits);

    // A huge rate: clipped at pool/30, never harder.
    rig.ws->set_local_rate_fn([](const core::stratum::PayoutKey&) { return 1e15; });
    auto huge = rig.ws->build_connection_coinbase_for(key, rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    const auto floor30 = rig.chain.tracker.compute_share_target(rig.chain.tip, rig.last_inputs->frozen_timestamp,
                                                                uint256(), 36);
    EXPECT_EQ(huge.snapshot.frozen_ref.bits, floor30.bits);
}

// The won-block ARM A (m_on_block_found ->
// reconstruct_closure -> assemble_won_block) rebuilds the block from the share.
// A V35 coinbase carries the P2Pool witness commitment, so the rebuilt block
// must carry the '[P2Pool]'*4 coinbase witness (Core's CheckWitnessMalleation)
// and keep the share's header hash; a share whose header commits to
// transactions this node does not have (a peer's block) is not relayed.
TEST(DgbMintRoundTrip, ArmAWonV35BlockPassesTheWitnessCheckAndKeepsItsHash)
{
    RtRig rig;
    rig.mint_version = 35;
    auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(cbr.held);
    auto j = rig.job(cbr, 0x2100ffffu);
    (void)rig.ws->mining_submit(miner_login(), "job", "cafef00d", "0000002e", "6a1b2c3d", "00c0ffee", "rid", {}, &j);
    ASSERT_FALSE(rig.minted.IsNull());
    const uint256 share = rig.minted;

    auto fields = [&rig](const uint256& h) {
        dgb::coin::WonShareInputs si{};
        rig.chain.tracker.chain.get_share(h).invoke([&](auto* s) { si = dgb::coin::won_share_inputs(*s); });
        return si;
    };
    auto gentx = [&rig](const uint256& h) {
        dgb::coin::GentxCoinbase gc;
        rig.chain.tracker.chain.get_share(h).invoke([&](auto* s) {
            (void)dgb::generate_share_transaction(*s, rig.chain.tracker, rig.params, false, false, &gc);
        });
        return gc.bytes;
    };
    auto no_txs = [](const uint256&) { return std::vector<dgb::coin::MutableTransaction>{}; };
    auto closure = dgb::coin::make_reconstruct_closure_from_template(fields, gentx, no_txs);
    const auto blk = closure(share);
    ASSERT_TRUE(blk.has_value()) << "the won V35 block was not rebuilt";
    const Bytes& b = blk->first;
    EXPECT_EQ(Hash(std::span<const unsigned char>(b.data(), 80)), share) << "the rebuilt block is another block";
    ASSERT_EQ(b[80], 0x01);
    ASSERT_EQ(b[81 + 4], 0x00) << "not in witness form (marker)";
    ASSERT_EQ(b[81 + 5], 0x01) << "not in witness form (flag)";
    const size_t wit = b.size() - 4 - 34;
    ASSERT_EQ(b[wit], 0x01);
    ASSERT_EQ(b[wit + 1], 0x20);
    const Bytes reserved(b.begin() + static_cast<std::ptrdiff_t>(wit + 2), b.begin() + static_cast<std::ptrdiff_t>(wit + 34));
    EXPECT_EQ(std::string(reserved.begin(), reserved.end()), "[P2Pool][P2Pool][P2Pool][P2Pool]");
    const Bytes prefix{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
    auto it = std::search(b.begin() + 81, b.end(), prefix.begin(), prefix.end());
    ASSERT_NE(it, b.end());
    Bytes pre(32, 0x00);   // the witness root of a coinbase-only block
    pre.insert(pre.end(), reserved.begin(), reserved.end());
    const uint256 c = Hash(std::span<const unsigned char>(pre.data(), pre.size()));
    EXPECT_EQ(Bytes(c.data(), c.data() + 32), Bytes(it + 6, it + 38)) << "CheckWitnessMalleation fails";

    // A share whose header commits to more transactions (a merkle branch this
    // node cannot fill): its rebuilt block would be another block.
    dgb::coin::WonShareInputs peer = fields(share);
    peer.merkle_link.m_branch.push_back(uint256(std::vector<unsigned char>(32, 0x42)));
    const auto ug = dgb::coin::unpack_gentx_coinbase(gentx(share));
    const auto hdr = dgb::coin::reconstruct_block_header(peer.small_header, ug.txid, peer.merkle_link);
    auto hp = pack(hdr);
    const uint256 peer_hash = Hash(hp.get_span());
    auto peer_closure = dgb::coin::make_reconstruct_closure_from_template(
        [peer](const uint256&) { return peer; }, [&gentx, share](const uint256&) { return gentx(share); }, no_txs);
    EXPECT_FALSE(peer_closure(peer_hash).has_value()) << "a block with unknown transactions was relayed";
}

// The V35 mint declines a share whose own fields hash to
// another ref than the one the mined coinbase committed to (before, it took
// the coinbase's ref and broadcast a share python regenerates differently).
TEST(DgbMintRoundTrip, V35MintDeclinesWhenItsRefIsNotTheCoinbases)
{
    RtRig rig;
    rig.mint_version = 35;
    size_t before = 0;
    rig.ws->set_mint_share_fn([&rig, &before](const dgb::stratum::DGBWorkSource::MintShareInputs& got) -> uint256 {
        auto in = got;
        in.frozen_timestamp += 1;   // a field the job's ref did not commit to
        auto hdr = dgb::parse_min_header_80(in.header_bytes);
        if (!hdr)
            return uint256();
        before = rig.chain.tracker.chain.size();
        rig.minted = dgb::mint_local_share_at_frozen_version(in, *hdr, rig.chain.tracker, rig.params, 66);
        return rig.minted;
    });
    auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(cbr.held);
    auto j = rig.job(cbr, 0x2100ffffu);
    (void)rig.ws->mining_submit(miner_login(), "job", "cafef00d", "0000002f", "6a1b2c3d", "00c0ffee", "rid", {}, &j);
    EXPECT_TRUE(rig.minted.IsNull()) << "a share with another ref than its coinbase's was minted";
    EXPECT_EQ(rig.chain.tracker.chain.size(), before) << "and added to the chain";
}

// The best moves between job and submit (a share from another node lands on
// the job's prev share): the old job's submit still mints the job's
// own coinbase on the job's prev, and the share verifies (its generation
// transaction is the coinbase the miner hashed).
TEST(DgbMintRoundTrip, ASubmitAfterTheBestMovedMintsTheJobsCoinbase)
{
    for (int64_t ver : {int64_t(35), int64_t(36)}) {
        SCOPED_TRACE(ver);
        RtRig rig;
        rig.mint_version = ver;
        const Bytes payout = stratum_payout(miner_login());
        const uint256 prev = rig.chain.tip;
        auto cbr = rig.ws->build_connection_coinbase(prev, "cafef00d", payout, {});
        ASSERT_FALSE(cbr.coinb1.empty());
        auto j = rig.job(cbr, 0x2100ffffu, &payout);

        // A peer share on the job's prev: the tracker's best moves past it.
        const uint256 peer(std::vector<unsigned char>(32, 0x7e));
        rig.chain.tracker.chain.get(prev).share.invoke([&](auto* tip_share) {
            using T = std::remove_pointer_t<decltype(tip_share)>;
            auto* s = new T(*tip_share);
            s->m_hash = peer;
            s->m_prev_hash = prev;
            s->m_absheight = tip_share->m_absheight + 1;
            s->m_timestamp = tip_share->m_timestamp + 15;
            s->m_min_header.m_timestamp = s->m_timestamp;
            dgb::ShareType st;
            st = s;
            rig.chain.tracker.add(st);
        });
        ASSERT_TRUE(rig.chain.tracker.chain.contains(peer));
        rig.chain.tip = peer;
        rig.chain.tip_ts += 15;

        const auto m = submit_and_read(rig, j, miner_login(), {}, ver);
        ASSERT_TRUE(m.ok) << "the old job's share was not minted";
        EXPECT_TRUE(m.gentx_ok) << "the minted share is not the coinbase the miner hashed";
        rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* s) {
            EXPECT_EQ(s->m_prev_hash, prev) << "the share moved to the new best";
        });
    }
}

// A job with transactions (digibyted's body: GBT transactions[] and
// coinbasevalue) mints a share the ref check accepts, exactly as with none:
// the job's branches give the header the miner hashed, the share's
// segwit_data is the transactions' (txid link, wtxid root under the P2Pool
// commitment), its merkle_link is python's over their data hashes, its
// subsidy is coinbasevalue, and its generation transaction is the coinbase
// the miner hashed. V35.
TEST(DgbMintRoundTrip, AJobWithTransactionsMintsAShareTheRefCheckAccepts)
{
    for (bool with_txs : {false, true}) {
        SCOPED_TRACE(with_txs ? "with transactions" : "coinbase-only");
        RtRig rig;
        rig.mint_version = 35;
        std::vector<dgb::coin::JobTx> set;
        uint64_t fees = 0;
        if (with_txs) {
            for (std::size_t i = 0; i < dgb_test::kOracleTxs.size(); ++i) {
                const uint64_t fee = 1000 * (i + 1);
                set.push_back(dgb::coin::make_job_tx(ParseHex(dgb_test::kOracleTxs[i].data), fee));
                rig.gbt_transactions.push_back({{"data", dgb_test::kOracleTxs[i].data},
                                                {"txid", dgb_test::kOracleTxs[i].txid},
                                                {"hash", dgb_test::kOracleTxs[i].data_hash},
                                                {"fee", fee}, {"sigops", 4}});
                fees += fee;
            }
            rig.gbt_coinbasevalue = kRtSubsidy(kRtBlockHeight) + fees;
        }
        const Bytes payout = stratum_payout(miner_login());
        auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", payout, {});
        ASSERT_FALSE(cbr.coinb1.empty());
        EXPECT_EQ(rig.last_block.tx_count, set.size());
        EXPECT_EQ(cbr.snapshot.subsidy, kRtSubsidy(kRtBlockHeight) + fees) << "the coinbase claims coinbasevalue";
        EXPECT_EQ(cbr.snapshot.merkle_branches.size(), dgb::coin::stratum_branch_of(set).size());
        auto j = rig.job(cbr, 0x2100ffffu, &payout);
        const auto m = submit_and_read(rig, j, miner_login(), {}, 35);
        ASSERT_TRUE(m.ok) << "the ref check declined the share (or its header is not the miner's)";
        EXPECT_TRUE(m.gentx_ok) << "the share's generation transaction is not the coinbase the miner hashed";
        rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* sh) {
            if constexpr (requires { sh->m_segwit_data; }) {
                ASSERT_TRUE(sh->m_segwit_data.has_value());
                const auto want = dgb::coin::segwit_data_of(set);
                EXPECT_EQ(sh->m_segwit_data->m_txid_merkle_link.m_branch, want.m_txid_merkle_link.m_branch);
                EXPECT_EQ(sh->m_segwit_data->m_wtxid_merkle_root, want.m_wtxid_merkle_root);
            }
            EXPECT_EQ(sh->m_merkle_link.m_branch, dgb::coin::share_merkle_branch_of(set))
                << "the share's merkle_link is not python's (over the data hashes)";
            EXPECT_EQ(sh->m_subsidy, kRtSubsidy(kRtBlockHeight) + fees);
        });
        if (with_txs) {
            ASSERT_NE(dgb::coin::share_merkle_branch_of(set), dgb::coin::stratum_branch_of(set));
            ASSERT_TRUE(j.tx_data && j.tx_data->size() == set.size());
        }
    }
}

// A won block with transactions carries them on both arms: the stratum arm
// sends the job's body (tx_data) under the miner's header, and the
// sharechain arm rebuilds the share's block from the body the mint recorded
// (TemplateCapture, keyed by the share hash, as main_dgb's mint does) with
// the share's header hash. Without that record the rebuild is another block
// and is not relayed. V35, the oracle's 3 legacy + 2 witness transactions.
TEST(DgbMintRoundTrip, AWonBlockWithTransactionsCarriesThemOnBothArms)
{
    RtRig rig;
    rig.mint_version = 35;
    uint64_t fees = 0;
    for (std::size_t i = 0; i < dgb_test::kOracleTxs.size(); ++i) {
        const uint64_t fee = 500 * (i + 1);
        rig.gbt_transactions.push_back({{"data", dgb_test::kOracleTxs[i].data}, {"fee", fee}, {"sigops", 4}});
        fees += fee;
    }
    rig.gbt_coinbasevalue = kRtSubsidy(kRtBlockHeight) + fees;
    auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(cbr.held);
    auto j = rig.job(cbr, 0x2100ffffu);
    j.block_nbits = "2100ffff";   // every hash is a block
    (void)rig.ws->mining_submit(miner_login(), "job", "cafef00d", "0000002f", "6a1b2c3d", "00c0ffee", "rid", {}, &j);
    ASSERT_FALSE(rig.minted.IsNull()) << "the won share was not minted";
    const uint256 share = rig.minted;

    // Stratum arm: the miner's header over the job's body.
    const Bytes& b = rig.won_block;
    ASSERT_GT(b.size(), 81u) << "no won block was sent";
    EXPECT_EQ(Hash(std::span<const unsigned char>(b.data(), 80)), share) << "the sent block is another block";
    EXPECT_EQ(b[80], 0x06) << "coinbase + 5 transactions";
    for (const auto& t : dgb_test::kOracleTxs) {
        const Bytes tx = ParseHex(t.data);
        EXPECT_NE(std::search(b.begin(), b.end(), tx.begin(), tx.end()), b.end()) << "a transaction is missing";
    }

    // Sharechain arm: the body recorded at mint.
    dgb::coin::TemplateCapture capture;
    nlohmann::json recorded = nlohmann::json::array();
    for (const auto& hex : *j.tx_data)
        recorded.push_back({{"data", hex}});
    capture.capture(share, recorded);
    auto fields = [&rig](const uint256& h) {
        dgb::coin::WonShareInputs si{};
        rig.chain.tracker.chain.get_share(h).invoke([&](auto* s) { si = dgb::coin::won_share_inputs(*s); });
        return si;
    };
    auto gentx = [&rig](const uint256& h) {
        dgb::coin::GentxCoinbase gc;
        rig.chain.tracker.chain.get_share(h).invoke([&](auto* s) {
            (void)dgb::generate_share_transaction(*s, rig.chain.tracker, rig.params, false, false, &gc);
        });
        return gc.bytes;
    };
    auto closure = dgb::coin::make_reconstruct_closure_from_template(
        fields, gentx, dgb::coin::make_template_other_txs_fn(capture.provider()));
    const auto rebuilt = closure(share);
    ASSERT_TRUE(rebuilt.has_value()) << "the share's block was not rebuilt with its recorded body";
    EXPECT_EQ(Hash(std::span<const unsigned char>(rebuilt->first.data(), 80)), share);
    EXPECT_EQ(rebuilt->first[80], 0x06);
    EXPECT_EQ(rebuilt->first, b) << "the two arms send different blocks";

    // No record: the rebuild is coinbase-only, another header: not relayed.
    dgb::coin::TemplateCapture empty;
    auto miss = dgb::coin::make_reconstruct_closure_from_template(
        fields, gentx, dgb::coin::make_template_other_txs_fn(empty.provider()));
    EXPECT_FALSE(miss(share).has_value()) << "a block without its transactions was relayed";
}

// A V36 share's coinbase has no BIP141 witness commitment, so a V36 job takes
// no witness transaction: the template's prefix before the first one (the
// parents of what it takes come before it), the subsidy for that prefix
// (coinbasevalue less the fees left out), and its won block carries no
// witness data under the share's header hash.
TEST(DgbMintRoundTrip, AV36JobTakesNoWitnessTransactions)
{
    RtRig rig;
    rig.mint_version = 36;
    uint64_t fees = 0;
    for (std::size_t i = 0; i < dgb_test::kOracleTxs.size(); ++i) {   // index 1 and 3 have witnesses
        const uint64_t fee = 1000 * (i + 1);
        rig.gbt_transactions.push_back({{"data", dgb_test::kOracleTxs[i].data}, {"fee", fee}, {"sigops", 4}});
        fees += fee;
    }
    rig.gbt_coinbasevalue = kRtSubsidy(kRtBlockHeight) + fees;
    auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(cbr.held);
    EXPECT_FALSE(cbr.snapshot.segwit_active) << "a V36 coinbase is not a segwit coinbase";
    EXPECT_EQ(rig.last_block.tx_count, 1u) << "a witness transaction in a V36 job";
    ASSERT_TRUE(cbr.snapshot.tx_data && cbr.snapshot.tx_data->size() == 1u);
    EXPECT_EQ((*cbr.snapshot.tx_data)[0], dgb_test::kOracleTxs[0].data);
    EXPECT_EQ(cbr.snapshot.subsidy, kRtSubsidy(kRtBlockHeight) + 1000) << "fees of transactions left out claimed";
    auto j = rig.job(cbr, 0x2100ffffu);
    j.block_nbits = "2100ffff";   // every hash is a block
    (void)rig.ws->mining_submit(miner_login(), "job", "cafef00d", "00000031", "6a1b2c3d", "00c0ffee", "rid", {}, &j);
    ASSERT_FALSE(rig.minted.IsNull()) << "the V36 share was not minted";
    const Bytes& b = rig.won_block;
    ASSERT_GT(b.size(), 86u) << "no won block was sent";
    EXPECT_EQ(Hash(std::span<const unsigned char>(b.data(), 80)), rig.minted) << "the sent block is another block";
    EXPECT_EQ(b[80], 0x02) << "coinbase + 1 transaction";
    EXPECT_EQ(b[81 + 4], 0x01) << "the coinbase is in witness form: a block with no witness transaction";
    for (std::size_t i : {1u, 3u}) {
        const Bytes tx = ParseHex(dgb_test::kOracleTxs[i].data);
        EXPECT_EQ(std::search(b.begin(), b.end(), tx.begin(), tx.end()), b.end()) << "witness transaction " << i;
    }
    // Only witness transactions first: coinbase-only, coinbasevalue less all fees.
    RtRig rig2;
    rig2.mint_version = 36;
    rig2.gbt_transactions.push_back({{"data", dgb_test::kOracleTxs[1].data}, {"fee", 5000}, {"sigops", 4}});
    rig2.gbt_transactions.push_back({{"data", dgb_test::kOracleTxs[0].data}, {"fee", 7000}, {"sigops", 4}});
    rig2.gbt_coinbasevalue = kRtSubsidy(kRtBlockHeight) + 12000;
    auto cbr2 = rig2.ws->build_connection_coinbase(rig2.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(cbr2.held);
    EXPECT_EQ(rig2.last_block.tx_count, 0u);
    EXPECT_FALSE(cbr2.snapshot.tx_data && !cbr2.snapshot.tx_data->empty());
    EXPECT_EQ(cbr2.snapshot.subsidy, kRtSubsidy(kRtBlockHeight));
}

// A job's body fits DigiByte's block limits beside its own coinbase
// (MAX_BLOCK_SIGOPS_COST 80,000 here, from GBT's per-transaction sigops; the
// coinbase's P2PKH payouts count 4 each): a prefix of the template, the
// coinbase built again for it, claiming the subsidy for that prefix. The
// fees come as signed JSON integers (nlohmann's int64), and count.
TEST(DgbMintRoundTrip, AJobBodyFitsTheBlockLimitsBesideItsCoinbase)
{
    for (int64_t each : {39'999, 30'000}) {
        SCOPED_TRACE(each);
        RtRig rig;
        rig.mint_version = 35;
        uint64_t fees = 0;
        for (std::size_t i = 0; i < 3; ++i) {
            const int64_t fee = 1000 * static_cast<int64_t>(i + 1);
            rig.gbt_transactions.push_back({{"data", dgb_test::kOracleTxs[i].data}, {"fee", fee}, {"sigops", each}});
            fees += static_cast<uint64_t>(fee);
        }
        rig.gbt_coinbasevalue = kRtSubsidy(kRtBlockHeight) + fees;
        auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
        ASSERT_FALSE(cbr.held);
        // 2 x 39,999 plus the coinbase's own > 80,000; 2 x 30,000 fits, 3 does not.
        const std::size_t want = each == 39'999 ? 1u : 2u;
        EXPECT_EQ(rig.last_block.tx_count, want);
        uint64_t kept = 0;
        for (std::size_t i = 0; i < want; ++i)
            kept += 1000 * (i + 1);
        EXPECT_EQ(cbr.snapshot.subsidy, kRtSubsidy(kRtBlockHeight) + kept)
            << "the claim is not coinbasevalue less the fees left out";
        EXPECT_EQ(rig.last_block.value, cbr.snapshot.subsidy) << "the coinbase was not built for the body";
        // The share minted from it is the coinbase the miner hashed.
        auto j = rig.job(cbr, 0x2100ffffu);
        (void)rig.ws->mining_submit(miner_login(), "job", "cafef00d", "00000032", "6a1b2c3d", "00c0ffee", "rid", {}, &j);
        ASSERT_FALSE(rig.minted.IsNull());
        rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* sh) { EXPECT_EQ(sh->m_subsidy, cbr.snapshot.subsidy); });
    }
    // A template entry without its sigop cost counts the whole block's: the
    // body stops before it.
    RtRig rig;
    rig.mint_version = 35;
    rig.gbt_transactions.push_back({{"data", dgb_test::kOracleTxs[0].data}, {"fee", 1000}, {"sigops", 4}});
    rig.gbt_transactions.push_back({{"data", dgb_test::kOracleTxs[1].data}, {"fee", 2000}});
    rig.gbt_transactions.push_back({{"data", dgb_test::kOracleTxs[2].data}, {"fee", 3000}, {"sigops", 4}});
    rig.gbt_coinbasevalue = kRtSubsidy(kRtBlockHeight) + 6000;
    auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    ASSERT_FALSE(cbr.held);
    EXPECT_EQ(rig.last_block.tx_count, 1u) << "a transaction of unknown sigop cost in the body";
    EXPECT_EQ(cbr.snapshot.subsidy, kRtSubsidy(kRtBlockHeight) + 1000);
}

// Jobs on one template share its parsed body: one transaction hex vector
// for every job, not one per connection.
TEST(DgbMintRoundTrip, JobsOnOneTemplateShareItsBody)
{
    RtRig rig;
    rig.mint_version = 35;
    for (std::size_t i = 0; i < dgb_test::kOracleTxs.size(); ++i)
        rig.gbt_transactions.push_back({{"data", dgb_test::kOracleTxs[i].data}, {"fee", 100}, {"sigops", 4}});
    rig.gbt_coinbasevalue = kRtSubsidy(kRtBlockHeight) + 500;
    auto a = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", stratum_payout(miner_login()), {});
    auto b = rig.ws->build_connection_coinbase(rig.chain.tip, "beefcafe", stratum_payout(miner_login()), {});
    ASSERT_TRUE(a.snapshot.tx_data && b.snapshot.tx_data);
    EXPECT_EQ(a.snapshot.tx_data.get(), b.snapshot.tx_data.get()) << "each job parsed the template again";
    EXPECT_EQ(a.snapshot.tx_data->size(), dgb_test::kOracleTxs.size());
}

// A login "/N" (python get_user_details' desired_share_target =
// difficulty_to_target(N)) is the job's desired share target in place of the
// per-login 1.67% cap (get_work runs the cap only when no "/N" is given), and
// compute_share_target clips it into [pool/30, pool] like any desired target.
// An N python's difficulty_to_target raises on sets none: the cap applies;
// "/0" and "/inf" get the cap too (a node-local difference, see
// job_desired_share_target).
TEST(DgbMintRoundTrip, ALoginShareDifficultyReplacesTheCapInsideTheBand)
{
    RtRig rig;
    rig.tip_bits = "1a00ffff";
    core::stratum::PayoutKey key{};
    key.fill(0xa1);
    const double rate = 4670.0;   // the cap alone: ~pool/4
    rig.ws->set_local_rate_fn([key, rate](const core::stratum::PayoutKey& k) { return k == key ? rate : 0.0; });
    auto job_bits = [&](std::optional<double> n) {
        auto r = rig.ws->build_connection_coinbase_for(key, rig.chain.tip, "cafef00d", stratum_payout(miner_login()),
                                                       {}, std::nullopt, n);
        EXPECT_FALSE(r.held);
        EXPECT_EQ(rig.last_block.share_difficulty, n) << "the login's /N did not reach the producer";
        return std::pair<uint32_t, uint32_t>{r.snapshot.frozen_ref.bits, r.snapshot.frozen_ref.max_bits};
    };
    const auto capped = job_bits(std::nullopt);
    const uint32_t ts = rig.last_inputs->frozen_timestamp;
    const auto pool = rig.chain.tracker.compute_share_target(rig.chain.tip, ts, dgb::job_desired_share_target(0.0, 15), 36);
    const double pool_diff = chain::target_to_difficulty(chain::bits_to_target(pool.bits));
    ASSERT_NE(capped.first, pool.bits) << "the rate cap is not in force";

    // Inside the band: the "/N" target as it is, not the cap.
    const double n = pool_diff * 10;
    const auto with_n = job_bits(n);
    const auto want = rig.chain.tracker.compute_share_target(rig.chain.tip, rig.last_inputs->frozen_timestamp,
                                                             *chain::difficulty_to_target(n), 36);
    EXPECT_EQ(with_n.first, want.bits);
    EXPECT_NE(with_n.first, capped.first) << "the cap still sized the job";
    EXPECT_EQ(with_n.second, capped.second) << "max_bits is the pool's either way";

    // Easier than the pool: the pool target, though the login has a rate.
    EXPECT_EQ(job_bits(pool_diff / 1000).first, pool.bits);
    // Harder than pool/30: pool/30.
    const auto floor30 = rig.chain.tracker.compute_share_target(rig.chain.tip, rig.last_inputs->frozen_timestamp,
                                                                uint256(), 36);
    EXPECT_EQ(job_bits(1e30).first, floor30.bits);
    // No target from N: the cap. -5 and 1e-300 as python (it raises); 0 is
    // a deliberate node-local difference (python takes 2**256-1, the pool
    // target after the clip; the shared core parser refuses "/0" and
    // "/inf" before the job is built).
    for (double bad : {0.0, -5.0, 1e-300})
        EXPECT_EQ(job_bits(bad).first, capped.first) << bad;

    // A share minted from a "/N" job carries its bits and is credited.
    auto cbr = rig.ws->build_connection_coinbase_for(key, rig.chain.tip, "cafef00d", stratum_payout(miner_login()),
                                                     {}, std::nullopt, n);
    auto j = rig.job(cbr, 0x2100ffffu);
    (void)rig.ws->mining_submit(miner_login(), "job", "cafef00d", "00000030", "6a1b2c3d", "00c0ffee", "rid", {}, &j);
    ASSERT_FALSE(rig.minted.IsNull()) << "the /N share was not minted";
    rig.chain.tracker.chain.get_share(rig.minted).invoke([&](auto* s) { EXPECT_EQ(s->m_bits, want.bits); });
}

// ── #2250: the job's stale_info byte ────────────────────────────────────────

// The byte main_dgb's producer picks for a job (mint::job_stale_info) is
// committed in the job's ref_hash, frozen on the job and stamped by the
// mint: the share carries it, and a peer rebuilds from the share the
// coinbase the miner hashed (V35 and V36; 253 orphan, 254 doa, 0 none).
TEST(DgbMintRoundTrip, TheMintedShareCarriesTheStaleInfoItsJobCommittedTo)
{
    for (int64_t ver : {int64_t(35), int64_t(36)})
        for (uint8_t byte : {uint8_t(253), uint8_t(254), uint8_t(0)}) {
            SCOPED_TRACE(testing::Message() << "v" << ver << " stale_info " << int(byte));
            RtRig rig;
            rig.mint_version = ver;
            rig.job_stale_info = byte;
            const Bytes payout = stratum_payout(miner_login());
            auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", payout, {});
            ASSERT_FALSE(cbr.held);
            EXPECT_EQ(cbr.snapshot.frozen_ref.stale_info, byte) << "the job does not carry its byte";
            auto j = rig.job(cbr, 0x2100ffffu, &payout);
            const auto m = submit_and_read(rig, j, miner_login(), {}, ver);
            ASSERT_TRUE(m.ok) << "the share was not minted";
            EXPECT_TRUE(m.gentx_ok) << "a peer would reject this share (gentx mismatch)";
            ASSERT_TRUE(rig.last_mint_in.has_value());
            EXPECT_EQ(rig.last_mint_in->stale_info, byte) << "mining_submit did not hand the mint the job's byte";
            rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* s) {
                EXPECT_EQ(static_cast<int>(s->m_stale_info), static_cast<int>(byte));
            });
        }
}

// A share stamped with another byte than the one its job's ref_hash
// committed to (a byte picked at submit time) is not the work the miner
// hashed: it is never credited (the V35 mint declines it; a V36 share would
// not be the coinbase the miner hashed).
TEST(DgbMintRoundTrip, AShareWithAnotherStaleInfoThanItsJobsIsNotCredited)
{
    struct Case { uint8_t ref; uint8_t carried; };
    for (int64_t ver : {int64_t(35), int64_t(36)})
        for (const Case c : {Case{0, 253}, Case{253, 0}, Case{254, 253}}) {
            SCOPED_TRACE(testing::Message() << "v" << ver << " ref " << int(c.ref) << " carried " << int(c.carried));
            RtRig rig;
            rig.mint_version = ver;
            rig.job_stale_info = c.ref;
            const Bytes payout = stratum_payout(miner_login());
            auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", payout, {});
            ASSERT_FALSE(cbr.held);
            auto j = rig.job(cbr, 0x2100ffffu, &payout);
            j.frozen_ref.stale_info = c.carried;
            const auto m = submit_and_read(rig, j, miner_login(), {}, ver);
            EXPECT_FALSE(m.ok && m.gentx_ok) << "a share with another byte than its ref's was credited";
            if (ver == 35)
                EXPECT_TRUE(rig.minted.IsNull()) << "the V35 mint did not decline it";
        }
}

// main_dgb's producer asks mint::job_stale_info under the tracker guard,
// before the job's ref_hash is built. A sharechain lookup that throws there
// must not cost the miners their work: the job is built and announces none,
// and the share minted from it carries none.
TEST(DgbMintRoundTrip, AStaleInfoPickThatThrowsStillGivesAJobWithNone)
{
    struct ThrowingChain {
        bool contains(const uint256&) const { return true; }
        int32_t get_acc_height(const uint256&) { throw std::runtime_error("height lookup failed"); }
        uint256 get_nth_parent_via_skip(const uint256&, int32_t) const { return uint256(); }
    };
    for (int64_t ver : {int64_t(35), int64_t(36)}) {
        SCOPED_TRACE(testing::Message() << "v" << ver);
        RtRig rig;
        rig.mint_version = ver;
        ThrowingChain broken;
        dgb::mint::LocalStaleLedger ledger;
        ledger.record_mint(uint256(std::vector<unsigned char>(32, 0x5a)), false, dgb::StaleInfo::none);
        int picks = 0;
        rig.pick_stale_info = [&](const uint256& prev) {
            ++picks;
            return static_cast<uint8_t>(dgb::mint::job_stale_info(ledger, broken, prev));
        };
        const Bytes payout = stratum_payout(miner_login());
        auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", payout, {});
        EXPECT_GE(picks, 1) << "the producer did not ask the ledger";
        ASSERT_FALSE(cbr.held) << "a pick that throws held the job";
        ASSERT_FALSE(cbr.coinb1.empty());
        EXPECT_EQ(cbr.snapshot.frozen_ref.stale_info, 0);
        EXPECT_EQ(ledger.pending_count(), 1u) << "the ledger keeps its entry";
        auto j = rig.job(cbr, 0x2100ffffu, &payout);
        const auto m = submit_and_read(rig, j, miner_login(), {}, ver);
        ASSERT_TRUE(m.ok) << "the share was not minted";
        EXPECT_TRUE(m.gentx_ok);
        rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* s) {
            EXPECT_EQ(static_cast<int>(s->m_stale_info), 0);
        });
    }
}

namespace {

dgb_test::DogeBackend* add_doge_backend(dgb_test::MergedMiningManager& mm)
{
    auto backend = std::make_unique<dgb_test::DogeBackend>();
    auto* raw = backend.get();
    mm.add_chain(raw->cfg, std::move(backend));
    return raw;
}

// Submits one share on a job built now, after `between` ran; returns the
// DOA verdict mining_submit handed the mint.
template <typename Between>
std::optional<bool> solve_doa_after(RtRig& rig, uint256& best, Between between)
{
    best = rig.chain.tip;
    rig.ws->set_best_share_hash_fn([&best]() { return best; });
    const Bytes payout = stratum_payout(miner_login());
    auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", payout, {});
    if (cbr.held || cbr.coinb1.empty())
        return std::nullopt;
    auto j = rig.job(cbr, 0x2100ffffu, &payout);
    between();
    rig.last_mint_in.reset();
    (void)rig.ws->mining_submit(miner_login(), "job", "cafef00d", "0000002a", "6a1b2c3d", "00c0ffee", "rid", {}, &j);
    if (!rig.last_mint_in)
        return std::nullopt;
    return rig.last_mint_in->solve_doa;
}

} // namespace

// p2pool-dgb work.py:517: a solve is on time only while no new work came
// since its job (new_work_event, :125-133). mining_submit hands the mint
// the verdict for the work c2pool-dgb pushes new jobs for: the best share,
// the DGB block, the DOGE commitment.
TEST(DgbMintRoundTrip, ASolveAfterNewWorkIsDeadOnArrival)
{
    {
        RtRig rig;
        uint256 best;
        EXPECT_EQ(solve_doa_after(rig, best, [] {}), std::optional<bool>(false)) << "nothing changed: on time";
    }
    {
        RtRig rig;
        uint256 best;
        EXPECT_EQ(solve_doa_after(rig, best, [&best] { best = uint256(std::vector<unsigned char>(32, 0x7e)); }),
                  std::optional<bool>(true)) << "a new best share since the job";
    }
    {
        RtRig rig;
        uint256 best;
        EXPECT_EQ(solve_doa_after(rig, best, [&rig] { rig.new_dgb_block(std::string(56, '0') + "0badf00e"); }),
                  std::optional<bool>(true)) << "a new DGB block since the job";
    }
    {
        RtRig rig;
        uint256 best;
        EXPECT_EQ(solve_doa_after(rig, best, [&rig] { rig.new_dgb_block(rig.gbt_prev); }),
                  std::optional<bool>(false)) << "digibyted's template again for the same block: on time";
    }
    // The oracle's bits and transactions_from_none events (not on time
    // there) change nothing c2pool-dgb reads for the verdict: documented
    // differences (stale_report.hpp). Its version event has no source of its
    // own here (the template's version comes with its block).
    {
        RtRig rig;
        uint256 best;
        EXPECT_EQ(solve_doa_after(rig, best, [&rig] {
                      rig.tip_bits = "1b0404cc";
                      rig.ws->set_gbt_tip_fn(rig.gbt_fn());
                  }),
                  std::optional<bool>(false)) << "other bits on the same block: on time here (not in the oracle)";
    }
    {
        RtRig rig;
        uint256 best;
        EXPECT_EQ(solve_doa_after(rig, best, [&rig] {
                      const auto& tx = dgb_test::kOracleTxs[0];
                      rig.gbt_transactions.push_back({{"data", tx.data}, {"txid", tx.txid}, {"hash", tx.data_hash},
                                                      {"fee", 1000}, {"sigops", 4}});
                      rig.gbt_coinbasevalue = kRtSubsidy(kRtBlockHeight) + 1000;
                      rig.ws->set_gbt_tip_fn(rig.gbt_fn());
                  }),
                  std::optional<bool>(false)) << "transactions arrived on the same block: on time here (not in the oracle)";
    }
    // --merged DOGE: a new DOGE block changes the commitment.
    for (bool new_doge : {false, true}) {
        SCOPED_TRACE(new_doge ? "a new DOGE block" : "the same DOGE work");
        RtRig rig;
        RtNode node{rig.chain.tracker, rig.chain.tip};
        boost::asio::io_context ioc;
        dgb_test::MergedMiningManager mm(ioc);
        auto* doge = add_doge_backend(mm);
        rig.ws->set_merged_mining_manager(&mm);
        ASSERT_TRUE(dgb::coin::wire_doge_merged_payouts(&mm, node, rig.ws.get()));
        mm.refresh_aux_work();
        const auto before = mm.get_cached_header_infos_and_commitment().second;
        ASSERT_EQ(before.size(), 44u);
        uint256 best;
        const auto doa = solve_doa_after(rig, best, [&] {
            if (new_doge) {
                doge->tip = std::string(62, '0') + "c2";
                mm.refresh_aux_work();
                ASSERT_NE(mm.get_cached_header_infos_and_commitment().second, before);
            }
        });
        EXPECT_EQ(doa, std::optional<bool>(new_doge));
    }
}

// The share donation with no --give-author follows the version the job mints
// (main_dgb's producer and mint): 66 on a V35 share, 328 on a V36 share. An
// explicit --give-author 0.3 gives 197 on both. The job's ref commits to the
// donation the minted share carries: a peer rebuilds the coinbase the miner
// hashed from the share.
TEST(DgbMintRoundTrip, ShareDonationFollowsTheMintVersionUnlessGiven)
{
    struct Case {
        int64_t ver;
        std::optional<double> give_author;
        uint16_t donation;
    };
    for (const Case& c : {Case{35, std::nullopt, 66}, Case{36, std::nullopt, 328},
                          Case{35, 0.3, 197}, Case{36, 0.3, 197}}) {
        SCOPED_TRACE("version " + std::to_string(c.ver) + (c.give_author ? " --give-author 0.3" : " no --give-author"));
        RtRig rig;
        rig.mint_version = c.ver;
        rig.main_dgb_donation = true;
        rig.give_author = c.give_author;
        const Bytes payout = stratum_payout(miner_login());
        auto cbr = rig.ws->build_connection_coinbase(rig.chain.tip, "cafef00d", payout, {});
        ASSERT_FALSE(cbr.held) << cbr.held_reason;
        ASSERT_FALSE(cbr.coinb1.empty());
        ASSERT_EQ(cbr.snapshot.frozen_ref.share_version, c.ver);
        auto j = rig.job(cbr, 0x2100ffffu, &payout);
        const auto m = submit_and_read(rig, j, miner_login(), {}, c.ver);
        ASSERT_TRUE(m.ok) << "the local share was not credited";
        EXPECT_TRUE(m.gentx_ok) << "the share's donation is not the one its job's ref committed to";
        uint16_t carried = 0;
        rig.chain.tracker.chain.get(rig.minted).share.invoke([&](auto* s) { carried = s->m_donation; });
        EXPECT_EQ(carried, c.donation);
    }
}
