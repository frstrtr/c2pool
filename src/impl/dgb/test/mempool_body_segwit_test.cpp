// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A witness tx through the DGB job body from the embedded mempool (rides
// dgb_work_source_test). The rig is mempool_job_body_test.cpp's: the real
// dgb::coin::Mempool, an in-memory UTXO view at the tip of the 62-header
// mainnet window (tip 24155941, template height 24155942), an eligibility
// hook that accepts every tx, and the body built by build_mempool_body on a
// thread of its own. A P2WPKH spend and a non-witness spend, both priced
// against the view, are in the mempool; witness txs are allowed.
//   - The producer gives the job's coinbase the P2Pool witness commitment
//     over the job's transactions, as main_dgb's producer does for a V35
//     share (conn_job_producer.hpp: p2pool_witness_commitment_script over
//     segwit_data_of(block.txs())). A submission whose hash meets the block
//     target goes through DGBWorkSource::mining_submit (the won-block arm,
//     serialize_won_block). The block carries the witness tx with its
//     witness, byte for byte the mempool's copy; the coinbase carries the
//     32-byte reserved value and one OP_RETURN aa21a9ed output equal to
//     sha256d(wtxid root || reserved value), the root over the coinbase's
//     wtxid 0 and each tx's wtxid; the header's merkle root is the txid
//     root; the block weight is within 4,000,000.
//   - The producer gives no commitment (a V36 share): the job keeps only the
//     txs before the first witness one (fitting_prefix) and its coinbase
//     pays the subsidy plus their fees only; the won block has no witness.
// ---------------------------------------------------------------------------

#include <impl/dgb/coin/block.hpp>
#include <impl/dgb/coin/coinbase_scriptsig.hpp>
#include <impl/dgb/coin/connection_coinbase.hpp>
#include <impl/dgb/coin/dgb_arith256.hpp>
#include <impl/dgb/coin/hash_format.hpp>
#include <impl/dgb/coin/header_chain.hpp>
#include <impl/dgb/coin/job_tx_set.hpp>
#include <impl/dgb/coin/mempool.hpp>
#include <impl/dgb/coin/mempool_body.hpp>
#include <impl/dgb/coin/p2pool_witness_nonce.hpp>
#include <impl/dgb/coin/transaction.hpp>
#include <impl/dgb/config_coin.hpp>
#include <impl/dgb/config_pool.hpp>
#include <impl/dgb/share_check.hpp>
#include <impl/dgb/stratum/work_source.hpp>

#include <core/coin/utxo.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/hash.hpp>
#include <core/opscript.hpp>
#include <core/pack.hpp>
#include <core/pow.hpp>
#include <core/stratum_types.hpp>
#include <core/uint256.hpp>

#include <btclibs/util/strencodings.h>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <iterator>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;
using WS = dgb::stratum::DGBWorkSource;
using core::coin::Outpoint;
using dgb::coin::MutableTransaction;
using dgb::coin::compute_txid;

const core::SubsidyFunc kSubsidy = [](uint32_t h) -> uint64_t { return dgb::CoinParams::subsidy(h); };

// {height, version, time, bits}: the 62 mainnet headers 24155880..24155941
// below Scrypt block 24155942 (mempool_job_body_test.cpp, work_source_test.cpp
// WorkTemplateServesRealV4BitsAndPrevhash).
struct Row { uint32_t height; uint32_t version; int64_t time; uint32_t bits; };
const Row kWindow[] = {
    {24155880, 536874498u, 1788581092, 0x1b061689u},
    {24155881, 536872450u, 1788581160, 0x1a020fbfu},
    {24155882, 536872450u, 1788581391, 0x1a01d9f9u},
    {24155883, 536872962u, 1788581158, 0x1a1db51cu},
    {24155884, 536874498u, 1788581164, 0x1b062685u},
    {24155885, 536870914u, 1788581167, 0x1a5f80dau},
    {24155886, 536870914u, 1788581173, 0x1a558e21u},
    {24155887, 536874498u, 1788581183, 0x1b05ebe6u},
    {24155888, 714605058u, 1788581187, 0x190a11d9u},
    {24155889, 536874498u, 1788581203, 0x1b05708cu},
    {24155890, 536870914u, 1788581209, 0x1a5501bbu},
    {24155891, 536872450u, 1788581213, 0x1a023db3u},
    {24155892, 536870914u, 1788581227, 0x1a4e7e25u},
    {24155893, 536870914u, 1788581228, 0x1a4582eau},
    {24155894, 536874498u, 1788581230, 0x1b059965u},
    {24155895, 536872962u, 1788581246, 0x1a284ab6u},
    {24155896, 537338370u, 1788581253, 0x190b89dbu},
    {24155897, 536874498u, 1788581277, 0x1b0545fdu},
    {24155898, 594264578u, 1788581284, 0x190a64fau},
    {24155899, 584040962u, 1788581296, 0x1908f4cfu},
    {24155900, 536874498u, 1788581304, 0x1b04cf7fu},
    {24155901, 536874498u, 1788581307, 0x1b04036cu},
    {24155902, 536872450u, 1788581315, 0x1a02c47du},
    {24155903, 536872450u, 1788581599, 0x1a025181u},
    {24155904, 536872450u, 1788581674, 0x1a01f289u},
    {24155905, 536870914u, 1788581360, 0x1a59661cu},
    {24155906, 536872962u, 1788581365, 0x1a31485au},
    {24155907, 740106754u, 1788581368, 0x1909af5fu},
    {24155908, 536870914u, 1788581372, 0x1a4f918au},
    {24155909, 537428482u, 1788581378, 0x19086450u},
    {24155910, 536872450u, 1788581584, 0x1a01f480u},
    {24155911, 536870914u, 1788581434, 0x1a46d1b1u},
    {24155912, 536874498u, 1788581453, 0x1b04de48u},
    {24155913, 536870914u, 1788581455, 0x1a3c458fu},
    {24155914, 536872450u, 1788581488, 0x1a01d27du},
    {24155915, 537108994u, 1788581467, 0x190872bfu},
    {24155916, 536872962u, 1788581468, 0x1a3a0a87u},
    {24155917, 536870914u, 1788581470, 0x1a38687bu},
    {24155918, 536872962u, 1788581506, 0x1a322751u},
    {24155919, 536870914u, 1788581513, 0x1a30acf7u},
    {24155920, 536870914u, 1788581520, 0x1a279c67u},
    {24155921, 536872962u, 1788581524, 0x1a2bc5e9u},
    {24155922, 536872962u, 1788581533, 0x1a22c5f3u},
    {24155923, 536872962u, 1788581541, 0x1a1b8140u},
    {24155924, 536872450u, 1788581871, 0x1a020f72u},
    {24155925, 545260034u, 1788581558, 0x190990dfu},
    {24155926, 536874498u, 1788581584, 0x1b0672dcu},
    {24155927, 536872962u, 1788581595, 0x1a18a60bu},
    {24155928, 536872450u, 1788581619, 0x1a01d54au},
    {24155929, 536872962u, 1788581599, 0x1a1428d6u},
    {24155930, 536874498u, 1788581610, 0x1b05b89bu},
    {24155931, 551477762u, 1788581616, 0x19092714u},
    {24155932, 536874498u, 1788581620, 0x1b04adddu},
    {24155933, 572326402u, 1788581674, 0x19077c59u},
    {24155934, 536874498u, 1788581689, 0x1b03d3b4u},
    {24155935, 536872450u, 1788582059, 0x1a01d2f9u},
    {24155936, 536872450u, 1788581727, 0x1a016f3cu},
    {24155937, 536874498u, 1788581727, 0x1b034153u},
    {24155938, 536874498u, 1788581746, 0x1b028f57u},
    {24155939, 600031746u, 1788581796, 0x1907298fu},
    {24155940, 758211074u, 1788581784, 0x1905a837u},
    {24155941, 579609090u, 1788581808, 0x1904850fu},
};
constexpr uint64_t kTipId = 0xfeedface00c0ffeeULL;   // the tip's block id
constexpr uint32_t kHeight = 24155942;               // the template's height
constexpr int64_t kCoin = 100'000'000;
constexpr uint64_t kPlainFee = 50'000;     // the non-witness spend: ~588 sat/vB
constexpr uint64_t kWitnessFee = 30'000;   // the P2WPKH spend: ~265 sat/vB, after the other

void load_window(c2pool::dgb::HeaderChain& chain)
{
    constexpr std::size_t n = sizeof(kWindow) / sizeof(kWindow[0]);
    chain.set_base_height(kWindow[0].height);
    for (std::size_t i = 0; i < n; ++i) {
        c2pool::dgb::HeaderSample s;
        s.n_version = static_cast<int32_t>(kWindow[i].version);
        s.n_time = kWindow[i].time;
        s.target = dgb::coin::compact_to_target(kWindow[i].bits);
        s.pow_hash = 0;
        s.n_bits = kWindow[i].bits;
        if (i + 1 == n)
            s.block_hash = dgb::coin::u256::from_u64(kTipId);
        ASSERT_NE(chain.validate_and_append(s), c2pool::dgb::IngestResult::REJECTED) << kWindow[i].height;
    }
}

OPScript script(Bytes b)
{
    OPScript s;
    s.m_data = std::move(b);
    return s;
}

Bytes p2pkh(unsigned char tag)
{
    Bytes s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, tag);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

// A P2WPKH scriptPubKey: OP_0 PUSH20 <20 bytes>.
Bytes p2wpkh(unsigned char tag)
{
    Bytes s{0x00, 0x14};
    s.insert(s.end(), 20, tag);
    return s;
}

// The PPLNS payee's P2PKH script.
Bytes payee()
{
    Bytes s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, 0x5a);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

Bytes with_witness(const MutableTransaction& tx)
{
    auto ps = pack(dgb::coin::TX_WITH_WITNESS(tx));
    const auto sp = ps.get_span();
    const auto* p = reinterpret_cast<const unsigned char*>(sp.data());
    return Bytes(p, p + sp.size());
}

Bytes stripped(const MutableTransaction& tx)
{
    auto ps = pack(dgb::coin::TX_NO_WITNESS(tx));
    const auto sp = ps.get_span();
    const auto* p = reinterpret_cast<const unsigned char*>(sp.data());
    return Bytes(p, p + sp.size());
}

uint256 hash256(const Bytes& b)
{
    return Hash(std::span<const unsigned char>(b.data(), b.size()));
}

// The merkle root over `level` (Bitcoin's: an odd level repeats its last).
uint256 merkle_root_of(std::vector<uint256> level)
{
    while (level.size() > 1) {
        if (level.size() % 2)
            level.push_back(level.back());
        std::vector<uint256> next;
        for (std::size_t i = 0; i < level.size(); i += 2)
            next.push_back(Hash(level[i], level[i + 1]));
        level = std::move(next);
    }
    return level.empty() ? uint256() : level[0];
}

std::size_t compact_size_len(std::size_t n)
{
    return n < 0xfd ? 1 : n <= 0xffff ? 3 : 5;
}

// The outputs of `tx` whose script is a BIP141 witness commitment
// (OP_RETURN PUSH36 aa21a9ed <32 bytes>, Core GetWitnessCommitmentIndex).
std::vector<std::size_t> commitment_outputs(const MutableTransaction& tx)
{
    static const Bytes kPrefix{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
    std::vector<std::size_t> out;
    for (std::size_t i = 0; i < tx.vout.size(); ++i) {
        const Bytes& s = tx.vout[i].scriptPubKey.m_data;
        if (s.size() >= 38 && std::equal(kPrefix.begin(), kPrefix.end(), s.begin()))
            out.push_back(i);
    }
    return out;
}

uint64_t outputs_sum(const MutableTransaction& tx)
{
    uint64_t v = 0;
    for (const auto& o : tx.vout)
        v += static_cast<uint64_t>(o.value);
    return v;
}

// A job, decoded: its claimed subsidy, its coinbase and its transactions.
struct JobView {
    bool held = true;
    uint64_t subsidy = 0;
    MutableTransaction coinbase;
    std::vector<uint256> txids;
};

JobView decode(const core::stratum::CoinbaseResult& r)
{
    JobView j;
    j.held = r.held;
    if (r.held)
        return j;
    j.subsidy = r.snapshot.subsidy;
    Bytes cb = ParseHex(r.coinb1 + std::string(16, '0') + r.coinb2);
    PackStream ps(cb);
    dgb::coin::UnserializeTransaction(j.coinbase, ps, dgb::coin::TX_WITH_WITNESS);
    if (r.snapshot.tx_data) {
        for (const auto& h : *r.snapshot.tx_data) {
            Bytes b = ParseHex(h);
            PackStream s(b);
            MutableTransaction tx;
            dgb::coin::UnserializeTransaction(tx, s, dgb::coin::TX_WITH_WITNESS);
            j.txids.push_back(compute_txid(tx));
        }
    }
    return j;
}

// The job core::StratumServer freezes from a coinbase result (send_notify_work
// and the snapshot it hands mining_submit). Block and share bits 0x2100ffff
// (target ~2^256): every Scrypt digest meets them and the submission is a
// won block (work_source_test.cpp MiningSubmitWonBlockDispatchesBroadcaster).
core::stratum::JobSnapshot won_job_of(const core::stratum::CoinbaseResult& cbr)
{
    core::stratum::JobSnapshot j;
    j.coinb1 = cbr.coinb1;
    j.coinb2 = cbr.coinb2;
    j.gbt_prevhash = cbr.snapshot.gbt_prevhash;
    j.nbits = cbr.snapshot.block_nbits_hex;   // the header's bits: the template's
    j.version = cbr.snapshot.header_version;
    j.merkle_branches = cbr.snapshot.merkle_branches;
    j.tx_data = cbr.snapshot.tx_data;
    j.segwit_active = cbr.snapshot.segwit_active;
    j.subsidy = cbr.snapshot.subsidy;
    j.witness_commitment_hex = cbr.snapshot.witness_commitment_hex;
    j.witness_root = cbr.snapshot.witness_root;
    j.frozen_ref = cbr.snapshot.frozen_ref;
    j.share_bits = 0x2100ffffu;
    j.block_nbits = "2100ffff";
    return j;
}

// The work source over the window, the real pool and an in-memory view at
// the tip. `segwit`: the producer builds a V35 coinbase with the P2Pool
// witness commitment over the job's transactions; else a V36 one without.
// Every won block the work source submits is kept in `won`.
struct Rig {
    const bool segwit;
    c2pool::dgb::HeaderChain chain;
    dgb::coin::Mempool mempool{core::coin::DGB_LIMITS};
    core::coin::UTXOViewCache view{nullptr};
    std::vector<Bytes> won;
    std::shared_ptr<WS> ws;
    std::string prev;   // the tip, display hex
    uint256 tip;        // the same, as the view reports a block
    uint64_t next_coin = 1;

    explicit Rig(bool with_commitment) : segwit(with_commitment)
    {
        load_window(chain);
        auto submit = [this](const std::vector<unsigned char>& block, uint32_t) -> bool {
            won.push_back(block);
            return true;
        };
        ws = std::make_shared<WS>(chain, mempool, /*is_testnet=*/false, submit, kSubsidy);
        prev = dgb::coin::u256_be_display_hex(*chain.tip_hash());
        tip.SetHex(prev);
        ws->set_view_tip_fn([this]() { return std::pair<uint256, uint32_t>{tip, kHeight - 1}; });
        ws->set_mempool_coin_lookup(dgb::coin::view_coin_lookup(view));
        ws->set_mempool_allow_witness(true);
        ws->set_mempool_tx_eligible([](const uint256&) { return true; });
        ws->set_serve_mempool_txs(true);
        ws->set_pplns_inputs_fn([this](const uint256&, const std::string&, const Bytes&,
                                       const std::vector<std::pair<uint32_t, Bytes>>&, const Bytes&,
                                       const WS::JobBlock& block) -> std::optional<dgb::coin::ConnCoinbasePplnsInputs> {
            dgb::coin::ConnCoinbasePplnsInputs in;
            in.coinbase_script = dgb::coin::build_coinbase_scriptsig(block.height);
            in.weights[payee()] = uint288(1);
            in.total_weight = uint288(1);
            in.subsidy = block.value;
            in.ref_hash = uint256(std::vector<unsigned char>(32, 0xab));
            if (segwit) {
                // conn_job_producer.hpp build_conn_job_inputs, a V35 share:
                // the commitment over segwit_data_of(the job's transactions),
                // as main_dgb's producer builds it.
                in.use_v36_pplns = false;
                in.finder_script = payee();
                in.donation_script = dgb::PoolConfig::get_donation_script(35);
                in.share_version = 35;
                in.desired_version = 35;
                in.segwit_commitment_script = dgb::p2pool_witness_commitment_script(
                    dgb::coin::segwit_data_of(block.txs()).m_wtxid_merkle_root);
            } else {
                in.use_v36_pplns = true;
                in.donation_script = dgb::PoolConfig::get_donation_script(36);
            }
            return in;
        });
    }

    // A coin of the view holding `value` under `spk`, below the template's height.
    Outpoint seed(int64_t value, Bytes spk)
    {
        Outpoint op(uint256(next_coin++), 0);
        view.add_coin(op, core::coin::Coin(value, script(std::move(spk)), 1, false));
        return op;
    }

    static MutableTransaction spend(const Outpoint& op, int64_t out_value, Bytes spk)
    {
        MutableTransaction tx;
        tx.version = 1;
        tx.locktime = 0;
        dgb::coin::TxIn in;
        in.prevout.hash = op.txid;
        in.prevout.index = op.index;
        in.sequence = 0xffffffff;
        tx.vin.push_back(in);
        dgb::coin::TxOut o;
        o.value = out_value;
        o.scriptPubKey = script(std::move(spk));
        tx.vout.push_back(o);
        return tx;
    }

    // A non-witness spend of a P2PKH coin, priced against the view.
    MutableTransaction add_plain()
    {
        const MutableTransaction tx = spend(seed(kCoin, p2pkh(0x11)), kCoin - static_cast<int64_t>(kPlainFee),
                                            p2pkh(0x22));
        EXPECT_TRUE(mempool.add_tx(tx, &view));
        return tx;
    }

    // A P2WPKH spend (scriptSig empty, witness {71-byte signature, 33-byte
    // pubkey}) of a P2WPKH coin, priced against the view.
    MutableTransaction add_witness()
    {
        MutableTransaction tx = spend(seed(kCoin, p2wpkh(0x33)), kCoin - static_cast<int64_t>(kWitnessFee),
                                      p2pkh(0x44));
        Bytes sig(71, 0x5c);
        sig[0] = 0x30;
        sig.back() = 0x01;   // SIGHASH_ALL
        Bytes pubkey(33, 0x7e);
        pubkey[0] = 0x02;
        tx.vin[0].scriptWitness.stack = {sig, pubkey};
        EXPECT_TRUE(mempool.add_tx(tx, &view));
        return tx;
    }

    // The tip read on this thread (the header chain's), build_mempool_body
    // on a thread of its own (the publisher's role).
    bool build()
    {
        const auto t = ws->mempool_body_tip();
        EXPECT_TRUE(t.has_value());
        EXPECT_EQ(t ? t->height : 0u, kHeight);
        bool moved = false;
        std::thread th([this, &t, &moved] { moved = t && ws->build_mempool_body(*t); });
        th.join();
        return moved;
    }

    core::stratum::CoinbaseResult coinbase() const
    {
        return ws->build_connection_coinbase(uint256(std::vector<unsigned char>(32, 0x5b)), "00000000",
                                             p2pkh(0x66), {});
    }

    // Submit the job as a won block (production mining_submit); the block bytes.
    Bytes win(const core::stratum::CoinbaseResult& cbr)
    {
        const core::stratum::JobSnapshot job = won_job_of(cbr);
        char ntime[9];
        std::snprintf(ntime, sizeof ntime, "%08x", cbr.snapshot.curtime);
        const std::size_t before = won.size();
        const auto res = ws->mining_submit("DGBaddr.worker1", "job-segwit", "00000000", "00000000", ntime,
                                           "00000000", "rid", {}, &job);
        EXPECT_TRUE(res.is_boolean() && res.get<bool>()) << res.dump();
        EXPECT_EQ(won.size(), before + 1) << "the won block was not submitted";
        return won.size() > before ? won.back() : Bytes{};
    }
};

dgb::coin::BlockType decode_block(const Bytes& bytes)
{
    PackStream ps(bytes);
    dgb::coin::BlockType b;
    ps >> b;
    EXPECT_EQ(ps.cursor_size(), 0u) << "bytes left after the block";
    return b;
}

// Σ stripped and Σ full serializations of the block's txs; weight =
// 3 x stripped size + full size (BIP141).
struct BlockSizes {
    std::size_t stripped = 0;
    std::size_t full = 0;
    uint64_t weight() const { return 3 * static_cast<uint64_t>(stripped) + full; }
};

BlockSizes sizes_of(const dgb::coin::BlockType& b)
{
    BlockSizes s;
    s.stripped = s.full = 80 + compact_size_len(b.m_txs.size());
    for (const auto& tx : b.m_txs) {
        s.stripped += stripped(tx).size();
        s.full += with_witness(tx).size();
    }
    return s;
}

} // namespace

// A P2WPKH spend from the mempool body reaches the won block with its
// witness, under the coinbase's witness commitment.
TEST(DgbMempoolBodySegwit, AWitnessTxReachesTheWonBlockUnderTheWitnessCommitment)
{
    Rig r(/*with_commitment=*/true);
    const MutableTransaction plain = r.add_plain();
    const MutableTransaction wit = r.add_witness();
    const uint256 txid_p = compute_txid(plain);
    const uint256 txid_w = compute_txid(wit);
    const auto entry_p = r.mempool.get_entry(txid_p);
    const auto entry_w = r.mempool.get_entry(txid_w);
    ASSERT_TRUE(entry_p && entry_w);
    ASSERT_TRUE(entry_p->fee_known && entry_w->fee_known) << "a spend is not priced against the view";
    ASSERT_EQ(entry_w->fee, kWitnessFee);
    ASSERT_TRUE(entry_w->tx.HasWitness()) << "the mempool copy lost the witness";

    EXPECT_TRUE(r.build());
    const auto pub = r.ws->published_mempool_body();
    ASSERT_TRUE(pub);
    ASSERT_TRUE(pub->reason.empty()) << pub->reason;
    ASSERT_EQ(pub->body->txs.size(), 2u) << "the body does not hold both spends";
    EXPECT_EQ(pub->body->txs[0].txid, txid_p) << "the higher feerate is not first";
    EXPECT_EQ(pub->body->txs[1].txid, txid_w);
    EXPECT_TRUE(pub->body->txs[1].has_witness);

    const core::stratum::CoinbaseResult cbr = r.coinbase();
    const JobView j = decode(cbr);
    ASSERT_FALSE(j.held);
    ASSERT_EQ(j.txids.size(), 2u) << "the job does not carry the witness tx";
    EXPECT_EQ(j.txids[0], txid_p);
    EXPECT_EQ(j.txids[1], txid_w);
    EXPECT_TRUE(cbr.snapshot.segwit_active);
    EXPECT_EQ(j.subsidy, kSubsidy(kHeight) + kPlainFee + kWitnessFee);

    const Bytes bytes = r.win(cbr);
    ASSERT_FALSE(bytes.empty());
    const dgb::coin::BlockType blk = decode_block(bytes);
    ASSERT_EQ(blk.m_txs.size(), 3u);
    EXPECT_EQ(blk.m_previous_block, r.tip);

    // The body txs, byte for byte the mempool's copies, the witness kept.
    EXPECT_EQ(with_witness(blk.m_txs[1]), with_witness(entry_p->tx));
    EXPECT_EQ(with_witness(blk.m_txs[2]), with_witness(entry_w->tx)) << "the witness tx is not the mempool's copy";
    ASSERT_TRUE(blk.m_txs[2].HasWitness()) << "the witness tx lost its witness";
    EXPECT_EQ(blk.m_txs[2].vin[0].scriptWitness.stack, wit.vin[0].scriptWitness.stack);

    // The coinbase: one 32-byte reserved value and one commitment output.
    const MutableTransaction& cb = blk.m_txs[0];
    ASSERT_EQ(cb.vin.size(), 1u);
    ASSERT_EQ(cb.vin[0].scriptWitness.stack.size(), 1u) << "the coinbase carries no reserved value";
    const Bytes& reserved = cb.vin[0].scriptWitness.stack[0];
    ASSERT_EQ(reserved.size(), 32u);
    // The value production commits with: '[P2Pool]'*4 (won_block_serialize.hpp).
    EXPECT_EQ(reserved, Bytes(std::begin(dgb::P2POOL_WITNESS_NONCE), std::end(dgb::P2POOL_WITNESS_NONCE)));
    const auto commits = commitment_outputs(cb);
    ASSERT_EQ(commits.size(), 1u) << "the coinbase does not carry exactly one witness commitment";
    const Bytes& spk = cb.vout[commits[0]].scriptPubKey.m_data;
    ASSERT_EQ(spk.size(), 38u);
    EXPECT_EQ(cb.vout[commits[0]].value, 0);

    // sha256d(wtxid root || reserved value): the root over the coinbase's
    // wtxid 0 and each tx's wtxid (its full serialization's hash).
    const uint256 wtxid_p = hash256(with_witness(blk.m_txs[1]));
    const uint256 wtxid_w = hash256(with_witness(blk.m_txs[2]));
    EXPECT_EQ(wtxid_p, txid_p) << "a tx without witness: wtxid == txid";
    EXPECT_NE(wtxid_w, txid_w);
    const uint256 wroot = merkle_root_of({uint256(), wtxid_p, wtxid_w});
    const uint256 commitment = Hash(wroot, uint256(reserved));
    EXPECT_EQ(Bytes(spk.begin() + 6, spk.end()), Bytes(commitment.data(), commitment.data() + 32))
        << "the commitment is not sha256d(wtxid root || reserved value)";

    // The header commits to the txids.
    const uint256 txroot = merkle_root_of({hash256(stripped(cb)), hash256(stripped(blk.m_txs[1])),
                                           hash256(stripped(blk.m_txs[2]))});
    EXPECT_EQ(blk.m_merkle_root, txroot) << "the header's merkle root is not the txid root";
    EXPECT_EQ(hash256(stripped(blk.m_txs[2])), txid_w);

    // Size and value.
    const BlockSizes sz = sizes_of(blk);
    EXPECT_EQ(sz.full, bytes.size()) << "the block is not the witness serialization of its txs";
    EXPECT_GT(sz.full, sz.stripped);
    EXPECT_LE(sz.weight(), 4'000'000u);
    EXPECT_EQ(outputs_sum(cb), kSubsidy(kHeight) + kPlainFee + kWitnessFee)
        << "the coinbase does not pay subsidy + both fees";
}

// The same body, the producer without the witness commitment: the job keeps
// the txs before the first witness one (fitting_prefix) and claims their
// fees only; the won block carries no witness.
TEST(DgbMempoolBodySegwit, WithoutTheCommitmentTheJobStopsBeforeTheFirstWitnessTx)
{
    Rig r(/*with_commitment=*/false);
    const MutableTransaction plain = r.add_plain();
    const MutableTransaction wit = r.add_witness();
    const uint256 txid_p = compute_txid(plain);
    const uint256 txid_w = compute_txid(wit);

    EXPECT_TRUE(r.build());
    const auto pub = r.ws->published_mempool_body();
    ASSERT_TRUE(pub);
    ASSERT_EQ(pub->body->txs.size(), 2u);
    EXPECT_EQ(pub->body->txs[0].txid, txid_p);
    EXPECT_EQ(pub->body->txs[1].txid, txid_w);

    const core::stratum::CoinbaseResult cbr = r.coinbase();
    const JobView j = decode(cbr);
    ASSERT_FALSE(j.held);
    ASSERT_EQ(j.txids.size(), 1u) << "a job whose coinbase carries no commitment kept the witness tx";
    EXPECT_EQ(j.txids[0], txid_p);
    EXPECT_FALSE(cbr.snapshot.segwit_active);
    EXPECT_TRUE(commitment_outputs(j.coinbase).empty());
    EXPECT_EQ(j.subsidy, kSubsidy(kHeight) + kPlainFee) << "the job claims the fee of a tx it left out";
    EXPECT_EQ(outputs_sum(j.coinbase), kSubsidy(kHeight) + kPlainFee);

    const Bytes bytes = r.win(cbr);
    ASSERT_FALSE(bytes.empty());
    const dgb::coin::BlockType blk = decode_block(bytes);
    ASSERT_EQ(blk.m_txs.size(), 2u);
    EXPECT_EQ(with_witness(blk.m_txs[1]), with_witness(plain));
    for (const auto& tx : blk.m_txs)
        EXPECT_FALSE(tx.HasWitness()) << "a block without the commitment carries a witness";
    EXPECT_EQ(blk.m_merkle_root,
              merkle_root_of({hash256(stripped(blk.m_txs[0])), hash256(stripped(blk.m_txs[1]))}));
    EXPECT_EQ(outputs_sum(blk.m_txs[0]), kSubsidy(kHeight) + kPlainFee);
    EXPECT_EQ(sizes_of(blk).full, bytes.size());
}
