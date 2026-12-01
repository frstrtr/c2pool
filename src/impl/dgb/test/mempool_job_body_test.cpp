// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The DGB job body from the embedded mempool (rides dgb_work_source_test):
// DGBWorkSource::build_mempool_body selects it (coin::select_mempool_body) on
// a thread other than the one building jobs, publishes it keyed by its
// block, and current_template / the job build take it fail-closed. Driven
// through the real dgb::coin::Mempool, an in-memory UTXO view, the header
// chain's 62-header mainnet window (tip 24155941, template height 24155942),
// the ViewTipFn seam (the in-memory view reports best block 0) and an
// eligibility hook the test sets to accept every tx (production installs
// coin::announce_quorum_unwired, which refuses every tx):
//   - a tx relayed on new_tx (with its peer key) and priced against the view
//     is in the next job with JobTx.fee == Σin − Σout; an unpriced tx is not;
//   - coinbasevalue == subsidy(h) + Σ fee(every included tx), on the job's
//     subsidy and on the decoded coinbase's outputs, also after a
//     fitting_prefix cut (the fees of the kept prefix only);
//   - serve off, the view not at the tip, the unwired quorum, a body tx
//     without a fee, a body for another block: coinbase-only; a body
//     selected while the view moved is not published; a coin at the
//     template's height (connected, not flushed) is not spent;
//   - digibyted's fresh agreeing body comes first; stale or for another
//     block, the mempool body;
//   - with 1, 200 and 4000 PPLNS payees a full body fits the block: weight
//     <= 4,000,000 and sigop cost <= 80,000, the body shorter as the
//     coinbase grows;
//   - the selection runs on the publisher's thread only;
//   - main_dgb wires the serve flag, the seams and the refusing quorum hook.
// ---------------------------------------------------------------------------

#include <impl/dgb/coin/connection_coinbase.hpp>
#include <impl/dgb/coin/dgb_arith256.hpp>
#include <impl/dgb/coin/hash_format.hpp>
#include <impl/dgb/coin/header_chain.hpp>
#include <impl/dgb/coin/job_tx_set.hpp>
#include <impl/dgb/coin/mempool.hpp>
#include <impl/dgb/coin/mempool_body.hpp>
#include <impl/dgb/coin/mempool_ingest.hpp>
#include <impl/dgb/coin/node_interface.hpp>
#include <impl/dgb/coin/transaction.hpp>
#include <impl/dgb/config_coin.hpp>
#include <impl/dgb/config_pool.hpp>
#include <impl/dgb/stratum/mempool_body_publisher.hpp>
#include <impl/dgb/stratum/work_source.hpp>

#include <core/coin/utxo.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/opscript.hpp>
#include <core/pack.hpp>
#include <core/pow.hpp>
#include <core/uint256.hpp>

#include <btclibs/span.h>
#include <btclibs/util/strencodings.h>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace dgb::stratum {
// DGBWorkSource's friend: publishes a body the test made.
struct MempoolBodyTestAccess {
    static bool publish(DGBWorkSource& ws, DGBWorkSource::MempoolBodyView v)
    {
        return ws.publish_mempool_body(std::move(v));
    }
};
} // namespace dgb::stratum

#ifndef DGB_MAIN_SRC
#error "DGB_MAIN_SRC must be defined by CMake to the path of src/c2pool/main_dgb.cpp"
#endif

namespace {

using Bytes = std::vector<unsigned char>;
using WS = dgb::stratum::DGBWorkSource;
using core::coin::Outpoint;
using dgb::coin::MutableTransaction;
using dgb::coin::compute_txid;

const core::SubsidyFunc kSubsidy = [](uint32_t h) -> uint64_t { return dgb::CoinParams::subsidy(h); };

// {height, version, time, bits}: the 62 mainnet headers 24155880..24155941
// below Scrypt block 24155942 (work_source_test.cpp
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

// The i-th PPLNS payee's P2PKH script.
Bytes payee(std::size_t i)
{
    Bytes s{0x76, 0xa9, 0x14, static_cast<unsigned char>(i >> 16), static_cast<unsigned char>(i >> 8),
            static_cast<unsigned char>(i)};
    s.insert(s.end(), 17, 0x5a);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

std::string hex_of(const MutableTransaction& tx)
{
    return HexStr(pack(dgb::coin::TX_WITH_WITNESS(tx)).get_span());
}

// A job, decoded: its claimed subsidy, its coinbase and its transactions.
struct JobView {
    bool held = true;
    uint64_t subsidy = 0;
    MutableTransaction coinbase;
    std::size_t coinbase_bytes = 0;
    std::vector<MutableTransaction> txs;
    std::vector<uint256> txids;
    std::vector<std::string> branches;

    uint64_t coinbase_out() const
    {
        uint64_t v = 0;
        for (const auto& o : coinbase.vout)
            v += static_cast<uint64_t>(o.value);
        return v;
    }
    // The block's weight: header, tx count, the coinbase (no witness
    // commitment: no witness) and every tx (3 x stripped + full).
    uint64_t block_weight() const
    {
        const std::size_t n = 1 + txs.size();
        const uint64_t count_bytes = n < 0xfd ? 1 : n <= 0xffff ? 3 : 5;
        uint64_t w = 4 * 80 + 4 * count_bytes + 4 * static_cast<uint64_t>(coinbase_bytes);
        for (const auto& tx : txs)
            w += 3 * pack(dgb::coin::TX_NO_WITNESS(tx)).size() + pack(dgb::coin::TX_WITH_WITNESS(tx)).size();
        return w;
    }
    // The block's sigop cost: every input here spends a P2PKH coin, so a
    // tx's cost is its legacy count x 4.
    uint64_t block_sigops() const
    {
        uint64_t s = dgb::coin::tx_legacy_sigop_cost(coinbase);
        for (const auto& tx : txs)
            s += dgb::coin::tx_legacy_sigop_cost(tx);
        return s;
    }
};

JobView decode(const core::stratum::CoinbaseResult& r)
{
    JobView j;
    j.held = r.held;
    if (r.held)
        return j;
    j.subsidy = r.snapshot.subsidy;
    Bytes cb = ParseHex(r.coinb1 + std::string(16, '0') + r.coinb2);
    j.coinbase_bytes = cb.size();
    PackStream ps(cb);
    dgb::coin::UnserializeTransaction(j.coinbase, ps, dgb::coin::TX_WITH_WITNESS);
    if (r.snapshot.tx_data) {
        for (const auto& h : *r.snapshot.tx_data) {
            Bytes b = ParseHex(h);
            PackStream s(b);
            MutableTransaction tx;
            dgb::coin::UnserializeTransaction(tx, s, dgb::coin::TX_WITH_WITNESS);
            j.txids.push_back(compute_txid(tx));
            j.txs.push_back(std::move(tx));
        }
    }
    j.branches = r.snapshot.merkle_branches;
    return j;
}

// The work source over the window, the real pool and an in-memory view; the
// view-tip seam reports `view_tip` (at the tip until a test moves it), the
// producer pays `payees` P2PKH payees the value of the block it is given.
struct Rig {
    c2pool::dgb::HeaderChain chain;
    dgb::coin::Mempool mempool{core::coin::DGB_LIMITS};
    core::coin::UTXOViewCache view{nullptr};
    std::shared_ptr<WS> ws;
    std::string prev;              // the tip, display hex
    uint256 tip;                   // the same, as the view reports a block
    std::mutex mu;
    std::pair<uint256, uint32_t> view_tip;          // under mu
    std::size_t payees = 1;                         // under mu
    std::vector<std::thread::id> hook_threads;      // under mu
    std::atomic<uint64_t> hook_calls{0};
    std::map<uint256, uint64_t> fee_of;             // txid -> Σin − Σout, the test's own sums
    uint64_t next_coin = 1;

    Rig()
    {
        load_window(chain);
        auto submit = [](const std::vector<unsigned char>&, uint32_t) -> bool { return false; };
        ws = std::make_shared<WS>(chain, mempool, /*is_testnet=*/false, submit, kSubsidy);
        prev = dgb::coin::u256_be_display_hex(*chain.tip_hash());
        tip.SetHex(prev);
        view_tip = {tip, kHeight - 1};
        ws->set_view_tip_fn([this]() {
            std::lock_guard<std::mutex> l(mu);
            return view_tip;
        });
        ws->set_mempool_coin_lookup(dgb::coin::view_coin_lookup(view));
        ws->set_mempool_allow_witness(true);
        ws->set_pplns_inputs_fn([this](const uint256&, const std::string&, const Bytes&,
                                       const std::vector<std::pair<uint32_t, Bytes>>&, const Bytes&,
                                       const WS::JobBlock& block) -> std::optional<dgb::coin::ConnCoinbasePplnsInputs> {
            std::size_t n;
            {
                std::lock_guard<std::mutex> l(mu);
                n = payees;
            }
            dgb::coin::ConnCoinbasePplnsInputs in;
            in.coinbase_script = Bytes{0x03, 0x26, 0x96, 0x70};
            for (std::size_t i = 0; i < n; ++i)
                in.weights[payee(i)] = uint288(1);
            in.total_weight = uint288(static_cast<uint64_t>(n));
            in.subsidy = block.value;
            in.use_v36_pplns = true;
            in.donation_script = dgb::PoolConfig::get_donation_script(36);
            in.ref_hash = uint256(std::vector<unsigned char>(32, 0xab));
            return in;
        });
    }

    // The test's hook: every tx eligible; records the calling thread.
    void accept_all()
    {
        ws->set_mempool_tx_eligible([this](const uint256&) {
            hook_calls.fetch_add(1);
            std::lock_guard<std::mutex> l(mu);
            hook_threads.push_back(std::this_thread::get_id());
            return true;
        });
    }

    void set_view_tip(const uint256& best, uint32_t height)
    {
        std::lock_guard<std::mutex> l(mu);
        view_tip = {best, height};
    }

    void set_payees(std::size_t n)
    {
        std::lock_guard<std::mutex> l(mu);
        payees = n;
    }

    // A coin of the view holding `value`, below the template's height.
    Outpoint seed(int64_t value)
    {
        Outpoint op(uint256(next_coin++), 0);
        view.add_coin(op, core::coin::Coin(value, script(p2pkh(0x11)), 1, false));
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

    // A coin of `value` and a tx spending it with fee `fee`, added to the
    // pool against the view (priced).
    uint256 add_priced(int64_t value, int64_t fee, Bytes spk = p2pkh(0x22))
    {
        const MutableTransaction tx = spend(seed(value), value - fee, std::move(spk));
        EXPECT_TRUE(mempool.add_tx(tx, &view));
        const uint256 txid = compute_txid(tx);
        fee_of[txid] = static_cast<uint64_t>(fee);
        return txid;
    }

    // The tip read on this thread (the header chain's), build_mempool_body
    // on a thread of its own (the publisher's role).
    bool build()
    {
        const auto tip = ws->mempool_body_tip();
        EXPECT_TRUE(tip.has_value());
        EXPECT_EQ(tip ? tip->height : 0u, kHeight);
        bool moved = false;
        std::thread t([this, &tip, &moved] { moved = tip && ws->build_mempool_body(*tip); });
        t.join();
        return moved;
    }

    JobView job()
    {
        return decode(ws->build_connection_coinbase(uint256(std::vector<unsigned char>(32, 0x5b)), "00000000",
                                                    p2pkh(0x33), {}));
    }

    uint64_t fees(const JobView& j) const
    {
        uint64_t s = 0;
        for (const auto& id : j.txids) {
            const auto it = fee_of.find(id);
            EXPECT_TRUE(it != fee_of.end()) << "a job tx the test did not price: " << id.GetHex();
            if (it != fee_of.end())
                s += it->second;
        }
        return s;
    }
};

// The job claims subsidy(h) + the fees of exactly its txs, and its coinbase
// pays that out.
void expect_value_invariant(const Rig& r, const JobView& j)
{
    ASSERT_FALSE(j.held);
    const uint64_t want = kSubsidy(kHeight) + r.fees(j);
    EXPECT_EQ(j.subsidy, want) << "coinbasevalue != subsidy(h) + Σ fee(included txs)";
    EXPECT_EQ(j.coinbase_out(), want) << "the coinbase's outputs do not pay subsidy(h) + Σ fee";
}

void expect_coinbase_only(const Rig& r, const JobView& j, const char* why)
{
    ASSERT_FALSE(j.held) << why;
    EXPECT_TRUE(j.txs.empty()) << why;
    EXPECT_EQ(j.subsidy, kSubsidy(kHeight)) << why;
    EXPECT_TRUE(r.ws->get_current_work_template()["transactions"].empty()) << why;
}

std::string main_src_code()
{
    std::ifstream in(DGB_MAIN_SRC);
    EXPECT_TRUE(in.good()) << "cannot open " << DGB_MAIN_SRC;
    std::stringstream ss;
    ss << in.rdbuf();
    // Without // comments: a commented-out call is no wiring.
    std::string out;
    std::istringstream lines(ss.str());
    std::string line;
    while (std::getline(lines, line)) {
        const auto c = line.find("//");
        out += (c == std::string::npos ? line : line.substr(0, c)) + "\n";
    }
    return out;
}

std::size_t count_of(const std::string& s, const std::string& needle)
{
    std::size_t n = 0;
    for (std::size_t at = 0; (at = s.find(needle, at)) != std::string::npos; ++at)
        ++n;
    return n;
}

} // namespace

// A tx relayed on new_tx (with the sending peer's key) and priced against
// the view is in the next job: JobTx.fee == Σin − Σout, the job claims
// subsidy + that fee, and the header commits to it. A relayed tx whose input
// the view does not hold stays unpriced and is not in the body.
TEST(DgbMempoolJobBody, ARelayedPricedTxIsInTheNextJobWithItsFee)
{
    Rig r;
    r.accept_all();
    r.ws->set_serve_mempool_txs(true);
    dgb::interfaces::Node node;
    auto sub = c2pool::dgb::wire_mempool_ingest(node, r.mempool, &r.view);

    const int64_t value = 100'000'000;
    const MutableTransaction a = Rig::spend(r.seed(value), value - 50'000, p2pkh(0x22));
    const MutableTransaction b = Rig::spend(Outpoint(uint256(static_cast<uint64_t>(0xb0b)), 0), 70'000, p2pkh(0x23));
    const uint256 txid_a = compute_txid(a);
    const uint256 txid_b = compute_txid(b);
    r.fee_of[txid_a] = 50'000;
    node.new_tx.happened(dgb::coin::Transaction(a), std::string("203.0.113.7:12024"));
    node.new_tx.happened(dgb::coin::Transaction(b), std::string("198.51.100.9:12024"));
    ASSERT_TRUE(r.mempool.contains(txid_a));
    ASSERT_TRUE(r.mempool.contains(txid_b));
    ASSERT_FALSE(r.mempool.get_entry(txid_b)->fee_known) << "B's input is in no view: it must stay unpriced";

    const uint64_t gen = r.ws->get_work_generation();
    EXPECT_TRUE(r.build());
    EXPECT_EQ(r.ws->get_work_generation(), gen + 1) << "a new body did not move the work";
    EXPECT_FALSE(r.build()) << "the same body again moved the work";
    EXPECT_EQ(r.ws->get_work_generation(), gen + 1);
    const auto pub = r.ws->published_mempool_body();
    ASSERT_TRUE(pub);
    EXPECT_TRUE(pub->reason.empty()) << pub->reason;
    ASSERT_EQ(pub->body->txs.size(), 1u) << "the priced relayed tx is not in the body (or the unpriced one is)";
    EXPECT_EQ(pub->body->txs[0].txid, txid_a);
    ASSERT_TRUE(pub->body->txs[0].fee.has_value());
    EXPECT_EQ(*pub->body->txs[0].fee, 50'000u) << "JobTx.fee != Σin − Σout";
    EXPECT_EQ(pub->total_fees, 50'000u);

    const JobView j = r.job();
    ASSERT_FALSE(j.held);
    ASSERT_EQ(j.txids.size(), 1u) << "the job does not carry the relayed tx";
    EXPECT_EQ(j.txids[0], txid_a);
    expect_value_invariant(r, j);
    ASSERT_EQ(j.branches.size(), 1u) << "the header's merkle root does not commit to the tx";
    EXPECT_EQ(j.branches[0], HexStr(Span<const unsigned char>(txid_a.data(), 32)));
    for (const auto& id : j.txids)
        EXPECT_NE(id, txid_b) << "an unpriced tx is in the job";

    const auto tmpl = r.ws->get_current_work_template();
    ASSERT_EQ(tmpl["transactions"].size(), 1u);
    EXPECT_EQ(tmpl["transactions"][0]["fee"].get<uint64_t>(), 50'000u);
    EXPECT_EQ(tmpl["transactions"][0]["data"].get<std::string>(), hex_of(a));
    EXPECT_EQ(tmpl["coinbasevalue"].get<uint64_t>(), kSubsidy(kHeight) + 50'000);
}

// Serve off: no body is built (the hook is never asked) and jobs are
// coinbase-only. A body built while on is not served once it is off.
TEST(DgbMempoolJobBody, ServeOffIsCoinbaseOnly)
{
    Rig r;
    r.accept_all();
    r.add_priced(100'000'000, 40'000);
    EXPECT_FALSE(r.ws->serve_mempool_txs()) << "serve is on by default";
    EXPECT_FALSE(r.build());
    EXPECT_EQ(r.hook_calls.load(), 0u) << "a body was selected with serve off";
    EXPECT_FALSE(r.ws->published_mempool_body());
    expect_coinbase_only(r, r.job(), "serve off");

    r.ws->set_serve_mempool_txs(true);
    EXPECT_TRUE(r.build());
    ASSERT_EQ(r.job().txs.size(), 1u) << "serve on: the body is not served";
    r.ws->set_serve_mempool_txs(false);
    expect_coinbase_only(r, r.job(), "a body built while serve was on is served with serve off");
}

// The view not at the template's tip: no selection when it is not at the
// header tip at build time ("view-not-at-tip", nothing asked of the hook),
// and a body built at the tip is not served once the view is elsewhere.
TEST(DgbMempoolJobBody, ViewNotAtTipIsCoinbaseOnly)
{
    Rig r;
    r.accept_all();
    r.ws->set_serve_mempool_txs(true);
    r.add_priced(100'000'000, 40'000);
    const uint256 other(static_cast<uint64_t>(0xdead));

    // Another best block (the in-memory view's own report: block 0).
    r.set_view_tip(uint256(), 0);
    r.build();
    auto pub = r.ws->published_mempool_body();
    ASSERT_TRUE(pub);
    EXPECT_EQ(pub->reason, "view-not-at-tip");
    EXPECT_TRUE(pub->body->txs.empty());
    EXPECT_EQ(r.hook_calls.load(), 0u) << "a body was selected against a view not at the tip";
    EXPECT_GE(r.ws->mempool_body_counters().view_not_at_tip, 1u);
    expect_coinbase_only(r, r.job(), "view best is block 0");
    // The tip's block, at another height.
    r.set_view_tip(r.tip, kHeight - 2);
    r.build();
    EXPECT_EQ(r.ws->published_mempool_body()->reason, "view-not-at-tip");
    EXPECT_EQ(r.hook_calls.load(), 0u);
    expect_coinbase_only(r, r.job(), "view height is not the tip's");

    // Built at the tip: served while the view stays there.
    r.set_view_tip(r.tip, kHeight - 1);
    r.build();
    ASSERT_TRUE(r.ws->published_mempool_body()->reason.empty());
    ASSERT_EQ(r.job().txs.size(), 1u) << "the view at the tip: the body is not served";
    const uint64_t seen = r.ws->mempool_body_counters().view_not_at_tip;
    // The view moved (another block, or the tip's at another height): the
    // body published for this block is not served.
    r.set_view_tip(other, kHeight);
    expect_coinbase_only(r, r.job(), "the view connected another block");
    r.set_view_tip(other, kHeight - 1);
    expect_coinbase_only(r, r.job(), "the view's best is another block at the tip's height");
    r.set_view_tip(r.tip, kHeight - 2);
    expect_coinbase_only(r, r.job(), "the view's height is not the tip's");
    EXPECT_GT(r.ws->mempool_body_counters().view_not_at_tip, seen);
    r.set_view_tip(r.tip, kHeight - 1);
    EXPECT_EQ(r.job().txs.size(), 1u);
}

// The production hook (coin::announce_quorum_unwired, also what an unset or
// empty hook means) refuses every tx: coinbase-only, each refusal counted on
// the body and on the last template's summary.
TEST(DgbMempoolJobBody, TheUnwiredQuorumRefusesEveryTx)
{
    Rig r;
    r.ws->set_serve_mempool_txs(true);
    const uint256 t1 = r.add_priced(100'000'000, 40'000);
    const uint256 t2 = r.add_priced(100'000'000, 41'000);
    const uint256 t3 = r.add_priced(100'000'000, 42'000);
    for (const uint256& id : {t1, t2, t3})
        EXPECT_FALSE(dgb::coin::announce_quorum_unwired()(id)) << "the unwired quorum accepted a tx";

    const auto check = [&](const char* how) {
        r.build();
        const auto pub = r.ws->published_mempool_body();
        ASSERT_TRUE(pub) << how;
        EXPECT_TRUE(pub->reason.empty()) << how;
        EXPECT_TRUE(pub->body->txs.empty()) << how << ": a tx the quorum refused is in the body";
        EXPECT_EQ(pub->quorum_refused, 3u) << how;
        expect_coinbase_only(r, r.job(), how);
        const auto sum = r.ws->last_template_summary();
        ASSERT_TRUE(sum.has_value()) << how;
        EXPECT_EQ(sum->quorum_refused, 3u) << how << ": the summary does not count the refusals";
    };
    check("no hook set");
    r.ws->set_mempool_tx_eligible(dgb::coin::announce_quorum_unwired());
    check("announce_quorum_unwired");
    r.ws->set_mempool_tx_eligible(dgb::coin::MempoolTxEligibleFn{});
    check("an empty hook");

    r.accept_all();
    r.build();
    EXPECT_EQ(r.ws->published_mempool_body()->body->txs.size(), 3u) << "the accepting hook: the body is not built";
    EXPECT_EQ(r.ws->published_mempool_body()->quorum_refused, 0u);
    expect_value_invariant(r, r.job());
}

// The view moves while a body is selected (here: on the hook's first call):
// that body is not published and the work does not move; the next build, at
// the view's new best block, has the view off the tip; back at the tip, it
// is published.
TEST(DgbMempoolJobBody, ABodySelectedWhileTheViewMovedIsNotPublished)
{
    Rig r;
    r.ws->set_serve_mempool_txs(true);
    r.add_priced(100'000'000, 40'000);
    const uint256 other(static_cast<uint64_t>(0xbeef));
    std::atomic<int> calls{0};
    r.ws->set_mempool_tx_eligible([&](const uint256&) {
        if (calls.fetch_add(1) == 0)
            r.set_view_tip(other, kHeight);
        return true;
    });
    const uint64_t gen = r.ws->get_work_generation();
    const uint64_t builds = r.ws->mempool_body_counters().builds;
    EXPECT_FALSE(r.build()) << "a body selected while the view moved moved the work";
    EXPECT_GT(calls.load(), 0) << "the hook was not asked: nothing was selected";
    EXPECT_EQ(r.ws->mempool_body_counters().builds, builds + 1);
    EXPECT_FALSE(r.ws->published_mempool_body()) << "a body selected while the view moved was published";
    EXPECT_EQ(r.ws->get_work_generation(), gen);
    expect_coinbase_only(r, r.job(), "the view moved during the selection");

    r.build();
    ASSERT_TRUE(r.ws->published_mempool_body());
    EXPECT_EQ(r.ws->published_mempool_body()->reason, "view-not-at-tip");
    r.set_view_tip(r.tip, kHeight - 1);
    EXPECT_TRUE(r.build());
    EXPECT_EQ(r.job().txs.size(), 1u);
}

// The connect->flush window: the view already holds the coins of a block at
// the template's height (connected, not flushed) while its best block is
// still the tip. A priced tx spending such a coin is not in the body (the
// selector's "coin-not-below-height"); a tx spending a coin below is.
TEST(DgbMempoolJobBody, ACoinAtTheTemplatesHeightIsNotSpent)
{
    Rig r;
    r.accept_all();
    r.ws->set_serve_mempool_txs(true);
    const uint256 below = r.add_priced(100'000'000, 40'000);
    const Outpoint op(uint256(static_cast<uint64_t>(0xc0ffee)), 0);
    r.view.add_coin(op, core::coin::Coin(100'000'000, script(p2pkh(0x11)), kHeight, false));
    const MutableTransaction tx = Rig::spend(op, 100'000'000 - 50'000, p2pkh(0x22));
    ASSERT_TRUE(r.mempool.add_tx(tx, &r.view));
    const uint256 at = compute_txid(tx);
    ASSERT_TRUE(r.mempool.get_entry(at)->fee_known) << "the tx spending the new block's coin is unpriced";
    r.fee_of[at] = 50'000;

    EXPECT_TRUE(r.build());
    const auto pub = r.ws->published_mempool_body();
    ASSERT_TRUE(pub);
    ASSERT_EQ(pub->body->txs.size(), 1u) << "a coin at the template's height was spent in its body";
    EXPECT_EQ(pub->body->txs[0].txid, below);
    const JobView j = r.job();
    ASSERT_EQ(j.txids.size(), 1u);
    EXPECT_EQ(j.txids[0], below);
    expect_value_invariant(r, j);
}

// The use-time belt: a published body holding a tx without a fee is dropped
// (coinbase-only, counted); a body for another block (prevhash or height)
// is not served.
TEST(DgbMempoolJobBody, ABodyTxWithoutAFeeOrForAnotherBlockIsNotServed)
{
    Rig r;
    r.accept_all();
    r.ws->set_serve_mempool_txs(true);
    r.add_priced(100'000'000, 40'000);
    r.build();
    const auto good = r.ws->published_mempool_body();
    ASSERT_TRUE(good);
    ASSERT_EQ(good->body->txs.size(), 1u);
    ASSERT_EQ(r.job().txs.size(), 1u);

    WS::MempoolBodyView no_fee = *good;
    auto body = std::make_shared<dgb::coin::TemplateBody>(*good->body);
    body->txs[0].fee.reset();
    no_fee.body = body;
    dgb::stratum::MempoolBodyTestAccess::publish(*r.ws, no_fee);
    const uint64_t dropped = r.ws->mempool_body_counters().fees_unknown;
    expect_coinbase_only(r, r.job(), "a body tx without a fee was served");
    EXPECT_GT(r.ws->mempool_body_counters().fees_unknown, dropped) << "the fee-unknown drop was not counted";

    WS::MempoolBodyView other_prev = *good;
    other_prev.prev = std::string(63, '0') + "1";
    dgb::stratum::MempoolBodyTestAccess::publish(*r.ws, other_prev);
    expect_coinbase_only(r, r.job(), "a body for another prevhash was served");
    WS::MempoolBodyView other_height = *good;
    other_height.height = kHeight + 1;
    dgb::stratum::MempoolBodyTestAccess::publish(*r.ws, other_height);
    expect_coinbase_only(r, r.job(), "a body for another height was served");

    dgb::stratum::MempoolBodyTestAccess::publish(*r.ws, *good);
    EXPECT_EQ(r.job().txs.size(), 1u);
}

// digibyted's fresh template for the same block comes first; stale, or for
// another block, the mempool body is served (behind the same checks).
TEST(DgbMempoolJobBody, AStaleOrOtherBlockDigibytedTemplateFallsBackToTheMempoolBody)
{
    Rig r;
    r.accept_all();
    r.ws->set_serve_mempool_txs(true);
    const uint256 a = r.add_priced(100'000'000, 40'000);
    r.build();
    int64_t now = 1'800'000'000;
    r.ws->set_gbt_clock([&now]() { return now; });
    r.ws->set_gbt_poller_bound(true);

    const MutableTransaction g = Rig::spend(r.seed(100'000'000), 100'000'000 - 7'000, p2pkh(0x44));
    WS::GbtTip agree{r.prev, "1a47e953", kHeight};
    agree.transactions = nlohmann::json::array({{{"data", hex_of(g)}, {"fee", 7'000}, {"sigops", 4}}});
    agree.coinbasevalue = kSubsidy(kHeight) + 7'000;
    r.ws->publish_gbt(agree);
    auto tmpl = r.ws->get_current_work_template();
    EXPECT_EQ(tmpl["transactions"], agree.transactions) << "digibyted's agreeing body did not come first";
    JobView j = r.job();
    ASSERT_EQ(j.txids.size(), 1u);
    EXPECT_EQ(j.txids[0], compute_txid(g));

    now += WS::kGbtBodyFreshSec + 1;   // stale
    tmpl = r.ws->get_current_work_template();
    ASSERT_EQ(tmpl["transactions"].size(), 1u) << "a stale digibyted template: no mempool body";
    EXPECT_EQ(tmpl["transactions"][0]["txid"].get<std::string>(), a.GetHex());
    EXPECT_EQ(tmpl["coinbasevalue"].get<uint64_t>(), kSubsidy(kHeight) + 40'000);
    j = r.job();
    ASSERT_EQ(j.txids.size(), 1u);
    EXPECT_EQ(j.txids[0], a);
    expect_value_invariant(r, j);

    WS::GbtTip other = agree;   // fresh, another block
    other.previousblockhash = std::string(56, '0') + "0badf00d";
    r.ws->publish_gbt(other);
    j = r.job();
    ASSERT_EQ(j.txids.size(), 1u) << "digibyted's template for another block: no mempool body";
    EXPECT_EQ(j.txids[0], a);
    r.ws->set_gbt_poller_bound(false);
}

// A full body beside 1, 200 and 4000 PPLNS payees: every job's block is
// within 4,000,000 weight and 80,000 sigop cost; the 4000-payee coinbase
// leaves room for a shorter prefix of the body, and that job claims the
// subsidy plus the kept prefix's fees only.
TEST(DgbMempoolJobBody, AFullBodyFitsBesideOneTo4000Payees)
{
    Rig r;
    r.accept_all();
    r.ws->set_serve_mempool_txs(true);
    const int64_t coin = 100'000'000;
    // Sigop-heavy: 500 OP_CHECKSIG (cost 2000), ~562 bytes, ~356 sat/vB.
    for (int i = 0; i < 40; ++i)
        r.add_priced(coin, 200'000 + 100 * i, Bytes(500, 0xac));
    // Weight-heavy: a 9000-byte output, ~36,250 WU, ~110 sat/vB.
    for (int i = 0; i < 110; ++i)
        r.add_priced(coin, 1'000'000 + 1'000 * i, Bytes(9'000, 0x00));
    r.build();
    const auto pub = r.ws->published_mempool_body();
    ASSERT_TRUE(pub);
    ASSERT_FALSE(pub->body->txs.empty());
    EXPECT_GT(pub->excluded, 0u) << "the pool fits the room: the body is not full";
    std::vector<uint256> body_ids;
    for (const auto& t : pub->body->txs)
        body_ids.push_back(t.txid);

    std::map<std::size_t, std::size_t> kept;
    for (std::size_t n : {std::size_t(1), std::size_t(200), std::size_t(4000)}) {
        SCOPED_TRACE(n);
        r.set_payees(n);
        const JobView j = r.job();
        ASSERT_FALSE(j.held);
        EXPECT_GE(j.coinbase.vout.size(), n) << "the coinbase does not pay the payees";
        EXPECT_LE(j.block_weight(), 4'000'000u) << "the block is over MAX_BLOCK_WEIGHT";
        EXPECT_LE(j.block_sigops(), 80'000u) << "the block is over MAX_BLOCK_SIGOPS_COST";
        ASSERT_FALSE(j.txids.empty());
        ASSERT_LE(j.txids.size(), body_ids.size());
        EXPECT_TRUE(std::equal(j.txids.begin(), j.txids.end(), body_ids.begin()))
            << "the job's body is not a prefix of the published body";
        expect_value_invariant(r, j);
        kept[n] = j.txids.size();
    }
    EXPECT_EQ(kept[1], body_ids.size()) << "one payee: the whole body fits";
    EXPECT_EQ(kept[200], body_ids.size()) << "200 payees: the whole body fits";
    EXPECT_LT(kept[4000], kept[1]) << "the body did not shrink beside the 4000-payee coinbase";
}

// The selection runs on the publisher's thread, once per request() (made on
// the header chain's thread, here this one), and the tip is read in
// request() on that thread; building templates and jobs never selects (the
// hook is not asked), and a stopped publisher builds nothing.
TEST(DgbMempoolJobBody, TheBodyIsBuiltOnThePublisherThreadOnly)
{
    Rig r;
    r.accept_all();
    r.ws->set_serve_mempool_txs(true);
    r.add_priced(100'000'000, 40'000);
    r.add_priced(100'000'000, 41'000);
    std::vector<std::thread::id> tip_threads;   // under r.mu
    dgb::stratum::MempoolBodyPublisher publisher(r.ws, [&]() {
        {
            std::lock_guard<std::mutex> l(r.mu);
            tip_threads.push_back(std::this_thread::get_id());
        }
        return r.ws->mempool_body_tip();
    });
    const auto wait_builds = [&](uint64_t n) {
        for (int i = 0; i < 1000 && publisher.builds() < n; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        return publisher.builds() >= n;
    };
    publisher.request();
    ASSERT_TRUE(wait_builds(1)) << "request() built nothing";
    ASSERT_TRUE(r.ws->published_mempool_body());
    EXPECT_EQ(r.ws->published_mempool_body()->body->txs.size(), 2u);
    r.add_priced(100'000'000, 42'000);
    publisher.request();
    ASSERT_TRUE(wait_builds(2)) << "a second request() built nothing";
    const auto worker = publisher.worker_id();
    ASSERT_TRUE(worker.has_value());
    EXPECT_NE(*worker, std::this_thread::get_id());
    {
        std::lock_guard<std::mutex> l(r.mu);
        ASSERT_FALSE(r.hook_threads.empty());
        for (const auto& id : r.hook_threads)
            EXPECT_EQ(id, *worker) << "the body was selected off the publisher's thread";
        ASSERT_EQ(tip_threads.size(), 2u) << "the tip was not read once per request()";
        for (const auto& id : tip_threads)
            EXPECT_EQ(id, std::this_thread::get_id()) << "the header chain was read off the request() caller's thread";
    }
    publisher.stop();
    ASSERT_EQ(r.ws->published_mempool_body()->body->txs.size(), 3u);

    const uint64_t calls = r.hook_calls.load();
    for (int i = 0; i < 5; ++i) {
        EXPECT_EQ(r.ws->get_current_work_template()["transactions"].size(), 3u);
        EXPECT_EQ(r.job().txids.size(), 3u);
    }
    EXPECT_EQ(r.hook_calls.load(), calls) << "a template or job build selected a body";

    const uint64_t built = publisher.builds();
    publisher.request();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_EQ(publisher.builds(), built) << "a stopped publisher built";
}

// main_dgb: the serve flag from the posture (and only with the view open),
// the view seams, witness txs on mainnet, the refusing quorum hook (the only
// one installed), a build asked every kMempoolBodyRefreshSec and on each view
// connect (both on the io thread), and the publisher stopped before the
// server goes.
TEST(DgbMempoolJobBody, MainDgbWiresTheBodyFailClosed)
{
    const std::string s = main_src_code();
    ASSERT_FALSE(s.empty());
    EXPECT_NE(s.find("const bool serve_mempool_body = tx_serve_posture.arm_serve_mempool_body && dgb_utxo_ptr != nullptr;"),
              std::string::npos);
    EXPECT_NE(s.find("work_source->set_serve_mempool_txs(serve_mempool_body);"), std::string::npos);
    EXPECT_EQ(count_of(s, "set_serve_mempool_txs("), 1u);
    EXPECT_NE(s.find("work_source->set_view_tip_fn([dgb_utxo_ptr]() { return dgb_utxo_ptr->get_best(); });"),
              std::string::npos);
    EXPECT_NE(s.find("work_source->set_mempool_coin_lookup(dgb::coin::view_coin_lookup(*dgb_utxo_ptr));"),
              std::string::npos);
    EXPECT_NE(s.find("work_source->set_mempool_allow_witness(!testnet && !regtest);"), std::string::npos);
    EXPECT_NE(s.find("work_source->set_mempool_tx_eligible(dgb::coin::announce_quorum_unwired());"),
              std::string::npos) << "production does not install the refusing quorum hook";
    EXPECT_EQ(count_of(s, "set_mempool_tx_eligible("), 1u) << "another eligibility hook is installed";
    const auto reval = s.find("mempool.revalidate_inputs(dgb_utxo_ptr);");
    ASSERT_NE(reval, std::string::npos);
    const auto req = s.find("mempool_body_pub->request();", reval);
    ASSERT_NE(req, std::string::npos) << "a view connect does not ask for a new body";
    EXPECT_LT(req - reval, 400u);
    EXPECT_NE(s.find("mempool_body_timer = std::make_unique<core::Timer>(&ioc, /*repeat=*/true);"), std::string::npos);
    EXPECT_NE(s.find("mempool_body_timer->start(dgb::stratum::DGBWorkSource::kMempoolBodyRefreshSec,"),
              std::string::npos) << "no periodic body build";
    EXPECT_NE(s.find("[pub = mempool_body_pub]() { pub->request(); });"), std::string::npos);
    const auto stop_timer = s.find("if (mempool_body_timer) mempool_body_timer->stop();");
    const auto stop = s.find("if (mempool_body_pub) mempool_body_pub->stop();");
    ASSERT_NE(stop_timer, std::string::npos);
    ASSERT_NE(stop, std::string::npos);
    EXPECT_LT(stop_timer, stop);
    EXPECT_NE(s.find("    stratum_server.reset();", stop), std::string::npos) << "the publisher outlives the server";
}
