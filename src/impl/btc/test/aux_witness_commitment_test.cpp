// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The witness commitment of a segwit aux chain's coinbase (issue #2238), as
// Core builds it (GenerateCoinbaseCommitment + UpdateUncommittedBlockStructures)
// and checks it (CheckWitnessMalleation):
//   - the commitment of a template without transactions is Core's constant
//     6a24aa21a9ed e2f61c3f..8cf9 (SHA256d of 64 zero bytes), what every
//     getblocktemplate of an empty mempool returns as default_witness_commitment;
//   - a found NMC block whose template carries a witness transaction has the
//     commitment output over the block's wtxids, its coinbase witness is the
//     one 32-byte reserved value, and its txid merkle root is the header's;
//   - the template's default_witness_commitment wins over a disagreeing one;
//   - DOGE (no segwit) gets no commitment, whatever its template's rules;
//     BELLS and JKC (segwit) get it; the coinbase without a commitment is the
//     builder's pre-segwit bytes.
// Folded into the allowlisted btc_share_test target.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <c2pool/merged/merged_donation.hpp>
#include <c2pool/merged/merged_mining.hpp>
#include <impl/nmc/coin/header_chain.hpp>
#include <impl/nmc/coin/mempool.hpp>
#include <impl/nmc/coin/template_builder.hpp>
#include <impl/nmc/coin/transaction.hpp>

#include <btclibs/util/strencodings.h>
#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <boost/asio/io_context.hpp>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <cstdio>
#include <iterator>
#include <span>
#include <string>
#include <vector>

namespace {

using c2pool::merged::MergedMiningManager;
using Payouts = std::vector<std::pair<std::vector<unsigned char>, uint64_t>>;

constexpr char kOpReturnText[] = "P2Pool merged mining";
constexpr const char* kEmptyCommitment =
    "6a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9";

std::string hex_of(const std::vector<unsigned char>& b)
{
    return HexStr(std::span<const unsigned char>(b.data(), b.size()));
}

std::vector<unsigned char> p2pkh(uint8_t b)
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, b);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

// A P2WPKH spend with a two-item witness (txid != wtxid).
nmc::coin::MutableTransaction witness_tx(uint8_t salt)
{
    nmc::coin::MutableTransaction tx;
    tx.version = 2;
    tx.locktime = 0;
    nmc::coin::TxIn in;
    in.prevout.hash.SetHex(std::string(62, '0') + "a" + std::to_string(salt % 10));
    in.prevout.index = 0;
    in.sequence = 0xffffffff;
    in.scriptWitness.stack = {std::vector<unsigned char>(72, salt), std::vector<unsigned char>(33, 0x02)};
    tx.vin.push_back(in);
    nmc::coin::TxOut out;
    out.value = 10000 + salt;
    out.scriptPubKey.m_data = {0x00, 0x14};
    out.scriptPubKey.m_data.insert(out.scriptPubKey.m_data.end(), 20, salt);
    tx.vout.push_back(out);
    return tx;
}

uint256 hash_of(PackStream&& p)
{
    auto sp = p.get_span();
    return Hash(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(sp.data()), sp.size()));
}
uint256 txid_of(const nmc::coin::MutableTransaction& tx) { return hash_of(pack(nmc::coin::TX_NO_WITNESS(tx))); }
uint256 wtxid_of(const nmc::coin::MutableTransaction& tx) { return hash_of(pack(nmc::coin::TX_WITH_WITNESS(tx))); }

uint256 ref_root(std::vector<uint256> v)
{
    while (v.size() > 1) {
        if (v.size() & 1) v.push_back(v.back());
        std::vector<uint256> n;
        for (size_t i = 0; i < v.size(); i += 2) n.push_back(Hash(v[i], v[i + 1]));
        v.swap(n);
    }
    return v.empty() ? uint256() : v[0];
}

nlohmann::json tmpl_entry(const nmc::coin::MutableTransaction& tx)
{
    auto packed = pack(nmc::coin::TX_WITH_WITNESS(tx));
    auto sp = packed.get_span();
    return {{"data", HexStr(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(sp.data()), sp.size()))},
            {"txid", txid_of(tx).GetHex()},
            {"hash", wtxid_of(tx).GetHex()}};
}

/// A daemon-shaped segwit backend: the block is built from its template;
/// what is submitted is recorded.
struct SegwitBackend : c2pool::merged::IAuxChainBackend {
    c2pool::merged::AuxChainConfig cfg;
    nlohmann::json txs = nlohmann::json::array();
    std::vector<std::string> blocks;
    explicit SegwitBackend(uint32_t chain_id)
    {
        cfg.symbol = "NMC";
        cfg.chain_id = chain_id;
        cfg.multiaddress = true;
    }
    c2pool::merged::AuxWork get_work_template() override
    {
        c2pool::merged::AuxWork w;
        const std::string tip = std::string(63, '0') + "5";
        w.chain_id = cfg.chain_id;
        w.height = 500;
        w.coinbase_value = 50'0000'0000ULL;
        w.block_hash.SetHex(tip);
        w.target.SetHex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        w.prev_block_hash = tip;
        w.block_template = {
            {"previousblockhash", tip}, {"height", 500}, {"bits", "207fffff"},
            {"curtime", 1793210000}, {"version", 0x00010004},
            {"coinbasevalue", 50'0000'0000LL}, {"rules", nlohmann::json::array({"segwit"})},
            {"transactions", txs},
        };
        return w;
    }
    c2pool::merged::AuxWork create_aux_block(const std::string&) override { return get_work_template(); }
    bool connect() override { return true; }
    bool submit_block(const std::string& hex) override { blocks.push_back(hex); return true; }
    bool submit_aux_block(const uint256&, const std::string&) override { return false; }
    std::string get_block_hex(const std::string&) override { return {}; }
    std::string get_best_block_hash() override { return {}; }
    std::vector<NetService> getpeerinfo() override { return {}; }
    const c2pool::merged::AuxChainConfig& config() const override { return cfg; }
};

std::string parent_coinbase_hex(const std::vector<uint8_t>& commitment)
{
    std::vector<uint8_t> script{0x03, 0x01, 0x02, 0x03, static_cast<uint8_t>(commitment.size())};
    script.insert(script.end(), commitment.begin(), commitment.end());
    std::vector<uint8_t> tx{0x01, 0x00, 0x00, 0x00, 0x01};
    tx.insert(tx.end(), 32, 0x00);
    tx.insert(tx.end(), 4, 0xff);
    tx.push_back(static_cast<uint8_t>(script.size()));
    tx.insert(tx.end(), script.begin(), script.end());
    tx.insert(tx.end(), 4, 0xff);
    tx.push_back(0x01);
    for (int i = 0; i < 8; ++i) tx.push_back(0x01);
    tx.push_back(0x00);
    tx.insert(tx.end(), 4, 0x00);
    return hex_of(tx);
}

std::string parent_header_hex(const std::string& coinbase_hex)
{
    const auto cb = ParseHex(coinbase_hex);
    const uint256 cbid = Hash(std::span<const unsigned char>(cb.data(), cb.size()));
    std::vector<uint8_t> h;
    for (int i = 0; i < 4; ++i) h.push_back(static_cast<uint8_t>(0x20000000u >> (8 * i)));
    h.insert(h.end(), 32, 0x22);
    h.insert(h.end(), cbid.data(), cbid.data() + 32);
    for (int i = 0; i < 12; ++i) h.push_back(0x01);
    return hex_of(h);
}

} // namespace

TEST(AuxWitnessCommitment, EmptyTemplateIsCoresConstant)
{
    const nlohmann::json tmpl = {{"rules", nlohmann::json::array({"csv", "!segwit"})},
                                 {"transactions", nlohmann::json::array()}};
    EXPECT_EQ(hex_of(MergedMiningManager::aux_witness_commitment(1, tmpl)), kEmptyCommitment);
}

TEST(AuxWitnessCommitment, OnlySegwitChainsAndActiveRules)
{
    const nlohmann::json segwit = {{"rules", nlohmann::json::array({"segwit"})},
                                   {"transactions", nlohmann::json::array()}};
    const nlohmann::json legacy = {{"rules", nlohmann::json::array()},
                                   {"transactions", nlohmann::json::array()}};
    EXPECT_TRUE(MergedMiningManager::aux_witness_commitment(98, segwit).empty()) << "DOGE: no segwit";
    EXPECT_TRUE(MergedMiningManager::aux_witness_commitment(1, legacy).empty()) << "rules without segwit";
    EXPECT_EQ(hex_of(MergedMiningManager::aux_witness_commitment(16, segwit)), kEmptyCommitment) << "BELLS";
    EXPECT_EQ(hex_of(MergedMiningManager::aux_witness_commitment(8224, segwit)), kEmptyCommitment) << "JKC";
    EXPECT_EQ(hex_of(MergedMiningManager::aux_witness_commitment(1, segwit)), kEmptyCommitment) << "NMC";
}

TEST(AuxWitnessCommitment, TemplateDefaultWitnessCommitmentWins)
{
    nlohmann::json tmpl = {{"rules", nlohmann::json::array({"segwit"})},
                           {"transactions", nlohmann::json::array({tmpl_entry(witness_tx(3))})}};
    const auto ours = MergedMiningManager::aux_witness_commitment(1, tmpl);
    ASSERT_EQ(ours.size(), 38u);
    EXPECT_NE(hex_of(ours), kEmptyCommitment);
    tmpl["default_witness_commitment"] = hex_of(ours);
    EXPECT_EQ(MergedMiningManager::aux_witness_commitment(1, tmpl), ours);
    tmpl["default_witness_commitment"] = kEmptyCommitment;
    EXPECT_EQ(hex_of(MergedMiningManager::aux_witness_commitment(1, tmpl)), kEmptyCommitment);
}

TEST(AuxWitnessCommitment, NoCommitmentKeepsTheCoinbaseBytes)
{
    // The coinbase written independently here: version 1, the null input
    // with BIP34 height 500 + "/c2pool/", the miner, the "P2Pool merged
    // mining" OP_RETURN, the donation last, locktime 0.
    const auto& don = c2pool::merged::merged_donation_script();
    const Payouts payouts{{p2pkh(0x11), 4'0000'0000ULL}, {don, 1'0000'0000ULL}};
    auto le64 = [](uint64_t v) { std::string h; char b[3]; for (int i = 0; i < 8; ++i) { std::snprintf(b, 3, "%02x", unsigned((v >> (8 * i)) & 0xff)); h += b; } return h; };
    const std::string sig = std::string("02f401") + hex_of(std::vector<unsigned char>{'/', 'c', '2', 'p', 'o', 'o', 'l', '/'});
    const std::string head = "01000000" "01" + std::string(64, '0') + "ffffffff"
                           + HexStr(std::vector<unsigned char>{static_cast<unsigned char>(sig.size() / 2)}) + sig + "ffffffff";
    const std::string miner = le64(4'0000'0000ULL) + "19" + hex_of(p2pkh(0x11));
    const std::string opret = le64(0) + "16" + "6a14" + hex_of(std::vector<unsigned char>(std::begin(kOpReturnText), std::end(kOpReturnText) - 1));
    const std::string donout = le64(1'0000'0000ULL) + "19" + hex_of(don);
    const std::string expect = head + "03" + miner + opret + donout + "00000000";
    EXPECT_EQ(MergedMiningManager::build_pplns_coinbase_hex(500, payouts, uint256()), expect);
    // With a commitment: the same coinbase with that one output before the
    // OP_RETURN.
    const std::string commit = le64(0) + "26" + kEmptyCommitment;
    EXPECT_EQ(MergedMiningManager::build_pplns_coinbase_hex(500, payouts, uint256(), ParseHex(kEmptyCommitment)),
              head + "04" + miner + commit + opret + donout + "00000000");
}

TEST(AuxWitnessCommitment, FoundBlockWithWitnessTxPassesCoresWitnessCheck)
{
    boost::asio::io_context ioc;
    MergedMiningManager mm{ioc};
    int64_t clock = 1000;
    mm.set_clock_for_test([&clock] { return clock; });
    mm.set_payout_provider([](uint32_t, uint64_t value) {
        return Payouts{{p2pkh(0x42), value}};
    });
    auto backend = std::make_unique<SegwitBackend>(1);
    const auto tx1 = witness_tx(1), tx2 = witness_tx(2);
    backend->txs = nlohmann::json::array({tmpl_entry(tx1), tmpl_entry(tx2)});
    auto* be = backend.get();
    auto cfg = be->cfg;
    mm.add_chain(cfg, std::move(backend));
    mm.refresh_aux_work();
    const auto commitment = mm.get_auxpow_commitment();
    ASSERT_EQ(commitment.size(), 44u);

    const auto cb = parent_coinbase_hex(commitment);
    uint256 pow;
    pow.SetHex("01");
    mm.try_submit_merged_blocks(parent_header_hex(cb), cb, {}, 0, pow);
    ASSERT_EQ(be->blocks.size(), 1u);

    PackStream ps;
    ps.from_hex(be->blocks[0]);
    nmc::coin::BlockHeaderType hdr;
    nmc::coin::AuxPow aux;
    ps >> hdr;
    ps >> aux;
    const uint64_t n = ReadCompactSize(ps);
    ASSERT_EQ(n, 3u);
    std::vector<nmc::coin::MutableTransaction> vtx(n);
    for (auto& tx : vtx)
        ps >> nmc::coin::TX_WITH_WITNESS(tx);

    // The template's transactions verbatim, the txid tree is the header's.
    EXPECT_EQ(wtxid_of(vtx[1]), wtxid_of(tx1));
    EXPECT_EQ(wtxid_of(vtx[2]), wtxid_of(tx2));
    EXPECT_EQ(ref_root({txid_of(vtx[0]), txid_of(vtx[1]), txid_of(vtx[2])}), hdr.m_merkle_root);

    // CheckWitnessMalleation: the last aa21a9ed output, a one-item 32-byte
    // witness, SHA256d(witness root || reserved) in the commitment.
    const auto& cbtx = vtx[0];
    int commitpos = -1;
    for (size_t o = 0; o < cbtx.vout.size(); ++o) {
        const auto& spk = cbtx.vout[o].scriptPubKey.m_data;
        if (spk.size() >= 38 && spk[0] == 0x6a && spk[1] == 0x24 && spk[2] == 0xaa && spk[3] == 0x21
            && spk[4] == 0xa9 && spk[5] == 0xed)
            commitpos = static_cast<int>(o);
    }
    ASSERT_GE(commitpos, 0) << "the coinbase carries the witness commitment";
    const auto& stack = cbtx.vin.at(0).scriptWitness.stack;
    ASSERT_EQ(stack.size(), 1u);
    ASSERT_EQ(stack[0].size(), 32u);
    const uint256 wroot = ref_root({uint256(), wtxid_of(vtx[1]), wtxid_of(vtx[2])});
    std::vector<unsigned char> pre(wroot.data(), wroot.data() + 32);
    pre.insert(pre.end(), stack[0].begin(), stack[0].end());
    const uint256 expect = Hash(std::span<const unsigned char>(pre.data(), pre.size()));
    const auto& spk = cbtx.vout[commitpos].scriptPubKey.m_data;
    EXPECT_EQ(std::vector<unsigned char>(spk.begin() + 6, spk.begin() + 38),
              std::vector<unsigned char>(expect.data(), expect.data() + 32));
    // The donation output stays last.
    EXPECT_EQ(cbtx.vout.back().scriptPubKey.m_data, c2pool::merged::merged_donation_script());
}

TEST(AuxWitnessCommitment, WitnessReservedGuardLeavesAWitnessCoinbase)
{
    const Payouts payouts{{p2pkh(0x12), 5'0000'0000ULL}};
    const auto cb = MergedMiningManager::build_pplns_coinbase_hex(500, payouts, uint256(), ParseHex(kEmptyCommitment));
    const auto once = MergedMiningManager::coinbase_with_witness_reserved(cb);
    ASSERT_NE(once, cb);
    EXPECT_EQ(MergedMiningManager::coinbase_with_witness_reserved(once), once) << "never serialized twice";
}

// The embedded NMC template names the segwit rule from the params'
// SegwitHeight (namecoin-core consensus.SegwitHeight), so a fed mempool's
// witness transactions get the commitment; below it, a coinbase-only block
// carries none and no witness.
TEST(AuxWitnessCommitment, EmbeddedNmcTemplateRulesFollowSegwitHeight)
{
    // Mainnet params, height 2 < SegwitHeight 475000: no rule, no commitment.
    {
        auto p = nmc::coin::NMCChainParams::mainnet();
        nmc::coin::HeaderChain chain(p);
        nmc::coin::Mempool pool;
        auto g = nmc::coin::NMCChainParams::mainnet_genesis_header();
        ASSERT_TRUE(chain.add_header(g));
        auto wd = nmc::coin::TemplateBuilder::build_template(chain, pool);
        ASSERT_TRUE(wd.has_value());
        EXPECT_EQ(wd->m_data.at("rules"), nlohmann::json::array());
        EXPECT_TRUE(MergedMiningManager::aux_witness_commitment(1, wd->m_data).empty());
    }
    // Regtest (SegwitHeight 0): the rule, and a coinbase-only template gets
    // Core's empty-block commitment.
    {
        auto p = nmc::coin::NMCChainParams::regtest();
        nmc::coin::HeaderChain chain(p);
        nmc::coin::Mempool pool;
        ASSERT_TRUE(chain.add_header(nmc::coin::NMCChainParams::regtest_genesis_header()));
        auto wd = nmc::coin::TemplateBuilder::build_template(chain, pool);
        ASSERT_TRUE(wd.has_value());
        EXPECT_EQ(wd->m_data.at("rules"), nlohmann::json::array({"segwit"}));
        EXPECT_EQ(hex_of(MergedMiningManager::aux_witness_commitment(1, wd->m_data)), kEmptyCommitment);
    }
}

TEST(AuxWitnessCommitment, EmbeddedNmcTemplateWithWitnessTxCommits)
{
    auto p = nmc::coin::NMCChainParams::regtest();
    nmc::coin::HeaderChain chain(p);
    nmc::coin::Mempool pool;
    ASSERT_TRUE(chain.add_header(nmc::coin::NMCChainParams::regtest_genesis_header()));
    const auto tx = witness_tx(7);
    ASSERT_TRUE(pool.add_tx(tx));
    pool.set_tx_fee(txid_of(tx), 1000);
    auto wd = nmc::coin::TemplateBuilder::build_template(chain, pool);
    ASSERT_TRUE(wd.has_value());
    ASSERT_EQ(wd->m_data.at("transactions").size(), 1u);
    const auto c = MergedMiningManager::aux_witness_commitment(1, wd->m_data);
    ASSERT_EQ(c.size(), 38u);
    const uint256 wroot = ref_root({uint256(), wtxid_of(tx)});
    std::vector<unsigned char> pre(wroot.data(), wroot.data() + 32);
    pre.insert(pre.end(), 32, 0x00);
    const uint256 expect = Hash(std::span<const unsigned char>(pre.data(), pre.size()));
    EXPECT_EQ(std::vector<unsigned char>(c.begin() + 6, c.end()),
              std::vector<unsigned char>(expect.data(), expect.data() + 32));
    EXPECT_NE(hex_of(c), kEmptyCommitment);
}

TEST(AuxWitnessCommitment, WtxidFromDataWhenHashAbsent)
{
    // A template transaction with witness data and no "hash": its wtxid is
    // SHA256d of "data" (the witness serialization), not its txid.
    const auto tx = witness_tx(9);
    nlohmann::json entry = tmpl_entry(tx);
    entry.erase("hash");
    const nlohmann::json tmpl = {{"rules", nlohmann::json::array({"segwit"})},
                                 {"transactions", nlohmann::json::array({entry})}};
    const auto c = MergedMiningManager::aux_witness_commitment(1, tmpl);
    ASSERT_EQ(c.size(), 38u);
    auto ref = [](const uint256& leaf) {
        const uint256 root = ref_root({uint256(), leaf});
        std::vector<unsigned char> pre(root.data(), root.data() + 32);
        pre.insert(pre.end(), 32, 0x00);
        const uint256 h = Hash(std::span<const unsigned char>(pre.data(), pre.size()));
        return std::vector<unsigned char>(h.data(), h.data() + 32);
    };
    EXPECT_EQ(std::vector<unsigned char>(c.begin() + 6, c.end()), ref(wtxid_of(tx)));
    EXPECT_NE(std::vector<unsigned char>(c.begin() + 6, c.end()), ref(txid_of(tx)));
}
