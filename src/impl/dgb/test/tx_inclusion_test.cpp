// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// DGB jobs with transactions (rides dgb_work_source_test): the merkle pieces
// are the python DGB network's, byte for byte. Vectors from the oracle
// (frstrtr/p2pool-dgb-scrypt 22761e7, bitcoin/data.py) for n = 0..7 other
// transactions with hashes hash256(chr(i+1) * (i+2)):
//   B = calculate_merkle_link([None] + h, 0)['branch'],
//   R = merkle_hash([0] + h),
//   M = check_merkle_link(0x11..11, that link).
// ---------------------------------------------------------------------------

#include <impl/dgb/coin/job_tx_set.hpp>
#include <impl/dgb/coin/merkle_link.hpp>

#include "oracle_txset.hpp"

#include <core/hash.hpp>
#include <core/uint256.hpp>

#include <btclibs/util/strencodings.h>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <span>
#include <string>
#include <vector>

namespace {

struct MerkleVector {
    std::vector<std::string> hashes;
    std::vector<std::string> branch;
    std::string witness_root;
    std::string header_root;
};

const std::vector<MerkleVector> kOracle = {
    {{}, {}, "0000000000000000000000000000000000000000000000000000000000000000", "1111111111111111111111111111111111111111111111111111111111111111"},
    {{"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63"}, {"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63"}, "5ab172bb84f915933c31aa3ec008cfb485f76cf6c0aee8321b91612816394a5d", "8ef9c6fb5be971cd17303f58f3dc121abb427d1a846829b733c53135ea95dde4"},
    {{"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63", "779984a3d5bf65ac6ec8090b9476723ed8012329eb2a38bbb23aef74d145fa3a"}, {"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63", "e2f69a185c21c119a48d1aeb2a3db527292a0b4bd8ba21206b05ac9adc5a3a86"}, "e47bd3b308a60f062b746c1fde2f122ae3587541ead0226a9bef92f7ccc5a597", "a3d29cf14153363ae7da1887678249a967759cd667f60085c8c96a04c500945f"},
    {{"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63", "779984a3d5bf65ac6ec8090b9476723ed8012329eb2a38bbb23aef74d145fa3a", "c8878fe41a92782dc9f065eefa4b9c88b5b0bf08724080d7fe97b82de16439e7"}, {"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63", "d4444f415fe73c2428935b78860bcd3a58097ca65e1db595f0a39b7a3ab6f6b7"}, "4da82b03b65578d7557b784cfd7386c6bccb37427c23d388b9affb848f9d8467", "a5d0dfecd10402f3c3ce4b896706f80b646e8f887b192e65aef65a6b909f7152"},
    {{"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63", "779984a3d5bf65ac6ec8090b9476723ed8012329eb2a38bbb23aef74d145fa3a", "c8878fe41a92782dc9f065eefa4b9c88b5b0bf08724080d7fe97b82de16439e7", "68ed54dff5bd3f867aa9e3dd0b218725eb325c524d2e887431531013dca8d97a"}, {"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63", "d4444f415fe73c2428935b78860bcd3a58097ca65e1db595f0a39b7a3ab6f6b7", "41ba5c319cc37122161523180663e5eee17c98dca6c4b627e2885bdefcf7f4f0"}, "3d3e16f5ec3add458ff353993b88c5ec65a85bd5767fde6ad3e1a0f60815955d", "0052be2e92634b10762fd4e815afe0dc34c0a8df7e843329e008076bb862f20b"},
    {{"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63", "779984a3d5bf65ac6ec8090b9476723ed8012329eb2a38bbb23aef74d145fa3a", "c8878fe41a92782dc9f065eefa4b9c88b5b0bf08724080d7fe97b82de16439e7", "68ed54dff5bd3f867aa9e3dd0b218725eb325c524d2e887431531013dca8d97a", "b92ad3dd53fe722bf8c3ce7b46d0ef19388dc187202c245b0ca29fde6e66bbda"}, {"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63", "d4444f415fe73c2428935b78860bcd3a58097ca65e1db595f0a39b7a3ab6f6b7", "a43e8820a70c34d1ad5c74978b7f69c3c696319eed00897163cb862e18961874"}, "575db43d6cc39b2a0a1f4786a45f019c4dd5ed11a19714699066d85cb1a9939b", "124a6d9e7a64a4ee0af52388517c47ec9923d6ffee56b3d2f20bad3ed4fe3fff"},
    {{"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63", "779984a3d5bf65ac6ec8090b9476723ed8012329eb2a38bbb23aef74d145fa3a", "c8878fe41a92782dc9f065eefa4b9c88b5b0bf08724080d7fe97b82de16439e7", "68ed54dff5bd3f867aa9e3dd0b218725eb325c524d2e887431531013dca8d97a", "b92ad3dd53fe722bf8c3ce7b46d0ef19388dc187202c245b0ca29fde6e66bbda", "870b7dd11f69485208a085a37fca18005aaaa9b3d1622ac8c95acc4801a873e0"}, {"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63", "d4444f415fe73c2428935b78860bcd3a58097ca65e1db595f0a39b7a3ab6f6b7", "735f67cf2d5c95fdb6a25c71a928cf6feb5abbf440cac5cd4a0583dc35c2fd13"}, "1eb26cde29ff95ebf5f898d836e00fc1e1c747f9df78d2fe0b09e9bd229b5561", "b9f741808bd32cab8a4377ddc1df3cbefc65929f80aaf069ee9a38e05dd3f7af"},
    {{"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63", "779984a3d5bf65ac6ec8090b9476723ed8012329eb2a38bbb23aef74d145fa3a", "c8878fe41a92782dc9f065eefa4b9c88b5b0bf08724080d7fe97b82de16439e7", "68ed54dff5bd3f867aa9e3dd0b218725eb325c524d2e887431531013dca8d97a", "b92ad3dd53fe722bf8c3ce7b46d0ef19388dc187202c245b0ca29fde6e66bbda", "870b7dd11f69485208a085a37fca18005aaaa9b3d1622ac8c95acc4801a873e0", "3eec60b96f71ff7569d7d7dc89191b5f2ad24b9eba853acfcca85d21f1887bce"}, {"86968818f8f1cb66418ee24fad709a68cf9a0922ecf60adc12d20e5ea6302f63", "d4444f415fe73c2428935b78860bcd3a58097ca65e1db595f0a39b7a3ab6f6b7", "4eb27f9783a5f70578f5ec17748e648e97d8331e7d12121fa61987109ab9a3b0"}, "6d3566287f372b77b278750b02b0dbc5746458508336a16d1b1535c5e0891bd2", "9905ded3778c5b0839f7791bfd78ff442d71c7b7463cd6c79f71624747829b0a"},
};

uint256 u(const std::string& hex)
{
    uint256 v;
    v.SetHex(hex);
    return v;
}

} // namespace

TEST(DgbTxInclusion, MerklePiecesMatchThePythonOracle)
{
    ASSERT_EQ(kOracle.size(), 8u);
    for (std::size_t n = 0; n < kOracle.size(); ++n) {
        SCOPED_TRACE(n);
        const auto& v = kOracle[n];
        std::vector<uint256> hs;
        for (std::size_t i = 0; i < v.hashes.size(); ++i) {
            // The vector's own hashes: hash256(chr(i+1) * (i+2)).
            const std::vector<unsigned char> bytes(i + 2, static_cast<unsigned char>(i + 1));
            const uint256 h = Hash(std::span<const unsigned char>(bytes.data(), bytes.size()));
            ASSERT_EQ(h.GetHex(), v.hashes[i]);
            hs.push_back(h);
        }
        const auto branch = dgb::coin::coinbase_merkle_branch(hs);
        ASSERT_EQ(branch.size(), v.branch.size());
        for (std::size_t i = 0; i < branch.size(); ++i)
            EXPECT_EQ(branch[i].GetHex(), v.branch[i]) << "branch " << i;
        EXPECT_EQ(dgb::coin::witness_merkle_root(hs).GetHex(), v.witness_root);
        EXPECT_EQ(dgb::coin::check_coinbase_merkle_branch(u(std::string(64, '1')), branch).GetHex(), v.header_root);
    }
}

namespace {

using namespace dgb_test;


std::vector<dgb::coin::JobTx> oracle_set(std::vector<std::optional<uint64_t>> fees = {})
{
    std::vector<dgb::coin::JobTx> out;
    for (std::size_t i = 0; i < kOracleTxs.size(); ++i)
        out.push_back(dgb::coin::make_job_tx(ParseHex(kOracleTxs[i].data),
                                             i < fees.size() ? fees[i] : std::optional<uint64_t>(100 * (i + 1))));
    return out;
}

} // namespace

// A served transaction's ids and the set's segwit_data, stratum branch and
// share merkle_link are the oracle's (helper.py, data.py generate_transaction
// and get_share).
TEST(DgbTxInclusion, TheTxSetMatchesThePythonOracle)
{
    const auto set = oracle_set();
    ASSERT_EQ(set.size(), 5u);
    for (std::size_t i = 0; i < set.size(); ++i) {
        SCOPED_TRACE(i);
        EXPECT_EQ(set[i].txid.GetHex(), kOracleTxs[i].txid);
        EXPECT_EQ(set[i].data_hash.GetHex(), kOracleTxs[i].data_hash);
        EXPECT_EQ(set[i].wtxid.GetHex(), kOracleTxs[i].wtxid);
        EXPECT_EQ(set[i].stripped_size, kOracleTxs[i].stripped_size);
        if (i == 1 || i == 3)
            EXPECT_NE(set[i].wtxid, set[i].txid) << "a witness transaction's wtxid is its data hash";
        else
            EXPECT_EQ(set[i].wtxid, set[i].txid);
    }
    const auto sd = dgb::coin::segwit_data_of(set);
    ASSERT_EQ(sd.m_txid_merkle_link.m_branch.size(), kOracleTxidBranch.size());
    for (std::size_t i = 0; i < kOracleTxidBranch.size(); ++i)
        EXPECT_EQ(sd.m_txid_merkle_link.m_branch[i].GetHex(), kOracleTxidBranch[i]);
    EXPECT_EQ(sd.m_txid_merkle_link.m_index, 0u);
    EXPECT_EQ(sd.m_wtxid_merkle_root.GetHex(), kOracleWtxidRoot);
    EXPECT_EQ(dgb::coin::stratum_branch_of(set), sd.m_txid_merkle_link.m_branch);
    const auto sb = dgb::coin::share_merkle_branch_of(set);
    ASSERT_EQ(sb.size(), kOracleShareBranch.size());
    for (std::size_t i = 0; i < sb.size(); ++i)
        EXPECT_EQ(sb[i].GetHex(), kOracleShareBranch[i]);
    EXPECT_NE(sb, sd.m_txid_merkle_link.m_branch) << "the share link is over data hashes, not txids";
    EXPECT_EQ(dgb::coin::check_coinbase_merkle_branch(u(std::string(64, '1')), sd.m_txid_merkle_link.m_branch).GetHex(),
              kOracleHeaderRoot);
    // No transactions: the coinbase-only segwit_data every V35 share had.
    const auto none = dgb::coin::segwit_data_of({});
    EXPECT_TRUE(none.m_txid_merkle_link.m_branch.empty());
    EXPECT_TRUE(none.m_wtxid_merkle_root.IsNull());
    EXPECT_THROW(dgb::coin::make_job_tx(ParseHex(kOracleTxs[0].data + "00"), 1), std::out_of_range);
}

// python's inclusion (data.py:190-221) and share subsidy (data.py:245-252).
TEST(DgbTxInclusion, InclusionAndSubsidyAreThePythonRules)
{
    using dgb::coin::python_inclusion;
    const auto set = oracle_set();
    uint64_t fees = 0;
    for (const auto& t : set)
        fees += *t.fee;
    // Everything fits: coinbasevalue as the subsidy.
    auto all = python_inclusion(set, 10'000 + fees, 10'000);
    EXPECT_EQ(all.count, 5u);
    EXPECT_FALSE(all.malformed);
    EXPECT_EQ(all.subsidy, 10'000 + fees);
    // A size limit that fits two: the first one past it stops the walk, and
    // the removed fees come off coinbasevalue.
    const uint64_t two = set[0].stripped_size + set[1].stripped_size + 80 + 50'000 + 500;
    auto cut = python_inclusion(set, 10'000 + fees, 10'000, two, dgb::coin::kBlockMaxWeight);
    ASSERT_EQ(cut.count, 2u);
    EXPECT_EQ(cut.subsidy, 10'000 + *set[0].fee + *set[1].fee);
    // The same by weight (4 x stripped, 4 x 80 + 200000 + 2000).
    const uint64_t two_w = 4 * (set[0].stripped_size + set[1].stripped_size) + 320 + 200'000 + 2'000;
    auto cut_w = python_inclusion(set, 10'000 + fees, 10'000, dgb::coin::kBlockMaxSize, two_w);
    EXPECT_EQ(cut_w.count, 2u);
    // A removed transaction with an unknown fee: SUBSIDY + the known included fees.
    auto unk = python_inclusion(oracle_set({100, std::nullopt, 300, std::nullopt, 500}), 999'999, 10'000, two,
                                dgb::coin::kBlockMaxWeight);
    ASSERT_EQ(unk.count, 2u);
    EXPECT_EQ(unk.subsidy, 10'000 + 100) << "an unknown included fee counts 0";
    // Nothing desired: coinbasevalue.
    EXPECT_EQ(python_inclusion({}, 7'000, 6'000).subsidy, 7'000u);
    // coinbasevalue below the fees left out (python raises): coinbase-only,
    // never a wrapped-around value.
    auto bad = python_inclusion(set, 100, 10'000, two, dgb::coin::kBlockMaxWeight);
    EXPECT_TRUE(bad.malformed);
    EXPECT_EQ(bad.count, 0u);
    EXPECT_EQ(bad.subsidy, 10'000u);
    EXPECT_FALSE(dgb::coin::subsidy_for_prefix(set, 2, 100, 10'000).has_value());
}

// DigiByte's block limits beside the job's coinbase: a prefix of the
// template's order (parents first) within the weight and the sigop cost, and
// with no witness transaction when the coinbase has no witness commitment.
TEST(DgbTxInclusion, ABodyIsThePrefixWithinTheBlockLimits)
{
    using dgb::coin::fitting_prefix;
    const auto set = oracle_set();
    ASSERT_FALSE(set[0].has_witness);
    ASSERT_TRUE(set[1].has_witness);
    const uint64_t w01 = dgb::coin::tx_weight(set[0]) + dgb::coin::tx_weight(set[1]);
    EXPECT_EQ(dgb::coin::tx_weight(set[0]), 4 * set[0].stripped_size) << "no witness: 4 x size";
    EXPECT_GT(dgb::coin::tx_weight(set[1]), 4 * set[1].stripped_size);
    EXPECT_EQ(fitting_prefix(set, 5, {w01, 1'000'000}, true), 2u) << "weight";
    EXPECT_EQ(fitting_prefix(set, 5, {w01 - 1, 1'000'000}, true), 1u);
    EXPECT_EQ(fitting_prefix(set, 5, {1'000'000, 1'000'000}, false), 1u) << "no witness transactions";
    EXPECT_EQ(fitting_prefix(set, 3, {1'000'000, 1'000'000}, true), 3u) << "never past the given count";
    // Sigop cost: the legacy count x 4 when GBT gives none (a P2PKH output: 4).
    EXPECT_EQ(set[0].sigops, 4u);
    EXPECT_EQ(fitting_prefix(set, 5, {1'000'000, 8}, true), 2u);
    EXPECT_EQ(fitting_prefix(set, 5, {1'000'000, 7}, true), 1u);
    // The room DigiByte leaves beside a coinbase.
    const auto room = dgb::coin::block_room(4 * 250, 8);
    EXPECT_EQ(room.weight, 4'000'000u - 320 - 12 - 1000);
    EXPECT_EQ(room.sigops, 80'000u - 8);
    EXPECT_EQ(dgb::coin::block_room(5'000'000, 90'000).weight, 0u);
    EXPECT_EQ(dgb::coin::block_room(5'000'000, 90'000).sigops, 0u);
    // Legacy sigops (GetSigOpCount(false)).
    EXPECT_EQ(dgb::coin::script_legacy_sigops(ParseHex("76a914" + std::string(40, '1') + "88ac")), 1u);
    EXPECT_EQ(dgb::coin::script_legacy_sigops(ParseHex("5121" + std::string(66, '2') + "51ae")), 20u);
    EXPECT_EQ(dgb::coin::script_legacy_sigops(ParseHex("4cffac")), 0u) << "a truncated push ends the count";
    EXPECT_EQ(dgb::coin::script_legacy_sigops(ParseHex("acadacae")), 23u);
}

// A GBT transactions[] is parsed once: a fee or sigops a non-negative integer
// (signed or unsigned JSON), else unknown (no sigops: the whole block's sigop
// cost, so a body stops before it); an unreadable entry sets error; the hex
// is the served data.
TEST(DgbTxInclusion, TheTemplateBodyIsParsedOnce)
{
    nlohmann::json txs = nlohmann::json::array();
    txs.push_back({{"data", kOracleTxs[0].data}, {"fee", int64_t(700)}, {"sigops", int64_t(12)}});
    txs.push_back({{"data", kOracleTxs[1].data}, {"fee", uint64_t(800)}});
    txs.push_back({{"data", kOracleTxs[2].data}, {"fee", int64_t(-1)}});
    txs.push_back({{"data", kOracleTxs[3].data}, {"fee", "900"}});
    const auto body = dgb::coin::parse_template_body(txs);
    ASSERT_TRUE(body->error.empty()) << body->error;
    ASSERT_EQ(body->txs.size(), 4u);
    EXPECT_EQ(body->txs[0].fee, std::optional<uint64_t>(700)) << "a signed JSON fee is a fee";
    EXPECT_EQ(body->txs[0].sigops, 12u) << "GBT's sigop cost";
    EXPECT_EQ(body->txs[1].fee, std::optional<uint64_t>(800));
    EXPECT_EQ(body->txs[1].sigops, dgb::coin::kDgbMaxBlockSigopsCost) << "no sigops: the whole block's";
    EXPECT_FALSE(body->txs[2].fee.has_value()) << "a negative fee is unknown";
    EXPECT_FALSE(body->txs[3].fee.has_value()) << "a string fee is unknown";
    ASSERT_EQ(body->hex->size(), 4u);
    EXPECT_EQ((*body->hex)[1], kOracleTxs[1].data);
    nlohmann::json bad = nlohmann::json::array({{{"data", kOracleTxs[0].data + "00"}}});
    EXPECT_FALSE(dgb::coin::parse_template_body(bad)->error.empty());
    EXPECT_TRUE(dgb::coin::parse_template_body(nlohmann::json::array())->txs.empty());
}
