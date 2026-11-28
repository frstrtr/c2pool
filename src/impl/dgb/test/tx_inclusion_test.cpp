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

#include <impl/dgb/coin/merkle_link.hpp>

#include <core/hash.hpp>
#include <core/uint256.hpp>

#include <gtest/gtest.h>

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
