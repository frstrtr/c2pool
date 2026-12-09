// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A Namecoin block found on a BTC share is one Namecoin accepts.
//
// End to end over the real producers: the embedded NMC template
// (nmc::coin::TemplateBuilder via AuxChainEmbedded), the merged-mining
// manager that builds and freezes the aux header, the BTC stratum coinbase
// (BTCWorkSource::build_connection_coinbase) that commits it, and the
// manager's submit path, which hands the found block to the NMC P2P relay.
// The relayed block is read back and checked the way namecoin-core does:
//   * version: chain id 1 (CheckProofOfWork, "block does not have our chain
//     ID"), base version 4 (ContextualCheckBlockHeader, "bad-version"), the
//     AuxPoW flag 0x100 set; the parent's version has no AuxPoW flag and
//     another chain id (CAuxPow::check);
//   * the root committed in the BTC coinbase is the hash of exactly the
//     submitted header;
//   * nmc::coin::AuxPow::check_proof: chain merkle leg, commitment and slot,
//     parent coinbase merkle leg, parent PoW against the NMC bits.
// The template had copied the tip's version, floored to 0x20000000: the aux
// header read 0x20000100 (chain id 0x2000, base version 0), and Namecoin
// rejected every block found.
// Folded into the allowlisted btc_share_test target.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/stratum/work_source.hpp>
#include <impl/nmc/coin/aux_chain_embedded.hpp>
#include <c2pool/merged/merged_mining.hpp>

#include <btclibs/util/strencodings.h>
#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <boost/asio/io_context.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace {

constexpr uint32_t kNmcChainId   = 1;
constexpr uint32_t kEasyBits     = 0x207fffffu;   // target ~2^255: half of all hashes meet it
constexpr uint32_t kAuxpowFlag   = 0x100u;

std::vector<unsigned char> p2pkh(uint8_t fill)
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

nmc::coin::BlockHeaderType nmc_plain_header(const uint256& prev, int32_t version,
                                            uint32_t nonce, uint32_t ts)
{
    nmc::coin::BlockHeaderType h{};
    h.m_version        = version;
    h.m_previous_block = prev;
    h.m_bits           = kEasyBits;
    h.m_nonce          = nonce;
    h.m_timestamp      = ts;
    // Its own proof of work meets kEasyBits (the header chain checks it at
    // every height): about two tries.
    const uint256 target = chain::bits_to_target(kEasyBits);
    for (uint32_t n = nonce; n < nonce + 1000u; ++n) {
        h.m_nonce = n;
        if (!(nmc::coin::pow_hash(h) > target)) break;
    }
    return h;
}

// NMC mainnet params with the pow limit at kEasyBits, so the rig's headers
// can be mined in the test. strict_chain_id false: a chain without the
// strict chain-id rule (fStrictChainId off, as on testnet), whose headers
// may carry any version.
nmc::coin::NMCChainParams easy_nmc_mainnet(bool strict_chain_id = true)
{
    auto p = nmc::coin::NMCChainParams::mainnet();
    p.pow_limit.SetHex("7fffff0000000000000000000000000000000000000000000000000000000000");
    p.strict_chain_id = strict_chain_id;
    return p;
}

// The 32-byte root after the merged-mining magic, as Namecoin reads it
// (stored reversed, CAuxPow::check), and the tree size after it.
bool committed_root(const std::vector<unsigned char>& script, uint256& root, uint32_t& size)
{
    static const unsigned char magic[] = {0xfa, 0xbe, 0x6d, 0x6d};
    auto pos = std::search(script.begin(), script.end(), std::begin(magic), std::end(magic));
    if (pos == script.end())
        return false;
    const size_t off = static_cast<size_t>(std::distance(script.begin(), pos)) + 4;
    if (script.size() < off + 40)
        return false;
    for (int i = 0; i < 32; ++i)
        root.data()[i] = script[off + 31 - i];
    std::memcpy(&size, script.data() + off + 32, 4);
    return true;
}

// The NMC side: a synced two-header chain on easy bits, its embedded backend
// (relay captured), and a manager paying one P2PKH script.
struct NmcRig {
    nmc::coin::NMCChainParams params;
    nmc::coin::HeaderChain    chain{params};
    nmc::coin::Mempool        pool;
    boost::asio::io_context   ioc;
    c2pool::merged::MergedMiningManager mm{ioc};
    std::vector<std::string>  relayed;
    int64_t                   clock{1000};

    explicit NmcRig(int32_t tip_version, bool strict_chain_id = true)
        : params(easy_nmc_mainnet(strict_chain_id))
    {
        const auto now = static_cast<uint32_t>(std::time(nullptr));
        uint256 z;
        z.SetNull();
        const auto g = nmc_plain_header(z, 1, 1, now - 100);
        EXPECT_TRUE(chain.add_header(g));
        const auto t = nmc_plain_header(nmc::coin::block_hash(g), tip_version, 2, now - 50);
        EXPECT_TRUE(chain.add_header(t));
        EXPECT_TRUE(chain.is_synced());

        c2pool::merged::AuxChainConfig cfg;
        cfg.symbol = "NMC";
        cfg.chain_id = kNmcChainId;
        cfg.multiaddress = true;
        auto backend = std::make_unique<nmc::coin::AuxChainEmbedded>(chain, pool, params, cfg, false);
        backend->set_block_relay([this](const std::string& hex) -> size_t {
            relayed.push_back(hex);
            return 1;
        });
        mm.set_clock_for_test([this] { return clock; });
        mm.set_payout_provider([](uint32_t, uint64_t value) {
            return std::vector<std::pair<std::vector<unsigned char>, uint64_t>>{{p2pkh(0x42), value}};
        });
        mm.add_chain(cfg, std::move(backend));
        mm.refresh_aux_work();
    }
};

// The BTC side: a work source on the BTC genesis tip committing the manager's
// aux block in its coinbase.
struct BtcRig {
    btc::coin::BTCChainParams params = btc::coin::BTCChainParams::mainnet();
    btc::coin::HeaderChain    chain{params};
    btc::coin::Mempool        mempool;
    std::unique_ptr<btc::stratum::BTCWorkSource> ws;

    explicit BtcRig(c2pool::merged::MergedMiningManager& mm)
    {
        EXPECT_TRUE(chain.init());
        ws = std::make_unique<btc::stratum::BTCWorkSource>(
            chain, mempool, /*is_testnet=*/false,
            [](const std::vector<unsigned char>&, uint32_t) { return true; });
        ws->set_merged_mining_manager(&mm);
        // A ref hash, so the coinbase carries its OP_RETURN and the 8-byte
        // extranonce slot, as on a live node.
        ws->set_ref_hash_fn([](const uint256&, const std::vector<unsigned char>&,
                               const std::vector<unsigned char>&, uint64_t, uint32_t, uint32_t, bool,
                               const std::vector<uint256>&, const uint256&,
                               const std::vector<unsigned char>&,
                               const btc::stratum::BTCWorkSource::MergedScripts&) {
            core::stratum::RefHashResult r;
            r.ref_hash.SetHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff");
            return r;
        });
    }
};

struct Found {
    nmc::coin::BlockHeaderType header;
    nmc::coin::AuxPow         auxpow;
    std::vector<unsigned char> parent_scriptsig;
};

// Mine a BTC parent on the job (grinding the nonce until its SHA256d meets
// the NMC bits) and run the share through the manager's submit path, as
// BTCWorkSource::mining_submit does for every accepted share.
bool find_block(NmcRig& nmc, BtcRig& btc, Found& out)
{
    const std::string en1 = "0a0b0c0d", en2 = "01020304";
    const auto cb = btc.ws->build_connection_coinbase(uint256(), en1, p2pkh(0x07), {});
    if (cb.coinb1.empty())
        return false;
    const std::string cb_hex = cb.coinb1 + en1 + en2 + cb.coinb2;
    const auto cb_bytes = ParseHex(cb_hex);
    const auto branches = btc.ws->get_stratum_merkle_branches();
    if (!branches.empty())
        return false;   // the template is coinbase-only: the merkle root is the coinbase txid
    const uint256 cbid = Hash(std::span<const unsigned char>(cb_bytes.data(), cb_bytes.size()));

    const uint256 aux_target = chain::bits_to_target(kEasyBits);
    for (uint32_t nonce = 0; nonce < 4096; ++nonce) {
        std::vector<unsigned char> hdr;
        auto le32 = [&hdr](uint32_t v) { for (int i = 0; i < 4; ++i) hdr.push_back(uint8_t(v >> (8 * i))); };
        le32(0x20000000u);
        hdr.insert(hdr.end(), 32, 0x33);
        hdr.insert(hdr.end(), cbid.data(), cbid.data() + 32);
        le32(1793210000u);
        le32(0x1d00ffffu);
        le32(nonce);
        const uint256 pow = Hash(std::span<const unsigned char>(hdr.data(), hdr.size()));
        if (pow > aux_target)
            continue;
        const auto before = nmc.relayed.size();
        nmc.mm.try_submit_merged_blocks(HexStr(std::span<const unsigned char>(hdr.data(), hdr.size())),
                                        cb_hex, branches, 0, pow);
        if (nmc.relayed.size() != before + 1)
            return false;

        PackStream ps;
        ps.from_hex(nmc.relayed.back());
        ps >> out.header;
        ps >> out.auxpow;
        if (out.auxpow.parent_coinbase.vin.empty())
            return false;
        out.parent_scriptsig = out.auxpow.parent_coinbase.vin[0].scriptSig.m_data;
        return true;
    }
    return false;
}

} // namespace

// The template's version is namecoin-core's (SetBaseVersion(4, nChainId)),
// whatever the tip's. (The rig's tip is a plain header, so its version has
// no AuxPoW flag.) A mainnet tip carries chain id 1 or is legacy (version
// 1); 0x20000000 (chain id 0x2000) is a tip only where the strict chain-id
// rule is off.
TEST(NmcAuxBlock, TemplateVersionIsBaseFourChainOne)
{
    struct Tip { int32_t version; bool strict_chain_id; };
    for (const Tip tip : {Tip{0x00010004, true}, Tip{0x00010002, true}, Tip{1, true}, Tip{0x20000000, false}}) {
        SCOPED_TRACE(tip.version);
        NmcRig rig(tip.version, tip.strict_chain_id);
        const auto work = rig.mm.get_current_work();
        ASSERT_EQ(work.count(kNmcChainId), 1u);
        const auto& tmpl = work.at(kNmcChainId).block_template;
        EXPECT_EQ(tmpl.at("version").get<uint32_t>(), 0x00010004u);
    }
}

// The header the manager freezes (and the BTC share's merged_coinbase_info
// carries) is the AuxPoW header, and its hash is the committed root.
TEST(NmcAuxBlock, FrozenHeaderIsAuxpowVersionAndHashesToTheCommitment)
{
    NmcRig rig(0x00010002);
    const auto [infos, commitment] = rig.mm.get_cached_header_infos_and_commitment();
    ASSERT_EQ(infos.size(), 1u);
    ASSERT_EQ(infos[0].block_header.size(), 80u);
    uint32_t version = 0;
    std::memcpy(&version, infos[0].block_header.data(), 4);
    EXPECT_EQ(version, 0x00010104u);

    uint256 root;
    uint32_t size = 0;
    ASSERT_TRUE(committed_root(std::vector<unsigned char>(commitment.begin(), commitment.end()), root, size));
    EXPECT_EQ(size, 1u);
    EXPECT_EQ(root, Hash(std::span<const unsigned char>(infos[0].block_header.data(), 80)));
}

TEST(NmcAuxBlock, FoundBlockOnBtcShareIsValidForNamecoin)
{
    // A BIP9-versioned tip must not leak into the block. Such a tip is on a
    // chain without the strict chain-id rule (as on testnet).
    NmcRig nmc(0x20000000, /*strict_chain_id=*/false);
    BtcRig btc(nmc.mm);
    Found f;
    ASSERT_TRUE(find_block(nmc, btc, f));

    // Version: chain id 1, base version 4, AuxPoW flag.
    const auto v = static_cast<uint32_t>(f.header.m_version);
    EXPECT_EQ(v, 0x00010104u);
    EXPECT_EQ(v >> 16, kNmcChainId);
    EXPECT_GE(v % kAuxpowFlag, 4u);
    EXPECT_NE(v & kAuxpowFlag, 0u);

    // The parent: no AuxPoW flag, not our chain id.
    const auto pv = static_cast<uint32_t>(f.auxpow.parent_header.m_version);
    EXPECT_EQ(pv & kAuxpowFlag, 0u);
    EXPECT_NE(pv >> 16, kNmcChainId);

    // The BTC coinbase commits the hash of exactly the submitted header.
    uint256 root;
    uint32_t size = 0;
    ASSERT_TRUE(committed_root(f.parent_scriptsig, root, size));
    EXPECT_EQ(size, 1u);
    EXPECT_EQ(root, nmc::coin::block_hash(f.header));

    // The proof Namecoin checks, all four legs.
    EXPECT_EQ(f.auxpow.check_proof(nmc::coin::block_hash(f.header),
                                   static_cast<int32_t>(kNmcChainId), f.header.m_bits),
              nmc::coin::AuxPow::CheckResult::VALID);
    EXPECT_EQ(f.header.m_bits, kEasyBits);
}

// --regtest is Namecoin's own regtest (namecoin-core CRegTestParams), never
// mainnet's params, genesis or seeds.
TEST(NmcAuxBlock, RegtestParamsAreNamecoinRegtest)
{
    const auto p = nmc::coin::NMCChainParams::regtest();
    EXPECT_EQ(nmc::coin::block_hash(nmc::coin::NMCChainParams::regtest_genesis_header()), p.genesis_hash);
    EXPECT_EQ(p.genesis_hash.GetHex(), "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206");
    const std::array<unsigned char, 4> magic{{0xfa, 0xbf, 0xb5, 0xda}};
    EXPECT_EQ(p.p2p_magic, magic);
    EXPECT_EQ(p.pow_limit.GetCompact(), 0x207fffffu);
    EXPECT_TRUE(p.no_retargeting);
    EXPECT_TRUE(p.allow_min_difficulty);
    EXPECT_TRUE(p.is_auxpow_active(0));
    EXPECT_EQ(p.aux_chain_id, 1);
    EXPECT_NE(p.genesis_hash, nmc::coin::NMCChainParams::mainnet().genesis_hash);
}

#ifdef BTC_MAIN_SRC
#include <fstream>
#include <sstream>

// main_btc's NMC wiring: the regtest network, the payout rules and the
// found-block record (structural: main() is not unit-testable).
TEST(NmcAuxBlock, MainBtcWiresRegtestPayoutRulesAndFoundBlocks)
{
    std::ifstream f(BTC_MAIN_SRC);
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    ASSERT_FALSE(src.empty());
    EXPECT_NE(src.find("regtest ? nmc::coin::NMCChainParams::regtest()"), std::string::npos);
    EXPECT_NE(src.find("nmc::coin::NMCChainParams::regtest_genesis_header()"), std::string::npos);
    EXPECT_NE(src.find("if (!regtest && net_plan.merged_discover) {\n                    broadcaster->peer_manager().set_dns_seeds("),
              std::string::npos) << "regtest (and --offline) dials no mainnet/testnet seeds";
    EXPECT_NE(src.find("set_pre_v36_parent_key_payouts(true)"), std::string::npos);
    EXPECT_NE(src.find("btc::wire_nmc_merged_payouts("), std::string::npos)
        << "the provider wiring is the KAT-driven btc::wire_nmc_merged_payouts";
    EXPECT_NE(src.find("return auto_ratchet->mint_version_peek();"), std::string::npos);
    EXPECT_NE(src.find("mm_manager->set_on_merged_block_found("), std::string::npos);
    EXPECT_NE(src.find("mi->record_merged_found_block("), std::string::npos);
    EXPECT_NE(src.find("mi->add_chain_verify_fn(\"NMC\""), std::string::npos);
    EXPECT_NE(src.find("work_source->set_merged_submit_scope_fn("), std::string::npos);
}
#endif

// The regtest subsidy halves every 150 blocks (CRegTestParams
// nSubsidyHalvingInterval), not 210000: the template's coinbase value at
// height 150 is 25 NMC.
TEST(NmcAuxBlock, RegtestSubsidyHalvesAt150)
{
    EXPECT_EQ(nmc::coin::get_block_subsidy(149, 150), 50'0000'0000ULL);
    EXPECT_EQ(nmc::coin::get_block_subsidy(150, 150), 25'0000'0000ULL);
    EXPECT_EQ(nmc::coin::get_block_subsidy(150), 50'0000'0000ULL) << "mainnet: 210000";
    const auto p = nmc::coin::NMCChainParams::regtest();
    EXPECT_EQ(p.subsidy_halving_interval, 150u);
    EXPECT_EQ(nmc::coin::NMCChainParams::mainnet().subsidy_halving_interval, 210000u);
    // A regtest chain at height 149: the next block's template pays 25 NMC.
    nmc::coin::HeaderChain chain(p);
    nmc::coin::Mempool pool;
    auto prev = nmc::coin::NMCChainParams::regtest_genesis_header();
    ASSERT_TRUE(chain.add_header(prev));
    const auto now = static_cast<uint32_t>(std::time(nullptr));
    const uint256 limit = chain::bits_to_target(kEasyBits);
    for (uint32_t h = 1; h <= 149; ++h) {
        auto hdr = nmc_plain_header(nmc::coin::block_hash(prev), 0x00010004, 0, now - 3000 + h);
        while (nmc::coin::pow_hash(hdr) > limit)
            ++hdr.m_nonce;   // own PoW: half of all hashes meet 0x207fffff
        ASSERT_TRUE(chain.add_header(hdr)) << h;
        prev = hdr;
    }
    ASSERT_EQ(chain.height(), 149u);
    const auto wd = nmc::coin::TemplateBuilder::build_template(chain, pool);
    ASSERT_TRUE(wd.has_value());
    EXPECT_EQ(wd->m_data.at("height").get<int>(), 150);
    EXPECT_EQ(wd->m_data.at("coinbasevalue").get<int64_t>(), 25'0000'0000LL);
}
