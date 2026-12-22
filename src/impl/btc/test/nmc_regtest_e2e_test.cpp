// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// NMC regtest end to end: build a Namecoin block on a BTC share with the real
// producers, for a regtest namecoind to judge with submitblock.
//
// Skipped unless NMC_E2E_DIR names a directory holding one of:
//   blocks.txt   the regtest chain's blocks, hex, one per line after genesis
//                (getblock <hash> 0): their headers (with the AuxPoW the
//                daemon's generatetoaddress mines them with) feed the embedded
//                path (nmc::coin::HeaderChain + TemplateBuilder +
//                AuxChainEmbedded);
//   gbt.json     a getblocktemplate {"rules":["segwit"]} reply: the daemon
//                path (the template c2pool's RPC fallback reads), witness
//                transactions and default_witness_commitment included.
// It writes block.hex (the found block, as relayed) and block.hash. The
// harness then runs `namecoin-cli -regtest submitblock $(cat block.hex)` and
// checks getbestblockhash == block.hash.
// Folded into the allowlisted btc_share_test target; CI never sets the
// variable, so it never touches a daemon there.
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
#include <core/target_utils.hpp>
#include <core/uint256.hpp>

#include <boost/asio/io_context.hpp>
#include <nlohmann/json.hpp>

#include <cstdlib>
#include <fstream>
#include <memory>
#include <span>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::vector<unsigned char> payout_script()
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, 0x42);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

/// The daemon path: getblocktemplate as the backend's template.
struct GbtBackend : c2pool::merged::IAuxChainBackend {
    c2pool::merged::AuxChainConfig cfg;
    nlohmann::json gbt;
    std::vector<std::string> blocks;
    explicit GbtBackend(nlohmann::json j) : gbt(std::move(j))
    {
        cfg.symbol = "NMC";
        cfg.chain_id = 1;
        cfg.multiaddress = true;
    }
    c2pool::merged::AuxWork get_work_template() override
    {
        c2pool::merged::AuxWork w;
        w.chain_id = 1;
        w.height = gbt.value("height", 0);
        w.coinbase_value = gbt.value("coinbasevalue", uint64_t(0));
        w.prev_block_hash = gbt.value("previousblockhash", std::string());
        w.block_hash.SetHex(w.prev_block_hash);
        w.target.SetCompact(static_cast<uint32_t>(std::stoul(gbt.value("bits", std::string("207fffff")), nullptr, 16)));
        w.block_template = gbt;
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

// Mine the BTC parent on the job until its SHA256d meets `aux_target` and run
// the share through the manager's submit path; the found block's hex.
bool find_on_btc_share(c2pool::merged::MergedMiningManager& mm, const uint256& aux_target)
{
    btc::coin::BTCChainParams params = btc::coin::BTCChainParams::mainnet();
    btc::coin::HeaderChain chain{params};
    btc::coin::Mempool mempool;
    if (!chain.init())
        return false;
    btc::stratum::BTCWorkSource ws(chain, mempool, false, [](const std::vector<unsigned char>&, uint32_t) { return true; });
    ws.set_merged_mining_manager(&mm);
    ws.set_ref_hash_fn([](const uint256&, const std::vector<unsigned char>&, const std::vector<unsigned char>&,
                          uint64_t, uint32_t, uint32_t, bool, const std::vector<uint256>&, const uint256&,
                          const std::vector<unsigned char>&, const btc::stratum::BTCWorkSource::MergedScripts&) {
        core::stratum::RefHashResult r;
        r.ref_hash.SetHex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a");
        return r;
    });
    const std::string en1 = "0a0b0c0d", en2 = "01020304";
    const auto cb = ws.build_connection_coinbase(uint256(), en1, payout_script(), {});
    if (cb.coinb1.empty())
        return false;
    const std::string cb_hex = cb.coinb1 + en1 + en2 + cb.coinb2;
    const auto cb_bytes = ParseHex(cb_hex);
    const uint256 cbid = Hash(std::span<const unsigned char>(cb_bytes.data(), cb_bytes.size()));
    for (uint32_t nonce = 0; nonce < (1u << 20); ++nonce) {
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
        mm.try_submit_merged_blocks(HexStr(std::span<const unsigned char>(hdr.data(), hdr.size())), cb_hex, {}, 0, pow);
        return true;
    }
    return false;
}

void write_out(const std::string& dir, const std::string& block_hex)
{
    std::ofstream(dir + "/block.hex") << block_hex;
    const auto b = ParseHex(block_hex.substr(0, 160));
    std::ofstream(dir + "/block.hash") << Hash(std::span<const unsigned char>(b.data(), 80)).GetHex();
}

} // namespace

TEST(NmcRegtestE2E, BuildBlockForRegtestNamecoind)
{
    const char* dir_env = std::getenv("NMC_E2E_DIR");
    if (!dir_env)
        GTEST_SKIP() << "NMC_E2E_DIR not set";
    const std::string dir = dir_env;

    boost::asio::io_context ioc;
    c2pool::merged::MergedMiningManager mm{ioc};
    mm.set_payout_provider([](uint32_t, uint64_t value) {
        return std::vector<std::pair<std::vector<unsigned char>, uint64_t>>{{payout_script(), value}};
    });

    std::ifstream gbt_file(dir + "/gbt.json");
    if (gbt_file) {
        auto backend = std::make_unique<GbtBackend>(nlohmann::json::parse(gbt_file));
        auto* be = backend.get();
        auto cfg = be->cfg;
        mm.add_chain(cfg, std::move(backend));
        mm.refresh_aux_work();
        ASSERT_EQ(mm.get_auxpow_commitment().size(), 44u);
        const auto target = mm.get_current_work().at(1).target;
        ASSERT_TRUE(find_on_btc_share(mm, target));
        ASSERT_EQ(be->blocks.size(), 1u);
        write_out(dir, be->blocks[0]);
        return;
    }

    std::ifstream hf(dir + "/blocks.txt");
    ASSERT_TRUE(hf) << "neither gbt.json nor blocks.txt in " << dir;
    auto params = nmc::coin::NMCChainParams::regtest();
    nmc::coin::HeaderChain chain(params);
    nmc::coin::Mempool pool;
    ASSERT_TRUE(chain.add_header(nmc::coin::NMCChainParams::regtest_genesis_header()));
    std::string line;
    while (std::getline(hf, line)) {
        if (line.size() < 160)
            continue;
        PackStream ps;
        ps.from_hex(line);
        nmc::coin::BlockHeaderType h;
        ps >> h;
        bool ok = false;
        if (static_cast<uint32_t>(h.m_version) & 0x100u) {
            nmc::coin::AuxPow aux;
            ps >> aux;
            ok = chain.add_auxpow_header(h, aux);
        } else {
            ok = chain.add_header(h);
        }
        ASSERT_TRUE(ok) << "block " << chain.height() + 1;
    }
    ASSERT_TRUE(chain.is_synced()) << "the regtest tip must be fresh (mine blocks just before)";
    c2pool::merged::AuxChainConfig cfg;
    cfg.symbol = "NMC";
    cfg.chain_id = 1;
    cfg.multiaddress = true;
    std::vector<std::string> relayed;
    auto backend = std::make_unique<nmc::coin::AuxChainEmbedded>(chain, pool, params, cfg, /*testnet=*/true);
    backend->set_block_relay([&relayed](const std::string& hex) -> size_t {
        relayed.push_back(hex);
        return 1;
    });
    mm.add_chain(cfg, std::move(backend));
    mm.refresh_aux_work();
    ASSERT_EQ(mm.get_auxpow_commitment().size(), 44u);
    const auto target = mm.get_current_work().at(1).target;
    ASSERT_TRUE(find_on_btc_share(mm, target));
    ASSERT_EQ(relayed.size(), 1u);
    write_out(dir, relayed[0]);
}
