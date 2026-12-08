// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Read-only /api/explorer on c2pool-btc (impl/btc/coin/explorer_api.hpp).
//
//   [1] The methods explorer.py's C2PoolClient.call sends are exactly
//       btc::coin::EXPLORER_METHODS; the shared route dispatches each, and
//       install_explorer_api sets a callback for each.
//   [2] Over HTTP on a loopback WebServer: without install_explorer_api the
//       route answers 404 "Explorer not enabled"; with it, every method
//       answers, and getblock serves the retained body of a block on a
//       regtest header chain.
//   [3] getblock: the full body for a retained block in the window; a header
//       partial (no "error", body fields named in "unavailable") when the body
//       is absent, below the window, or stored for another block.
//   [4] main_btc.cpp: the flag (default on), retention in the full_block
//       subscriber and install_explorer_api, each under explorer_enabled.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/explorer_api.hpp>
#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>

#include <core/coin/utxo_view_db.hpp>
#include <core/test/stratum_port_http_test_util.hpp>
#include <core/web_server.hpp>

#include <nlohmann/json.hpp>

#include <boost/asio.hpp>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>

#ifndef BTC_MAIN_SRC
#error "BTC_MAIN_SRC must be defined by CMake to the path of src/c2pool/main_btc.cpp"
#endif
#ifndef EXPLORER_PY_SRC
#error "EXPLORER_PY_SRC must be defined by CMake to the path of explorer/explorer.py"
#endif
#ifndef HTTP_SESSION_SRC
#error "HTTP_SESSION_SRC must be defined by CMake to the path of src/core/http_session.cpp"
#endif

using namespace btc::coin;

namespace {

std::string slurp(const char* path)
{
    std::ifstream f(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

// Comments blanked out (string literals kept).
std::string code_of(const std::string& s)
{
    std::string out;
    std::size_t i = 0;
    while (i < s.size()) {
        if (s.compare(i, 2, "//") == 0) {
            while (i < s.size() && s[i] != '\n') ++i;
        } else if (s.compare(i, 2, "/*") == 0) {
            const std::size_t e = s.find("*/", i + 2);
            i = (e == std::string::npos) ? s.size() : e + 2;
        } else if (s[i] == '"') {
            out += s[i++];
            while (i < s.size() && s[i] != '"' && s[i] != '\n') {
                if (s[i] == '\\' && i + 1 < s.size()) out += s[i++];
                out += s[i++];
            }
            if (i < s.size()) out += s[i++];
        } else {
            out += s[i++];
        }
    }
    return out;
}

// The method names in C2PoolClient.call: every `method == "X"` between
// `class C2PoolClient` and its `def _get`.
std::set<std::string> explorer_py_c2pool_methods()
{
    const std::string py = slurp(EXPLORER_PY_SRC);
    std::set<std::string> out;
    const auto cls = py.find("class C2PoolClient");
    if (cls == std::string::npos) return out;
    const auto call = py.find("def call(", cls);
    const auto end = py.find("def _get(", call);
    if (call == std::string::npos || end == std::string::npos) return out;
    const std::string body = py.substr(call, end - call);
    const std::string key = "method == \"";
    for (auto p = body.find(key); p != std::string::npos; p = body.find(key, p + 1)) {
        const auto b = p + key.size();
        const auto q = body.find('"', b);
        if (q != std::string::npos) out.insert(body.substr(b, q - b));
    }
    return out;
}

struct TempDir {
    std::string path;
    TempDir()
    {
        std::string t = (std::filesystem::temp_directory_path() / "btc_explorer_XXXXXX").string();
        std::vector<char> buf(t.begin(), t.end());
        buf.push_back('\0');
        const char* d = mkdtemp(buf.data());
        path = d ? d : "";
    }
    ~TempDir()
    {
        std::error_code ec;
        if (!path.empty()) std::filesystem::remove_all(path, ec);
    }
};

// A regtest block on `prev`: one coinbase paying 50 BTC to a P2WPKH output,
// its nonce searched until the header meets bits 0x207fffff.
BlockType make_block(const uint256& prev, uint32_t time)
{
    MutableTransaction cb;
    TxIn in;
    in.prevout.hash.SetNull();
    in.prevout.index = 0xffffffff;
    in.scriptSig.m_data = {0x01, 0x01, 0x00};
    in.sequence = 0xffffffff;
    cb.vin.push_back(in);
    TxOut o;
    o.value = 5000000000;
    o.scriptPubKey.m_data = {0x00, 0x14};
    o.scriptPubKey.m_data.insert(o.scriptPubKey.m_data.end(), 20, 0x11);
    cb.vout.push_back(o);

    BlockType b;
    b.m_version = 0x20000000;
    b.m_previous_block = prev;
    b.m_merkle_root = compute_txid(cb);
    b.m_timestamp = time;
    b.m_bits = 0x207fffff;
    uint256 target;
    target.SetCompact(b.m_bits);
    for (uint32_t n = 0; n < 1000000; ++n) {
        b.m_nonce = n;
        if (block_hash(static_cast<const BlockHeaderType&>(b)) <= target) break;
    }
    b.m_txs.push_back(cb);
    return b;
}

// A regtest header chain with one block above genesis, the block's body
// retained in `udb`.
struct Fixture {
    TempDir dir;
    HeaderChain chain{BTCChainParams::regtest()};
    core::coin::UTXOViewDB udb{dir.path + "/utxo"};
    Mempool mempool{BTC_LIMITS};
    BlockType block;
    uint256 hash;
    uint256 genesis;

    bool setup()
    {
        if (dir.path.empty() || !chain.init() || !udb.open()) return false;
        genesis = chain.tip()->block_hash;
        block = make_block(genesis, chain.tip()->header.m_timestamp + 600);
        hash = block_hash(static_cast<const BlockHeaderType&>(block));
        if (!chain.add_header(static_cast<const BlockHeaderType&>(block))) return false;
        auto stored = retain_full_block(
            [this](const uint256& id) -> std::optional<uint32_t> {
                auto e = chain.get_header(id);
                if (!e) return std::nullopt;
                return e->height;
            },
            udb, block, EXPLORER_DEPTH);
        return stored == std::optional<uint32_t>(1);
    }
};

const ExplorerChainParams kRegtest = explorer_chain_params(false, false, true);

bool is_partial(const nlohmann::json& j)
{
    if (!j.is_object() || j.contains("error") || j.contains("tx")) return false;
    if (j.value("partial", false) != true || !j.contains("unavailable")) return false;
    for (const char* f : {"tx", "nTx", "size", "strippedsize", "weight"})
        if (!j["unavailable"].contains(f)) return false;
    return true;
}

}  // namespace

// [1]
TEST(BtcExplorerApi, MethodsMatchExplorerPyC2poolClient)
{
    const auto py = explorer_py_c2pool_methods();
    const std::set<std::string> ours(EXPLORER_METHODS.begin(), EXPLORER_METHODS.end());
    EXPECT_EQ(py, ours) << "explorer.py C2PoolClient.call methods differ from EXPLORER_METHODS";

    const std::string route = code_of(slurp(HTTP_SESSION_SRC));
    for (const auto& m : ours)
        EXPECT_NE(route.find("ep == \"" + m + "\""), std::string::npos) << "route lacks " << m;

    Fixture fx;
    ASSERT_TRUE(fx.setup());
    boost::asio::io_context ioc;
    core::WebServer web(ioc, "127.0.0.1", stratum_http_test::free_port(), false,
                        std::shared_ptr<core::IMiningNode>{}, c2pool::address::Blockchain::BITCOIN);
    auto* mi = web.get_mining_interface();
    ASSERT_NE(mi, nullptr);
    EXPECT_FALSE(mi->is_explorer_enabled());
    install_explorer_api(*mi, fx.chain, fx.udb, fx.mempool, kRegtest);
    EXPECT_TRUE(mi->is_explorer_enabled());
    EXPECT_TRUE(mi->has_explorer_chaininfo_fn());
    EXPECT_TRUE(mi->has_explorer_blockhash_fn());
    EXPECT_TRUE(mi->has_explorer_getblock_fn());
    EXPECT_TRUE(mi->has_explorer_mempoolinfo_fn());
    EXPECT_TRUE(mi->has_explorer_rawmempool_fn());
    EXPECT_TRUE(mi->has_explorer_mempoolentry_fn());
}

// [2]
TEST(BtcExplorerApi, HttpDisabledIs404EnabledServesEveryMethod)
{
    using namespace stratum_http_test;
    Fixture fx;
    ASSERT_TRUE(fx.setup());

    net::io_context ioc;
    const uint16_t port = free_port();
    core::WebServer web(ioc, "127.0.0.1", port, false, std::shared_ptr<core::IMiningNode>{},
                        c2pool::address::Blockchain::BITCOIN);
    web.set_stratum_port(0);
    ASSERT_TRUE(web.start());
    auto guard = net::make_work_guard(ioc);
    std::thread t([&] { ioc.run(); });

    auto get = [&](const std::string& target) {
        return exchange("127.0.0.1", port, request("GET", target, "Connection: close\r\n"));
    };
    auto get_json = [&](const std::string& target) {
        auto r = get(target);
        EXPECT_EQ(r.status, 200u) << target;
        return nlohmann::json::parse(r.body, nullptr, false);
    };

    {
        auto r = get("/api/explorer/getblockchaininfo?chain=btc");
        EXPECT_EQ(r.status, 404u);
        EXPECT_NE(r.body.find("Explorer not enabled"), std::string::npos) << r.body;
    }

    install_explorer_api(*web.get_mining_interface(), fx.chain, fx.udb, fx.mempool, kRegtest);

    auto info = get_json("/api/explorer/getblockchaininfo?chain=btc");
    EXPECT_EQ(info.value("chain", ""), "regtest");
    EXPECT_EQ(info.value("blocks", 0u), 1u);
    EXPECT_EQ(info.value("bestblockhash", ""), fx.hash.GetHex());
    EXPECT_EQ(info.value("explorer_depth", 0u), EXPLORER_DEPTH);
    EXPECT_EQ(get_json("/api/explorer/getblockchaininfo").value("chain", ""), "regtest")
        << "no chain key: the node's own chain";
    EXPECT_TRUE(get_json("/api/explorer/getblockchaininfo?chain=ltc").contains("error"));

    auto bh = get_json("/api/explorer/getblockhash?height=1&chain=btc");
    EXPECT_EQ(bh.value("result", ""), fx.hash.GetHex());
    EXPECT_EQ(get_json("/api/explorer/getblockhash?height=0&chain=btc").value("result", ""),
              fx.genesis.GetHex());

    auto blk = get_json("/api/explorer/getblock?hash=" + fx.hash.GetHex() + "&chain=btc");
    ASSERT_TRUE(blk.is_object());
    EXPECT_FALSE(blk.contains("partial")) << blk.dump();
    EXPECT_EQ(blk.value("hash", ""), fx.hash.GetHex());
    EXPECT_EQ(blk.value("height", 0u), 1u);
    EXPECT_EQ(blk.value("previousblockhash", ""), fx.genesis.GetHex());
    EXPECT_EQ(blk.value("merkleroot", ""), fx.block.m_merkle_root.GetHex());
    ASSERT_TRUE(blk.contains("tx") && blk["tx"].is_array());
    ASSERT_EQ(blk["tx"].size(), 1u);
    EXPECT_EQ(blk["tx"][0].value("txid", ""), compute_txid(fx.block.m_txs[0]).GetHex());

    EXPECT_TRUE(is_partial(get_json("/api/explorer/getblock?hash=" + fx.genesis.GetHex() + "&chain=btc")))
        << "genesis: no body kept";

    auto mpi = get_json("/api/explorer/getmempoolinfo?chain=btc");
    EXPECT_EQ(mpi.value("size", 99u), 0u);
    EXPECT_EQ(mpi.value("chain", ""), "btc");
    auto raw = get_json("/api/explorer/getrawmempool?chain=btc&verbose=false&limit=500");
    EXPECT_TRUE(raw.is_array() && raw.empty()) << raw.dump();
    auto ent = get_json("/api/explorer/getmempoolentry?txid=" + fx.hash.GetHex() + "&chain=btc");
    EXPECT_EQ(ent.value("error", ""), "Transaction not in mempool");

    web.stop();
    guard.reset();
    ioc.stop();
    t.join();
}

// [3]
TEST(BtcExplorerApi, GetblockFullThenPartial)
{
    Fixture fx;
    ASSERT_TRUE(fx.setup());
    const auto e = fx.chain.get_header(fx.hash);
    ASSERT_TRUE(e.has_value());
    const uint256 pow_limit = fx.chain.params().pow_limit;

    auto full = explorer_getblock_body(*e, 1, std::nullopt, pow_limit, fx.udb, EXPLORER_DEPTH, kRegtest);
    EXPECT_FALSE(full.contains("partial"));
    ASSERT_TRUE(full.contains("tx"));
    EXPECT_EQ(full["tx"].size(), 1u);
    EXPECT_TRUE(full.contains("size"));

    // Below the window: tip 300, depth 288, height 1.
    auto below = explorer_getblock_body(*e, 300, std::nullopt, pow_limit, fx.udb, EXPLORER_DEPTH, kRegtest);
    EXPECT_TRUE(is_partial(below)) << below.dump();
    EXPECT_EQ(below.value("confirmations", 0), 300);
    EXPECT_EQ(below.value("hash", ""), fx.hash.GetHex());

    // Body absent.
    ASSERT_TRUE(fx.udb.remove_raw_block(1));
    EXPECT_TRUE(is_partial(explorer_getblock_body(*e, 1, std::nullopt, pow_limit, fx.udb, EXPLORER_DEPTH, kRegtest)));

    // A body at height 1 for another block.
    BlockType other = make_block(fx.genesis, fx.block.m_timestamp + 1);
    PackStream ps;
    ps << other;
    auto span = ps.get_span();
    fx.udb.put_raw_block(1, std::vector<uint8_t>(reinterpret_cast<const uint8_t*>(span.data()),
                                                 reinterpret_cast<const uint8_t*>(span.data()) + span.size()));
    EXPECT_TRUE(is_partial(explorer_getblock_body(*e, 1, std::nullopt, pow_limit, fx.udb, EXPLORER_DEPTH, kRegtest)));

    // retain_full_block: an unknown header stores nothing.
    auto none = retain_full_block([](const uint256&) { return std::optional<uint32_t>{}; },
                                  fx.udb, other, EXPLORER_DEPTH);
    EXPECT_FALSE(none.has_value());
}

// [4]
TEST(BtcExplorerApi, MainWiresFlagRetentionAndInstall)
{
    const std::string code = code_of(slurp(BTC_MAIN_SRC));
    ASSERT_FALSE(code.empty());
    EXPECT_NE(code.find("bool        explorer_enabled  = true;"), std::string::npos);
    EXPECT_NE(code.find("arg == \"--explorer\""), std::string::npos);
    EXPECT_NE(code.find("arg == \"--no-explorer\""), std::string::npos);
    EXPECT_NE(code.find("rc.file_set(\"web.explorer\")"), std::string::npos);
    const auto ret = code.find("btc::coin::retain_full_block(");
    ASSERT_NE(ret, std::string::npos);
    EXPECT_NE(code.rfind("if (explorer_enabled) {", ret), std::string::npos);
    const auto inst = code.find("btc::coin::install_explorer_api(*mi, header_chain, utxo_db, mempool,");
    ASSERT_NE(inst, std::string::npos);
    const auto gate = code.rfind("if (explorer_enabled) {", inst);
    ASSERT_NE(gate, std::string::npos);
    EXPECT_LT(inst - gate, 200u) << "install_explorer_api sits under if (explorer_enabled)";
}
