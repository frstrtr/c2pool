// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The node's read-only /api/explorer (coin/explorer_api.hpp,
// coin/explorer_wiring.hpp), over a real web server on loopback:
//   - every method explorer/explorer.py's c2pool client calls is answered by
//     this node's own answer, not "Unknown explorer endpoint";
//   - off (no wire_explorer), the route answers 404;
//   - getblock serves a kept body: digibyted's regtest block 111 (the BIP 152
//     fixture) comes back with digibyted's hash, txids and wtxids;
//   - a header whose body is not kept comes back as the header's fields and
//     the body fields named unavailable, with no "error" key;
//   - each algo's block carries its own pow_algo, bits and difficulty (one
//     mainnet header per algo); getblockchaininfo's difficulty is scrypt's,
//     with a per-algo difficulties map;
//   - the ring keeps the last kExplorerDepth heights, within its byte cap, and
//     serves a body only for the block id it was kept under;
//   - a body below the heights served is not kept;
//   - main_dgb wires it: the flag, the file key, the ring's subscription
//     (only with a web server, the work posted).

#include <gtest/gtest.h>

#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <nlohmann/json.hpp>

#include <btclibs/util/strencodings.h>
#include <core/test/web_local_auth_test_util.hpp>
#include <core/pack.hpp>
#include <core/web_server.hpp>

#include <impl/dgb/coin/explorer_api.hpp>
#include <impl/dgb/coin/explorer_wiring.hpp>
#include <impl/dgb/coin/header_sample_build.hpp>

#include "dgb_regtest_cmpct_fixtures.hpp"

#include <boost/asio/executor_work_guard.hpp>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <iterator>
#include <map>
#include <fstream>
#include <optional>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace
{
namespace net = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using tcp = net::ip::tcp;
namespace rx = dgb_regtest_cmpct_fixture;

std::pair<unsigned, std::string> http_get(uint16_t port, const std::string& target)
{
    net::io_context ioc;
    tcp::socket sock(ioc);
    sock.connect(tcp::endpoint(net::ip::make_address("127.0.0.1"), port));
    http::request<http::string_body> req{http::verb::get, target, 11};
    req.set(http::field::host, "127.0.0.1");
    req.set(http::field::authorization, core::test::node_token_header());
    http::write(sock, req);
    beast::flat_buffer buffer;
    http::response<http::string_body> res;
    http::read(sock, buffer, res);
    beast::error_code ec;
    sock.shutdown(tcp::socket::shutdown_both, ec);
    return {res.result_int(), res.body()};
}

std::string read_file(const std::filesystem::path& p)
{
    std::ifstream f(p);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

std::filesystem::path repo_root()
{
    // DGB_MAIN_SRC is <repo>/src/impl/dgb/test/../../../c2pool/main_dgb.cpp.
    return std::filesystem::path(DGB_MAIN_SRC).lexically_normal().parent_path().parent_path().parent_path();
}

dgb::coin::BlockType block_111()
{
    auto bytes = ParseHex(rx::kBlockHex);
    PackStream ps(bytes);
    dgb::coin::BlockType b;
    ps >> b;
    return b;
}

// Block 111 and a header-only child at 112 (its body never received).
struct Chain {
    c2pool::dgb::HeaderChain chain;
    dgb::coin::BlockType block = block_111();
    c2pool::dgb::HeaderSample child;

    Chain()
    {
        const auto h111 = c2pool::dgb::make_header_fields(static_cast<const dgb::coin::BlockHeaderType&>(block));
        dgb::coin::BlockHeaderType next = static_cast<const dgb::coin::BlockHeaderType&>(block);
        next.m_previous_block.SetHex(rx::kBlockHash);
        next.m_timestamp += 15;
        child = c2pool::dgb::make_header_fields(next);
        EXPECT_TRUE(chain.seed_trusted({h111, child}, rx::kHeight));
    }
};

// explorer/explorer.py's C2PoolClient.call: the methods it sends.
std::set<std::string> client_methods()
{
    const std::string py = read_file(repo_root() / "explorer" / "explorer.py");
    const auto from = py.find("class C2PoolClient");
    const auto to = py.find("def _get(", from);
    EXPECT_NE(from, std::string::npos);
    EXPECT_NE(to, std::string::npos);
    const std::string body = py.substr(from, to - from);
    std::set<std::string> out;
    const std::regex re("method == \"([a-z]+)\"");
    for (std::sregex_iterator it(body.begin(), body.end(), re), end; it != end; ++it)
        out.insert((*it)[1]);
    return out;
}

// The request explorer.py builds for a method (C2PoolClient.call).
std::string client_request(const std::string& m)
{
    const std::string base = "/api/explorer/";
    if (m == "getblockhash")
        return base + "getblockhash?height=" + std::to_string(rx::kHeight) + "&chain=dgb";
    if (m == "getblock")
        return base + "getblock?hash=" + std::string(rx::kBlockHash) + "&chain=dgb";
    if (m == "getrawmempool")
        return base + "getrawmempool?chain=dgb&verbose=true&limit=500";
    if (m == "getmempoolentry")
        return base + "getmempoolentry?txid=" + std::string(rx::kTxIds[1].txid) + "&chain=dgb";
    return base + m + "?chain=dgb";
}

// Bitcoin / DigiByte Core's GetDifficulty: diff-1 (0x1d00ffff) over the
// target, written out to check the explorer's difficulty() independently.
double core_difficulty(uint32_t bits)
{
    int shift = static_cast<int>((bits >> 24) & 0xff);
    double diff = double(0x0000ffff) / double(bits & 0x00ffffff);
    while (shift < 29) {
        diff *= 256.0;
        ++shift;
    }
    while (shift > 29) {
        diff /= 256.0;
        --shift;
    }
    return diff;
}

std::string bits_hex(uint32_t bits)
{
    char buf[9];
    std::snprintf(buf, sizeof(buf), "%08x", bits);
    return buf;
}

// A web server on loopback. With `node_thread`, the answers run as in the
// node: the web server's io_context is set (set_io_context, main_dgb) and run
// on a thread of its own, so each call is posted there from the HTTP thread.
struct Server {
    net::io_context ioc;
    core::WebServer ws{ioc, "127.0.0.1", 0, false, std::shared_ptr<core::IMiningNode>{},
                       c2pool::address::Blockchain::DIGIBYTE};
    uint16_t port = 0;
    std::optional<net::executor_work_guard<net::io_context::executor_type>> guard;
    std::thread node;

    void start(bool node_thread = false)
    {
        if (node_thread) {
            ws.get_mining_interface()->set_io_context(&ioc);
            guard.emplace(ioc.get_executor());
            node = std::thread([this] { ioc.run(); });
        }
        ws.set_stratum_port(0);
        core::test::give_node_token(ws);
        ws.start();
        port = ws.bound_port();
    }
    ~Server()
    {
        ws.stop();
        guard.reset();
        ioc.stop();
        if (node.joinable())
            node.join();
    }
};

} // namespace

TEST(DgbExplorer, EveryClientMethodIsAnswered)
{
    const auto methods = client_methods();
    EXPECT_EQ(methods, (std::set<std::string>{"getblockchaininfo", "getblockhash", "getblock", "getmempoolinfo",
                                               "getrawmempool", "getmempoolentry"}))
        << "explorer.py's c2pool client changed: wire the new method";

    Chain c;
    dgb::coin::ExplorerBlockRing ring;
    ASSERT_EQ(dgb::coin::explorer_retain_block(ring, c.chain, c.block).value_or(0), rx::kHeight);
    dgb::coin::Mempool mempool(core::coin::DGB_LIMITS);
    ASSERT_TRUE(mempool.add_tx(c.block.m_txs[1]));

    Server s;
    dgb::coin::wire_explorer(*s.ws.get_mining_interface(), c.chain, ring, mempool,
                             dgb::coin::explorer_net(false, true));
    s.start(/*node_thread=*/true);
    for (const auto& m : methods) {
        const auto [status, body] = http_get(s.port, client_request(m));
        SCOPED_TRACE(m + ": " + body.substr(0, 300));
        EXPECT_EQ(status, 200u);
        const auto j = nlohmann::json::parse(body);
        EXPECT_FALSE(j.is_object() && j.contains("error")) << "no answer of this node's";
    }

    const auto info = nlohmann::json::parse(http_get(s.port, client_request("getblockchaininfo")).second);
    EXPECT_EQ(info.at("chain"), "regtest");
    EXPECT_EQ(info.at("blocks"), rx::kHeight + 1);
    EXPECT_EQ(info.at("bestblockhash"), dgb::coin::u256_be_display_hex(c.child.block_hash));
    EXPECT_EQ(info.at("explorer_depth"), 2) << "a body kept at 111, the tip 112";
    EXPECT_EQ(info.at("explorer_bodies"), 1);
    EXPECT_EQ(nlohmann::json::parse(http_get(s.port, client_request("getblockhash")).second).at("result"), rx::kBlockHash);
    const auto entry = nlohmann::json::parse(http_get(s.port, client_request("getmempoolentry")).second);
    EXPECT_EQ(entry.at("txid"), rx::kTxIds[1].txid);
    const auto raw = nlohmann::json::parse(http_get(s.port, client_request("getrawmempool")).second);
    ASSERT_EQ(raw.size(), 1u);
    EXPECT_EQ(raw[0].at("txid"), rx::kTxIds[1].txid);

    // Another coin's chain key is not answered with DGB's blocks.
    const auto ltc = nlohmann::json::parse(http_get(s.port, "/api/explorer/getblockchaininfo?chain=ltc").second);
    EXPECT_TRUE(ltc.contains("error"));
}

TEST(DgbExplorer, OffTheRouteAnswers404)
{
    Server s;
    s.start();
    for (const auto& m : client_methods()) {
        const auto [status, body] = http_get(s.port, client_request(m));
        EXPECT_EQ(status, 404u) << m << ": " << body;
    }
}

TEST(DgbExplorer, GetblockServesTheKeptBody)
{
    Chain c;
    dgb::coin::ExplorerBlockRing ring;
    ASSERT_EQ(dgb::coin::explorer_retain_block(ring, c.chain, c.block).value_or(0), rx::kHeight);
    const auto net = dgb::coin::explorer_net(false, true);

    const auto j = dgb::coin::explorer_getblock(c.chain, ring, rx::kBlockHash, net);
    EXPECT_FALSE(j.contains("partial"));
    EXPECT_EQ(j.at("hash"), rx::kBlockHash);
    EXPECT_EQ(j.at("height"), rx::kHeight);
    EXPECT_EQ(j.at("confirmations"), 2);
    EXPECT_EQ(j.at("nextblockhash"), dgb::coin::u256_be_display_hex(c.child.block_hash));
    EXPECT_EQ(j.at("pow_algo"), "scrypt");
    EXPECT_EQ(j.at("previousblockhash"), c.block.m_previous_block.GetHex());
    EXPECT_EQ(j.at("merkleroot"), c.block.m_merkle_root.GetHex());
    EXPECT_EQ(j.at("size"), std::string(rx::kBlockHex).size() / 2);
    EXPECT_EQ(j.at("nonce"), c.block.m_nonce);
    EXPECT_EQ(j.at("bits"), bits_hex(c.block.m_bits));
    EXPECT_NEAR(j.at("difficulty").get<double>(), core_difficulty(c.block.m_bits), core_difficulty(c.block.m_bits) * 1e-12);
    ASSERT_EQ(j.at("nTx"), rx::kTxCount);
    ASSERT_EQ(j.at("tx").size(), rx::kTxCount);
    for (std::size_t i = 0; i < rx::kTxCount; ++i) {
        EXPECT_EQ(j["tx"][i].at("txid"), rx::kTxIds[i].txid) << i;
        EXPECT_EQ(j["tx"][i].at("hash"), rx::kTxIds[i].wtxid) << i;
    }
    EXPECT_TRUE(j["tx"][0]["vin"][0].contains("coinbase"));
    EXPECT_TRUE(j["tx"][1]["vin"][0].contains("txid"));
    EXPECT_EQ(j["tx"][1]["vin"][0].at("sequence"), c.block.m_txs[1].vin[0].sequence);
    EXPECT_EQ(j["tx"][1]["vin"][0].at("vout"), c.block.m_txs[1].vin[0].prevout.index);

    // The kept bytes are the block's own (round trip).
    const dgb::coin::u256 id = c2pool::dgb::make_header_fields(static_cast<const dgb::coin::BlockHeaderType&>(c.block)).block_hash;
    const auto* kept = ring.get(rx::kHeight, id);
    ASSERT_NE(kept, nullptr);
    EXPECT_EQ(HexStr(*kept), rx::kBlockHex);
}

TEST(DgbExplorer, AHeaderWithoutItsBodyIsNamedUnavailable)
{
    Chain c;
    dgb::coin::ExplorerBlockRing ring;
    const auto net = dgb::coin::explorer_net(false, true);
    const std::string child = dgb::coin::u256_be_display_hex(c.child.block_hash);

    const auto j = dgb::coin::explorer_getblock(c.chain, ring, child, net);
    EXPECT_EQ(j.at("partial"), true);
    EXPECT_FALSE(j.contains("error")) << "explorer.py drops a getblock answer with an error key";
    EXPECT_FALSE(j.contains("tx")) << "never an empty transaction list";
    EXPECT_TRUE(j.at("unavailable").contains("tx"));
    EXPECT_EQ(j.at("height"), rx::kHeight + 1);
    EXPECT_EQ(j.at("previousblockhash"), rx::kBlockHash);
    EXPECT_EQ(j.at("confirmations"), 1);

    // Block 111 itself, not kept: its header.
    EXPECT_EQ(dgb::coin::explorer_getblock(c.chain, ring, rx::kBlockHash, net).at("partial"), true);
    // Not in the header window.
    EXPECT_TRUE(dgb::coin::explorer_getblock(c.chain, ring, std::string(64, '1'), net).contains("error"));
    EXPECT_EQ(dgb::coin::explorer_getblockhash(c.chain, rx::kHeight + 2), "");
    EXPECT_EQ(dgb::coin::explorer_getblockhash(c.chain, rx::kHeight - 1), "");
}

// Block 111 followed by `children` headers, from height 111.
void seed_with_children(c2pool::dgb::HeaderChain& chain, const dgb::coin::BlockType& block, uint32_t children)
{
    std::vector<c2pool::dgb::HeaderSample> headers{
        c2pool::dgb::make_header_fields(static_cast<const dgb::coin::BlockHeaderType&>(block))};
    dgb::coin::BlockHeaderType next = static_cast<const dgb::coin::BlockHeaderType&>(block);
    for (uint32_t i = 0; i < children; ++i) {
        next.m_previous_block.SetHex(dgb::coin::u256_be_display_hex(headers.back().block_hash));
        next.m_timestamp += 15;
        headers.push_back(c2pool::dgb::make_header_fields(next));
    }
    ASSERT_TRUE(chain.seed_trusted(headers, rx::kHeight));
    ASSERT_EQ(chain.tip_height().value_or(0), rx::kHeight + children);
}

// A body below the heights served is not kept (nor serialized); one at the
// lowest height served (tip - kExplorerDepth + 1) is.
TEST(DgbExplorer, ABodyBelowTheServedHeightsIsNotKept)
{
    const auto block = block_111();
    const auto net = dgb::coin::explorer_net(false, true);
    {
        c2pool::dgb::HeaderChain chain;
        seed_with_children(chain, block, dgb::coin::kExplorerDepth - 1);
        dgb::coin::ExplorerBlockRing ring;
        EXPECT_EQ(dgb::coin::explorer_keep_height(ring, chain, block).value_or(0), rx::kHeight);
        EXPECT_EQ(dgb::coin::explorer_retain_block(ring, chain, block).value_or(0), rx::kHeight);
        EXPECT_EQ(ring.size(), 1u);
        EXPECT_FALSE(dgb::coin::explorer_getblock(chain, ring, rx::kBlockHash, net).contains("partial"));
    }
    c2pool::dgb::HeaderChain chain;
    seed_with_children(chain, block, dgb::coin::kExplorerDepth);
    dgb::coin::ExplorerBlockRing ring;
    EXPECT_FALSE(dgb::coin::explorer_keep_height(ring, chain, block));
    EXPECT_FALSE(dgb::coin::explorer_retain_block(ring, chain, block));
    EXPECT_EQ(ring.size(), 0u);
    EXPECT_EQ(dgb::coin::explorer_getblock(chain, ring, rx::kBlockHash, net).at("partial"), true);
}

// Mainnet headers (multishield_v4_kat_test.cpp's fixture, heights
// 24155880..24155888) linked on block 111 in this order, two of them odo,
// over a groestl header (not mainnet's: groestl is not among today's five).
// The chain takes them trusted: their ids are not mainnet's, their version,
// time and bits are. Each block's pow_algo, bits and difficulty are its own;
// getblockchaininfo carries the last difficulty of each of the five algos
// seen first from the tip (the upper odo's; not the groestl below them), and
// `difficulty` is scrypt's though the tip is sha256d.
TEST(DgbExplorer, EachAlgoHasItsNameBitsAndDifficulty)
{
    struct Row {
        uint32_t version, time, bits;
        const char* algo;
    };
    const Row rows[] = {
        {536871938u, 1788581080u, 0x1a3fb7a5u, "groestl"},   // not mainnet's
        {536872450u, 1788581160u, 0x1a020fbfu, "skein"},     // 24155881
        {536870914u, 1788581167u, 0x1a5f80dau, "scrypt"},    // 24155885
        {536874498u, 1788581092u, 0x1b061689u, "odo"},       // 24155880
        {536874498u, 1788581164u, 0x1b062685u, "odo"},       // 24155884
        {536872962u, 1788581158u, 0x1a1db51cu, "qubit"},     // 24155883
        {714605058u, 1788581187u, 0x190a11d9u, "sha256d"},   // 24155888
    };
    const auto block = block_111();
    std::vector<c2pool::dgb::HeaderSample> headers{
        c2pool::dgb::make_header_fields(static_cast<const dgb::coin::BlockHeaderType&>(block))};
    dgb::coin::BlockHeaderType h = static_cast<const dgb::coin::BlockHeaderType&>(block);
    for (const auto& r : rows) {
        h.m_previous_block.SetHex(dgb::coin::u256_be_display_hex(headers.back().block_hash));
        h.m_version = static_cast<int32_t>(r.version);
        h.m_timestamp = r.time;
        h.m_bits = r.bits;
        headers.push_back(c2pool::dgb::make_header_fields(h));
    }
    c2pool::dgb::HeaderChain chain;
    ASSERT_TRUE(chain.seed_trusted(headers, rx::kHeight));
    const dgb::coin::ExplorerBlockRing ring;
    const auto net = dgb::coin::explorer_net(false, false);
    for (std::size_t i = 0; i < std::size(rows); ++i) {
        SCOPED_TRACE(rows[i].algo);
        const auto j = dgb::coin::explorer_getblock(chain, ring, dgb::coin::u256_be_display_hex(headers[i + 1].block_hash),
                                                    net);
        EXPECT_EQ(j.at("pow_algo"), rows[i].algo);
        EXPECT_EQ(j.at("bits"), bits_hex(rows[i].bits));
        const double want = core_difficulty(rows[i].bits);
        EXPECT_NEAR(j.at("difficulty").get<double>(), want, want * 1e-12);
    }

    const auto info = dgb::coin::explorer_getblockchaininfo(chain, net, ring);
    EXPECT_EQ(info.at("pow_algo"), "sha256d");
    const auto& d = info.at("difficulties");
    const std::map<std::string, uint32_t> last_bits{
        {"sha256d", 0x190a11d9u}, {"qubit", 0x1a1db51cu}, {"odo", 0x1b062685u},
        {"scrypt", 0x1a5f80dau},  {"skein", 0x1a020fbfu}};
    EXPECT_EQ(d.size(), last_bits.size()) << "five algos at a time";
    EXPECT_FALSE(d.contains("groestl")) << "an algo below the five seen first";
    for (const auto& [algo, bits] : last_bits) {
        SCOPED_TRACE(algo);
        ASSERT_TRUE(d.contains(algo));
        EXPECT_NEAR(d.at(algo).get<double>(), core_difficulty(bits), core_difficulty(bits) * 1e-12)
            << "not the algo's last header (block 111's scrypt, or the lower odo)";
    }
    const double scrypt = core_difficulty(0x1a5f80dau);
    EXPECT_NEAR(info.at("difficulty").get<double>(), scrypt, scrypt * 1e-12) << "scrypt's, not the tip's";
    EXPECT_EQ(info.at("explorer_depth"), 0) << "no body kept";
    EXPECT_EQ(info.at("explorer_bodies"), 0);
}

TEST(DgbExplorer, TheRingKeepsTheLastHeightsForTheirOwnBlock)
{
    dgb::coin::ExplorerBlockRing ring(/*depth=*/288, /*max_bytes=*/1u << 20);
    auto id = [](uint32_t h) {
        dgb::coin::u256 v = 0;
        v.limb[0] = h + 1;
        return v;
    };
    for (uint32_t h = 1; h <= 300; ++h)
        ring.put(h, id(h), std::vector<unsigned char>(100, 0xab), /*tip=*/h);
    EXPECT_EQ(ring.size(), 288u) << "heights 13..300 for tip 300";
    EXPECT_EQ(ring.lowest_height(), std::optional<uint32_t>(13));
    EXPECT_EQ(ring.get(12, id(12)), nullptr);
    EXPECT_NE(ring.get(13, id(13)), nullptr);
    EXPECT_EQ(ring.get(300, id(299)), nullptr) << "a body for another block at that height";
    EXPECT_EQ(ring.bytes(), 288u * 100);

    ring.put(300, id(1000), std::vector<unsigned char>(50, 0xcd), 300);   // a reorg's block at 300
    EXPECT_EQ(ring.get(300, id(300)), nullptr);
    ASSERT_NE(ring.get(300, id(1000)), nullptr);
    EXPECT_EQ(ring.bytes(), 287u * 100 + 50);

    dgb::coin::ExplorerBlockRing small(/*depth=*/288, /*max_bytes=*/250);
    for (uint32_t h = 1; h <= 5; ++h)
        small.put(h, id(h), std::vector<unsigned char>(100, 0), h);
    EXPECT_EQ(small.size(), 2u) << "the byte cap drops the oldest";
    EXPECT_NE(small.get(5, id(5)), nullptr);
}

TEST(DgbExplorer, MainDgbWiresTheExplorer)
{
    const std::string s = read_file(DGB_MAIN_SRC);
    ASSERT_FALSE(s.empty());
    // On by default; --no-explorer and the file's web.explorer turn it off,
    // the CLI winning over the file.
    EXPECT_NE(s.find("bool explorer_enabled = true;           // web.explorer"), std::string::npos);
    EXPECT_NE(s.find("else if (std::strcmp(argv[i], \"--no-explorer\") == 0) { explorer_enabled = false; explorer_cli = true; }"),
              std::string::npos);
    EXPECT_NE(s.find("if (!explorer_cli && rc.file_set(\"web.explorer\")) {"), std::string::npos);
    EXPECT_NE(s.find("                        offline,\n                        explorer_enabled);"), std::string::npos);
    // The ring's subscription only when on with a web server to serve it, and
    // posted: the handler only looks the header up. The API only when on.
    EXPECT_NE(s.find("    if (explorer_enabled && http_port != 0)\n        explorer_block_sub = coin_iface.full_block.subscribe("),
              std::string::npos);
    EXPECT_NE(s.find("                if (!dgb::coin::explorer_keep_height(explorer_ring, header_chain,\n"),
              std::string::npos);
    EXPECT_NE(s.find("                boost::asio::post(ioc, [&header_chain, &explorer_ring,\n"
                     "                                        kept = std::make_shared<const dgb::coin::BlockType>(block)]() {\n"
                     "                    dgb::coin::explorer_retain_block(explorer_ring, header_chain, *kept);"),
              std::string::npos);
    EXPECT_NE(s.find("        if (explorer_enabled) {\n            dgb::coin::wire_explorer(*mi, header_chain, explorer_ring, mempool,\n"
                     "                                     dgb::coin::explorer_net(testnet, regtest));"),
              std::string::npos);
    EXPECT_EQ(s.find("set_explorer_enabled("), std::string::npos) << "only through wire_explorer";
    // Dropping the subscription does not unsubscribe it: disposed when the
    // web server fails to bind (nothing serves the bodies), and at teardown
    // once the coin peer pool has stopped.
    const auto failed = s.find("[DGB] WebServer FAILED to bind");
    ASSERT_NE(failed, std::string::npos);
    const auto dispose_failed = s.find("            if (explorer_block_sub) {\n"
                                       "                explorer_block_sub->dispose();\n"
                                       "                explorer_block_sub.reset();\n"
                                       "            }",
                                       failed);
    EXPECT_NE(dispose_failed, std::string::npos);
    EXPECT_LT(dispose_failed, s.find("dashboard disabled (no --http flag)", failed));
    EXPECT_NE(s.find("    if (coin_p2p) coin_p2p->stop();\n    if (explorer_block_sub) explorer_block_sub->dispose();"),
              std::string::npos);
    // The ring outlives the web server (declared first, destroyed last).
    EXPECT_LT(s.find("dgb::coin::ExplorerBlockRing explorer_ring;"), s.find("std::unique_ptr<core::WebServer> web_server;"));

    // The web.explorer row's coin mask holds C_DGB (other coins' bits beside it).
    const std::string cat = read_file(repo_root() / "src" / "core" / "param_catalog.inc");
    const auto row = cat.find("C2P_PARAM(\"web.explorer\", WebOps, TRISTATE_BOOL, RESTART, ");
    ASSERT_NE(row, std::string::npos);
    const std::string mask = cat.substr(row, cat.find(',', cat.find("RESTART, ", row) + 9) - row);
    EXPECT_TRUE(std::regex_search(mask, std::regex(R"(RESTART, (C_[A-Z0-9]+\|)*C_DGB(\|C_[A-Z0-9]+)*$)"))) << mask;
    EXPECT_NE(cat.find("C2P_ALIAS(\"web.explorer\", BIN_DGB, \"--no-explorer\", FLAG_NO_PREFIX)"), std::string::npos);
}
