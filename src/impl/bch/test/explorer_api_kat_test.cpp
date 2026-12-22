// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// BCH /api/explorer KATs (bch::explorer, explorer_api.hpp). Rides
// bch_embedded_block_broadcast_test; main() calls run_explorer_api_checks().
// Network-free: a synthetic header chain, a temporary body store, loopback
// HTTP to an in-process core::WebServer.
//
//   1. method parity: the methods explorer/explorer.py's C2PoolClient.call
//      sends are exactly the six served here, and each one, on the URL the
//      client builds, answers over loopback GET with its data;
//   2. off: a node without install() answers 404 "Explorer not enabled";
//      --no-explorer, or web.explorer = false in the settings file (the
//      catalog row holds C_BCH), reaches
//      standup_pool_run, which installs the feeds and opens the store only
//      under explorer_enabled (the store also needs --http); the full_block
//      subscription is disposed when no dashboard serves (no MiningInterface,
//      or the bind failed);
//   3. getblock round trip: a fixture block (a synthetic header over the real
//      v35 gentx and one spend) is kept by retain_block and read back over
//      HTTP, through the producer io_context as in production
//      (set_io_context); every tx, input and output matches the block;
//   4. bounds: the window is exactly depth heights; a block below it or off
//      the best chain is not kept;
//      a stored body that is another block's, a block below the window, and
//      a node with no store all answer with the header alone (partial); a
//      block off the best chain has confirmations -1;
//   5. the body store prunes outside the tip's window on every store, the
//      first one after a restart included, never stores below that window,
//      and keeps at most max_bytes of bodies (the lowest heights go first).
// ---------------------------------------------------------------------------

#include "../explorer_api.hpp"
#include "synthetic_chain.hpp"

#include "../coin/block.hpp"
#include "../coin/header_chain.hpp"
#include "../coin/mempool.hpp"
#include "../coin/merkle.hpp"
#include "../coin/transaction.hpp"

#include <core/test/web_local_auth_test_util.hpp>
#include <core/pack.hpp>
#include <core/settings_cli.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>
#include <btclibs/util/strencodings.h>

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <nlohmann/json.hpp>

#include <cmath>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>   // getpid (temporary store directory)

#ifndef BCH_EXPLORER_PY_SRC
#error "BCH_EXPLORER_PY_SRC must point at explorer/explorer.py"
#endif
#ifndef BCH_V35_KAT_DIR
#error "BCH_V35_KAT_DIR must point at src/impl/bch/test/fixtures/v35_real_share"
#endif
#ifndef BCH_POOL_ENTRYPOINT_SRC
#error "BCH_POOL_ENTRYPOINT_SRC must point at src/impl/bch/pool_entrypoint.hpp"
#endif
#ifndef BCH_MAIN_BCH_SRC
#error "BCH_MAIN_BCH_SRC must point at src/c2pool/main_bch.cpp"
#endif

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " << __FILE__ << ":" << __LINE__ << ": " #cond "\n"; ++failures; } } while (0)

namespace net   = boost::asio;
namespace beast = boost::beast;
namespace http  = boost::beast::http;
using tcp = net::ip::tcp;
using bch::coin::BlockType;
using bch::coin::BlockHeaderType;
using bch::coin::HeaderChain;
using bch::coin::MutableTransaction;

const uint256 kRoot = uint256S("00000000000000000000000000000000000000000000000000000000000eb1a5");
constexpr uint32_t kRootHeight = 955700;

std::string slurp(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

std::string squeeze(const std::string& s)
{
    std::string out;
    for (char c : s)
        if (c != ' ' && c != '\n' && c != '\t' && c != '\r')
            out += c;
    return out;
}

std::size_t count_of(const std::string& hay, const std::string& needle)
{
    std::size_t n = 0;
    for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + 1))
        ++n;
    return n;
}

int http_get(uint16_t port, const std::string& target, std::string& body)
{
    net::io_context ioc;
    tcp::socket sock(ioc);
    sock.connect(tcp::endpoint(net::ip::make_address("127.0.0.1"), port));
    http::request<http::string_body> req{http::verb::get, target, 11};
    req.set(http::field::host, "127.0.0.1");
    req.set(http::field::authorization, core::test::node_token_header());
    req.set(http::field::user_agent, "bch-explorer-kat");
    http::write(sock, req);
    beast::flat_buffer buffer;
    http::response<http::string_body> res;
    http::read(sock, buffer, res);
    beast::error_code ec;
    sock.shutdown(tcp::socket::shutdown_both, ec);
    body = res.body();
    return static_cast<int>(res.result_int());
}

nlohmann::json get_json(uint16_t port, const std::string& target, int* status = nullptr)
{
    std::string body;
    const int st = http_get(port, target, body);
    if (status)
        *status = st;
    return nlohmann::json::parse(body, nullptr, /*allow_exceptions=*/false);
}

std::unique_ptr<core::WebServer> make_server(net::io_context& ioc)
{
    // Blockchain::BITCOIN as pool_entrypoint.hpp: primary_chain_key() "btc".
    auto ws = std::make_unique<core::WebServer>(ioc, "127.0.0.1", 0, false,
                                                std::shared_ptr<core::IMiningNode>{},
                                                c2pool::address::Blockchain::BITCOIN);
    ws->set_stratum_port(0);
    core::test::give_node_token(*ws);
    return ws;
}

std::vector<unsigned char> script_bytes(const OPScript& s)
{
    return std::vector<unsigned char>(s.m_data.begin(), s.m_data.end());
}

MutableTransaction fixture_gentx()
{
    std::string hex = slurp(std::string(BCH_V35_KAT_DIR) + "/expected_gentx.hex");
    while (!hex.empty() && (hex.back() == '\n' || hex.back() == '\r' || hex.back() == ' '))
        hex.pop_back();
    const auto bytes = ParseHex(hex);
    PackStream ps(bytes);
    MutableTransaction tx;
    ps >> tx;
    return tx;
}

// One spend of the gentx: a P2PKH output and an output of a witness
// program's shape (nonstandard on BCH).
MutableTransaction fixture_spend(const uint256& prev)
{
    MutableTransaction tx;
    bch::coin::TxIn in;
    in.prevout.hash = prev;
    in.prevout.index = 1;
    in.scriptSig.m_data = {0x51};
    in.sequence = 0xfffffffe;
    tx.vin.push_back(in);
    bch::coin::TxOut p2pkh;
    p2pkh.value = 123456789;
    p2pkh.scriptPubKey.m_data = {0x76, 0xa9, 0x14};
    for (int i = 0; i < 20; ++i) p2pkh.scriptPubKey.m_data.push_back(static_cast<unsigned char>(0x10 + i));
    p2pkh.scriptPubKey.m_data.push_back(0x88);
    p2pkh.scriptPubKey.m_data.push_back(0xac);
    tx.vout.push_back(p2pkh);
    bch::coin::TxOut wshape;
    wshape.value = 1000;
    wshape.scriptPubKey.m_data = {0x00, 0x14};
    for (int i = 0; i < 20; ++i) wshape.scriptPubKey.m_data.push_back(static_cast<unsigned char>(0x40 + i));
    tx.vout.push_back(wshape);
    return tx;
}

// A mined block on `parent` carrying `txs`, with their merkle root.
BlockType mine_block(const HeaderChain& chain, const uint256& parent, uint32_t parent_time,
                     std::vector<MutableTransaction> txs)
{
    BlockType b;
    b.m_version = 0x20000000;
    b.m_previous_block = parent;
    b.m_timestamp = parent_time + 600;
    b.m_txs = std::move(txs);
    std::vector<uint256> ids;
    for (const auto& t : b.m_txs)
        ids.push_back(bch::coin::compute_txid(t));
    b.m_merkle_root = bch::coin::compute_merkle_root(ids);
    b.m_bits = chain.params().pow_limit.GetCompact();
    b.m_nonce = 7;
    while (!bch::coin::check_pow(bch::coin::block_hash(static_cast<const BlockHeaderType&>(b)),
                                 b.m_bits, chain.params().pow_limit))
        ++b.m_nonce;
    return b;
}

uint256 hash_of(const BlockType& b)
{
    return bch::coin::block_hash(static_cast<const BlockHeaderType&>(b));
}

std::vector<uint8_t> raw_of(const BlockType& b)
{
    PackStream ps;
    ps << b;
    const auto span = ps.get_span();
    return std::vector<uint8_t>(reinterpret_cast<const uint8_t*>(span.data()),
                                reinterpret_cast<const uint8_t*>(span.data()) + span.size());
}

struct TempDir {
    std::filesystem::path path;
    TempDir()
    {
        path = std::filesystem::temp_directory_path()
             / ("bch_explorer_kat_" + std::to_string(::getpid()) + "_" + std::to_string(std::time(nullptr)));
        std::filesystem::create_directories(path);
    }
    ~TempDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

// A chain: root, 6 synthetic headers, then the fixture block at root + 7.
struct Rig {
    HeaderChain chain;
    std::vector<bch::test::SynthBlock> run;
    BlockType fixture;
    uint32_t fixture_height{0};

    explicit Rig(uint32_t root_time)
        : chain(bch::test::minable_params(kRootHeight, kRoot, root_time, root_time - 3600))
    {
        CHECK(chain.init());
        run = bch::test::synth_chain(chain.params(), kRootHeight, kRoot, root_time, 6, 600, /*salt=*/5);
        CHECK(chain.add_headers(bch::test::headers_of(run)) == 6);
        const auto gentx = fixture_gentx();
        fixture = mine_block(chain, run.back().hash, run.back().block.m_timestamp,
                             {gentx, fixture_spend(bch::coin::compute_txid(gentx))});
        CHECK(chain.add_headers({static_cast<const BlockHeaderType&>(fixture)}) == 1);
        fixture_height = kRootHeight + 7;
        CHECK(chain.height() == fixture_height);
    }
};

uint32_t recent_root_time()
{
    return static_cast<uint32_t>(std::time(nullptr)) - 10 * 600;
}

// ── 1. method parity with explorer.py's C2PoolClient ────────────────────────

// method -> the path C2PoolClient.call builds for it (f-string text).
std::vector<std::pair<std::string, std::string>> client_methods()
{
    const std::string src = slurp(BCH_EXPLORER_PY_SRC);
    const auto cls = src.find("class C2PoolClient");
    const auto call = src.find("def call(", cls);
    const auto end = src.find("def _get(", call);
    std::vector<std::pair<std::string, std::string>> out;
    if (cls == std::string::npos || call == std::string::npos || end == std::string::npos)
        return out;
    const std::string body = src.substr(call, end - call);
    const std::regex branch(R"re(method == "(\w+)":)re");
    const std::regex get_path(R"re(self\._get\(f"([^"]+)")re");
    std::vector<std::pair<std::string, std::size_t>> heads;
    for (std::sregex_iterator it(body.begin(), body.end(), branch), e; it != e; ++it)
        heads.emplace_back((*it)[1].str(), static_cast<std::size_t>(it->position()));
    for (std::size_t i = 0; i < heads.size(); ++i) {
        const std::size_t from = heads[i].second;
        const std::size_t to = (i + 1 < heads.size()) ? heads[i + 1].second : body.size();
        const std::string block = body.substr(from, to - from);
        std::smatch m;
        out.emplace_back(heads[i].first, std::regex_search(block, m, get_path) ? m[1].str() : "");
    }
    return out;
}

std::string fill(std::string path, const std::string& arg0)
{
    const std::vector<std::pair<std::string, std::string>> subs = {
        {"{self.chain}", "bch"},
        {"{args[0]}", arg0},
        {"{'true' if verbose else 'false'}", "true"},
        {"{limit}", "10"}};
    for (const auto& [from, to] : subs)
        for (auto p = path.find(from); p != std::string::npos; p = path.find(from))
            path.replace(p, from.size(), to);
    return path;
}

void method_parity()
{
    const auto methods = client_methods();
    std::set<std::string> names;
    for (const auto& m : methods)
        names.insert(m.first);
    const std::set<std::string> served = {"getblockchaininfo", "getblockhash", "getblock",
                                          "getmempoolinfo", "getrawmempool", "getmempoolentry"};
    CHECK(names == served);

    Rig rig(recent_root_time());
    TempDir dir;
    auto db = bch::explorer::open_store(dir.path.string());
    CHECK(db != nullptr);
    if (!db) return;
    CHECK(bch::explorer::retain_block(rig.chain, *db, rig.fixture).has_value());

    bch::coin::Mempool pool;
    const auto spend = fixture_spend(uint256S("abcd"));
    CHECK(pool.add_tx_with_known_fee(spend, 500));
    const std::string txid = bch::coin::compute_txid(spend).GetHex();
    const std::string hash = hash_of(rig.fixture).GetHex();

    net::io_context ioc;
    auto ws = make_server(ioc);
    bch::explorer::install(*ws->get_mining_interface(), rig.chain, pool, db.get(),
                           bch::explorer::chain_params(false, false));
    ws->start();
    const uint16_t port = ws->bound_port();

    for (const auto& [name, path] : methods) {
        CHECK(!path.empty());
        const std::string arg0 = name == "getblockhash" ? std::to_string(rig.fixture_height)
                               : name == "getblock" ? hash
                               : name == "getmempoolentry" ? txid : "";
        const std::string target = "/api/explorer" + fill(path, arg0);
        CHECK(target.find('{') == std::string::npos);
        int status = 0;
        const auto j = get_json(port, target, &status);
        CHECK(status == 200);
        CHECK(!j.is_discarded());
        CHECK(!(j.is_object() && j.contains("error")));
        if (name == "getblockchaininfo") {
            CHECK(j.value("blocks", 0u) == rig.fixture_height);
            CHECK(j.value("bestblockhash", std::string()) == hash);
            CHECK(j.value("chain", std::string()) == "main");
        } else if (name == "getblockhash") {
            CHECK(j.value("result", std::string()) == hash);   // C2PoolClient reads r["result"]
        } else if (name == "getblock") {
            CHECK(j.value("hash", std::string()) == hash);
            CHECK(!j.contains("partial"));
        } else if (name == "getmempoolinfo") {
            CHECK(j.value("size", 0) == 1);
            CHECK(j.value("total_fees", 0) == 500);
            CHECK(j.value("total_weight", 0) == 4 * j.value("bytes", 0));
            const double fr = 500.0 / j.value("bytes", 1);
            int counted = 0, in_bucket = 0;
            for (const auto& b : j["fee_histogram"]) {
                counted += b.value("count", 0);
                const double hi = b["max_feerate"].is_number() ? b["max_feerate"].get<double>() : 1e18;
                if (fr >= b.value("min_feerate", 0.0) && fr < hi)
                    in_bucket = b.value("count", 0);
            }
            CHECK(counted == 1 && in_bucket == 1);
        } else if (name == "getrawmempool") {
            CHECK(j.is_array() && j.size() == 1 && j[0].value("txid", std::string()) == txid);
        } else if (name == "getmempoolentry") {
            CHECK(j.value("txid", std::string()) == txid);
            CHECK(j["vout"].size() == 2 && j["vout"][1].value("type", std::string()) == "nonstandard");
        }
    }
    // Another chain's name is refused, by every feed that takes one.
    const auto other = get_json(port, "/api/explorer/getblockchaininfo?chain=ltc");
    CHECK(other.value("error", std::string()) == "Unknown chain or chain not enabled");
    const auto other_pool = get_json(port, "/api/explorer/getmempoolinfo?chain=ltc");
    CHECK(other_pool.value("error", std::string()) == "Mempool not available for chain");
    // No ?chain= -> http_session passes primary_chain_key() ("btc" on this enum).
    const auto bare = get_json(port, "/api/explorer/getblockchaininfo");
    CHECK(bare.value("blocks", 0u) == rig.fixture_height);
    ws->stop();
}

// ── 2. off ──────────────────────────────────────────────────────────────────

void disabled_is_404()
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    ws->start();
    for (const char* m : {"getblockchaininfo?chain=bch", "getblockhash?height=1&chain=bch",
                          "getblock?hash=00&chain=bch", "getmempoolinfo?chain=bch",
                          "getrawmempool?chain=bch", "getmempoolentry?txid=00&chain=bch"}) {
        int status = 0;
        const auto j = get_json(ws->bound_port(), std::string("/api/explorer/") + m, &status);
        CHECK(status == 404);
        CHECK(j.value("error", std::string()) == "Explorer not enabled");
    }
    ws->stop();

    // --no-explorer -> run_pool -> standup_pool_run(..., explorer_enabled).
    const std::string main_src = squeeze(slurp(BCH_MAIN_BCH_SRC));
    CHECK(main_src.find(R"x("--no-explorer")==0)explorer_enabled=false;)x") != std::string::npos);
    CHECK(main_src.find(R"x("--explorer")==0)explorer_enabled=true;)x") != std::string::npos);
    CHECK(main_src.find("boolexplorer_enabled=true;") != std::string::npos);
    CHECK(count_of(main_src, ",import_found_blocks,explorer_enabled);") == 1);                // run_pool -> standup_pool_run
    CHECK(count_of(main_src, ",import_found_blocks.paths,explorer_enabled,offline);") == 1);  // main -> run_pool
    // web.explorer in the settings file: read after wire_settings, before run_pool.
    const auto wire = main_src.find("intrc_code=cs::wire_settings(path,c2pool::catalog::C_BCH,tracker,rc);");
    const auto overlay = main_src.find(
        R"x(if(rc.file_set("web.explorer"))explorer_enabled=rc.get_tri("web.explorer")!=cs::TriBool::False;)x");
    CHECK(wire != std::string::npos && overlay != std::string::npos && wire < overlay);
    CHECK(main_src.find("returnrun_pool(", overlay) != std::string::npos);
    CHECK(count_of(main_src, R"x("web.explorer")x") == 2);
    // The entrypoint opens the store and installs the feeds only when on.
    const std::string ep = squeeze(slurp(BCH_POOL_ENTRYPOINT_SRC));
    CHECK(ep.find("boolexplorer_enabled=true)") != std::string::npos);
    CHECK(count_of(ep, "explorer::open_store(") == 1);
    CHECK(ep.find("if(explorer_enabled&&http_port!=0)explorer_db=explorer::open_store(chain_state_dir);") != std::string::npos);
    CHECK(count_of(ep, "explorer::install(") == 1);
    CHECK(ep.find("if(explorer_enabled){explorer::install(*mi,") != std::string::npos);
    // Retention: header checks in the full_block slot, the write posted.
    CHECK(count_of(ep, "explorer::retain_block(") == 0);
    CHECK(count_of(ep, "explorer::keep_height(") == 1);
    CHECK(count_of(ep, "explorer::store_block(") == 1);
    const auto sub = ep.find("if(explorer_db)explorer_block_sub=daemon.node().full_block.subscribe(");
    const auto keep = ep.find("explorer::keep_height(daemon.chain(),b)");
    const auto post = ep.find("boost::asio::post(ioc,");
    const auto store = ep.find("explorer::store_block(*db,*body,h,daemon.chain().height())");
    CHECK(sub != std::string::npos && keep != std::string::npos && post != std::string::npos
          && store != std::string::npos);
    CHECK(sub < keep && keep < post && post < store && store - sub < 400);
    // No dashboard to serve the bodies: the subscription is disposed.
    CHECK(count_of(ep, "explorer_block_sub->dispose();") == 2);
    const auto no_mi = ep.find("web_server.reset();if(explorer_block_sub)explorer_block_sub->dispose();");
    const auto started = ep.find("if(start_dashboard(web_server,http_addr,http_port)){");
    const auto not_bound = ep.find("}elseif(explorer_block_sub){explorer_block_sub->dispose();");
    const auto mi_end = ep.find("}//if(mi!=nullptr)");
    CHECK(no_mi != std::string::npos && started != std::string::npos && not_bound != std::string::npos
          && mi_end != std::string::npos);
    CHECK(sub < no_mi && no_mi < started && started < not_bound && not_bound < mi_end);
}

// ── 2b. web.explorer from the settings file ─────────────────────────────────

void settings_key()
{
    namespace cs = c2pool::settings;
    TempDir dir;
    // main_bch.cpp: explorer_enabled starts true; a file-set web.explorer overrides it.
    const auto resolve = [&](const std::string& body, bool& file_set) {
        const auto path = (dir.path / "c2pool-bch.toml").string();
        std::ofstream(path) << body;
        cs::ResolvedConfig rc;
        rc.seed_compiled_defaults(c2pool::catalog::C_BCH);
        cs::CliTracker tracker;
        CHECK(cs::wire_settings(path, c2pool::catalog::C_BCH, tracker, rc) == 0);
        bool explorer_enabled = true;
        file_set = rc.file_set("web.explorer");
        if (rc.file_set("web.explorer"))
            explorer_enabled = rc.get_tri("web.explorer") != cs::TriBool::False;
        return explorer_enabled;
    };
    // The web.explorer row holds C_BCH (other coins' bits beside it).
    const auto* row = c2pool::catalog::find_by_canon("web.explorer");
    CHECK(row != nullptr && row->applies_to(c2pool::catalog::C_BCH));
    bool set = false;
    CHECK(!resolve("[bch.web]\nexplorer = false\n", set) && set);
    CHECK(resolve("[bch.web]\nexplorer = true\n", set) && set);
    CHECK(resolve("[bch.web]\nport = 8085\n", set) && !set);
}

// ── 3. getblock round trip on the fixture block ─────────────────────────────

void getblock_round_trip()
{
    Rig rig(recent_root_time());
    TempDir dir;
    auto db = bch::explorer::open_store(dir.path.string());
    CHECK(db != nullptr);
    if (!db) return;
    const auto kept = bch::explorer::retain_block(rig.chain, *db, rig.fixture);
    CHECK(kept && *kept == rig.fixture_height);
    CHECK(db->get(rig.fixture_height) == raw_of(rig.fixture));

    bch::coin::Mempool pool;
    // The feeds run on the producer io_context, as with mi->set_io_context(&ioc)
    // in pool_entrypoint.hpp: the HTTP thread posts and waits.
    net::io_context producer;
    auto work = net::make_work_guard(producer);
    std::thread producer_thread([&producer] { producer.run(); });
    net::io_context ioc;
    auto ws = make_server(ioc);
    ws->get_mining_interface()->set_io_context(&producer);
    bch::explorer::install(*ws->get_mining_interface(), rig.chain, pool, db.get(),
                           bch::explorer::chain_params(false, false));
    ws->start();
    const BlockType& b = rig.fixture;
    const auto j = get_json(ws->bound_port(),
                            "/api/explorer/getblock?hash=" + hash_of(b).GetHex() + "&chain=bch");
    ws->stop();
    work.reset();
    producer.stop();
    producer_thread.join();

    CHECK(j.value("hash", std::string()) == hash_of(b).GetHex());
    CHECK(j.value("height", 0u) == rig.fixture_height);
    CHECK(j.value("previousblockhash", std::string()) == b.m_previous_block.GetHex());
    CHECK(j.value("merkleroot", std::string()) == b.m_merkle_root.GetHex());
    CHECK(j.value("time", 0u) == b.m_timestamp);
    CHECK(j.value("nonce", 0u) == b.m_nonce);
    CHECK(j.value("size", 0u) == raw_of(b).size());
    CHECK(j.value("nTx", 0u) == 2);
    CHECK(j.value("confirmations", 0) == 1);
    CHECK(!j.contains("partial"));
    CHECK(j.contains("tx") && j["tx"].size() == b.m_txs.size());
    if (!j.contains("tx") || j["tx"].size() != b.m_txs.size())
        return;
    for (std::size_t t = 0; t < b.m_txs.size(); ++t) {
        const auto& tx = b.m_txs[t];
        const auto& jt = j["tx"][t];
        CHECK(jt.value("txid", std::string()) == bch::coin::compute_txid(tx).GetHex());
        CHECK(jt["vin"].size() == tx.vin.size());
        if (t == 0) {
            CHECK(jt["vin"][0].value("coinbase", std::string()) == HexStr(script_bytes(tx.vin[0].scriptSig)));
        } else {
            for (std::size_t i = 0; i < tx.vin.size(); ++i) {
                CHECK(jt["vin"][i].value("txid", std::string()) == tx.vin[i].prevout.hash.GetHex());
                CHECK(jt["vin"][i].value("vout", 0u) == tx.vin[i].prevout.index);
            }
        }
        CHECK(jt["vout"].size() == tx.vout.size());
        for (std::size_t o = 0; o < tx.vout.size() && o < jt["vout"].size(); ++o) {
            const auto& jo = jt["vout"][o];
            CHECK(jo.value("n", 0u) == o);
            CHECK(std::llround(jo.value("value", -1.0) * 1e8) == tx.vout[o].value);
            CHECK(jo["scriptPubKey"].value("hex", std::string()) == HexStr(script_bytes(tx.vout[o].scriptPubKey)));
        }
    }
    // The real gentx: P2PKH and P2SH outputs show legacy mainnet addresses.
    const auto& gv = j["tx"][0]["vout"];
    CHECK(gv[0]["scriptPubKey"].value("type", std::string()) == "pubkeyhash");
    CHECK(gv[0]["scriptPubKey"].value("address", std::string()).rfind('1', 0) == 0);
    CHECK(gv[1]["scriptPubKey"].value("type", std::string()) == "scripthash");
    CHECK(gv[1]["scriptPubKey"].value("address", std::string()).rfind('3', 0) == 0);
    // A witness program's shape is nonstandard on BCH, with no address.
    const auto& w = j["tx"][1]["vout"][1]["scriptPubKey"];
    CHECK(w.value("type", std::string()) == "nonstandard");
    CHECK(!w.contains("address") && !w.contains("addresses"));
}

// ── 4. retention and partial answers ────────────────────────────────────────

void bounds()
{
    Rig rig(recent_root_time());
    TempDir dir;
    auto db = bch::explorer::open_store(dir.path.string());
    CHECK(db != nullptr);
    if (!db) return;
    const auto params = bch::explorer::chain_params(false, false);

    // Below the window (depth 2 = root + 6 and root + 7): not kept.
    const auto& old = rig.run[1];                       // root + 2, tip is root + 7
    CHECK(!bch::explorer::keep_height(rig.chain, old.block, 2));
    CHECK(!bch::explorer::retain_block(rig.chain, *db, old.block, /*depth=*/2));
    CHECK(!db->get(old.height));
    CHECK(!bch::explorer::keep_height(rig.chain, rig.run[4].block, 2));      // tip - 2
    CHECK(!bch::explorer::retain_block(rig.chain, *db, rig.run[4].block, /*depth=*/2));
    CHECK(!db->get(rig.run[4].height));
    CHECK(bch::explorer::keep_height(rig.chain, rig.run[4].block, 3) == rig.run[4].height);
    // Within the window: kept.
    CHECK(bch::explorer::keep_height(rig.chain, rig.run[5].block, 2) == rig.run[5].height);   // tip - 1
    CHECK(bch::explorer::retain_block(rig.chain, *db, rig.run[5].block, /*depth=*/2) == rig.run[5].height);

    // Off the best chain: a fork header at the tip's height is held, not kept.
    const auto fork = bch::test::synth_chain(rig.chain.params(), rig.run.back().height, rig.run.back().hash,
                                             rig.run.back().block.m_timestamp, 1, 600, /*salt=*/9);
    rig.chain.add_headers(bch::test::headers_of(fork));
    CHECK(rig.chain.get_header(fork[0].hash).has_value());
    CHECK(rig.chain.get_header_by_height(rig.fixture_height)->block_hash == hash_of(rig.fixture));
    CHECK(!bch::explorer::retain_block(rig.chain, *db, fork[0].block));
    CHECK(!db->get(rig.fixture_height));

    // The store holds another block at the fixture's height: header alone.
    db->put(rig.fixture_height, raw_of(fork[0].block));
    auto j = bch::explorer::getblock(rig.chain, db.get(), hash_of(rig.fixture).GetHex(), params);
    CHECK(j.value("partial", false));
    CHECK(!j.contains("tx"));
    CHECK(j.value("hash", std::string()) == hash_of(rig.fixture).GetHex());
    CHECK(j["unavailable"].contains("tx"));
    CHECK(j.value("confirmations", 0) == 1);

    // Off the best chain: confirmations -1 (as bitcoind), no nextblockhash.
    j = bch::explorer::getblock(rig.chain, db.get(), fork[0].hash.GetHex(), params);
    CHECK(j.contains("tx") && j.value("confirmations", 0) == -1 && !j.contains("nextblockhash"));
    j = bch::explorer::getblock(rig.chain, nullptr, fork[0].hash.GetHex(), params);
    CHECK(j.value("partial", false) && j.value("confirmations", 0) == -1);
    j = bch::explorer::getblock(rig.chain, nullptr, rig.run[4].hash.GetHex(), params);
    CHECK(j.value("confirmations", 0) == 3 && j.value("nextblockhash", std::string()) == rig.run[5].hash.GetHex());

    // The right body: full.
    CHECK(bch::explorer::retain_block(rig.chain, *db, rig.fixture));
    j = bch::explorer::getblock(rig.chain, db.get(), hash_of(rig.fixture).GetHex(), params);
    CHECK(!j.contains("partial") && j.contains("tx"));

    // Below the window at serve time, though stored: header alone.
    j = bch::explorer::getblock(rig.chain, db.get(), hash_of(rig.fixture).GetHex(), params, /*depth=*/1);
    CHECK(!j.contains("partial"));                    // depth 1: the tip alone
    j = bch::explorer::getblock(rig.chain, db.get(), rig.run[5].hash.GetHex(), params, /*depth=*/1);
    CHECK(j.value("partial", false));                 // tip - 1 is outside it, though stored
    db->put(old.height, raw_of(old.block));
    j = bch::explorer::getblock(rig.chain, db.get(), old.hash.GetHex(), params, /*depth=*/2);
    CHECK(j.value("partial", false) && !j.contains("tx"));
    CHECK(j.value("height", 0u) == old.height);
    CHECK(j.value("nextblockhash", std::string()) == rig.run[2].hash.GetHex());
    CHECK(j.value("confirmations", 0) == static_cast<int>(rig.fixture_height - old.height + 1));
    j = bch::explorer::getblock(rig.chain, db.get(), old.hash.GetHex(), params, /*depth=*/288);
    CHECK(!j.contains("partial") && j.contains("tx"));
    // old is tip - 5: served at depth 6, not at depth 5.
    CHECK(rig.fixture_height - old.height == 5);
    j = bch::explorer::getblock(rig.chain, db.get(), old.hash.GetHex(), params, /*depth=*/5);
    CHECK(j.value("partial", false));
    j = bch::explorer::getblock(rig.chain, db.get(), old.hash.GetHex(), params, /*depth=*/6);
    CHECK(!j.contains("partial") && j.contains("tx"));
    CHECK(j.value("size", 0u) == raw_of(old.block).size());

    // No store: header alone. Unknown hash: refused.
    j = bch::explorer::getblock(rig.chain, nullptr, hash_of(rig.fixture).GetHex(), params);
    CHECK(j.value("partial", false));
    j = bch::explorer::getblock(rig.chain, db.get(), uint256S("1234").GetHex(), params);
    CHECK(j.value("error", std::string()) == "Block not in header chain");

    // Testnet params: testnet address versions and chain name.
    const auto tp = bch::explorer::chain_params(true, false);
    CHECK(tp.p2pkh_ver == 0x6f && tp.p2sh_ver == 0xc4 && tp.chain_name == "test");
    CHECK(bch::explorer::chain_params(true, true).chain_name == "regtest");
    CHECK(bch::explorer::chaininfo(rig.chain, tp).value("chain", std::string()) == "test");
}

// ── 5. body store pruning ───────────────────────────────────────────────────

void store_prune()
{
    TempDir dir;
    const std::string path = (dir.path / "explorer_blocks").string();
    const std::vector<uint8_t> body = {1, 2, 3};
    {
        bch::explorer::BodyStore before(path);
        CHECK(before.open());
        for (uint32_t h = 100; h < 110; ++h)
            CHECK(before.put(h, body));
    }
    // A restart: the first prune removes the last run's bodies below the window.
    bch::explorer::BodyStore s(path);
    CHECK(s.open());
    CHECK(s.heights().size() == 10);
    CHECK(s.prune(/*tip=*/200, /*depth=*/3) == 10);
    CHECK(s.heights().empty());

    for (uint32_t h = 10; h <= 20; ++h)
        CHECK(s.put(h, body));
    CHECK(s.prune(/*tip=*/2, /*depth=*/3) == 0);       // tip below the depth
    CHECK(s.prune(/*tip=*/20, /*depth=*/3) == 8);      // depth 3: 18, 19, 20
    CHECK((s.heights() == std::vector<uint32_t>{18, 19, 20}));
    CHECK(bch::explorer::DEPTH == 288);

    // store_block: never below the tip's window; prunes against the tip.
    BlockType b;
    CHECK(!bch::explorer::store_block(s, b, /*height=*/17, /*tip=*/20, /*depth=*/3));
    CHECK(!s.get(17));
    CHECK(bch::explorer::store_block(s, b, /*height=*/21, /*tip=*/21, /*depth=*/3));
    CHECK((s.heights() == std::vector<uint32_t>{19, 20, 21}));
    CHECK(s.get(21) == raw_of(b));
}

void store_bytes()
{
    CHECK(bch::explorer::BodyStore::MAX_BYTES == (1ull << 30));
    TempDir dir;
    const std::string path = (dir.path / "explorer_blocks").string();
    const std::vector<uint8_t> three = {1, 2, 3}, five = {1, 2, 3, 4, 5};
    {
        bch::explorer::BodyStore s(path, /*max_bytes=*/10);
        CHECK(s.open());
        for (uint32_t h = 1; h <= 3; ++h)
            CHECK(s.put(h, three));
        CHECK(s.bytes() == 9);
        CHECK(s.put(2, five));                          // a rewrite counts once
        CHECK(s.bytes() == 11);
        CHECK(s.prune(/*tip=*/3, /*depth=*/288) == 1);  // over 10 bytes: the lowest goes
        CHECK((s.heights() == std::vector<uint32_t>{2, 3}));
        CHECK(s.bytes() == 8);
    }
    // The sizes are read back on open: the cap holds across a restart.
    bch::explorer::BodyStore s(path, /*max_bytes=*/10);
    CHECK(s.open());
    CHECK(s.bytes() == 8);
    CHECK((s.heights() == std::vector<uint32_t>{2, 3}));
    CHECK(s.put(4, three));
    CHECK(s.prune(/*tip=*/4, /*depth=*/288) == 1);
    CHECK((s.heights() == std::vector<uint32_t>{3, 4}));
    CHECK(s.bytes() == 6 && !s.get(2) && s.get(3) == three);
}

} // namespace

int run_explorer_api_checks()
{
    const int before = failures;
    method_parity();
    disabled_is_404();
    settings_key();
    getblock_round_trip();
    bounds();
    store_prune();
    store_bytes();
    std::cout << "explorer_api_kat: " << (failures == before ? "PASS" : "FAIL") << "\n";
    return failures - before;
}
