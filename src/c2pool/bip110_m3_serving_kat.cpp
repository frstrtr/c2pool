// SPDX-License-Identifier: AGPL-3.0-or-later
//
// bip110_m3_serving_kat — the KILLER known-answer test for BIP-110 M3 daemonless
// mempool tx-serving. Network-free, it exercises the REWARD-SAFETY core of the
// serve path (src/impl/bip110/coin/block_assembler.hpp + the merkle/commitment
// SSOT in template_builder.hpp) with synthetic mempool entries:
//
//   (1) CPFP PACKAGE: a low-fee parent + high-fee child are BOTH selected, and
//       the parent is emitted at a LOWER index than the child (topological
//       order) — the reward-safety invariant that a child never enters a block
//       without its in-mempool parent. Fees sum exactly.
//   (2) UNPRICED-PARENT FAIL-CLOSED: a child spending an in-mempool but UNPRICED
//       parent is EXCLUDED (reason "unpriced-in-mempool-parent") — including it
//       would be a missing-inputs INVALID block.
//   (3) WEIGHT CAP: a tx heavier than the cap is EXCLUDED (reason "weight-cap").
//   (4) CONFIRMED-PARENT INDEPENDENCE: a tx spending a coin NOT in the mempool
//       (confirmed / priced by the UTXO view) is selected with no ancestor.
//   (5) COINBASEVALUE CONSERVATION: coinbasevalue == subsidy + Σ(included fees),
//       to the satoshi.
//   (6) MERKLE/COMMITMENT SSOT: the txid-merkle over [coinbase]++txids equals an
//       independent pairwise SHA256d fold; witness_merkle_root([]) == 0.
//   (7) STRATUM LATENCY REFRESH: the dashboard's per-connection Latency column
//       reads WorkerInfo::rtt_ms from Bip110WorkSource's worker registry. The
//       stratum session re-samples the kernel RTT on every accepted submit via
//       update_stratum_worker_rtt; the registered session must take the fresh
//       sample (not freeze at the authorize-time one) and an unknown session is
//       dropped, never inserted. Same fix as the DASH work source (PR #2033).
//
// A failure here is a money-path defect (over-claim / invalid block), so this KAT
// gates the M3 serve path exactly as the M2 workshape KAT gates mining.

#include <impl/bip110/coin/block_assembler.hpp>
#include <impl/bip110/coin/mempool.hpp>
#include <impl/bip110/coin/check_transaction.hpp>
#include <impl/bip110/coin/template_builder.hpp>
#include <impl/bip110/coin/transaction.hpp>
#include <impl/bip110/coin/block.hpp>
#include <impl/bip110/coin/sigops.hpp>
#include <impl/bip110/coin/utxo_reorg.hpp>
#include <impl/bip110/stratum/serve_xcheck.hpp>
#include <impl/bip110/stratum/work_source.hpp>
#include <core/author_fee.hpp>                  // (18) donation_percent_to_u16
#include <core/filesystem.hpp>                  // (18) the node's data dir
#include <impl/bip110/stratum/sharechain_wiring.hpp>   // (18) mint_submitted_share, job_ref_hash
#include <impl/bip110/coin/header_chain.hpp>
#include <core/stratum_types.hpp>
#include <core/stratum_server.hpp>              // (17) a real StratumServer
#include <impl/bip110/params.hpp>               // (17) address_acceptance
#include <impl/bip110/pool/config_pool.hpp>     // (17) get_donation_script
#include <impl/bip110/pool/share_tracker.hpp>   // (17) the empty tracker behind pplns_fn
#include <core/target_utils.hpp>               // (19) block difficulty
#include <btclibs/bech32.h>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <nlohmann/json.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <chrono>
#include <filesystem>
#include <future>
#include <memory>
#include <atomic>
#include <mutex>
#include <shared_mutex>
#include <thread>

#include <core/coin/utxo_view_db.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <functional>
#include <map>
#include <optional>

#include <unistd.h>

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <set>
#include <string>
#include <vector>

namespace {

int g_fail = 0;
void expect(const std::string& what, bool ok) {
    std::printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

uint256 h_of(unsigned byte) {
    uint256 u; std::memset(u.data(), 0, 32); u.data()[0] = byte; return u;
}

// Build a minimal spendable tx: one input (prevhash:idx), one output of `value`.
bip110::coin::MutableTransaction mk_tx(const uint256& prev, uint32_t idx, int64_t value) {
    bip110::coin::MutableTransaction tx;
    bip110::coin::TxIn in;
    in.prevout.hash = prev;
    in.prevout.index = idx;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    bip110::coin::TxOut out;
    out.value = value;
    tx.vout.push_back(out);
    return tx;
}

bip110::coin::MempoolEntry mk_entry(const uint256& txid, const uint256& prev, uint32_t idx,
                                    uint64_t fee, uint32_t weight, bool priced = true) {
    bip110::coin::MempoolEntry e;
    e.tx = mk_tx(prev, idx, 1000);
    e.txid = txid;
    e.fee = fee;
    e.weight = weight;
    e.fee_known = priced;
    e.base_size = weight / 4;
    return e;
}

size_t index_of(const std::vector<bip110::coin::AssembledTx>& v, const uint256& txid) {
    for (size_t i = 0; i < v.size(); ++i) if (v[i].txid == txid) return i;
    return SIZE_MAX;
}
bool has_exclusion(const bip110::coin::AssemblyResult& r, const uint256& txid, const std::string& reason) {
    for (const auto& e : r.excluded) if (e.first == txid && e.second == reason) return true;
    return false;
}

// A tx with a custom vout scriptPubKey (for sigops tests).
bip110::coin::MutableTransaction mk_tx_spk(const uint256& prev, uint32_t idx, int64_t value,
                                           std::vector<unsigned char> spk) {
    auto tx = mk_tx(prev, idx, value);
    tx.vout[0].scriptPubKey.m_data = std::move(spk);
    return tx;
}

// A tx with an EXPLICIT list of (prevhash, index) inputs and (value) outputs —
// used by the adversarial structural cases (dup input, empty vin/vout, negative /
// overflow outputs, coinbase / prevout-null, oversize).
bip110::coin::MutableTransaction mk_tx_multi(
    const std::vector<std::pair<uint256, uint32_t>>& ins,
    const std::vector<int64_t>& outs) {
    bip110::coin::MutableTransaction tx;
    for (const auto& in_pair : ins) {
        bip110::coin::TxIn in;
        in.prevout.hash = in_pair.first;
        in.prevout.index = in_pair.second;
        in.sequence = 0xffffffff;
        tx.vin.push_back(in);
    }
    for (int64_t v : outs) {
        bip110::coin::TxOut o;
        o.value = v;
        tx.vout.push_back(o);
    }
    return tx;
}

// Synthetic confirmed-input view: the CONFIRMED coin (h_of(0x11)) at indices
// 0..8 is a mature, priced, script-empty coin; everything else is NOT confirmed.
bip110::coin::ConfirmedInputView mk_synth_view(const uint256& confirmed) {
    bip110::coin::ConfirmedInputView v;
    v.is_confirmed_mature = [confirmed](const uint256& h, uint32_t) -> bool {
        return h == confirmed;
    };
    v.script_of = [confirmed](const uint256& h, uint32_t)
        -> std::optional<std::vector<unsigned char>> {
        if (h == confirmed) return std::vector<unsigned char>{};  // present, empty (0 sigops)
        return std::nullopt;
    };
    return v;
}

} // namespace


// ── (17) helpers: the work a miner gets on an EMPTY share chain ─────────────
// With the share chain on (pplns_fn set), an empty ShareTracker behind the
// PPLNS producer and mempool tx-serving on: a real core::StratumServer on
// 127.0.0.1 serves a test client. A job is MINEABLE when the work source finds
// the header freeze for the coinb1 the miner received (compute_share_difficulty
// of a submit > 0). With a priced tx in the mempool the sharechain job must
// still be mineable and coinbase-only (no merkle branches): were it refused,
// require_job_snapshot would make the core suppress it and the miner would get
// no job at all.
namespace ec {

bip110::coin::MutableTransaction ec_mk_tx(const uint256& prev, uint32_t idx, int64_t value)
{
    bip110::coin::MutableTransaction tx;
    bip110::coin::TxIn in;
    in.prevout.hash = prev;
    in.prevout.index = idx;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    bip110::coin::TxOut out;
    out.value = value;
    out.scriptPubKey.m_data = {0x00, 0x14, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                               0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11};
    tx.vout.push_back(out);
    return tx;
}

uint16_t free_port()
{
    boost::asio::io_context io;
    boost::asio::ip::tcp::acceptor a(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
    return a.local_endpoint().port();
}

struct Client {
    int fd = -1;
    std::string buf;
    explicit Client(uint16_t port)
    {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
            ::close(fd);
            fd = -1;
        }
        struct timeval tv{0, 50000};
        if (fd >= 0) setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    ~Client()
    {
        if (fd >= 0) ::close(fd);
    }
    void send(const nlohmann::json& j)
    {
        const std::string line = j.dump() + "\n";
        (void)::send(fd, line.data(), line.size(), MSG_NOSIGNAL);
    }
    std::vector<nlohmann::json> seen;   // every line received, in order; never dropped
    // The first received line for which pred() is true, within ms.
    std::optional<nlohmann::json> wait_for(const std::function<bool(const nlohmann::json&)>& pred, int ms = 4000)
    {
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        for (;;) {
            size_t nl;
            while ((nl = buf.find('\n')) != std::string::npos) {
                const std::string line = buf.substr(0, nl);
                buf.erase(0, nl + 1);
                try {
                    seen.push_back(nlohmann::json::parse(line));
                } catch (...) {
                }
            }
            for (const auto& j : seen)
                if (pred(j)) return j;
            if (std::chrono::steady_clock::now() >= until) break;
            char tmp[65536];
            const ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
            if (n > 0) buf.append(tmp, static_cast<size_t>(n));
            if (n == 0) break;
        }
        return std::nullopt;
    }
    std::optional<nlohmann::json> wait_id(int id)
    {
        return wait_for([id](const nlohmann::json& j) { return j.contains("id") && j["id"] == id; });
    }
    std::optional<nlohmann::json> wait_method(const std::string& m)
    {
        return wait_for([m](const nlohmann::json& j) { return j.contains("method") && j["method"] == m; });
    }
};

// What one miner session saw.
struct Session {
    bool authorized = false;
    std::string extranonce1;
    int en2_size = 0;
    std::optional<nlohmann::json> notify;   // mining.notify params
    std::optional<nlohmann::json> submit;   // the response to one mining.submit
};

Session run_session(const std::shared_ptr<bip110::stratum::Bip110WorkSource>& ws, const std::string& login)
{
    Session s;
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    const uint16_t port = free_port();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    if (!srv->start()) {
        std::printf("  stratum server failed to start on %u\n", port);
        return s;
    }
    std::thread io([&] { ioc.run(); });
    {
        Client c(port);
        if (c.fd >= 0) {
            c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
            if (auto r = c.wait_id(1); r && (*r)["result"].is_array() && (*r)["result"].size() >= 3) {
                s.extranonce1 = (*r)["result"][1].get<std::string>();
                s.en2_size = (*r)["result"][2].get<int>();
            }
            c.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {login, "x"}}});
            if (auto r = c.wait_id(2)) s.authorized = (*r)["result"].is_boolean() && (*r)["result"].get<bool>();
            if (auto n = c.wait_method("mining.notify")) s.notify = (*n)["params"];
            if (s.notify && s.notify->is_array() && s.notify->size() >= 9) {
                const auto& p = *s.notify;
                const std::string en2(static_cast<size_t>(s.en2_size > 0 ? s.en2_size : 4) * 2, '0');
                c.send({{"id", 3},
                        {"method", "mining.submit"},
                        {"params", {login, p[0], en2, p[7], "00000000"}}});
                s.submit = c.wait_id(3);
            }
        }
    }
    std::promise<void> done;
    boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
    done.get_future().wait();
    guard.reset();
    ioc.stop();
    io.join();
    return s;
}

// compute_share_difficulty of an all-zero-nonce submit on the notified job.
double job_difficulty(const bip110::stratum::Bip110WorkSource& ws, const Session& s)
{
    if (!s.notify || !s.notify->is_array() || s.notify->size() < 9) return -1.0;
    const auto& p = *s.notify;
    const std::string en2(static_cast<size_t>(s.en2_size > 0 ? s.en2_size : 4) * 2, '0');
    return ws.compute_share_difficulty(p[2].get<std::string>(), p[3].get<std::string>(), s.extranonce1, en2,
                                       p[7].get<std::string>(), "00000000", 0, p[1].get<std::string>(),
                                       p[6].get<std::string>(), {});
}

void empty_chain_work()
{
    std::printf("(17) the work a miner gets on an empty share chain, mempool serving on\n");

    // Regtest-shaped header chain at genesis; pow_limit at difficulty 1 so a
    // share at the regtest share target is not also a block.
    bip110::coin::BTCChainParams params = bip110::coin::BTCChainParams::regtest();
    params.pow_limit.SetHex("00000000ffff0000000000000000000000000000000000000000000000000000");
    bip110::coin::HeaderChain chain(params);
    const bool chain_ok = chain.init();
    expect("header chain init (genesis tip)", chain_ok && static_cast<bool>(chain.tip()));

    // The real pricing path: a mature coin in the UTXO view, a spend paying 10000 sat fee.
    const std::string db_path = (std::filesystem::temp_directory_path() /
                                 ("bip110_empty_chain_kat_utxo_" + std::to_string(::getpid()))).string();
    core::coin::UTXOViewDB db(db_path);
    db.open();
    core::coin::UTXOViewCache utxo(&db);
    const uint256 funding = h_of(0x77);
    utxo.add_coin(core::coin::Outpoint(funding, 0),
                  core::coin::Coin(100000, OPScript{}, /*height*/ 1, /*coinbase*/ false));

    // The empty share chain behind the PPLNS producer, as main_bip110 wires it.
    bip110::pool::ShareTracker tracker;
    const auto donation = bip110::pool::PoolConfig::get_donation_script(36);

    // The login: a regtest P2WPKH of an ordinary hash.
    const std::vector<uint8_t> h(20, 0x5a);
    const std::string login = bech32::encode_segwit("bcrt", 0, h);

    auto make_ws = [&](bip110::coin::Mempool* pool, int& mint_calls) {
        auto ws = std::make_shared<bip110::stratum::Bip110WorkSource>(
            chain, /*is_testnet=*/false,
            [](const std::vector<unsigned char>&, uint32_t) { return false; });
        ws->set_regtest(true);
        const auto acc = bip110::address_acceptance(false, /*regtest=*/true);
        ws->set_payout_acceptance(acc.p2pkh_versions, acc.p2sh_versions, acc.bech32_hrps);
        ws->set_share_target(0x207fffff, 0x207fffff);
        ws->set_donation_script(donation);
        ws->set_best_share_hash_fn([] { return uint256::ZERO; });
        ws->set_pplns_fn([&tracker](const uint256& prev, const uint256& target, uint64_t subsidy,
                                    const std::vector<unsigned char>& don) {
            return tracker.get_expected_payouts(prev, target, subsidy, don);
        });
        ws->set_create_share_fn([&mint_calls](const std::vector<unsigned char>&, const std::vector<unsigned char>&,
                                              const core::stratum::JobSnapshot&,
                                              const std::vector<unsigned char>&) {
            ++mint_calls;
            return uint256::ZERO;
        });
        ws->set_mempool(pool, /*serve=*/true, [] { return true; });
        return ws;
    };

    // The PPLNS producer on the empty chain pays the whole subsidy to the donation script.
    {
        const auto pm = tracker.get_expected_payouts(uint256::ZERO, uint256::ZERO, 5000000000ULL, donation);
        expect("empty chain: PPLNS map is non-empty (donation takes the subsidy)",
               pm.size() == 1 && pm.count(donation) == 1);
    }

    // ── [A] serving on, nothing priced ─────────────────────────────────────
    std::printf("[A] serving on, empty mempool\n");
    {
        bip110::coin::Mempool pool;
        pool.set_utxo(&utxo);
        pool.set_tip_height(1000);
        int mints = 0;
        auto ws = make_ws(&pool, mints);
        const auto cbr = ws->build_connection_coinbase(uint256::ZERO, "00000000", {}, {});
        expect("[A] build_connection_coinbase returns a coinbase", !cbr.coinb1.empty());
        const Session s = run_session(ws, login);
        expect("[A] miner authorized", s.authorized);
        expect("[A] miner received mining.notify", s.notify.has_value());
        const double d = job_difficulty(*ws, s);
        std::printf("      job difficulty of a zero-nonce submit = %g\n", d);
        expect("[A] the job is mineable (header freeze found, difficulty > 0)", d > 0.0);
    }

    // ── [B] serving on, one priced tx ──────────────────────────────────────
    std::printf("[B] serving on, one priced tx in the mempool\n");
    {
        bip110::coin::Mempool pool;
        pool.set_utxo(&utxo);
        pool.set_tip_height(1000);
        expect("[B] priced tx admitted", pool.add_tx(ec_mk_tx(funding, 0, 90000), &utxo));
        expect("[B] mempool fee known (10000 sat)", pool.total_fees() == 10000);
        int mints = 0;
        auto ws = make_ws(&pool, mints);
        const auto cbr = ws->build_connection_coinbase(uint256::ZERO, "00000000", {}, {});
        std::printf("      build_connection_coinbase coinb1=%zu hex chars held=%d\n", cbr.coinb1.size(),
                    cbr.held ? 1 : 0);
        const Session s = run_session(ws, login);
        expect("[B] miner authorized", s.authorized);
        expect("[B] miner received a job (mining.notify)", s.notify.has_value());
        const double d = job_difficulty(*ws, s);
        std::printf("      job difficulty of a zero-nonce submit = %g\n", d);
        if (s.notify && s.notify->size() >= 9) {
            const std::string c1 = (*s.notify)[2].get<std::string>();
            const std::string c2 = (*s.notify)[3].get<std::string>();
            std::printf("      notify coinb1=%s\n      notify coinb2=%s\n", c1.c_str(), c2.c_str());
            const bool stub = c1 == "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff";
            std::printf("      coinb1 is the core stub: %s\n", stub ? "yes" : "no");
            if (stub) {
                // The stub pays 50 BTC (00f2052a01000000) to P2PKH(hash160 = 20 zero bytes).
                const bool pays_zero_hash =
                    c2.find("00f2052a01000000" "1976a914" "0000000000000000000000000000000000000000" "88ac") !=
                    std::string::npos;
                std::printf("      stub coinb2 pays 50 BTC to P2PKH(0x00*20): %s\n", pays_zero_hash ? "yes" : "no");
            }
        }
        if (s.submit) std::printf("      submit answer: %s\n", s.submit->dump().c_str());
        std::printf("      mint attempts: %d\n", mints);
        expect("[B] the job is mineable with a priced tx in the mempool (difficulty > 0)", d > 0.0);
        expect("[B] the sharechain job is coinbase-only (no merkle branches)",
             s.notify && s.notify->size() >= 9 && (*s.notify)[4].is_array() && (*s.notify)[4].empty());
    }

    std::error_code rec;
    std::filesystem::remove_all(db_path, rec);
}

} // namespace ec



// ── (18) helpers: a stratum submit mints the genesis share ──────────────────
// The work source is wired with the PRODUCTION seams main_bip110 installs with
// --bip110-sharechain (bip110::stratum::mint_submitted_share / job_ref_hash,
// node best share, node PPLNS), over a real bip110::pool::Node. The share
// floor is lowered through the test seam (C2POOL_BIP110_TEST_SEAMS, defined on
// this target only), so a CPU finds a genesis share in a few nonces.
namespace mint {

// NodeImpl is a VIRTUAL base of Node: the most-derived class constructs it.
struct KatNode : public bip110::pool::Node
{
    KatNode(boost::asio::io_context* ctx, bip110::pool::Config* cfg)
        : bip110::pool::NodeImpl(ctx, cfg), bip110::pool::Node(ctx, cfg) {}
};

template <typename F>
auto on_io(boost::asio::io_context& ioc, F f) -> decltype(f())
{
    std::promise<decltype(f())> p;
    auto fut = p.get_future();
    boost::asio::post(ioc, [&] { p.set_value(f()); });
    return fut.get();
}

// (18r) the round-segment seams main_bip110 installs (#1830):
// report_block_share / make_round_queue / watch_round_removals /
// arm_round_flush, on the real node and its minted share, with their own IO
// context (run on a thread of its own once the test starts it). The record
// goes through the lane's ordered queue on the node's timing: 2 s after the
// latest report, a busy tracker tried again every 1 s.
void round_segment_seams(bip110::pool::Node* node_raw, const uint256& minted,
                         const std::vector<unsigned char>& mined_header,
                         const std::filesystem::path& tmp)
{
    std::printf("(18r) a won block's round segment: queued at once, never recorded on the won-block path\n");
    namespace st = c2pool::storage;
    auto db = std::make_shared<core::LevelDBStore>((tmp / "round_split_db").string(),
                                                   core::LevelDBOptions{});
    expect("[18r] the round-split LevelDB opens", db->open());
    auto rec = std::make_shared<st::RoundSplitRecorder>(db, "BIP110",
                                                        bip110::stratum::round_held_window());
    st::RoundSplitStore store(*db);

    // Two 164-byte headers, each a block of its own: the header the share was
    // mined with, and the same with another nonce (bytes 76..79). A block's
    // identity is its row's key.
    auto id_of = [](const std::vector<unsigned char>& header) {
        bip110::coin::BlockHeaderType h;
        try {
            PackStream ps(header);
            ps >> h;
        } catch (const std::exception&) {
            return uint256::ZERO.GetHex();
        }
        return bip110::coin::block_hash(h).GetHex();
    };
    const std::vector<unsigned char> h1 = mined_header;
    std::vector<unsigned char> h2 = mined_header;
    if (h2.size() == 164) h2[76] ^= 0x01;
    const std::string id1 = id_of(h1), id2 = id_of(h2);
    expect("[18r] two 164-byte headers with their own identities",
           h1.size() == 164 && id1 != id2 && id1 != uint256::ZERO.GetHex()
             && id2 != uint256::ZERO.GetHex());
    std::vector<unsigned char> payout = {0x00, 0x14};   // the login's P2WPKH: the share's script
    payout.insert(payout.end(), 20, 0x5a);
    core::stratum::JobSnapshot job;   // prev_share_hash null: the genesis job

    boost::asio::io_context rio;
    auto rwork = boost::asio::make_work_guard(rio);
    // The lane's one queue, made as main_bip110 makes it.
    const auto queue = bip110::stratum::make_round_queue(rio, node_raw, rec);
    {
        using T = c2pool::storage::RoundQueueTiming;
        expect("[18r] the node's queue: 2 s settle, 10 s at most, a busy tracker tried again 30 times, 1 s apart",
               queue && queue->timing().settle == std::chrono::seconds(2)
                 && queue->timing().settle_max == std::chrono::seconds(10)
                 && queue->timing().retry == std::chrono::seconds(1) && queue->timing().busy_tries == 30
                 && T::kSettle == std::chrono::seconds(2) && T::kSettleMax == std::chrono::seconds(10)
                 && T::kRetry == std::chrono::seconds(1) && T::kBusyTries == 30);
    }
    if (!queue) return;

    // (d) The report is pending when it returns, with nothing stored: the
    // IO context has not run.
    bip110::stratum::report_block_share(rio, queue, h1, job, minted);
    expect("[18r-d] the report alone queues the block at once, stores nothing and moves no mark",
           queue->pending() == 1 && !store.load_segment("BIP110", id1).has_value()
             && !rec->walker().mark().set);
    // The one task it posted only arms the queue's drain timer.
    const size_t tasks_run = rio.poll_one();
    expect("[18r-d] its one posted task arms the drain: one pending, nothing stored, no drain",
           tasks_run == 1 && queue->pending() == 1 && queue->stats().drains == 0
             && !store.load_segment("BIP110", id1).has_value() && !rec->walker().mark().set);

    // (h) A block won just before SIGINT/SIGTERM: the shutdown handler's
    // drain_now() runs before the IO context runs the report's posted task
    // (and ioc.stop() means it never does). The block still gets its
    // segment. A recorder of its own keeps the main one's mark untouched.
    {
        boost::asio::io_context sio;
        auto srec = std::make_shared<st::RoundSplitRecorder>(db, "BIP110-SHUTDOWN",
                                                             bip110::stratum::round_held_window());
        const auto squeue = bip110::stratum::make_round_queue(sio, node_raw, srec);
        if (squeue) bip110::stratum::report_block_share(sio, squeue, h1, job, minted);
        const bool pending_at_once = squeue && squeue->pending() == 1;
        if (squeue) squeue->drain_now();
        const auto sseg = store.load_segment("BIP110-SHUTDOWN", id1);
        expect("[18r-h] a block reported just before shutdown is recorded by drain_now(), its IO context never run",
               pending_at_once && sseg && sseg->total > 0.0 && sseg->finder_script == HexStr(payout)
                 && squeue->pending() == 0 && squeue->stats().walked == 1);
        sio.poll();
    }

    // (c) With the tracker's exclusive lock held here, the report still
    // returns at once, and the posted task records nothing.
    std::thread rio_thread;
    {
        std::unique_lock<std::shared_mutex> hold(node_raw->tracker_mutex());
        const auto t0 = std::chrono::steady_clock::now();
        bip110::stratum::report_block_share(rio, queue, h2, job, minted);
        const auto took = std::chrono::steady_clock::now() - t0;
        expect("[18r-c] the report returns at once while the tracker is locked exclusively",
               took < std::chrono::milliseconds(200));
        rio_thread = std::thread([&] { rio.run(); });
        // The queue's drain runs 2 s after the reports and meets the busy tracker.
        bool drain_met_busy = false;
        for (int i = 0; i < 60 && !drain_met_busy; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            drain_met_busy = queue->stats().busy_retries >= 1;
        }
        expect("[18r-c] the queue's drain records nothing while the tracker is busy",
               drain_met_busy && !store.load_segment("BIP110", id1).has_value()
                 && !store.load_segment("BIP110", id2).has_value() && !rec->walker().mark().set
                 && queue->stats().busy_exhausted == 0);
        // The record tasks never block the IO context on the busy tracker: a
        // task posted after them runs at once.
        auto sentinel = std::make_shared<std::promise<void>>();
        auto sentinel_ran = sentinel->get_future();
        boost::asio::post(rio, [sentinel] { sentinel->set_value(); });
        expect("[18r-c] the IO context stays free while the records wait for the tracker",
               sentinel_ran.wait_for(std::chrono::milliseconds(150)) == std::future_status::ready);
        // A queue with one busy try left tries once more after the 1 s retry
        // and gives up: its block gets an empty segment (written with the
        // tracker still busy) and its context runs out of work.
        boost::asio::io_context tio;
        const std::string id3(64, 'c');
        c2pool::storage::RoundQueueTiming one_try;
        one_try.settle = std::chrono::milliseconds(50);
        one_try.settle_max = std::chrono::milliseconds(50);
        one_try.busy_tries = 1;
        const auto tqueue = bip110::stratum::make_round_queue(tio, node_raw, rec, one_try);
        c2pool::storage::RoundReport third;
        third.block_hash = id3;
        third.start = minted;
        third.start_is_finder = true;
        const auto t1 = std::chrono::steady_clock::now();
        if (tqueue) tqueue->report(third);
        std::thread tio_thread([&] { tio.run_for(std::chrono::seconds(4)); });
        tio_thread.join();
        const auto spent = std::chrono::steady_clock::now() - t1;
        const auto seg3 = store.load_segment("BIP110", id3);
        expect("[18r-c] the retries are bounded: one busy try left ends after one 1 s wait",
               tqueue && tio.stopped() && spent >= c2pool::storage::RoundQueueTiming::kRetry
                 && spent < std::chrono::seconds(3) && tqueue->stats().busy_retries == 1
                 && tqueue->stats().busy_exhausted == 1);
        expect("[18r-c] and its block gets an empty segment, with no walk and no mark",
               seg3 && seg3->total == 0.0 && seg3->work.empty() && seg3->finder_script.empty()
                 && !rec->walker().mark().set);
    }
    // The lock is released: the retry (a timer task) records the segment.
    std::optional<core::luck::RoundSegment> seg;
    for (int i = 0; i < 60 && !seg; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        seg = store.load_segment("BIP110", id1);
    }
    expect("[18r-c] after the lock is released the retry stores the segment", seg.has_value());
    expect("[18r] its finder is the minted share's own script",
           seg && seg->finder_script == HexStr(payout)
             && seg->work.count(HexStr(payout)) == 1 && seg->total > 0.0);
    expect("[18r] the mark is the minted share",
           rec->walker().mark().set && rec->walker().mark().share == minted.GetHex());
    std::optional<core::luck::RoundSegment> seg2;
    for (int i = 0; i < 30 && !seg2; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        seg2 = store.load_segment("BIP110", id2);
    }
    expect("[18r] the same finding share under a second block: an empty segment without a finder",
           seg2 && seg2->total == 0.0 && seg2->work.empty() && seg2->finder_script.empty());
    // The first block reported again (a repeated submit), with and without a
    // share. The first write it makes is held open while the test checks
    // that the tracker's lock is free during it.
    auto armed = std::make_shared<std::atomic<bool>>(true);
    auto in_write = std::make_shared<std::promise<void>>();
    auto may_go = std::make_shared<std::promise<void>>();
    auto in_write_f = in_write->get_future();
    std::shared_future<void> may_go_f = may_go->get_future().share();
    rec->before_write_for_test = [armed, in_write, may_go_f] {
        if (!armed->exchange(false)) return;
        in_write->set_value();
        may_go_f.wait_for(std::chrono::seconds(2));
    };
    bip110::stratum::report_block_share(rio, queue, h1, job, minted);
    bip110::stratum::report_block_share(rio, queue, h1, job, uint256::ZERO);
    bool lock_free_in_write = false;
    if (in_write_f.wait_for(std::chrono::seconds(8)) == std::future_status::ready) {
        std::unique_lock<std::shared_mutex> probe(node_raw->tracker_mutex(), std::try_to_lock);
        lock_free_in_write = probe.owns_lock();
    }
    may_go->set_value();
    expect("[18r-e] the store write runs with the tracker's lock free", lock_free_in_write);
    // Both records have run once a task posted after them has.
    auto after = std::make_shared<std::promise<void>>();
    auto after_ran = after->get_future();
    boost::asio::post(rio, [after] { after->set_value(); });
    expect("[18r] the repeated reports have run: one drain, nothing pending",
           after_ran.wait_for(std::chrono::seconds(5)) == std::future_status::ready
             && queue->pending() == 0);
    const auto again = store.load_segment("BIP110", id1);
    expect("[18r] a block reported again keeps its stored segment",
           again && seg && again->total == seg->total && again->finder_script == seg->finder_script
             && again->work == seg->work);

    // The start share of a won block without a minted share.
    //  (f) Its job was built on a held share P: the walk starts at P, without
    //      a finder, and the mark lands on P.
    //  (g) Its job was built on no share (the genesis job): an empty segment.
    //      A recorder of its own, without a mark, shows that no share at all
    //      is walked for it.
    {
        std::vector<unsigned char> h3 = mined_header, h4 = mined_header;
        if (h3.size() == 164) h3[77] ^= 0x01;
        if (h4.size() == 164) h4[78] ^= 0x01;
        const std::string id_f = id_of(h3), id_g = id_of(h4);
        uint256 p_hash;
        p_hash.SetHex("7b00000000000000000000000000000000000000000000000000000000000001");
        std::vector<unsigned char> s71 = {0x00, 0x14};
        s71.insert(s71.end(), 20, 0x71);
        auto rec_g = std::make_shared<st::RoundSplitRecorder>(db, "BIP110-GENESIS-JOB",
                                                              bip110::stratum::round_held_window());
        st::RoundSplitStore store_g(*db);
        const auto queue_g = bip110::stratum::make_round_queue(rio, node_raw, rec_g);
        const uint64_t mark_before = rec->walker().mark().absheight;
        {
            std::unique_lock<std::shared_mutex> hold(node_raw->tracker_mutex());
            auto* sh = new bip110::pool::MergedMiningShare(p_hash, minted);
            sh->m_bits = 0x207fffff;
            sh->m_max_bits = 0x207fffff;
            sh->m_absheight = static_cast<uint32_t>(mark_before + 1);
            sh->m_pubkey_type = 1;
            std::memset(sh->m_pubkey_hash.data(), 0x71, 20);
            node_raw->tracker().chain.add(sh);
        }
        std::optional<core::luck::RoundSegment> seg_f, seg_g;
        {
            // A shared hold keeps the tracker's exclusive users off P while it
            // is held; the queue's read guard is a shared lock as well.
            std::shared_lock<std::shared_mutex> keep(node_raw->tracker_mutex());
            core::stratum::JobSnapshot job_on_p;
            job_on_p.prev_share_hash = p_hash;
            bip110::stratum::report_block_share(rio, queue, h3, job_on_p, uint256::ZERO);
            if (queue_g) bip110::stratum::report_block_share(rio, queue_g, h4, job, uint256::ZERO);
            for (int i = 0; i < 100 && !(seg_f && seg_g); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                seg_f = store.load_segment("BIP110", id_f);
                seg_g = store_g.load_segment("BIP110-GENESIS-JOB", id_g);
            }
        }
        expect("[18r-f] a block without a minted share walks from the share its job was built on",
               seg_f && seg_f->total > 0.0 && seg_f->work.size() == 1 && seg_f->work.count(HexStr(s71)) == 1);
        expect("[18r-f] it has no finder and the mark lands on that share",
               seg_f && seg_f->finder_script.empty() && rec->walker().mark().set
                 && rec->walker().mark().share == p_hash.GetHex()
                 && rec->walker().mark().absheight == mark_before + 1);
        expect("[18r-g] a block of the genesis job without a minted share gets an empty segment",
               seg_g && seg_g->total == 0.0 && seg_g->work.empty() && seg_g->finder_script.empty());
        expect("[18r-g] no share is walked for it and no mark is set",
               queue_g && queue_g->stats().walked == 0 && queue_g->stats().empty == 1
                 && !rec_g->walker().mark().set);
        {
            std::unique_lock<std::shared_mutex> hold(node_raw->tracker_mutex());
            expect("[18r-f] the share is taken off the chain again", node_raw->tracker().chain.remove(p_hash));
        }
    }

    // The node's removal watcher (watch_round_removals): a fork X1 <- X2
    // above the mark, off the node's chain, added and pruned under the
    // tracker's exclusive lock. X1 leaves from the tail side with X2 above
    // it: accumulated. X2 leaves as a head: not accumulated.
    {
        std::unique_lock<std::shared_mutex> hold(node_raw->tracker_mutex());
        bip110::stratum::watch_round_removals(node_raw, rec);
        auto& chain = node_raw->tracker().chain;
        const uint64_t above = rec->walker().mark().absheight + 5;
        uint256 z, x1, x2;
        z.SetHex("7a00000000000000000000000000000000000000000000000000000000000001");
        x1.SetHex("7a00000000000000000000000000000000000000000000000000000000000002");
        x2.SetHex("7a00000000000000000000000000000000000000000000000000000000000003");
        auto make = [&](const uint256& h, const uint256& prev, uint64_t absheight, unsigned char fill) {
            auto* sh = new bip110::pool::MergedMiningShare(h, prev);
            sh->m_bits = 0x207fffff;
            sh->m_max_bits = 0x207fffff;
            sh->m_absheight = static_cast<uint32_t>(absheight);
            sh->m_pubkey_type = 1;
            std::memset(sh->m_pubkey_hash.data(), fill, 20);
            chain.add(sh);
        };
        const size_t before = rec->walker().accumulated_shares();
        make(x1, z, above, 0x61);
        make(x2, x1, above + 1, 0x62);
        const bool removed = chain.remove(x1) && chain.remove(x2);
        std::vector<unsigned char> s61 = {0x00, 0x14};
        s61.insert(s61.end(), 20, 0x61);
        std::vector<unsigned char> s62 = {0x00, 0x14};
        s62.insert(s62.end(), 20, 0x62);
        const auto acc_now = rec->walker().accumulator();
        const auto& acc = acc_now.work();
        expect("[18r] the node's removal watcher accumulates a tail-side prune above the mark, not a head",
               removed && rec->walker().accumulated_shares() == before + 1
                 && acc.count(HexStr(s61)) == 1 && acc.count(HexStr(s62)) == 0);
    }

    // The periodic save: what the removal watcher gathers reaches the store.
    rec->walker().on_removed(HexStr(payout), 7.0, 1u << 20, /*kept_descendants=*/true);
    auto flush_timer = std::make_shared<boost::asio::steady_timer>(rio);
    bip110::stratum::arm_round_flush(flush_timer, rec, std::chrono::milliseconds(50));
    bool saved = false;
    for (int i = 0; i < 40 && !saved; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        saved = !store.load_accumulator("BIP110").empty();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    expect("[18r] the armed flush saves the accumulator", saved && !rec->walker().dirty());

    // The flush re-arms itself; a cancel can miss a wait that has already
    // completed, so the context is stopped (as the node's own is at shutdown).
    rwork.reset();
    rio.stop();
    if (rio_thread.joinable()) rio_thread.join();
}

// `donation`: the node's --give-author as the share's u16 (the two seams get the
// same value from main_bip110). `rounds`: also run the round-segment seams (18r).
void genesis_mint(uint16_t donation, bool rounds)
{
    std::printf("(18) a stratum submit on an empty share chain mints the genesis share (donation %u)\n",
                static_cast<unsigned>(donation));
    using bip110::pool::PoolConfig;
    uint256 easy;
    easy.SetHex("7fffff0000000000000000000000000000000000000000000000000000000000");
    PoolConfig::override_max_target = easy;   // test seam: share floor 0x207fffff

    bip110::coin::BTCChainParams params = bip110::coin::BTCChainParams::regtest();
    params.pow_limit.SetHex("00000000ffff0000000000000000000000000000000000000000000000000000");
    bip110::coin::HeaderChain chain(params);
    expect("[18] header chain init (genesis tip)", chain.init() && static_cast<bool>(chain.tip()));

    const auto tmp = std::filesystem::temp_directory_path() / ("bip110_m3_mint_" + std::to_string(::getpid()));
    std::error_code rec;
    std::filesystem::remove_all(tmp, rec);
    std::filesystem::create_directories(tmp, rec);
    core::filesystem::set_data_dir(tmp);

    boost::asio::io_context ioc;
    auto work = boost::asio::make_work_guard(ioc);
    bip110::pool::Config cfg;
    auto node = std::make_shared<KatNode>(&ioc, &cfg);
    bip110::pool::Node* node_raw = node.get();

    auto ws = std::make_shared<bip110::stratum::Bip110WorkSource>(
        chain, /*is_testnet=*/false, [](const std::vector<unsigned char>&, uint32_t) { return false; });
    ws->set_regtest(true);
    const auto acc = bip110::address_acceptance(false, /*regtest=*/true);
    ws->set_payout_acceptance(acc.p2pkh_versions, acc.p2sh_versions, acc.bech32_hrps);
    ws->set_donation_script(PoolConfig::get_donation_script(36));
    // The wiring main_bip110 installs with --bip110-sharechain (the coinbase
    // the mint is handed is recorded, to compare with a peer's reconstruction).
    auto mined_cb = std::make_shared<std::vector<unsigned char>>();
    auto mined_ref = std::make_shared<core::stratum::RefHashResult>();
    auto mined_hdr = std::make_shared<std::vector<unsigned char>>();   // (18r) its 164-byte header
    ws->set_create_share_fn(
        [node_raw, donation, mined_cb, mined_ref, mined_hdr](const std::vector<unsigned char>& full_coinbase,
                             const std::vector<unsigned char>& header_164b,
                             const core::stratum::JobSnapshot&  job,
                             const std::vector<unsigned char>& payout_script) -> uint256
        {
            *mined_cb = full_coinbase;
            *mined_ref = job.frozen_ref;
            *mined_hdr = header_164b;
            return bip110::stratum::mint_submitted_share(node_raw, full_coinbase, header_164b,
                                                         job, payout_script, donation);
        });
    ws->set_best_share_hash_fn([node_raw]() -> uint256 {
        if (!node_raw) return uint256::ZERO;
        return node_raw->best_share_hash();
    });
    ws->set_pplns_fn(
        [node_raw](const uint256& prev, const uint256& block_target,
                   uint64_t subsidy, const std::vector<unsigned char>& donation_script)
            -> std::map<std::vector<unsigned char>, double> {
            if (!node_raw) return {};
            auto guard = node_raw->read_tracker();
            if (!guard) return {};
            try {
                return guard->get_expected_payouts(prev, block_target, subsidy, donation_script);
            } catch (const std::exception&) {
                return {};
            }
        });
    ws->set_ref_hash_fn(
        [node_raw, donation](const uint256& prev_share_hash,
                   const std::vector<unsigned char>& scriptSig,
                   const std::vector<unsigned char>& payout_script,
                   uint64_t subsidy, uint32_t block_bits, uint32_t timestamp)
        -> core::stratum::RefHashResult
        {
            return bip110::stratum::job_ref_hash(node_raw, prev_share_hash, scriptSig, payout_script,
                                                 subsidy, block_bits, timestamp, donation);
        });

    const std::vector<uint8_t> payout_h(20, 0x5a);
    const std::string login = bech32::encode_segwit("bcrt", 0, payout_h);
    const uint16_t port = ec::free_port();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    expect("[18] stratum server started", srv->start());
    std::thread io([&] { ioc.run(); });

    uint256 minted;
    int submits = 0;
    {
        ec::Client c(port);
        std::string en1;
        int en2_size = 4;
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        if (auto r = c.wait_id(1); r && (*r)["result"].is_array() && (*r)["result"].size() >= 3) {
            en1 = (*r)["result"][1].get<std::string>();
            en2_size = (*r)["result"][2].get<int>();
        }
        c.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {login, "x"}}});
        // The job sent AFTER the login (the first one, at subscribe, carries no
        // payout): wait for the authorize reply plus its notify, take the last.
        c.wait_id(2);
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        c.wait_for([](const nlohmann::json&) { return false; }, 100);   // drain what arrived
        std::optional<nlohmann::json> notify;
        for (const auto& j : c.seen)
            if (j.contains("method") && j["method"] == "mining.notify") notify = j;
        expect("[18] miner received a job after the login", notify.has_value());
        if (notify) {
            const auto p = (*notify)["params"];
            const std::string en2(static_cast<size_t>(en2_size) * 2, '0');
            // The job's share difficulty: the last mining.set_difficulty sent.
            double required = 0.0;
            for (const auto& j : c.seen)
                if (j.contains("method") && j["method"] == "mining.set_difficulty" && j["params"].is_array())
                    required = j["params"][0].get<double>();
            std::printf("      job share difficulty: %g\n", required);
            // Grind nonces locally (the work source's own BLAKE2b recompute) and
            // submit only those that meet it.
            for (uint32_t n = 0; n < 4000000 && minted.IsNull() && submits < 8; ++n) {
                char nonce[9];
                std::snprintf(nonce, sizeof nonce, "%08x", n);
                const double d = ws->compute_share_difficulty(
                    p[2].get<std::string>(), p[3].get<std::string>(), en1, en2, p[7].get<std::string>(),
                    nonce, 0, p[1].get<std::string>(), p[6].get<std::string>(), {});
                if (!(d >= required * 1.001)) continue;
                c.send({{"id", 100 + submits}, {"method", "mining.submit"},
                        {"params", {login, p[0], en2, p[7], std::string(nonce)}}});
                c.wait_id(100 + submits);
                ++submits;
                minted = on_io(ioc, [&] {
                    auto& tk = node_raw->tracker();
                    for (const auto& [h, t] : tk.chain.get_heads()) { (void)t; return h; }
                    return uint256();
                });
            }
        }
    }
    std::printf("      submits (each meeting the job difficulty) until a share was minted: %d\n", submits);
    expect("[18] a stratum submit minted a share", !minted.IsNull());

    if (!minted.IsNull()) {
        on_io(ioc, [&] {
            auto& tk = node_raw->tracker();
            expect("[18] the minted share is verified on the node", tk.verified.contains(minted));
            tk.chain.get(minted).share.invoke([&](auto* s) {
                expect("[18] it is a genesis share (no prev)", s->m_prev_hash.IsNull());
                bool pays = s->m_pubkey_type == 1;
                for (size_t k = 0; k < 20; ++k) pays = pays && s->m_pubkey_hash.data()[k] == 0x5a;
                expect("[18] it pays the miner's P2WPKH", pays);
                expect("[18d] it carries the node's donation", s->m_donation == donation);
                // The next job's payouts: the share's weight splits into the
                // miner's and the donation script's by the share's own field.
                {
                    const uint64_t subsidy = 5000000000ULL;
                    const auto ds = PoolConfig::get_donation_script(36);
                    const auto pay = tk.get_expected_payouts(
                        minted, chain::bits_to_target(0x207fffff), subsidy, ds);
                    double total = 0.0;
                    for (const auto& [script, amount] : pay) { (void)script; total += amount; }
                    const auto it = pay.find(ds);
                    const double got = it == pay.end() ? 0.0 : it->second;
                    const double want = static_cast<double>(subsidy) * donation / 65535.0;
                    std::printf("      donation output on the next job: %.0f of %.0f (%.0f by the field)\n",
                                got, total, want);
                    expect("[18d] the next job pays the donation script that share of the subsidy",
                           std::fabs(got - want) <= 2.0 && total == static_cast<double>(subsidy));
                }
                // A peer's reconstruction of the generation tx equals, byte for
                // byte, the coinbase the miner's job carried.
                std::vector<unsigned char> peer_cb;
                (void)bip110::pool::generate_share_transaction(*s, tk, false, true, &peer_cb);
                expect("[18] a peer's generation tx equals the mined coinbase", !peer_cb.empty() && peer_cb == *mined_cb);
                (void)mined_ref;
                // Peer verification: the share as a peer would check it.
                bool ok = false;
                try { ok = bip110::pool::verify_share(*s, tk) == minted; } catch (const std::exception& e) {
                    std::printf("      verify_share threw: %s\n", e.what());
                }
                expect("[18] a peer's verify_share accepts it", ok);
                bool pow_ok = false;
                try { pow_ok = bip110::pool::share_init_verify(*s, /*check_pow=*/true) == minted; } catch (const std::exception& e) {
                    std::printf("      share_init_verify threw: %s\n", e.what());
                }
                expect("[18] its PoW meets its target under the test floor", pow_ok);
                // The real floor (no test seam): the same share is too easy. The
                // PoW + floor check (share_init_verify with check_pow) is what a
                // peer runs on a share it receives (verify_share skips it for a
                // share that already carries its hash).
                PoolConfig::override_max_target.reset();
                bool rejected = false;
                try { (void)bip110::pool::share_init_verify(*s, /*check_pow=*/true); } catch (const std::exception& e) {
                    rejected = std::string(e.what()).find("MAX_TARGET") != std::string::npos;
                    std::printf("      without the test floor: %s\n", e.what());
                }
                expect("[18] with the production floor, verify rejects it (target > MAX_TARGET)", rejected);
                PoolConfig::override_max_target = easy;
            });
            return 0;
        });
    }

    if (rounds && !minted.IsNull())
        round_segment_seams(node_raw, minted, *mined_hdr, tmp);

    std::promise<void> done;
    boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
    done.get_future().wait();
    work.reset();
    ioc.stop();
    io.join();
    srv.reset();
    ws.reset();
    node.reset();   // closes the node's LevelDB before its dir goes
    PoolConfig::override_max_target.reset();
    std::filesystem::remove_all(tmp, rec);
}

} // namespace mint

// ── (19) helpers: sharechain jobs wait for the login; a share carries the
//      payout its job committed to (one session re-authorizing; two sessions
//      interleaved) ─────────────────────────────────────────────────────────
namespace pa {

uint16_t free_port()
{
    boost::asio::io_context io;
    boost::asio::ip::tcp::acceptor a(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
    return a.local_endpoint().port();
}

struct Client {
    int fd = -1;
    std::string buf;
    std::vector<nlohmann::json> seen;   // every line received, in order
    explicit Client(uint16_t port)
    {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) { ::close(fd); fd = -1; }
        struct timeval tv{0, 50000};
        if (fd >= 0) setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    ~Client() { if (fd >= 0) ::close(fd); }
    void send(const nlohmann::json& j)
    {
        const std::string line = j.dump() + "\n";
        (void)::send(fd, line.data(), line.size(), MSG_NOSIGNAL);
    }
    // Read for `ms`, keeping every line.
    void pump(int ms)
    {
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < until) {
            char tmp[65536];
            const ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
            if (n > 0) buf.append(tmp, static_cast<size_t>(n));
            if (n == 0) break;
            size_t nl;
            while ((nl = buf.find('\n')) != std::string::npos) {
                try { seen.push_back(nlohmann::json::parse(buf.substr(0, nl))); } catch (...) {}
                buf.erase(0, nl + 1);
            }
        }
    }
    std::optional<nlohmann::json> last(const std::string& method) const
    {
        std::optional<nlohmann::json> r;
        for (const auto& j : seen) if (j.contains("method") && j["method"] == method) r = j;
        return r;
    }
    std::optional<nlohmann::json> reply(int id) const
    {
        for (const auto& j : seen) if (j.contains("id") && j["id"] == id) return j;
        return std::nullopt;
    }
};

std::vector<unsigned char> p2wpkh(uint8_t fill)
{
    std::vector<unsigned char> s = {0x00, 0x14};
    s.insert(s.end(), 20, fill);
    return s;
}

void jobs_wait_for_login()
{
    std::printf("(19) sharechain jobs wait for the login; a share carries the payout its job's ref committed\n");
    bip110::coin::BTCChainParams params = bip110::coin::BTCChainParams::regtest();
    bip110::coin::HeaderChain chain(params);
    expect("[19] header chain init (genesis tip)", chain.init() && static_cast<bool>(chain.tip()));

    std::mutex mu;
    int blocks = 0;
    std::map<uint256, std::vector<unsigned char>> ref_payout;   // ref_hash -> the payout it committed
    struct Mint { uint256 ref; std::vector<unsigned char> payout; uint256 share; };
    std::vector<Mint> mints;
    // (19e) the won-block share report (#1830): what it carried, and the
    // order of the submit fn's return (S), the mint (M) and the report (R).
    struct BlockShare { uint32_t height; uint256 share; std::vector<unsigned char> payout; size_t header_size; };
    std::vector<BlockShare> block_shares;
    std::string order;

    auto ws = std::make_shared<bip110::stratum::Bip110WorkSource>(
        chain, /*is_testnet=*/false, [&](const std::vector<unsigned char>&, uint32_t) {
            std::lock_guard<std::mutex> l(mu);
            ++blocks;
            order += 'S';   // the last thing the submit fn does
            return true;
        });
    ws->set_regtest(true);
    const auto acc = bip110::address_acceptance(false, /*regtest=*/true);
    ws->set_payout_acceptance(acc.p2pkh_versions, acc.p2sh_versions, acc.bech32_hrps);
    const auto donation = bip110::pool::PoolConfig::get_donation_script(36);
    ws->set_donation_script(donation);
    // A share target far easier than the block's (regtest 0x207fffff): a
    // pool share is a block about half the time, so both arms are reachable.
    constexpr uint32_t kShareBits = 0x2100ffff;
    ws->set_share_target(kShareBits, kShareBits);
    // The share chain on: an empty chain pays the donation; the ref commits
    // the payout it is given, recorded by its ref_hash.
    ws->set_pplns_fn([donation](const uint256&, const uint256&, uint64_t subsidy,
                                const std::vector<unsigned char>&) {
        return std::map<std::vector<unsigned char>, double>{{donation, static_cast<double>(subsidy)}};
    });
    uint64_t refs = 0;
    ws->set_ref_hash_fn([&](const uint256&, const std::vector<unsigned char>&,
                            const std::vector<unsigned char>& payout, uint64_t, uint32_t,
                            uint32_t timestamp) {
        std::lock_guard<std::mutex> l(mu);
        core::stratum::RefHashResult r;
        char tail[17];
        std::snprintf(tail, sizeof tail, "%016llx", static_cast<unsigned long long>(++refs));
        r.ref_hash = uint256S("19" + std::string(46, '0') + tail);
        r.bits = r.max_bits = kShareBits;
        r.timestamp = timestamp;
        ref_payout[r.ref_hash] = payout;
        return r;
    });
    ws->set_create_share_fn([&](const std::vector<unsigned char>&, const std::vector<unsigned char>&,
                                const core::stratum::JobSnapshot& job, const std::vector<unsigned char>& payout) {
        std::lock_guard<std::mutex> l(mu);
        // A share hash of its own for each mint.
        char tail[17];
        std::snprintf(tail, sizeof tail, "%016llx", static_cast<unsigned long long>(mints.size() + 1));
        const uint256 share = uint256S("5a" + std::string(46, '0') + tail);
        mints.push_back({job.frozen_ref.ref_hash, payout, share});
        order += 'M';
        return share;
    });
    // The report records what it was given, then throws (not a std::exception).
    ws->set_block_share_fn([&](const std::vector<unsigned char>& header, uint32_t height,
                               const core::stratum::JobSnapshot&, const uint256& share,
                               const std::vector<unsigned char>& payout) {
        {
            std::lock_guard<std::mutex> l(mu);
            block_shares.push_back({height, share, payout, header.size()});
            order += 'R';
        }
        throw 1830;
    });

    boost::asio::io_context ioc;
    auto work = boost::asio::make_work_guard(ioc);
    const uint16_t port = free_port();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    expect("[19] stratum server started", srv->start());
    std::thread io([&] { ioc.run(); });
    const std::string login_a = bech32::encode_segwit("bcrt", 0, std::vector<uint8_t>(20, 0x5a));
    const std::string login_b = bech32::encode_segwit("bcrt", 0, std::vector<uint8_t>(20, 0x6b));
    {
        Client e(port);   // an empty login
        e.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        e.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {"", "x"}}});
        e.pump(600);
        const auto r = e.reply(2);
        expect("[19c] an empty login is refused at mining.authorize",
               r && (*r)["result"] == false && (*r)["error"].is_array()
                 && (*r)["error"][1].get<std::string>().find("payout address is required") != std::string::npos);
    }
    {
        Client c(port);
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        c.pump(1200);
        std::string en1;
        size_t en2_size = 4;
        if (auto r = c.reply(1); r && (*r)["result"].is_array() && (*r)["result"].size() >= 3) {
            en1 = (*r)["result"][1].get<std::string>();
            en2_size = (*r)["result"][2].get<size_t>();
        }
        expect("[19a] no job is sent before the login", !c.last("mining.notify").has_value());
        c.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {login_a, "x"}}});
        c.pump(800);
        const auto job_a = c.last("mining.notify");
        expect("[19a] the job arrives after the login", job_a.has_value());
        double required = 0.0;
        if (auto d = c.last("mining.set_difficulty"); d && (*d)["params"].is_array())
            required = (*d)["params"][0].get<double>();
        // Log in again as B: the job sent for A stays live, and its ref
        // committed A's payout, so its shares must pay A.
        c.send({{"id", 3}, {"method", "mining.authorize"}, {"params", {login_b, "x"}}});
        c.pump(800);
        if (job_a) {
            const auto p = (*job_a)["params"];
            const std::string en2(en2_size * 2, '0');
            const uint32_t nbits = static_cast<uint32_t>(std::stoul(p[6].get<std::string>(), nullptr, 16));
            const double block_diff = chain::target_to_difficulty(chain::bits_to_target(nbits));
            std::printf("      job difficulty %g, block difficulty %g\n", required, block_diff);
            // Grind one nonce for each arm: a pool share that is not a block
            // (the share arm), and one that is (the won-block arm).
            std::optional<std::string> share_nonce, block_nonce;
            for (uint32_t n = 0; n < 4096 && (!share_nonce || !block_nonce); ++n) {
                char nonce[9];
                std::snprintf(nonce, sizeof nonce, "%08x", n);
                const double d = ws->compute_share_difficulty(
                    p[2].get<std::string>(), p[3].get<std::string>(), en1, en2, p[7].get<std::string>(),
                    nonce, 0, p[1].get<std::string>(), p[6].get<std::string>(), {});
                if (!(d >= required * 1.001)) continue;
                if (d < block_diff * 0.999 && !share_nonce) share_nonce = nonce;
                if (d >= block_diff * 1.001 && !block_nonce) block_nonce = nonce;
            }
            expect("[19b] a nonce for each arm", share_nonce && block_nonce);
            if (share_nonce && block_nonce) {
                c.send({{"id", 10}, {"method", "mining.submit"},
                        {"params", {login_b, p[0], en2, p[7], *share_nonce}}});
                c.pump(600);
                {
                    std::lock_guard<std::mutex> l(mu);
                    expect("[19b] the share arm minted one share (no block)", mints.size() == 1 && blocks == 0);
                    expect("[19e] the share arm reports no won-block share", block_shares.empty() && order == "M");
                    expect("[19b] share arm: the share pays the payout its job's ref committed (A, not the login B)",
                           mints.size() == 1 && ref_payout.count(mints[0].ref)
                             && mints[0].payout == ref_payout[mints[0].ref] && mints[0].payout == p2wpkh(0x5a));
                }
                c.send({{"id", 11}, {"method", "mining.submit"},
                        {"params", {login_b, p[0], en2, p[7], *block_nonce}}});
                c.pump(600);
                {
                    std::lock_guard<std::mutex> l(mu);
                    expect("[19b] the won-block arm sent the block and minted its share", blocks == 1 && mints.size() == 2);
                    expect("[19b] won-block arm: the share pays the payout its job's ref committed (A, not the login B)",
                           mints.size() == 2 && ref_payout.count(mints[1].ref)
                             && mints[1].payout == ref_payout[mints[1].ref] && mints[1].payout == p2wpkh(0x5a));
                    expect("[19e] the won-block arm reports once, with the 164-byte header",
                           block_shares.size() == 1 && block_shares[0].header_size == 164);
                    expect("[19e] order on the won-block arm: the submit fn returns, then the mint, then the report",
                           order == "MSMR");
                    expect("[19e] the report names the share minted on the block",
                           block_shares.size() == 1 && mints.size() == 2 && !block_shares[0].share.IsNull()
                             && block_shares[0].share == mints[1].share);
                    expect("[19e] the report's payout is the one the job's ref committed (A, not the login B)",
                           block_shares.size() == 1 && block_shares[0].payout == p2wpkh(0x5a)
                             && mints.size() == 2 && block_shares[0].payout == ref_payout[mints[1].ref]);
                }
                {
                    const auto r = c.reply(11);
                    expect("[19e] a report that throws leaves the submit accepted",
                           r && r->contains("result") && (*r)["result"] == true);
                }
            }
        }
    }
    {
        // (19d) Two sessions interleaved: S1 logs in as A, S2 as B, both hold
        // a job; S2 submits first, then S1. Each share pays the payout its
        // own job's ref committed.
        struct Sess { Client& c; std::string en1; size_t en2_size = 4; std::optional<nlohmann::json> job; double required = 0; };
        Client c1(port), c2(port);
        Sess s1{c1}, s2{c2};
        for (Sess* s : {&s1, &s2}) {
            s->c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
            s->c.pump(600);
            if (auto r = s->c.reply(1); r && (*r)["result"].is_array() && (*r)["result"].size() >= 3) {
                s->en1 = (*r)["result"][1].get<std::string>();
                s->en2_size = (*r)["result"][2].get<size_t>();
            }
        }
        s1.c.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {login_a, "x"}}});
        s1.c.pump(800);
        s2.c.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {login_b, "x"}}});
        s2.c.pump(800);
        s1.c.pump(300);
        for (Sess* s : {&s1, &s2}) {
            s->job = s->c.last("mining.notify");
            if (auto d = s->c.last("mining.set_difficulty"); d && (*d)["params"].is_array())
                s->required = (*d)["params"][0].get<double>();
        }
        expect("[19d] both sessions hold a job", s1.job.has_value() && s2.job.has_value());
        // A share-arm nonce (a pool share that is not a block) for a session's job.
        auto share_nonce = [&](const Sess& s) -> std::optional<std::string> {
            const auto p = (*s.job)["params"];
            const std::string en2(s.en2_size * 2, '0');
            const uint32_t nbits = static_cast<uint32_t>(std::stoul(p[6].get<std::string>(), nullptr, 16));
            const double block_diff = chain::target_to_difficulty(chain::bits_to_target(nbits));
            for (uint32_t n = 0; n < 4096; ++n) {
                char nonce[9];
                std::snprintf(nonce, sizeof nonce, "%08x", n);
                const double d = ws->compute_share_difficulty(
                    p[2].get<std::string>(), p[3].get<std::string>(), s.en1, en2, p[7].get<std::string>(),
                    nonce, 0, p[1].get<std::string>(), p[6].get<std::string>(), {});
                if (d >= s.required * 1.001 && d < block_diff * 0.999) return std::string(nonce);
            }
            return std::nullopt;
        };
        if (s1.job && s2.job) {
            const auto n1 = share_nonce(s1), n2 = share_nonce(s2);
            expect("[19d] a share nonce for each session's job", n1 && n2);
            size_t before = 0;
            {
                std::lock_guard<std::mutex> l(mu);
                before = mints.size();
            }
            if (n1 && n2) {
                const auto p1 = (*s1.job)["params"], p2 = (*s2.job)["params"];
                s2.c.send({{"id", 20}, {"method", "mining.submit"},
                           {"params", {login_b, p2[0], std::string(s2.en2_size * 2, '0'), p2[7], *n2}}});
                s2.c.pump(600);
                s1.c.send({{"id", 20}, {"method", "mining.submit"},
                           {"params", {login_a, p1[0], std::string(s1.en2_size * 2, '0'), p1[7], *n1}}});
                s1.c.pump(600);
                std::lock_guard<std::mutex> l(mu);
                const bool two = mints.size() == before + 2;
                expect("[19d] interleaved: S2's share pays B, then S1's share pays A, each its job's committed payout",
                       two && mints[before].payout == p2wpkh(0x6b) && mints[before + 1].payout == p2wpkh(0x5a)
                         && ref_payout.count(mints[before].ref) && mints[before].payout == ref_payout[mints[before].ref]
                         && ref_payout.count(mints[before + 1].ref)
                         && mints[before + 1].payout == ref_payout[mints[before + 1].ref]);
            }
        }
    }
    std::promise<void> done;
    boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
    done.get_future().wait();
    work.reset();
    ioc.stop();
    io.join();
}

} // namespace pa

// (20) relayed transactions in the template (bip110_relay_template_kat.cpp).
int run_relay_template_kat();
// (21) finality in the template's block (bip110_template_finality_kat.cpp).
int run_template_finality_kat();
// (22) round segments of found blocks (bip110_round_split_kat.cpp).
int run_round_split_kat();
// (22) the node's own orphan/DOA report (bip110_stale_info_kat.cpp).
int run_stale_info_kat();
// (24) a block solved by a share of the pool (bip110_found_block_kat.cpp).
int run_found_block_kat();

int main() {
    using namespace bip110::coin;
    std::printf("bip110_m3_serving_kat — daemonless tx-serving reward-safety\n");

    // Synthetic txids.
    const uint256 A = h_of(0xA1);   // CPFP parent (low fee)
    const uint256 B = h_of(0xB2);   // CPFP child of A (high fee)
    const uint256 X = h_of(0xC3);   // UNPRICED in-mempool parent (not in snapshot)
    const uint256 C = h_of(0xC4);   // child of X (must be excluded)
    const uint256 D = h_of(0xD5);   // over-weight tx
    const uint256 E = h_of(0xE6);   // independent (spends confirmed coin)
    const uint256 CONFIRMED = h_of(0x11);  // a coin NOT in the mempool

    // priced snapshot: A, B, D, E  (X is NOT priced -> absent from snapshot).
    std::vector<MempoolEntry> priced;
    priced.push_back(mk_entry(A, CONFIRMED, 0, /*fee*/1000, /*weight*/400));
    priced.push_back(mk_entry(B, A,         0, /*fee*/9000, /*weight*/400));  // spends A:0
    priced.push_back(mk_entry(D, CONFIRMED, 1, /*fee*/50000,/*weight*/900000)); // > cap
    priced.push_back(mk_entry(E, CONFIRMED, 2, /*fee*/2000, /*weight*/400));
    // A child of an unpriced in-mempool parent X. It is itself fee_known (priced
    // via T2/T3), so it appears in the snapshot — the assembler MUST still exclude
    // it because X can never be included.
    priced.push_back(mk_entry(C, X,         0, /*fee*/8000, /*weight*/400));

    // ALL pool txids (priced + unpriced). X is in the pool but unpriced.
    std::set<uint256> pool_txids = { A, B, D, E, C, X };

    const uint32_t cap = 799000;   // RDTS 800000 - ~1000 headroom for the test
    ConfirmedInputView synth_view = mk_synth_view(CONFIRMED);
    AssemblyResult r = assemble_block_txs(priced, pool_txids, cap, synth_view);

    std::printf("selected=%zu total_fee=%llu total_weight=%u excluded=%zu\n",
                r.txs.size(), (unsigned long long)r.total_fee, r.total_weight, r.excluded.size());

    // (1) CPFP package: A and B both in, A before B.
    size_t iA = index_of(r.txs, A), iB = index_of(r.txs, B);
    expect("CPFP parent A selected", iA != SIZE_MAX);
    expect("CPFP child B selected",  iB != SIZE_MAX);
    expect("parent A ordered before child B (topological)", iA != SIZE_MAX && iB != SIZE_MAX && iA < iB);

    // (2) child of unpriced parent excluded, fail-closed.
    expect("C (child of unpriced X) EXCLUDED", index_of(r.txs, C) == SIZE_MAX);
    expect("C exclusion named unpriced-in-mempool-parent",
           has_exclusion(r, C, "unpriced-in-mempool-parent"));

    // (3) over-weight tx excluded.
    expect("D (over-weight) EXCLUDED", index_of(r.txs, D) == SIZE_MAX);
    expect("D exclusion named weight-cap", has_exclusion(r, D, "weight-cap"));

    // (4) independent tx selected.
    expect("E (confirmed-parent) selected", index_of(r.txs, E) != SIZE_MAX);

    // (5) coinbasevalue conservation: only A,B,E fees count (1000+9000+2000).
    const uint64_t expect_fee = 1000 + 9000 + 2000;
    expect("total_fee == 12000 (A+B+E only)", r.total_fee == expect_fee);
    const uint64_t subsidy = get_block_subsidy(961700, 210000);   // post-anchor height
    const uint64_t coinbasevalue = subsidy + r.total_fee;
    expect("coinbasevalue == subsidy + fees", coinbasevalue == subsidy + expect_fee);

    // (6) merkle SSOT: [coinbase]++[A,B,E] fold matches an independent pairwise
    //     SHA256d recompute; witness_merkle_root of an empty set is ZERO.
    {
        uint256 cb = h_of(0x01);
        std::vector<uint256> leaves = { cb, A, B, E };
        uint256 root = compute_merkle_root(leaves);
        // independent 4-leaf fold: ((cb,A),(B,E))
        uint256 l0 = merkle_hash_pair(cb, A);
        uint256 l1 = merkle_hash_pair(B, E);
        uint256 ref = merkle_hash_pair(l0, l1);
        expect("txid-merkle([cb,A,B,E]) == independent pairwise fold", root == ref);
        expect("witness_merkle_root([]) == coinbase-only zero root",
               witness_merkle_root({}) == uint256::ZERO);
    }

    // (7) HARD topological verification: every selected tx's in-snapshot parent
    //     appears earlier — belt-and-suspenders re-check the assembler guarantees.
    {
        std::set<uint256> seen;
        bool ok = true;
        for (const auto& t : r.txs) {
            for (const auto& vin : t.tx.vin) {
                bool parent_in_selection = (index_of(r.txs, vin.prevout.hash) != SIZE_MAX);
                if (parent_in_selection && !seen.count(vin.prevout.hash)) { ok = false; break; }
            }
            seen.insert(t.txid);
        }
        expect("no child precedes its in-block parent", ok);
    }

    // ── (8) REAL PRODUCTION PATH: ingest -> price (T2 UTXO) -> select ────────
    // Drive the ACTUAL Mempool::add_tx + UTXOViewCache pricing (compute_fee_locked)
    // + assemble_block_txs with a REAL tx spending a coin in the UTXO view. This is
    // the price->include->txcount>1->coinbasevalue path the live fork-mempool txs
    // cannot exercise (they spend pre-fork CONFIRMED coins that getdata(tx) does
    // not serve — correctly fail-closed). Here a matured coin is in the view, so
    // the tx is priced and included.
    {
        std::string path = "/tmp/bip110_kat_utxo_" + std::to_string(::getpid());
        core::coin::UTXOViewDB db(path);
        db.open();
        core::coin::UTXOViewCache utxo(&db);

        // A matured non-coinbase coin worth 100000 sat at some outpoint.
        uint256 funding = h_of(0x77);
        core::coin::Outpoint op(funding, 0);
        OPScript spk;
        utxo.add_coin(op, core::coin::Coin(100000, spk, /*height*/1, /*coinbase*/false));

        Mempool pool;
        pool.set_utxo(&utxo);
        pool.set_tip_height(1000);

        // A tx spending funding:0 (100000) with a 90000 output => fee 10000.
        MutableTransaction spend = mk_tx(funding, 0, 90000);
        bool added = pool.add_tx(spend, &utxo);
        expect("real tx admitted to mempool", added);
        expect("mempool priced 1 tx (fee_known)", pool.total_fees() == 10000);

        auto ps = pool.snapshot_priced();
        auto pt = pool.all_txids();
        std::set<uint256> pool_ids(pt.begin(), pt.end());
        // Real confirmed-input view over the live UTXO cache (as the work source
        // builds it): funding:0 is a mature coin ⇒ the spender is includable.
        ConfirmedInputView real_view;
        real_view.is_confirmed_mature = [&utxo](const uint256& h, uint32_t i) -> bool {
            core::coin::Outpoint o(h, i); core::coin::Coin c;
            return utxo.get_coin(o, c) && c.is_mature(1001, bip110::coin::BIP110_LIMITS);
        };
        real_view.script_of = [&utxo](const uint256& h, uint32_t i)
            -> std::optional<std::vector<unsigned char>> {
            core::coin::Outpoint o(h, i); core::coin::Coin c;
            if (!utxo.get_coin(o, c)) return std::nullopt;
            return c.scriptPubKey.m_data;
        };
        AssemblyResult rr = assemble_block_txs(ps, pool_ids, 799000, real_view);
        std::printf("PRODUCTION PATH: priced=%zu included=%zu fee=%llu\n",
                    ps.size(), rr.txs.size(), (unsigned long long)rr.total_fee);
        expect("assembler included the priced tx (txcount 1+N, N>=1)", rr.txs.size() == 1);
        expect("included fee == 10000", rr.total_fee == 10000);

        // Full template arithmetic: coinbasevalue == subsidy + fee; merkle over
        // [coinbase]++[txid] is well-formed and depends on the included tx.
        uint256 cbtxid = h_of(0x02);
        std::vector<uint256> leaves = { cbtxid };
        for (const auto& t : rr.txs) leaves.push_back(t.txid);
        uint256 root = compute_merkle_root(leaves);
        uint64_t sub = get_block_subsidy(964346, 210000);
        expect("coinbasevalue == subsidy + fee", (sub + rr.total_fee) == (sub + 10000));
        expect("txid-merkle([cb,tx]) == pair(cb, txid)",
               root == merkle_hash_pair(cbtxid, rr.txs[0].txid));
        expect("txcount would be 1 (coinbase) + 1 (tx) = 2", (1 + rr.txs.size()) == 2);
    }

    // ── (9) GAP1 DOUBLE-SPEND / RBF: at most ONE spender of an outpoint ──────
    std::printf("--- (9) GAP1 double-spend / RBF ---\n");
    {
        // Synthetic: F and G both spend CONFIRMED:5 with different fees. The
        // assembler's claimed-outpoint set must admit exactly one; a global
        // uniqueness sweep proves NO outpoint appears twice (never-invalid-block).
        const uint256 F = h_of(0xF1), G = h_of(0xF2);
        std::vector<MempoolEntry> p2;
        p2.push_back(mk_entry(F, CONFIRMED, 5, /*fee*/5000, /*weight*/400));
        p2.push_back(mk_entry(G, CONFIRMED, 5, /*fee*/3000, /*weight*/400));  // same outpoint
        std::set<uint256> pt2 = { F, G };
        AssemblyResult r2 = assemble_block_txs(p2, pt2, cap, synth_view);
        int in = (index_of(r2.txs, F) != SIZE_MAX ? 1 : 0)
               + (index_of(r2.txs, G) != SIZE_MAX ? 1 : 0);
        expect("RBF pair: exactly ONE of F/G in template", in == 1);
        expect("RBF loser named conflict",
               has_exclusion(r2, F, "conflict") || has_exclusion(r2, G, "conflict"));
        // global claimed-outpoint uniqueness across the selected set.
        std::set<std::pair<uint256, uint32_t>> ops; bool uniq = true;
        for (const auto& t : r2.txs)
            for (const auto& vin : t.tx.vin)
                if (!ops.insert({vin.prevout.hash, vin.prevout.index}).second) uniq = false;
        expect("no outpoint appears twice in the assembled set", uniq);

        // Production: add_tx REJECTS a second spender of the same outpoint (GAP1
        // Layer A, first-seen wins, no RBF).
        std::string path = "/tmp/bip110_kat_ds_" + std::to_string(::getpid());
        core::coin::UTXOViewDB db(path); db.open();
        core::coin::UTXOViewCache utxo(&db);
        uint256 fund = h_of(0x93);
        utxo.add_coin(core::coin::Outpoint(fund, 0),
                      core::coin::Coin(100000, OPScript{}, 1, false));
        Mempool pool; pool.set_utxo(&utxo); pool.set_tip_height(1000);
        MutableTransaction s1 = mk_tx(fund, 0, 90000);   // fee 10000
        MutableTransaction s2 = mk_tx(fund, 0, 80000);   // same outpoint, diff txid
        expect("first spender admitted", pool.add_tx(s1, &utxo));
        expect("conflicting second spender REJECTED (Layer A)", !pool.add_tx(s2, &utxo));
        expect("mempool holds exactly one spender", pool.size() == 1);
    }

    // ── (10) GAP2 CHILD-WITHOUT-PARENT: fail-closed inclusion rule ───────────
    std::printf("--- (10) GAP2 child-without-parent inclusion rule ---\n");
    {
        const uint256 H = h_of(0xA9);
        const uint256 PAR = h_of(0xAA);   // parent NOT in pool, NOT confirmed
        std::vector<MempoolEntry> p3 = { mk_entry(H, PAR, 0, /*fee*/8000, /*weight*/400) };
        std::set<uint256> pt3 = { H };
        // Negative: PAR is neither in-template nor confirmed ⇒ H excluded.
        AssemblyResult rn = assemble_block_txs(p3, pt3, cap, synth_view);
        expect("child of evicted/absent parent EXCLUDED", index_of(rn.txs, H) == SIZE_MAX);
        expect("exclusion named input-not-in-view-or-template",
               has_exclusion(rn, H, "input-not-in-view-or-template"));
        // Positive control: a view where PAR IS a confirmed coin ⇒ H included.
        ConfirmedInputView pos = mk_synth_view(PAR);
        AssemblyResult rp = assemble_block_txs(p3, pt3, cap, pos);
        expect("same child WITH confirmed parent-coin INCLUDED", index_of(rp.txs, H) != SIZE_MAX);
    }

    // ── (11) GAP4 REORG: a rolled-back coin is not priced/included, a coin the
    //         rolled-back block spent is back (#2059) ────────────────────────
    std::printf("--- (11) GAP4 reorg / disconnect ---\n");
    {
        std::string path = "/tmp/bip110_kat_reorg_" + std::to_string(::getpid());
        core::coin::UTXOViewDB db(path); db.open();
        core::coin::UTXOViewCache utxo(&db);
        auto txidfn = [](const MutableTransaction& tx) { return compute_txid(tx); };

        // Connect a synthetic block at h=100 creating coin C1 (value 100000)
        // by spending the confirmed coin 0x33:0 (value 150000, h=90).
        const core::coin::Outpoint S(h_of(0x33), 0);
        utxo.add_coin(S, core::coin::Coin(150000, OPScript{}, 90, false));
        MutableTransaction cb = mk_tx(h_of(0x00), 0xffffffff, 5000000000);
        MutableTransaction t  = mk_tx(h_of(0x33), 0, 100000);
        BlockType blk; blk.m_txs = { cb, t };
        auto undo = utxo.connect_block(blk, 100, txidfn);
        db.put_block_undo(100, undo);
        uint256 c1txid = compute_txid(t);
        core::coin::Outpoint C1(c1txid, 0);
        core::coin::Coin cc;
        expect("C1 present after connect_block", utxo.get_coin(C1, cc));
        expect("0x33:0 spent by the block", !utxo.get_coin(S, cc));

        Mempool pool; pool.set_utxo(&utxo); pool.set_tip_height(200);
        MutableTransaction spend = mk_tx(c1txid, 0, 90000);   // fee 10000
        expect("spender of C1 admitted + priced", pool.add_tx(spend, &utxo) && pool.total_fees() == 10000);

        // Disconnect (roll back) + requarantine + re-price against the view.
        utxo.disconnect_from_undo(undo);
        pool.requarantine_all();
        pool.recompute_unknown_fees(&utxo);
        expect("C1 GONE after disconnect_from_undo", !utxo.get_coin(C1, cc));
        expect("spent coin 0x33:0 RESTORED after disconnect",
               utxo.get_coin(S, cc) && cc.value == 150000 && cc.height == 90 && !cc.coinbase);
        expect("mempool fees == 0 after re-price (spender unpriceable)", pool.total_fees() == 0);
        // Template excludes the spender: snapshot has no priced entries, and the
        // inclusion predicate now fails for C1.
        {
            ConfirmedInputView v;
            v.is_confirmed_mature = [&utxo](const uint256& h, uint32_t i) {
                core::coin::Outpoint o(h, i); core::coin::Coin c; return utxo.get_coin(o, c);
            };
            v.script_of = [&utxo](const uint256& h, uint32_t i)
                -> std::optional<std::vector<unsigned char>> {
                core::coin::Outpoint o(h, i); core::coin::Coin c;
                if (!utxo.get_coin(o, c)) return std::nullopt; return c.scriptPubKey.m_data;
            };
            auto ps = pool.snapshot_priced();
            auto pt = pool.all_txids();
            std::set<uint256> ids(pt.begin(), pt.end());
            AssemblyResult rr = assemble_block_txs(ps, ids, cap, v);
            expect("rolled-back coin's spender NOT in template", index_of(rr.txs, compute_txid(spend)) == SIZE_MAX);
        }
        // Fail-closed arm: undo for a never-stored height is absent.
        core::coin::BlockUndo missing;
        expect("get_block_undo(never-stored) == false (fail-closed)", !db.get_block_undo(9999, missing));
        // Legacy (pre-#2059) record: no outpoints, cannot put 0x33:0 back.
        db.put_block_undo_legacy(100, undo);
        core::coin::BlockUndo legacy;
        expect("legacy record read back (format 1, not restorable)",
               db.get_block_undo(100, legacy) && legacy.format == 1 && !legacy.restorable());
        expect("disconnect_from_undo(legacy) == false", !utxo.disconnect_from_undo(legacy));

        // Factored reorg_disconnect_to_fork over a mock header chain: roll the
        // view from an old-branch tip back to the common ancestor.
        {
            struct MockHdr { uint256 m_previous_block; };
            struct MockEntry { uint256 block_hash; MockHdr header; };
            struct MockChain {
                std::map<uint32_t, uint256> active;
                std::map<uint256, uint256> prev;
                std::optional<MockEntry> get_header_by_height(uint32_t h) const {
                    auto it = active.find(h); if (it == active.end()) return std::nullopt;
                    MockEntry e; e.block_hash = it->second;
                    auto p = prev.find(it->second); if (p != prev.end()) e.header.m_previous_block = p->second;
                    return e;
                }
                std::optional<MockEntry> get_header(const uint256& h) const {
                    auto p = prev.find(h); if (p == prev.end()) return std::nullopt;
                    MockEntry e; e.block_hash = h; e.header.m_previous_block = p->second; return e;
                }
            };
            std::string p2 = "/tmp/bip110_kat_fork_" + std::to_string(::getpid());
            core::coin::UTXOViewDB db2(p2); db2.open();
            core::coin::UTXOViewCache cache2(&db2);
            uint256 hashG = h_of(0x60), hashO11 = h_of(0x61), hashN11 = h_of(0x62), hashN12 = h_of(0x63);
            // Old-branch block O11 creates coin CO, spending the confirmed 0x44:0.
            const core::coin::Outpoint SO(h_of(0x44), 0);
            cache2.add_coin(SO, core::coin::Coin(80000, OPScript{}, 9, false));
            MutableTransaction cbO = mk_tx(h_of(0x00), 0xffffffff, 5000000000);
            MutableTransaction tO  = mk_tx(h_of(0x44), 0, 70000);
            BlockType blkO; blkO.m_txs = { cbO, tO };
            auto undoO = cache2.connect_block(blkO, 11, txidfn, hashO11);
            db2.put_block_undo(11, undoO);
            cache2.flush(hashO11, 11);
            core::coin::Outpoint CO(compute_txid(tO), 0);
            core::coin::Coin co;
            expect("CO present on old branch (h=11)", cache2.get_coin(CO, co));
            MockChain mock;
            mock.active = { {10, hashG}, {11, hashN11}, {12, hashN12} };
            mock.prev   = { {hashO11, hashG}, {hashN11, hashG}, {hashN12, hashN11}, {hashG, h_of(0x5f)} };
            auto res = bip110::coin::reorg_disconnect_to_fork(cache2, db2, mock, hashN12, 288);
            expect("reorg_disconnect_to_fork == OK", res == bip110::coin::ReorgResult::OK);
            expect("view rolled back to fork height 10", cache2.get_best_height() == 10);
            expect("CO removed by reorg disconnect", !cache2.get_coin(CO, co));
            expect("0x44:0 (spent by O11) restored by reorg disconnect",
                   cache2.get_coin(SO, co) && co.value == 80000 && co.height == 9);

            // The same old branch over a legacy (pre-#2059) record: its output
            // is still removed, but the coin it spent cannot be put back, so
            // the walk reports UNDO_LEGACY (caller stays fail-closed).
            std::string p3 = "/tmp/bip110_kat_legacy_" + std::to_string(::getpid());
            core::coin::UTXOViewDB db3(p3); db3.open();
            core::coin::UTXOViewCache cache3(&db3);
            cache3.add_coin(SO, core::coin::Coin(80000, OPScript{}, 9, false));
            auto undoL = cache3.connect_block(blkO, 11, txidfn);
            db3.put_block_undo_legacy(11, undoL);
            cache3.flush(hashO11, 11);
            auto resL = bip110::coin::reorg_disconnect_to_fork(cache3, db3, mock, hashN12, 288);
            expect("reorg over a legacy record == UNDO_LEGACY", resL == bip110::coin::ReorgResult::UNDO_LEGACY);
            expect("UNDO_LEGACY: CO still removed", !cache3.get_coin(CO, co));
            expect("UNDO_LEGACY: 0x44:0 not restored", !cache3.get_coin(SO, co));

            // A record bound to another block than the one being rolled back
            // (O11): never applied, the walk reports UNDO_MISMATCH.
            std::string p4 = "/tmp/bip110_kat_mismatch_" + std::to_string(::getpid());
            core::coin::UTXOViewDB db4(p4); db4.open();
            core::coin::UTXOViewCache cache4(&db4);
            cache4.add_coin(SO, core::coin::Coin(80000, OPScript{}, 9, false));
            db4.put_block_undo(11, cache4.connect_block(blkO, 11, txidfn, h_of(0x64)));
            cache4.flush(hashO11, 11);
            auto resM = bip110::coin::reorg_disconnect_to_fork(cache4, db4, mock, hashN12, 288);
            expect("reorg over another block's record == UNDO_MISMATCH",
                   resM == bip110::coin::ReorgResult::UNDO_MISMATCH);
            expect("UNDO_MISMATCH: CO untouched", cache4.get_coin(CO, co));
            expect("UNDO_MISMATCH: 0x44:0 not restored", !cache4.get_coin(SO, co));
        }
    }

    // ── (12) GAP5 XCHECK fee re-sum catches a tampered fee_total ─────────────
    std::printf("--- (12) GAP5 independent fee re-sum ---\n");
    {
        std::string path = "/tmp/bip110_kat_xchk_" + std::to_string(::getpid());
        core::coin::UTXOViewDB db(path); db.open();
        core::coin::UTXOViewCache utxo(&db);
        uint256 fund = h_of(0x88);
        utxo.add_coin(core::coin::Outpoint(fund, 0),
                      core::coin::Coin(200000, OPScript{}, 1, false));
        auto utxo_get = [&utxo](const core::coin::Outpoint& op, core::coin::Coin& c) -> bool {
            return utxo.get_coin(op, c);
        };

        // parent P: 200000 -> 150000 (fee 50000); child K: P:0 150000 -> 120000 (fee 30000).
        MutableTransaction P = mk_tx(fund, 0, 150000);
        uint256 ptxid = compute_txid(P);
        MutableTransaction K = mk_tx(ptxid, 0, 120000);
        auto ser = [](MutableTransaction& tx) {
            auto packed = pack(TX_WITH_WITNESS(tx));
            const unsigned char* p = reinterpret_cast<const unsigned char*>(packed.data());
            return std::vector<unsigned char>(p, p + packed.size());
        };
        std::vector<std::vector<unsigned char>> body = { ser(P), ser(K) };
        auto resum = bip110::stratum::xcheck_resum_fees(body, utxo_get, bip110::coin::BIP110_LIMITS);
        const uint64_t honest = 50000 + 30000;
        expect("xcheck re-sum resolves the honest fee (80000)", resum.has_value() && *resum == honest);
        expect("tampered fee_total (honest+1000) MISMATCHES the re-sum", !(resum && *resum == honest + 1000));

        // Unresolvable: child alone, parent neither decoded-earlier nor in view.
        std::vector<std::vector<unsigned char>> orphan = { ser(K) };
        auto ru = bip110::stratum::xcheck_resum_fees(orphan, utxo_get, bip110::coin::BIP110_LIMITS);
        expect("orphan child ⇒ re-sum unresolvable (nullopt)", !ru.has_value());
    }

    // ── (13) GAP3 SIGOPS: conservative cap + unit checks ─────────────────────
    std::printf("--- (13) GAP3 sigops accounting ---\n");
    {
        // A tx with 5000 OP_CHECKSIG in its own scriptPubKey: legacy count 5000,
        // ×4 = 20000 > 15900 budget ⇒ excluded "sigops-cap".
        std::vector<unsigned char> many(5000, 0xac);   // 5000× OP_CHECKSIG
        const uint256 S1 = h_of(0xC1), S2 = h_of(0xC2);
        std::vector<MempoolEntry> ps;
        {
            MempoolEntry e; e.tx = mk_tx_spk(CONFIRMED, 0, 1000, many);
            e.txid = S1; e.fee = 1000; e.weight = 400; e.fee_known = true; e.base_size = 100;
            ps.push_back(e);
        }
        {
            MempoolEntry e; e.tx = mk_tx_spk(CONFIRMED, 1, 1000, {0xac});  // 1× CHECKSIG
            e.txid = S2; e.fee = 2000; e.weight = 400; e.fee_known = true; e.base_size = 100;
            ps.push_back(e);
        }
        std::set<uint256> pt = { S1, S2 };
        AssemblyResult rs = assemble_block_txs(ps, pt, cap, synth_view);
        expect("sigop-heavy tx EXCLUDED (sigops-cap)", index_of(rs.txs, S1) == SIZE_MAX
               && has_exclusion(rs, S1, "sigops-cap"));
        expect("normal-sigop tx included", index_of(rs.txs, S2) != SIZE_MAX);

        // Unresolvable prevout script (confirmed-mature true but no script) ⇒
        // sigops-unresolvable.
        {
            const uint256 U = h_of(0xC5), UPAR = h_of(0xC6);
            std::vector<MempoolEntry> pu = { mk_entry(U, UPAR, 0, 1000, 400) };
            std::set<uint256> ptu = { U };
            ConfirmedInputView bad;
            bad.is_confirmed_mature = [UPAR](const uint256& h, uint32_t) { return h == UPAR; };
            bad.script_of = [](const uint256&, uint32_t)
                -> std::optional<std::vector<unsigned char>> { return std::nullopt; };
            AssemblyResult rub = assemble_block_txs(pu, ptu, cap, bad);
            expect("unresolvable prevout script ⇒ sigops-unresolvable",
                   index_of(rub.txs, U) == SIZE_MAX && has_exclusion(rub, U, "sigops-unresolvable"));
        }

        // Direct unit checks on the counter.
        expect("script_sigops: 3× CHECKSIG == 3",
               core::coin::sigops::script_sigops(std::vector<unsigned char>{0xac, 0xac, 0xac}, false) == 3);
        expect("script_sigops: bare CHECKMULTISIG inaccurate == 20",
               core::coin::sigops::script_sigops(std::vector<unsigned char>{0xae}, false) == 20);
        expect("script_sigops: OP_2 CHECKMULTISIG accurate == 2",
               core::coin::sigops::script_sigops(std::vector<unsigned char>{0x52, 0xae}, true) == 2);

        // P2SH sigops (Core CScript::GetSigOpCount(scriptSig)): the redeem
        // script is the LAST item a push-only scriptSig pushes; OP_0..OP_16
        // are pushes; any other opcode makes it count 0.
        using Bytes = std::vector<unsigned char>;
        auto push = [](const Bytes& d) {
            Bytes s;
            if (d.size() < 0x4c) s.push_back(static_cast<unsigned char>(d.size()));
            else { s.push_back(0x4c); s.push_back(static_cast<unsigned char>(d.size())); }
            s.insert(s.end(), d.begin(), d.end());
            return s;
        };
        const Bytes p2sh_spk = [] {
            Bytes s = {0xa9, 0x14};
            s.insert(s.end(), 20, 0x11);
            s.push_back(0x87);
            return s;
        }();
        auto spend = [](const Bytes& script_sig, std::vector<Bytes> witness = {}) {
            MutableTransaction tx = mk_tx(h_of(0xD0), 0, 1000);
            tx.vin[0].scriptSig = OPScript(script_sig.data(), script_sig.data() + script_sig.size());
            tx.vin[0].scriptWitness.stack = std::move(witness);
            return tx;   // one output with an empty script: no legacy sigops
        };
        auto cost_of = [&](const MutableTransaction& tx, const Bytes& spk) {
            return bip110::coin::sigops::tx_sigop_cost(
                tx, [spk](const uint256&, uint32_t) -> std::optional<Bytes> { return spk; });
        };
        const Bytes redeem20(20, 0xac);                               // 20 x CHECKSIG
        Bytes op1_redeem = {0x51};
        { const Bytes p = push(redeem20); op1_redeem.insert(op1_redeem.end(), p.begin(), p.end()); }
        Bytes redeem_op1 = push(redeem20);
        redeem_op1.push_back(0x51);
        Bytes nonpush = {0x76};
        { const Bytes p = push(redeem20); nonpush.insert(nonpush.end(), p.begin(), p.end()); }
        expect("P2SH: OP_1 <redeem 20 x CHECKSIG> counts the redeem script (80)",
               cost_of(spend(op1_redeem), p2sh_spk) == std::optional<uint32_t>(80));
        expect("P2SH: <redeem> OP_1 counts 0 (the last item is OP_1's, empty)",
               cost_of(spend(redeem_op1), p2sh_spk) == std::optional<uint32_t>(0));
        expect("P2SH: a scriptSig with a non-push opcode counts 0 (its legacy OP_DUP neither)",
               cost_of(spend(nonpush), p2sh_spk) == std::optional<uint32_t>(0));
        {
            Bytes wsh = {0x00, 0x20};
            wsh.insert(wsh.end(), 32, 0x22);
            const Bytes ws = {0xac, 0xac, 0xac};
            expect("P2SH-P2WSH: the witness script's sigops count unscaled (3)",
                   cost_of(spend(push(wsh), {Bytes(72, 0x30), ws}), p2sh_spk) == std::optional<uint32_t>(3));
        }
        {
            // Three candidates, each spending a P2SH coin with OP_1 <OP_0 OP_IF
            // 99 x CHECKMULTISIG OP_ENDIF>: 1,980 sigops x 4 = 7,920 each. The
            // budget (16,000 - 100) holds two; the third waits.
            Bytes heavy = {0x00, 0x63};
            heavy.insert(heavy.end(), 99, 0xae);
            heavy.push_back(0x68);
            Bytes sig = {0x51};
            { const Bytes p = push(heavy); sig.insert(sig.end(), p.begin(), p.end()); }
            std::vector<MempoolEntry> ph;
            std::set<uint256> pt;
            for (unsigned k = 0; k < 3; ++k) {
                MempoolEntry e;
                e.tx = mk_tx(h_of(0xD8 + k), 0, 1000);
                e.tx.vin[0].scriptSig = OPScript(sig.data(), sig.data() + sig.size());
                e.txid = h_of(0xE8 + k);
                e.fee = 5000 - k;
                e.weight = 800;
                e.fee_known = true;
                e.base_size = 200;
                ph.push_back(e);
                pt.insert(e.txid);
            }
            ConfirmedInputView v;
            v.is_confirmed_mature = [](const uint256&, uint32_t) { return true; };
            v.script_of = [p2sh_spk](const uint256&, uint32_t) -> std::optional<Bytes> { return p2sh_spk; };
            const AssemblyResult rh = assemble_block_txs(ph, pt, cap, v);
            std::printf("  [info] P2SH OP_1 template: %zu selected, sigop cost %u\n", rh.txs.size(),
                        static_cast<unsigned>(rh.total_sigop_cost));
            expect("P2SH OP_1 spends: two fit the sigop budget, the third does not",
                   rh.txs.size() == 2 && rh.total_sigop_cost == 2 * 7920
                   && index_of(rh.txs, h_of(0xEA)) == SIZE_MAX);
        }
    }

    // ── (14) GAP6 unpriceable naming ─────────────────────────────────────────
    std::printf("--- (14) GAP6 unpriceable naming ---\n");
    {
        // A mempool with no UTXO view: the tx cannot be priced (fee_known=false),
        // so it is unpriceable and reaches the exclusion ledger by name.
        Mempool pool;   // no utxo set
        MutableTransaction u = mk_tx(h_of(0xE1), 0, 500);
        pool.add_tx(u);                       // admitted, fee-unknown
        expect("unpriced_count() == 1", pool.unpriced_count() == 1);
        auto samp = pool.unpriced_sample(8);
        expect("unpriced_sample surfaces the unpriceable txid", samp.size() == 1);
    }

    // ── (15) STRUCTURAL CheckTransaction port — named-reason adversarial cases ─
    // The OPEN HOLE Fable proved: no structural tx validation existed between the
    // wire and the template. check_transaction() (Bitcoin Core consensus/
    // tx_check.cpp + coinbase mempool-reject) is the fail-closed floor. Assert the
    // EXACT Core error string for every shape.
    std::printf("--- (15) STRUCTURAL CheckTransaction (adversarial, named) ---\n");
    {
        std::string why;
        const uint256 op1h = h_of(0x51);
        const int64_t maxm = bip110::coin::BIP110_LIMITS.max_money;

        // A. WITHIN-TX DUP INPUT (CVE-2018-17144). PRE-FIX the pricer double-
        //    counts the coin ⇒ FABRICATED fee 2*100000-150000 = 50000.
        auto dup = mk_tx_multi({{op1h, 0}, {op1h, 0}}, {150000});
        expect("A dup-input REJECT bad-txns-inputs-duplicate",
               !check_transaction(dup, bip110::coin::BIP110_LIMITS, why) && why == "bad-txns-inputs-duplicate");
        // B. EMPTY VOUT. PRE-FIX priced fee = whole input (100000).
        auto evout = mk_tx_multi({{op1h, 0}}, {});
        expect("B empty-vout REJECT bad-txns-vout-empty",
               !check_transaction(evout, bip110::coin::BIP110_LIMITS, why) && why == "bad-txns-vout-empty");
        // C. EMPTY VIN.
        auto evin = mk_tx_multi({}, {1000});
        expect("C empty-vin REJECT bad-txns-vin-empty",
               !check_transaction(evin, bip110::coin::BIP110_LIMITS, why) && why == "bad-txns-vin-empty");
        // D. NEGATIVE OUTPUT — single, and hidden inside a netting {+X,-X} pair
        //    (per-output check precedes summation, so a negative cannot hide).
        auto negv = mk_tx_multi({{op1h, 0}}, {-1});
        expect("D negative-output REJECT bad-txns-vout-negative",
               !check_transaction(negv, bip110::coin::BIP110_LIMITS, why) && why == "bad-txns-vout-negative");
        auto netv = mk_tx_multi({{op1h, 0}}, {100000, -100000});
        expect("D netting {+X,-X} STILL REJECT bad-txns-vout-negative",
               !check_transaction(netv, bip110::coin::BIP110_LIMITS, why) && why == "bad-txns-vout-negative");
        // E. OVERFLOW — single > MAX_MONEY, and two below-cap summing above.
        auto over1 = mk_tx_multi({{op1h, 0}}, {maxm + 1});
        expect("E single>MAX_MONEY REJECT bad-txns-vout-toolarge",
               !check_transaction(over1, bip110::coin::BIP110_LIMITS, why) && why == "bad-txns-vout-toolarge");
        auto over2 = mk_tx_multi({{op1h, 0}}, {maxm - 10, 100});
        expect("E sum>MAX_MONEY REJECT bad-txns-txouttotal-toolarge",
               !check_transaction(over2, bip110::coin::BIP110_LIMITS, why) && why == "bad-txns-txouttotal-toolarge");
        // F. COINBASE-IN-MEMPOOL + prevout-null in a non-coinbase.
        auto cb = mk_tx_multi({{uint256::ZERO, 0xffffffff}}, {5000000000LL});
        cb.vin[0].scriptSig.m_data = std::vector<unsigned char>(10, 0x00);  // 2..100 bytes
        expect("F coinbase-in-mempool REJECT coinbase",
               !check_transaction(cb, bip110::coin::BIP110_LIMITS, why) && why == "coinbase");
        auto pnull = mk_tx_multi({{op1h, 0}, {uint256::ZERO, 0xffffffff}}, {1000});
        expect("F prevout-null (2-vin non-coinbase) REJECT bad-txns-prevout-null",
               !check_transaction(pnull, bip110::coin::BIP110_LIMITS, why) && why == "bad-txns-prevout-null");
        // G. OVERSIZE — base_size*4 > RDTS 800000 (base > 200000 bytes).
        auto big = mk_tx_multi({{op1h, 0}}, {1000});
        big.vin[0].scriptSig.m_data = std::vector<unsigned char>(250000, 0x00);
        expect("G oversize REJECT bad-txns-oversize",
               !check_transaction(big, bip110::coin::BIP110_LIMITS, why) && why == "bad-txns-oversize");
        // Sanity: an honest 1-in/1-out spend PASSES.
        auto honest = mk_tx_multi({{op1h, 0}}, {90000});
        expect("honest 1-in/1-out spend PASSES check_transaction",
               check_transaction(honest, bip110::coin::BIP110_LIMITS, why));
    }

    // ── (15b) PRODUCTION-PATH PROBE re-run (the exact shape Fable used) ───────
    // Drive the REAL Mempool::add_tx (+ add_parent_priced subscriber ordering) +
    // UTXOViewCache pricing with the two proven exploits. admitted=0, no
    // fabricated fee, and the assembled template stays coinbase-only.
    std::printf("--- (15b) PRODUCTION PATH probe: dup-input + empty-vout admitted=0 ---\n");
    {
        std::string path = "/tmp/bip110_kat_struct_" + std::to_string(::getpid());
        core::coin::UTXOViewDB db(path); db.open();
        core::coin::UTXOViewCache utxo(&db);
        uint256 fund = h_of(0x77);
        utxo.add_coin(core::coin::Outpoint(fund, 0),
                      core::coin::Coin(100000, OPScript{}, /*height*/1, /*coinbase*/false));
        Mempool pool; pool.set_utxo(&utxo); pool.set_tip_height(1000);

        // (a) within-tx dup input — PRE-FIX fabricated fee 2*100000-150000=50000.
        auto dup = mk_tx_multi({{fund, 0}, {fund, 0}}, {150000});
        pool.add_parent_priced(dup);                 // subscriber runs this FIRST
        bool dup_added = pool.add_tx(dup, &utxo);
        expect("(a) dup-input NOT admitted", !dup_added);
        // (b) empty vout — PRE-FIX priced fee = whole input (100000).
        auto evout = mk_tx_multi({{fund, 0}}, {});
        pool.add_parent_priced(evout);
        bool ev_added = pool.add_tx(evout, &utxo);
        expect("(b) empty-vout NOT admitted", !ev_added);

        expect("mempool empty after both probes (size==0)", pool.size() == 0);
        expect("mempool fees==0 (no fabricated fee)", pool.total_fees() == 0);

        auto ps = pool.snapshot_priced();
        auto pt = pool.all_txids();
        std::set<uint256> ids(pt.begin(), pt.end());
        ConfirmedInputView v;
        v.is_confirmed_mature = [&utxo](const uint256& h, uint32_t i) {
            core::coin::Outpoint o(h, i); core::coin::Coin c; return utxo.get_coin(o, c); };
        v.script_of = [&utxo](const uint256& h, uint32_t i)
            -> std::optional<std::vector<unsigned char>> {
            core::coin::Outpoint o(h, i); core::coin::Coin c;
            if (!utxo.get_coin(o, c)) return std::nullopt; return c.scriptPubKey.m_data; };
        AssemblyResult rr = assemble_block_txs(ps, ids, 799000, v);
        std::printf("PROBE: dup_added=%d empty_added=%d pool=%zu fees=%llu template_txs=%zu\n",
                    (int)dup_added, (int)ev_added, pool.size(),
                    (unsigned long long)pool.total_fees(), rr.txs.size());
        expect("template txcount stays coinbase-only (0 selected txs)", rr.txs.size() == 0);
    }

    // ── (16) BELT-AND-SUSPENDERS (each independent of add_tx) ─────────────────
    std::printf("--- (16) BELT: assembler self-conflict (bypasses add_tx) ---\n");
    {
        // A priced entry (fee_known=true, the set_tx_fee/test path) whose OWN vin
        // lists an outpoint twice. is_safe marks it self-conflict ⇒ excluded, and
        // the global uniqueness sweep proves no outpoint repeats.
        const uint256 SC = h_of(0x71);
        MempoolEntry e;
        e.tx = mk_tx_multi({{CONFIRMED, 7}, {CONFIRMED, 7}}, {1000});
        e.txid = SC; e.fee = 5000; e.weight = 400; e.fee_known = true; e.base_size = 100;
        std::vector<MempoolEntry> ps = { e };
        std::set<uint256> pt = { SC };
        AssemblyResult r = assemble_block_txs(ps, pt, cap, synth_view);
        expect("self-conflict tx EXCLUDED from template", index_of(r.txs, SC) == SIZE_MAX);
        expect("self-conflict tx named self-conflict", has_exclusion(r, SC, "self-conflict"));
        std::set<std::pair<uint256, uint32_t>> ops; bool uniq = true;
        for (const auto& t : r.txs)
            for (const auto& vin : t.tx.vin)
                if (!ops.insert({vin.prevout.hash, vin.prevout.index}).second) uniq = false;
        expect("no repeated outpoint in assembled set", uniq);
    }

    std::printf("--- (16b) BELT: serve_xcheck structural floor + template-wide dup ---\n");
    {
        std::string path = "/tmp/bip110_kat_xbelt_" + std::to_string(::getpid());
        core::coin::UTXOViewDB db(path); db.open();
        core::coin::UTXOViewCache utxo(&db);
        uint256 fund  = h_of(0x88);
        uint256 fund2 = h_of(0x89);
        utxo.add_coin(core::coin::Outpoint(fund, 0),  core::coin::Coin(200000, OPScript{}, 1, false));
        utxo.add_coin(core::coin::Outpoint(fund2, 0), core::coin::Coin(200000, OPScript{}, 1, false));
        auto utxo_get = [&utxo](const core::coin::Outpoint& op, core::coin::Coin& c) -> bool {
            return utxo.get_coin(op, c); };
        auto ser = [](bip110::coin::MutableTransaction tx) {
            auto packed = pack(TX_WITH_WITNESS(tx));
            const unsigned char* p = reinterpret_cast<const unsigned char*>(packed.data());
            return std::vector<unsigned char>(p, p + packed.size()); };

        // (i) within-tx dup — caught by the template-wide seen-outpoint set.
        auto dupb = mk_tx_multi({{fund, 0}, {fund, 0}}, {150000});
        expect("xcheck within-tx-dup body ⇒ nullopt",
               !bip110::stratum::xcheck_resum_fees({ ser(dupb) }, utxo_get, bip110::coin::BIP110_LIMITS).has_value());
        // (ii) two txs spending the same outpoint — across-tx double-spend.
        auto s1 = mk_tx_multi({{fund, 0}}, {150000});
        auto s2 = mk_tx_multi({{fund, 0}}, {140000});
        expect("xcheck across-tx double-spend body ⇒ nullopt",
               !bip110::stratum::xcheck_resum_fees({ ser(s1), ser(s2) }, utxo_get, bip110::coin::BIP110_LIMITS).has_value());
        // (iii) empty-vout — structural floor (pre-fix priced fee=value_in, PASSED).
        auto eb = mk_tx_multi({{fund, 0}}, {});
        expect("xcheck empty-vout body ⇒ nullopt",
               !bip110::stratum::xcheck_resum_fees({ ser(eb) }, utxo_get, bip110::coin::BIP110_LIMITS).has_value());
        // Control: two DISTINCT-outpoint honest txs re-sum fine (50000+20000).
        auto h1 = mk_tx_multi({{fund, 0}},  {150000});
        auto h2 = mk_tx_multi({{fund2, 0}}, {180000});
        auto rok = bip110::stratum::xcheck_resum_fees({ ser(h1), ser(h2) }, utxo_get, bip110::coin::BIP110_LIMITS);
        expect("xcheck honest distinct-outpoint pair re-sums (70000)", rok.has_value() && *rok == 70000);
    }

    // ── (7) stratum latency refresh ──────────────────────────────────────
    {
        auto params = bip110::coin::BTCChainParams::mainnet();
        bip110::coin::HeaderChain chain(params);
        bip110::stratum::Bip110WorkSource ws(
            chain, /*is_testnet=*/false,
            [](const std::vector<unsigned char>&, uint32_t) { return true; });

        core::stratum::WorkerInfo info;
        info.username    = "bc1qexampleaddr.r14";
        info.worker_name = "r14";
        info.rtt_ms      = 90.4;   // sampled at authorize
        ws.register_stratum_worker("sess-1", info);
        expect("rtt: authorize-time sample registered (90.4)",
               ws.snapshot_stratum_workers().at("sess-1").rtt_ms == 90.4);

        ws.update_stratum_worker_rtt("sess-1", 23.1);
        expect("rtt: submit-time sample replaces the connect-time one (23.1)",
               ws.snapshot_stratum_workers().at("sess-1").rtt_ms == 23.1);

        ws.update_stratum_worker("sess-1", 1.0e12, 0.0, 16.0, 4, 0, 0);
        expect("rtt: share-stats update leaves the fresh RTT alone",
               ws.snapshot_stratum_workers().at("sess-1").rtt_ms == 23.1);

        ws.update_stratum_worker_rtt("sess-unknown", 5.0);
        expect("rtt: unknown session dropped, never inserted",
               ws.snapshot_stratum_workers().count("sess-unknown") == 0);

        ws.unregister_stratum_worker("sess-1");
        expect("rtt: registry empty after unregister", ws.snapshot_stratum_workers().empty());
    }

    // ── (17) empty share chain: a mineable, coinbase-only job ────────────────
    ec::empty_chain_work();

    // ── (18) a stratum submit mints the genesis share (production seams) ─────
    // With the default donation (0.5% -> 328), then with --give-author 0.1 (66).
    expect("(18) the default 0.5 is 328, --give-author 0.1 is 66",
           core::donation_percent_to_u16(core::kAuthorFeeDefaultPct) == 328
               && core::donation_percent_to_u16(0.1) == 66);
    mint::genesis_mint(core::donation_percent_to_u16(core::kAuthorFeeDefaultPct), /*rounds=*/true);
    mint::genesis_mint(core::donation_percent_to_u16(0.1), /*rounds=*/false);

    // ── (19) sharechain jobs wait for the login; a share carries its job's payout
    pa::jobs_wait_for_login();

    // ── (20) relayed transactions in the template (bip110_relay_template_kat.cpp)
    g_fail += run_relay_template_kat();

    // ── (21) finality in the template's block (bip110_template_finality_kat.cpp)
    g_fail += run_template_finality_kat();

    // ── (22) round segments of found blocks (bip110_round_split_kat.cpp)
    g_fail += run_round_split_kat();
    // ── (22) the node's own orphan/DOA report (bip110_stale_info_kat.cpp) ─────
    g_fail += run_stale_info_kat();
    // ── (24) a block solved by a share of the pool (bip110_found_block_kat.cpp)
    g_fail += run_found_block_kat();

    std::printf("%s\n", g_fail == 0 ? "bip110_m3_serving_kat PASS" : "bip110_m3_serving_kat FAIL");
    return g_fail == 0 ? 0 : 1;
}
