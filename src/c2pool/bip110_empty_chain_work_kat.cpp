// SPDX-License-Identifier: AGPL-3.0-or-later
//
// bip110_empty_chain_work_kat — the work a miner gets from a BIP-110 node with
// the share chain on (--bip110-sharechain), an EMPTY share chain, and mempool
// tx-serving on, both with and without a priced tx in the mempool.
//
// Network-free: a regtest-shaped header chain at its genesis tip (pow_limit
// raised to difficulty 1, so a share is not a block), the real Mempool +
// UTXOViewCache pricing path with one priced spend, an EMPTY ShareTracker
// behind the PPLNS producer (as main_bip110 wires it), and a real
// core::StratumServer on 127.0.0.1 that a test client subscribes and logs in to.
//
// A job is MINEABLE when the work source can find the header freeze for the
// coinb1 the miner received: then compute_share_difficulty() of a submit is > 0
// and the work can become a share or a block.
//
//   [A] nothing priced in the mempool: the miner gets a mineable job.
//   [B] one priced tx in the mempool: what build_connection_coinbase returns on
//       the sharechain path, and what the miner receives. The work source sets
//       require_job_snapshot, so the core suppresses a refused job (no stub
//       coinbase is sent) and retries it every second.
//   [WANT] the property the lane needs: with a priced tx in the mempool the
//       miner still gets a mineable job. These checks FAIL while the
//       sharechain job refuses tx-bearing templates.

#include <impl/bip110/coin/header_chain.hpp>
#include <impl/bip110/coin/mempool.hpp>
#include <impl/bip110/coin/transaction.hpp>
#include <impl/bip110/params.hpp>
#include <impl/bip110/pool/config_pool.hpp>
#include <impl/bip110/pool/share_tracker.hpp>
#include <impl/bip110/stratum/work_source.hpp>

#include <core/coin/utxo_view_cache.hpp>
#include <core/coin/utxo_view_db.hpp>
#include <core/address_utils.hpp>
#include <core/stratum_server.hpp>
#include <core/uint256.hpp>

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
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_fail = 0;
int g_want_fail = 0;

void expect(const std::string& what, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what.c_str());
    if (!ok) ++g_fail;
}

// A target property not met today: reported, counted apart.
void want(const std::string& what, bool ok)
{
    std::printf("  [%s] [WANT] %s\n", ok ? "PASS" : "FAIL", what.c_str());
    if (!ok) ++g_want_fail;
}

uint256 h_of(unsigned byte)
{
    uint256 u;
    std::memset(u.data(), 0, 32);
    u.data()[0] = static_cast<unsigned char>(byte);
    return u;
}

bip110::coin::MutableTransaction mk_tx(const uint256& prev, uint32_t idx, int64_t value)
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

} // namespace

int main()
{
    std::printf("bip110_empty_chain_work_kat: work on an empty share chain, mempool serving on\n");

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
        expect("[B] priced tx admitted", pool.add_tx(mk_tx(funding, 0, 90000), &utxo));
        expect("[B] mempool fee known (10000 sat)", pool.total_fees() == 10000);
        int mints = 0;
        auto ws = make_ws(&pool, mints);
        const auto cbr = ws->build_connection_coinbase(uint256::ZERO, "00000000", {}, {});
        std::printf("      build_connection_coinbase coinb1=%zu hex chars held=%d\n", cbr.coinb1.size(),
                    cbr.held ? 1 : 0);
        const Session s = run_session(ws, login);
        expect("[B] miner authorized", s.authorized);
        want("[B] miner received a job (mining.notify)", s.notify.has_value());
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
        want("[B] the job is mineable with a priced tx in the mempool (difficulty > 0)", d > 0.0);
        want("[B] the sharechain job is coinbase-only (no merkle branches)",
             s.notify && s.notify->size() >= 9 && (*s.notify)[4].is_array() && (*s.notify)[4].empty());
    }

    std::error_code ec;
    std::filesystem::remove_all(db_path, ec);

    if (g_fail == 0 && g_want_fail == 0) {
        std::printf("RESULT: PASS\n");
        return 0;
    }
    std::printf("RESULT: FAIL — %d check(s), %d [WANT] property(ies) not met.\n", g_fail, g_want_fail);
    return 1;
}
