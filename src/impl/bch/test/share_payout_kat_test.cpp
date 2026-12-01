// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// share_payout_kat_test.cpp -- the stratum share arm pays the job's payout.
//
// Work source:
//   NoJobWithoutAPayout: the session-hygiene profile (handshake deadline,
//     idle backstop, keepalive); the work source requires the atomic job snapshot; a
//     per-connection coinbase for an empty payout is none (no job); one for a
//     payout carries the header of the chain it was built on (BIP34 height in
//     coinb1 == snapshot height, prevhash == the chain's block at height-1,
//     curtime the build time).
//   ShareCarriesTheJobsPayout: a share for a job that committed to payout A is
//     minted for A while the submitting login is B.
//   EmptyJobPayoutMintsNoShare / NoCommittedPayoutMintsNoShare: a job with an
//     empty payout, or with none, mints no share, whatever the login.
//   WonBlockPaysTheJobsPayout: a won block (job committed to A, login B) is
//     header || 1 || coinb1 en1 en2 coinb2 with the job's header fields, its
//     share is minted for A and the found-block record names A.
//   NodeOwnerFeeAtSubmit: with a node-owner fee, each share is minted for the
//     identity its job's coinbase pays (owner or miner), both occurring.
// Through a real core::StratumServer on 127.0.0.1:
//   ServerNoJobBeforeAuthorize: a subscribed session is sent no job until it
//     authorizes; then a job paying its address. An empty login is refused.
//   ServerSessionsKeepTheirOwnPayouts: two sessions (A, B) submit interleaved,
//     each share pays its own session's job; after one session re-authorizes
//     as B, a share on its earlier job still pays A, one on its new job B.
// Data is synthetic; no chain data is read.
//
// Rides the allowlisted bch_g2_block_assembly_roundtrip_test executable (its
// main() calls run_share_payout_checks()).
// ---------------------------------------------------------------------------

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <nlohmann/json.hpp>

#include <btclibs/util/strencodings.h>
#include <core/address_utils.hpp>
#include <core/stratum_server.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>

#include "../address_encoding.hpp"
#include "../coin/bchn_anchor_record.hpp"
#include "../coin/header_chain.hpp"
#include "../coin/mempool.hpp"
#include "../stratum/work_source.hpp"
#include "synthetic_chain.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ share_payout_kat_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

using Rec   = bch::coin::BchnAnchorRecord;
using Bytes = std::vector<unsigned char>;

// Mainnet legacy P2PKH addresses (BCH's own version byte 0x00).
constexpr const char* kAddrA = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
constexpr const char* kAddrB = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
constexpr uint32_t kEasyBits = 0x2100ffffu;   // every digest clears it

Bytes p2pkh(uint8_t tag)
{
    Bytes s{0x76, 0xa9, 0x14};
    for (int i = 0; i < 20; ++i)
        s.push_back(static_cast<unsigned char>(tag + i));
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

Bytes script_of(const char* addr) { return core::address_to_script(addr); }

bool contains(const Bytes& hay, const Bytes& needle)
{
    return !needle.empty() && std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end();
}

uint32_t u32le(const Bytes& b, size_t at)
{
    return uint32_t(b[at]) | uint32_t(b[at + 1]) << 8 | uint32_t(b[at + 2]) << 16 | uint32_t(b[at + 3]) << 24;
}

// The BIP34 height pushed first in the coinbase scriptSig: coinb1 is
// version(4) vin-count(1) prevout(36) scriptSig-length(1) push-length(1) height.
uint32_t bip34_height(const std::string& coinb1)
{
    const Bytes b = ParseHex(coinb1);
    if (b.size() < 43 || b[42] == 0 || b[42] > 4 || b.size() < 43u + b[42])
        return 0;
    uint32_t h = 0;
    for (unsigned i = 0; i < b[42]; ++i)
        h |= uint32_t(b[43 + i]) << (8 * i);
    return h;
}

struct Rig {
    bch::coin::HeaderChain chain{bch::test::minable_params(
        Rec::height, uint256S(std::string(Rec::hash)), Rec::time, Rec::mediantime)};
    bch::coin::Mempool mempool;
    std::shared_ptr<bch::stratum::BCHWorkSource> ws;
    std::mutex mu;
    std::vector<Bytes> minted;                    // the payout of each share
    std::vector<Bytes> minted_job_payouts;        // and its job's committed payout
    std::vector<Bytes> blocks;                    // each won block's bytes
    std::vector<std::string> found_miners;        // each found-block record's miner
    Rig()
    {
        CHECK(chain.init());
        const uint32_t first = static_cast<uint32_t>(std::time(nullptr)) - 60 - 9 * 600;
        const auto blks = bch::test::synth_chain(chain.params(), Rec::height,
                                                 uint256S(std::string(Rec::hash)), Rec::time,
                                                 10, 600, /*salt=*/21, first);
        chain.add_headers(bch::test::headers_of(blks));
        ws = std::make_shared<bch::stratum::BCHWorkSource>(
            chain, mempool, /*is_testnet=*/false,
            [this](const std::vector<unsigned char>& block, uint32_t) {
                std::lock_guard<std::mutex> l(mu);
                blocks.push_back(block);
                return true;
            });
        ws->set_create_share_fn([this](const std::vector<unsigned char>&, const std::vector<uint8_t>&,
                                       const core::stratum::JobSnapshot& job,
                                       const std::vector<unsigned char>& payout) -> uint256 {
            std::lock_guard<std::mutex> l(mu);
            minted.push_back(payout);
            minted_job_payouts.push_back(job.payout_script);
            return uint256(uint64_t(minted.size()));
        });
        ws->set_on_found_block_fn([this](uint32_t, const uint256&, const std::string& miner, bool) {
            std::lock_guard<std::mutex> l(mu);
            found_miners.push_back(miner);
        });
    }
};

// A job whose share target every digest clears and whose block target none
// does: each submit is a share.
core::stratum::JobSnapshot share_job(bool has_payout, Bytes payout)
{
    core::stratum::JobSnapshot j;
    j.coinb1        = "01000000";
    j.coinb2        = "00000000";
    j.gbt_prevhash  = std::string(64, '0');
    j.nbits         = "1e0fffff";
    j.version       = 0x20000000u;
    j.share_bits    = kEasyBits;
    j.block_nbits   = "03000001";
    j.subsidy       = 312500000ULL;
    j.has_payout    = has_payout;
    j.payout_script = std::move(payout);
    return j;
}

// The job core builds from a per-connection coinbase (its frozen header).
core::stratum::JobSnapshot job_from(const core::stratum::CoinbaseResult& cbr, const Bytes& payout,
                                    const char* block_nbits)
{
    core::stratum::JobSnapshot j;
    j.coinb1          = cbr.coinb1;
    j.coinb2          = cbr.coinb2;
    j.merkle_branches = cbr.snapshot.merkle_branches;
    j.tx_data         = cbr.snapshot.tx_data;
    j.gbt_prevhash    = cbr.snapshot.gbt_prevhash;
    j.version         = cbr.snapshot.header_version;
    j.nbits           = cbr.snapshot.block_nbits_hex;
    j.block_nbits     = block_nbits;
    j.share_bits      = kEasyBits;
    j.subsidy         = cbr.snapshot.subsidy;
    j.has_payout      = true;
    j.payout_script   = payout;
    return j;
}

bool submit(Rig& r, const char* username, const char* job_id, const core::stratum::JobSnapshot& job,
            const char* nonce = "00000000", const std::string& en1 = "00000000")
{
    const auto res = r.ws->mining_submit(username, job_id, en1, "00000000",
                                         "60000000", nonce, "rid", {}, &job);
    return res.is_boolean() && res.get<bool>();
}

void NoJobWithoutAPayout()
{
    Rig r;
    const auto& cfg = r.ws->get_stratum_config();
    CHECK(cfg.require_job_snapshot);
    // Session hygiene: a session that never authorizes is closed.
    CHECK(cfg.handshake_timeout_sec == 30);
    CHECK(cfg.session_idle_timeout_sec == 1800);
    CHECK(cfg.tcp_keepalive_enabled);   // idle reaper spares authorized sessions
    CHECK(cfg.max_write_queue_depth == 256);
    const auto none = r.ws->build_connection_coinbase(uint256(), "deadbeef", {}, {});
    CHECK(none.coinb1.empty() && !none.snapshot.has_header);   // no job before authorize

    const uint32_t t0 = static_cast<uint32_t>(std::time(nullptr));
    const auto cbr = r.ws->build_connection_coinbase(uint256(), "deadbeef", p2pkh(0x10), {});
    const uint32_t t1 = static_cast<uint32_t>(std::time(nullptr));
    CHECK(!cbr.coinb1.empty() && cbr.snapshot.has_header);
    // The header fields against the coinbase itself and the chain, not a
    // re-fetch of the same template.
    CHECK(cbr.snapshot.height == r.chain.height() + 1);
    CHECK(cbr.snapshot.height == bip34_height(cbr.coinb1));
    const auto parent = r.chain.get_header_by_height(cbr.snapshot.height - 1);
    CHECK(parent.has_value());
    if (parent)
        CHECK(cbr.snapshot.gbt_prevhash == parent->block_hash.GetHex());
    CHECK(t0 <= cbr.snapshot.curtime && cbr.snapshot.curtime <= t1);
    const auto tmpl = r.ws->get_current_work_template();
    CHECK(cbr.snapshot.curtime >= static_cast<uint32_t>(tmpl.value("mintime", int64_t{0})));
    CHECK(cbr.snapshot.block_nbits_hex == tmpl.value("bits", std::string()));
    CHECK(cbr.snapshot.header_version == static_cast<uint32_t>(tmpl.value("version", 0)));
}

void ShareCarriesTheJobsPayout()
{
    Rig r;
    const auto a = p2pkh(0x20);
    // The job committed to A; the session has re-authorized as kAddrB.
    CHECK(submit(r, kAddrB, "job-a", share_job(true, a)));
    CHECK(r.minted.size() == 1 && r.minted[0] == a);
}

void EmptyJobPayoutMintsNoShare()
{
    Rig r;
    CHECK(submit(r, kAddrA, "job-empty", share_job(true, {})));
    CHECK(r.minted.empty());
}

void NoCommittedPayoutMintsNoShare()
{
    Rig r;
    // Flagged as no committed payout, whatever script it holds.
    CHECK(submit(r, kAddrA, "job-none", share_job(false, p2pkh(0x40))));
    CHECK(r.minted.empty());
}

void WonBlockPaysTheJobsPayout()
{
    Rig r;
    const Bytes a = script_of(kAddrA);
    CHECK(a.size() == 25);
    const std::string en1 = "00000000", en2 = "00000000";
    const auto cbr = r.ws->build_connection_coinbase(uint256(), en1, a, {});
    CHECK(!cbr.coinb1.empty());
    const auto job = job_from(cbr, a, "2100ffff");   // every digest is a block
    CHECK(submit(r, kAddrB, "job-won", job));

    CHECK(r.minted.size() == 1 && r.minted[0] == a);
    CHECK(r.found_miners.size() == 1);
    if (r.found_miners.size() == 1) {
        CHECK(r.found_miners[0] == core::script_to_address(a, false, false));
        CHECK(r.found_miners[0] != kAddrB);
    }
    CHECK(r.blocks.size() == 1);
    if (r.blocks.size() != 1)
        return;
    const Bytes& blk = r.blocks[0];
    const Bytes cb = ParseHex(job.coinb1 + en1 + en2 + job.coinb2);
    CHECK(blk.size() == 80 + 1 + cb.size());
    if (blk.size() != 80 + 1 + cb.size())
        return;
    CHECK(u32le(blk, 0) == job.version);
    Bytes prev = ParseHex(job.gbt_prevhash);
    std::reverse(prev.begin(), prev.end());
    CHECK(std::equal(prev.begin(), prev.end(), blk.begin() + 4));
    CHECK(u32le(blk, 72) == static_cast<uint32_t>(std::stoul(job.nbits, nullptr, 16)));
    CHECK(blk[80] == 1);                                       // the coinbase only
    CHECK(std::equal(cb.begin(), cb.end(), blk.begin() + 81)); // coinb1 en1 en2 coinb2
    CHECK(contains(cb, a));
}

void NodeOwnerFeeAtSubmit()
{
    Rig r;
    const Bytes a = p2pkh(0x20), owner = p2pkh(0x90);
    r.ws->set_node_owner_fee(50.0, owner);
    int to_owner = 0, to_miner = 0;
    for (int i = 0; i < 24; ++i) {
        char en1[9];
        std::snprintf(en1, sizeof en1, "%08x", i);
        const auto cbr = r.ws->build_connection_coinbase(uint256(), en1, a, {});
        const auto job = job_from(cbr, a, "03000001");
        const size_t before = r.minted.size();
        CHECK(submit(r, kAddrA, "job-fee", job, "00000000", en1));
        CHECK(r.minted.size() == before + 1);
        if (r.minted.size() != before + 1)
            continue;
        const Bytes& m = r.minted.back();
        // The payout outputs precede the extranonce (it sits in the last,
        // commitment output): they are in coinb1.
        const Bytes outs = ParseHex(cbr.coinb1 + cbr.coinb2);
        CHECK(m == a || m == owner);
        // The share is minted for the identity its job's coinbase pays.
        CHECK(contains(outs, m));
        CHECK(!contains(outs, m == a ? owner : a));
        (m == owner ? to_owner : to_miner)++;
    }
    CHECK(to_owner > 0 && to_miner > 0);
}

// ── Through a real core::StratumServer ────────────────────────────────────

uint16_t free_port()
{
    boost::asio::io_context io;
    boost::asio::ip::tcp::acceptor acc(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
    return acc.local_endpoint().port();
}

struct Client {
    int fd = -1;
    std::string buf;
    std::vector<nlohmann::json> notifies;   // every mining.notify params array
    explicit Client(uint16_t port)
    {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof sa) != 0) {
            ::close(fd);
            fd = -1;
        }
        struct timeval tv{0, 50000};
        if (fd >= 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    ~Client()
    {
        if (fd >= 0)
            ::close(fd);
    }
    void send(const nlohmann::json& j)
    {
        const std::string line = j.dump() + "\n";
        (void)::send(fd, line.data(), line.size(), MSG_NOSIGNAL);
    }
    // Reads for up to `ms`; returns the response with `id` if seen.
    std::optional<nlohmann::json> pump(int ms, int id = -1)
    {
        std::optional<nlohmann::json> resp;
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < until) {
            size_t nl;
            while ((nl = buf.find('\n')) != std::string::npos) {
                const std::string line = buf.substr(0, nl);
                buf.erase(0, nl + 1);
                nlohmann::json j;
                try { j = nlohmann::json::parse(line); } catch (...) { continue; }
                if (j.contains("method") && j["method"] == "mining.notify" && j["params"].is_array())
                    notifies.push_back(j["params"]);
                if (id >= 0 && j.contains("id") && j["id"].is_number() && j["id"].get<int>() == id)
                    resp = j;
            }
            if (resp)
                return resp;
            char tmp[16384];
            const ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
            if (n > 0)
                buf.append(tmp, static_cast<size_t>(n));
            if (n == 0)
                break;
        }
        return resp;
    }
    bool wait_notify(size_t count, int ms = 3000)
    {
        for (int i = 0; i < ms / 100 && notifies.size() < count; ++i)
            pump(100);
        return notifies.size() >= count;
    }
};

bool ok(const std::optional<nlohmann::json>& r)
{
    return r && (*r)["result"].is_boolean() && (*r)["result"].get<bool>();
}

struct ServerRig {
    Rig rig;
    boost::asio::io_context ioc;
    std::optional<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>> guard;
    std::unique_ptr<core::StratumServer> srv;
    std::thread io;
    uint16_t port = 0;
    ServerRig()
    {
        const auto acc = bch::address_acceptance(false, false);
        rig.ws->set_payout_acceptance(acc.p2pkh_versions, acc.p2sh_versions, acc.bech32_hrps);
        rig.ws->set_share_target(kEasyBits, kEasyBits);
        port = free_port();
        guard.emplace(boost::asio::make_work_guard(ioc));
        srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, rig.ws);
        srv->start();
        io = std::thread([this] { ioc.run(); });
    }
    ~ServerRig()
    {
        std::promise<void> done;
        boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
        done.get_future().wait();
        guard.reset();
        ioc.stop();
        io.join();
    }
};

struct Session {
    Client c;
    std::string en1;
    int en2_size = 4;
    int next_id = 10;
    explicit Session(uint16_t port) : c(port) {}
    bool subscribe()
    {
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        const auto r = c.pump(2000, 1);
        if (!r || !(*r)["result"].is_array())
            return false;
        en1 = (*r)["result"][1].get<std::string>();
        en2_size = (*r)["result"][2].get<int>();
        return true;
    }
    std::optional<nlohmann::json> authorize(const std::string& login)
    {
        const int id = next_id++;
        c.send({{"id", id}, {"method", "mining.authorize"}, {"params", {login, "x"}}});
        return c.pump(2000, id);
    }
    // Submits one share on `notify` (a mining.notify params array).
    bool submit(ServerRig& s, const nlohmann::json& notify, const std::string& login, unsigned salt)
    {
        const std::string job_id = notify[0].get<std::string>();
        const std::string coinb1 = notify[2].get<std::string>(), coinb2 = notify[3].get<std::string>();
        std::vector<std::string> branches;
        for (const auto& b : notify[4])
            branches.push_back(b.get<std::string>());
        const uint32_t version = static_cast<uint32_t>(std::stoul(notify[5].get<std::string>(), nullptr, 16));
        const std::string nbits = notify[6].get<std::string>(), ntime = notify[7].get<std::string>();
        char en2buf[17];
        std::snprintf(en2buf, sizeof en2buf, "%0*x", en2_size * 2, salt);
        const std::string en2 = en2buf;
        const std::string prev = s.rig.chain.tip()->block_hash.GetHex();
        const double need = chain::target_to_difficulty(chain::bits_to_target(kEasyBits));
        std::string nonce;
        for (uint32_t k = 0; k < 2000 && nonce.empty(); ++k) {
            char nb[9];
            std::snprintf(nb, sizeof nb, "%08x", k);
            if (s.rig.ws->compute_share_difficulty(coinb1, coinb2, en1, en2, ntime, nb, version, prev, nbits,
                                                   branches) >= need)
                nonce = nb;
        }
        if (nonce.empty())
            return false;
        const int id = next_id++;
        c.send({{"id", id}, {"method", "mining.submit"}, {"params", {login, job_id, en2, ntime, nonce}}});
        return ok(c.pump(3000, id));
    }
};

std::string hex(const Bytes& b) { return HexStr(std::span<const unsigned char>(b.data(), b.size())); }

void ServerNoJobBeforeAuthorize()
{
    ServerRig s;
    Session m(s.port);
    CHECK(m.c.fd >= 0);
    CHECK(m.subscribe());
    m.c.pump(1500);
    CHECK(m.c.notifies.empty());   // subscribed, not authorized: no job
    CHECK(ok(m.authorize(kAddrA)));
    CHECK(m.c.wait_notify(1));
    if (!m.c.notifies.empty())
        CHECK(m.c.notifies.back()[2].get<std::string>().find(hex(script_of(kAddrA))) != std::string::npos);

    Session e(s.port);
    CHECK(e.subscribe());
    CHECK(!ok(e.authorize("")));   // no payout: refused
    e.c.pump(1200);
    CHECK(e.c.notifies.empty());
}

void ServerSessionsKeepTheirOwnPayouts()
{
    ServerRig s;
    Session s1(s.port), s2(s.port);
    CHECK(s1.subscribe() && s2.subscribe());
    CHECK(ok(s1.authorize(kAddrA)));
    CHECK(ok(s2.authorize(kAddrB)));
    CHECK(s1.c.wait_notify(1) && s2.c.wait_notify(1));
    if (s1.c.notifies.empty() || s2.c.notifies.empty())
        return;
    const auto j1 = s1.c.notifies.back(), j2 = s2.c.notifies.back();
    const Bytes a = script_of(kAddrA), b = script_of(kAddrB);

    CHECK(s1.submit(s, j1, kAddrA, 1));
    CHECK(s2.submit(s, j2, kAddrB, 2));
    CHECK(s1.submit(s, j1, kAddrA, 3));
    CHECK(s2.submit(s, j2, kAddrB, 4));
    // s1 re-authorizes as B: its earlier job still pays A, its new job B.
    const size_t seen = s1.c.notifies.size();
    CHECK(ok(s1.authorize(kAddrB)));
    CHECK(s1.c.wait_notify(seen + 1));
    const auto j1b = s1.c.notifies.back();
    CHECK(j1b[0] != j1[0]);
    CHECK(s1.submit(s, j1, kAddrB, 5));
    CHECK(s1.submit(s, j1b, kAddrB, 6));

    std::lock_guard<std::mutex> l(s.rig.mu);
    const std::vector<Bytes> want{a, b, a, b, a, b};
    CHECK(s.rig.minted == want);
    CHECK(s.rig.minted_job_payouts == want);
}

} // namespace

int run_share_payout_checks()
{
    failures = 0;
    NoJobWithoutAPayout();
    ShareCarriesTheJobsPayout();
    EmptyJobPayoutMintsNoShare();
    NoCommittedPayoutMintsNoShare();
    WonBlockPaysTheJobsPayout();
    NodeOwnerFeeAtSubmit();
    ServerNoJobBeforeAuthorize();
    ServerSessionsKeepTheirOwnPayouts();
    if (failures == 0)
        std::cout << "share_payout_kat_test: ALL PASS\n";
    else
        std::cerr << "share_payout_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
