// SPDX-License-Identifier: AGPL-3.0-or-later
//
// bip110_stale_info_kat.cpp -- (22) of bip110_m3_serving_kat: the BIP110
// node's own orphan/DOA report in the shares it mints (share_info stale_info,
// p2pool work.py get_work).
//
//   [22a] the next-job table: orphan when an unannounced orphan exists, else
//         doa when an unannounced DOA exists, else none; 0 / 253 / 254;
//   [22b] the ledger over a chain: a minted share on the best chain, above the
//         best share (election pending), off it, pruned, settled deep;
//   [22c] DOA: the job's previous block differs from the current one;
//   [22d] a real Node behind a real StratumServer, with the production seams
//         (job_ref_hash / mint_submitted_share) and one ledger: the chain's
//         first share R; a second solve on no share makes no share, the chain
//         and the ledger stay as they are; two shares A and B on R; a job on B
//         announces orphan (253), commits it in the ref, and the share minted
//         from it carries it; the next job, on that share, announces nothing;
//   [22f] the byte is the job's: a job taken on D announces nothing; the node
//         then mints E beside D, so a job built on D now announces orphan; the
//         share minted from the first job still carries the job's byte (0);
//   [22g] a peer accepts the node's shares: the share hash a peer rebuilds from
//         the share's fields through the hash link (share_init_verify, PoW
//         included) is the mined hash, and the generation tx a peer rebuilds is
//         the mined coinbase; both hold only when the share's stale_info is the
//         byte the job's ref committed (C carries 253, F carries 0);
//   [22e] main_bip110 hands the ledger to both seams, reads DOA from the block
//         change, and settles periodically; the work source freezes the byte.

#include <impl/bip110/coin/header_chain.hpp>
#include <impl/bip110/params.hpp>
#include <impl/bip110/pool/config_pool.hpp>
#include <impl/bip110/pool/node.hpp>
#include <impl/bip110/pool/stale_report.hpp>
#include <impl/bip110/pool/share_tracker.hpp>
#include <impl/bip110/stratum/sharechain_wiring.hpp>
#include <impl/bip110/stratum/work_source.hpp>
#include <core/filesystem.hpp>
#include <core/stratum_server.hpp>
#include <core/stratum_types.hpp>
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

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifndef BIP110_STALE_KAT_SRC
#error "BIP110_STALE_KAT_SRC must be defined by CMake to the path of src"
#endif

namespace {

int fails = 0;
void expect(const std::string& what, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "ok" : "FAIL", what.c_str());
    if (!ok) ++fails;
}

using bip110::pool::StaleInfo;
using bip110::pool::stale::LocalStaleLedger;
using bip110::pool::stale::StaleTally;
using bip110::pool::stale::next_stale_info;
using bip110::pool::stale::prevhash_changed;

StaleTally tally(uint64_t mine, uint64_t mine_doa, uint64_t in_chain, uint64_t doa_in_chain,
                 uint64_t orphans_recorded, uint64_t doas_recorded)
{
    StaleTally t;
    t.my_shares = mine;
    t.my_doa_shares = mine_doa;
    t.my_shares_in_chain = in_chain;
    t.my_doa_shares_in_chain = doa_in_chain;
    t.orphans_recorded_in_chain = orphans_recorded;
    t.doas_recorded_in_chain = doas_recorded;
    return t;
}

class FakeChain {
public:
    void add(const uint256& h, const uint256& parent, int32_t height) { m_parent[h] = parent; m_height[h] = height; }
    void remove(const uint256& h) { m_parent.erase(h); m_height.erase(h); }
    bool contains(const uint256& h) const { return m_height.count(h) != 0; }
    int32_t get_acc_height(const uint256& h)
    {
        auto it = m_height.find(h);
        return it == m_height.end() ? 0 : it->second;
    }
    uint256 get_nth_parent_via_skip(const uint256& h, int32_t n) const
    {
        uint256 cur = h;
        for (int32_t i = 0; i < n; ++i) {
            auto it = m_parent.find(cur);
            if (it == m_parent.end()) return uint256();
            cur = it->second;
        }
        return cur;
    }
private:
    std::map<uint256, uint256> m_parent;
    std::map<uint256, int32_t> m_height;
};

uint256 H(uint64_t n)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(0x5a1e000000ULL + n));
    const std::string t(buf);
    uint256 v;
    v.SetHex(std::string(64 - t.size(), '0') + t);
    return v;
}

void table_rows()
{
    std::printf("(22a) the next job's stale_info byte\n");
    struct Row { StaleTally t; StaleInfo want; const char* what; };
    const Row rows[] = {
        {tally(0, 0, 0, 0, 0, 0), StaleInfo::none,   "nothing minted"},
        {tally(3, 0, 3, 0, 0, 0), StaleInfo::none,   "every share on the chain"},
        {tally(3, 0, 2, 0, 0, 0), StaleInfo::orphan, "one orphan, unannounced"},
        {tally(4, 0, 3, 0, 1, 0), StaleInfo::none,   "the orphan is announced by an on-chain share"},
        {tally(5, 0, 3, 0, 1, 0), StaleInfo::orphan, "two orphans, one announced"},
        {tally(3, 1, 2, 0, 0, 0), StaleInfo::doa,    "the off-chain share is DOA: doa"},
        {tally(3, 1, 3, 1, 0, 0), StaleInfo::none,   "a DOA share on the chain is not stale"},
        {tally(4, 1, 2, 0, 0, 0), StaleInfo::orphan, "orphan and doa: orphan first"},
        {tally(5, 1, 3, 0, 1, 0), StaleInfo::doa,    "orphan announced, doa pending"},
        {tally(5, 1, 3, 0, 1, 1), StaleInfo::none,   "both announced"},
        {tally(2, 0, 3, 0, 0, 0), StaleInfo::none,   "saturating"},
    };
    for (const auto& r : rows)
        expect(std::string("[22a] ") + r.what, next_stale_info(r.t) == r.want);
    expect("[22a] none 0, orphan 253, doa 254",
           static_cast<uint8_t>(StaleInfo::none) == 0 && static_cast<uint8_t>(StaleInfo::orphan) == 253
               && static_cast<uint8_t>(StaleInfo::doa) == 254);
}

void ledger_over_a_chain()
{
    std::printf("(22b) the ledger follows the best chain and settles\n");
    FakeChain c;
    c.add(H(0), uint256(), 1);
    c.add(H(1), H(0), 2);   // a1 (ours)
    c.add(H(11), H(0), 2);  // b1
    c.add(H(12), H(11), 3); // b2
    LocalStaleLedger L;
    expect("[22b] no best share: none", next_stale_info(L.tally(c, uint256())) == StaleInfo::none);
    L.record_mint(H(1), false, StaleInfo::none);
    expect("[22b] a1 is the best share: none", next_stale_info(L.tally(c, H(1))) == StaleInfo::none);
    expect("[22b] a1 above the best share (election pending): none",
           next_stale_info(L.tally(c, H(0))) == StaleInfo::none);
    expect("[22b] b2 is best: a1 is an orphan", next_stale_info(L.tally(c, H(12))) == StaleInfo::orphan);

    c.add(H(3), H(12), 4);
    L.record_mint(H(3), false, StaleInfo::orphan);
    auto t = L.tally(c, H(3));
    expect("[22b] a3 on the chain announces the orphan: none",
           t.my_shares == 2 && t.my_shares_in_chain == 1 && t.orphans_recorded_in_chain == 1
               && next_stale_info(t) == StaleInfo::none);

    c.add(H(4), H(3), 5);   // a4 (ours, DOA)
    c.add(H(24), H(3), 5);
    c.add(H(25), H(24), 6);
    L.record_mint(H(4), true, StaleInfo::none);
    expect("[22b] a DOA share on the chain: none", next_stale_info(L.tally(c, H(4))) == StaleInfo::none);
    expect("[22b] the DOA share off the chain: doa", next_stale_info(L.tally(c, H(25))) == StaleInfo::doa);

    c.add(H(5), H(4), 6);
    c.add(H(6), H(5), 7);
    c.add(H(7), H(6), 8);
    L.record_mint(H(7), false, StaleInfo::none);
    c.add(H(37), H(6), 8);
    expect("[22b] a7 lost to c7: orphan", next_stale_info(L.tally(c, H(37))) == StaleInfo::orphan);
    c.remove(H(7));
    L.settle(c, H(37));
    expect("[22b] the pruned entry settles alone", L.pending_count() == 3);
    expect("[22b] it was last placed off the chain: still orphan",
           next_stale_info(L.tally(c, H(37))) == StaleInfo::orphan);

    uint256 tip = H(37);
    int32_t height = 8;
    for (int i = 0; i < LocalStaleLedger::kSettleDepth + 2; ++i) {
        const uint256 n = H(100 + i);
        c.add(n, tip, ++height);
        tip = n;
    }
    const auto before = L.tally(c, tip);
    L.settle(c, tip);
    const auto after = L.tally(c, tip);
    expect("[22b] every verdict is final past kSettleDepth", L.pending_count() == 0);
    expect("[22b] settling keeps the counts",
           after.my_shares == before.my_shares && after.my_shares_in_chain == before.my_shares_in_chain
               && after.my_doa_shares_in_chain == before.my_doa_shares_in_chain
               && after.orphans_recorded_in_chain == before.orphans_recorded_in_chain);
    expect("[22b] 4 minted, a3 and a4 on the chain, one orphan announced",
           after.my_shares == 4 && after.my_shares_in_chain == 2 && after.my_doa_shares_in_chain == 1
               && after.orphans_recorded_in_chain == 1);

    LocalStaleLedger B;
    for (std::size_t i = 0; i < LocalStaleLedger::kMaxPending + 5; ++i)
        B.record_mint(H(1000 + i), false, StaleInfo::none);
    expect("[22b] the pending set is bounded", B.pending_count() == LocalStaleLedger::kMaxPending
               && B.my_shares() == LocalStaleLedger::kMaxPending);
}

void doa_rule()
{
    std::printf("(22c) dead on arrival: the block changed since the job\n");
    const std::string a = "00000000000000000001aa00000000000000000000000000000000000000000a";
    const std::string b = "00000000000000000001bb00000000000000000000000000000000000000000b";
    expect("[22c] same block: on time", !prevhash_changed(a, a));
    expect("[22c] a new block: dead on arrival", prevhash_changed(a, b));
    expect("[22c] no current block: no evidence", !prevhash_changed(a, ""));
    expect("[22c] a job with no block: no evidence", !prevhash_changed("", b));
}

// ── (22d) a real node behind a real stratum server ──────────────────────────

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

uint16_t free_port()
{
    boost::asio::io_context io;
    boost::asio::ip::tcp::acceptor a(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
    return a.local_endpoint().port();
}

struct Client {
    int fd = -1;
    std::string buf;
    std::vector<nlohmann::json> seen;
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
    bool wait_id(int id, int ms = 3000)
    {
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < until) {
            for (const auto& j : seen) if (j.contains("id") && j["id"] == id) return true;
            pump(50);
        }
        return false;
    }
    std::optional<nlohmann::json> last(const std::string& method) const
    {
        std::optional<nlohmann::json> r;
        for (const auto& j : seen) if (j.contains("method") && j["method"] == method) r = j;
        return r;
    }
};

std::set<uint256> heads_of(boost::asio::io_context& ioc, bip110::pool::Node* node)
{
    return on_io(ioc, [&] {
        std::set<uint256> out;
        for (const auto& [h, t] : node->tracker().chain.get_heads()) { (void)t; out.insert(h); }
        return out;
    });
}

// One miner session: log in, take the job sent after the login, grind and
// submit until the node holds `want` new shares. Returns them, in mint order.
// `after_job` runs once the job is taken, before the first submit.
std::vector<uint256> mine(boost::asio::io_context& ioc, bip110::pool::Node* node,
                          bip110::stratum::Bip110WorkSource& ws, uint16_t port,
                          const std::string& login, int want, int session,
                          const std::function<void()>& after_job = {})
{
    std::vector<uint256> minted;
    Client c(port);
    std::string en1;
    int en2_size = 4;
    c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
    c.wait_id(1);
    for (const auto& j : c.seen)
        if (j.contains("id") && j["id"] == 1 && j["result"].is_array() && j["result"].size() >= 3) {
            en1 = j["result"][1].get<std::string>();
            en2_size = j["result"][2].get<int>();
        }
    c.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {login, "x"}}});
    c.wait_id(2);
    c.pump(300);
    const auto notify = c.last("mining.notify");
    if (!notify) return minted;
    double required = 0.0;
    for (const auto& j : c.seen)
        if (j.contains("method") && j["method"] == "mining.set_difficulty" && j["params"].is_array())
            required = j["params"][0].get<double>();
    const auto p = (*notify)["params"];
    if (after_job) after_job();
    // A distinct extranonce2 per session keeps every coinbase distinct.
    char en2buf[32];
    std::snprintf(en2buf, sizeof en2buf, "%0*x", en2_size * 2, session);
    const std::string en2(en2buf);
    int id = 100;
    for (uint32_t n = 0; n < 4000000 && static_cast<int>(minted.size()) < want && id < 140; ++n) {
        char nonce[9];
        std::snprintf(nonce, sizeof nonce, "%08x", n);
        const double d = ws.compute_share_difficulty(
            p[2].get<std::string>(), p[3].get<std::string>(), en1, en2, p[7].get<std::string>(),
            nonce, 0, p[1].get<std::string>(), p[6].get<std::string>(), {});
        if (!(d >= required * 1.001)) continue;
        const auto before = heads_of(ioc, node);
        c.send({{"id", id}, {"method", "mining.submit"},
                {"params", {login, p[0], en2, p[7], std::string(nonce)}}});
        c.wait_id(id);
        ++id;
        const auto after = on_io(ioc, [&] {
            std::vector<uint256> fresh;
            for (const auto& [h, t] : node->tracker().chain.get_heads()) {
                (void)t;
                if (!before.count(h) && std::find(minted.begin(), minted.end(), h) == minted.end())
                    fresh.push_back(h);
            }
            return fresh;
        });
        for (const auto& h : after) minted.push_back(h);
    }
    return minted;
}

uint8_t stale_byte_of(boost::asio::io_context& ioc, bip110::pool::Node* node, const uint256& h)
{
    return on_io(ioc, [&] {
        uint8_t si = 0xff;
        node->tracker().chain.get(h).share.invoke([&](auto* s) { si = static_cast<uint8_t>(s->m_stale_info); });
        return si;
    });
}

uint256 prev_of(boost::asio::io_context& ioc, bip110::pool::Node* node, const uint256& h)
{
    return on_io(ioc, [&] {
        uint256 prev;
        node->tracker().chain.get(h).share.invoke([&](auto* s) { prev = s->m_prev_hash; });
        return prev;
    });
}

// What one mint was handed: the job's frozen byte and the mined coinbase.
struct MintedJob {
    int job_byte = -1;
    std::vector<unsigned char> coinbase;
};

// A peer's checks on a share it receives. `hash`: the share hash rebuilt from
// the share's own fields through the hash link is `h` and meets its target
// (share_init_verify). `gentx`: the generation tx rebuilt from the share and
// the chain is the mined coinbase (generate_share_transaction). The ref hash
// in both is computed from the share's fields, stale_info included.
struct PeerCheck {
    bool hash = false;
    bool gentx = false;
};

PeerCheck peer_check(boost::asio::io_context& ioc, bip110::pool::Node* node, const uint256& h,
                     const std::vector<unsigned char>& mined_coinbase)
{
    return on_io(ioc, [&] {
        PeerCheck r;
        auto& tk = node->tracker();
        tk.chain.get(h).share.invoke([&](auto* s) {
            try {
                r.hash = bip110::pool::share_init_verify(*s, /*check_pow=*/true) == h;
            } catch (const std::exception& e) {
                std::printf("      share_init_verify threw: %s\n", e.what());
            }
            try {
                std::vector<unsigned char> peer_cb;
                (void)bip110::pool::generate_share_transaction(*s, tk, false, true, &peer_cb);
                r.gentx = !peer_cb.empty() && peer_cb == mined_coinbase;
            } catch (const std::exception& e) {
                std::printf("      generate_share_transaction threw: %s\n", e.what());
            }
        });
        return r;
    });
}

void real_node_announces_its_orphan()
{
    std::printf("(22d) a real node announces its own orphan in the next share\n");
    using bip110::pool::PoolConfig;
    uint256 easy;
    easy.SetHex("7fffff0000000000000000000000000000000000000000000000000000000000");
    PoolConfig::override_max_target = easy;   // test seam: share floor 0x207fffff

    bip110::coin::BTCChainParams params = bip110::coin::BTCChainParams::regtest();
    params.pow_limit.SetHex("00000000ffff0000000000000000000000000000000000000000000000000000");
    bip110::coin::HeaderChain chain(params);
    expect("[22d] header chain init", chain.init() && static_cast<bool>(chain.tip()));

    const auto tmp = std::filesystem::temp_directory_path() / ("bip110_stale_kat_" + std::to_string(::getpid()));
    std::error_code rec;
    std::filesystem::remove_all(tmp, rec);
    std::filesystem::create_directories(tmp, rec);
    core::filesystem::set_data_dir(tmp);

    boost::asio::io_context ioc;
    auto work = boost::asio::make_work_guard(ioc);
    bip110::pool::Config cfg;
    auto node = std::make_shared<KatNode>(&ioc, &cfg);
    bip110::pool::Node* node_raw = node.get();
    auto ledger = std::make_shared<LocalStaleLedger>();

    auto ws = std::make_shared<bip110::stratum::Bip110WorkSource>(
        chain, /*is_testnet=*/false, [](const std::vector<unsigned char>&, uint32_t) { return false; });
    ws->set_regtest(true);
    const auto acc = bip110::address_acceptance(false, /*regtest=*/true);
    ws->set_payout_acceptance(acc.p2pkh_versions, acc.p2sh_versions, acc.bech32_hrps);
    ws->set_donation_script(PoolConfig::get_donation_script(36));
    // The job byte each mint was handed (the frozen ref).
    auto job_bytes = std::make_shared<std::vector<int>>();
    // Per minted share: its job's byte and its mined coinbase.
    auto mints = std::make_shared<std::map<uint256, MintedJob>>();
    // Per solve the mint made no share of: the share its job builds on.
    auto declined = std::make_shared<std::vector<uint256>>();
    ws->set_create_share_fn(
        [node_raw, ledger, job_bytes, mints, declined](const std::vector<unsigned char>& full_coinbase,
                                                       const std::vector<unsigned char>& header_164b,
                                                       const core::stratum::JobSnapshot&  job,
                                                       const std::vector<unsigned char>& payout_script) -> uint256
        {
            job_bytes->push_back(job.frozen_ref.stale_info);
            const uint256 h = bip110::stratum::mint_submitted_share(node_raw, full_coinbase, header_164b,
                                                                    job, payout_script, /*donation=*/66, ledger.get(), false);
            if (h.IsNull())
                declined->push_back(job.prev_share_hash);
            else
                (*mints)[h] = MintedJob{job.frozen_ref.stale_info, full_coinbase};
            return h;
        });
    const auto mint_of = [&ioc, mints](const uint256& h) {
        return on_io(ioc, [&] {
            const auto it = mints->find(h);
            return it == mints->end() ? MintedJob{} : it->second;
        });
    };
    // The test elects the best share (R, then B, then C, then D).
    auto best = std::make_shared<uint256>();
    ws->set_best_share_hash_fn([best]() -> uint256 { return *best; });
    ws->set_pplns_fn(
        [node_raw](const uint256& prev, const uint256& block_target,
                   uint64_t subsidy, const std::vector<unsigned char>& donation_script)
            -> std::map<std::vector<unsigned char>, double> {
            auto guard = node_raw->read_tracker();
            if (!guard) return {};
            try {
                return guard->get_expected_payouts(prev, block_target, subsidy, donation_script);
            } catch (const std::exception&) {
                return {};
            }
        });
    ws->set_ref_hash_fn(
        [node_raw, ledger](const uint256& prev_share_hash,
                           const std::vector<unsigned char>& scriptSig,
                           const std::vector<unsigned char>& payout_script,
                           uint64_t subsidy, uint32_t block_bits, uint32_t timestamp)
        -> core::stratum::RefHashResult
        {
            return bip110::stratum::job_ref_hash(node_raw, prev_share_hash, scriptSig, payout_script,
                                                 subsidy, block_bits, timestamp, /*donation=*/66, ledger.get());
        });

    const std::vector<uint8_t> payout_h(20, 0x5a);
    const std::string login = bech32::encode_segwit("bcrt", 0, payout_h);
    const uint16_t port = free_port();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    expect("[22d] stratum server started", srv->start());
    std::thread io([&] { ioc.run(); });

    // The first share R of the chain (no best share yet).
    const auto root = mine(ioc, node_raw, *ws, port, login, 1, 0);
    expect("[22d] the chain's first share minted", root.size() == 1);
    const uint256 R = root.size() == 1 ? root[0] : uint256();
    expect("[22d] R starts the chain", root.size() == 1 && prev_of(ioc, node_raw, R).IsNull());

    // R is the node's best share. A second session still has a job on no share:
    // its solves make no share, and the chain and the ledger stay as they are.
    bool elected = false;
    for (int i = 0; i < 1000 && !elected; ++i) {   // a think() may hold the tracker for a moment
        elected = !R.IsNull() && on_io(ioc, [&] { return node_raw->best_share_hash() == R; });
        if (!elected) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    expect("[22d] R is the node's best share", elected);
    struct Counts {
        std::size_t asked, refused, stored, pending;
        uint64_t mine, doa;
    };
    const auto counts = [&] {
        return on_io(ioc, [&] {
            return Counts{job_bytes->size(), declined->size(), node_raw->tracker().chain.size(),
                          ledger->pending_count(), ledger->my_shares(), ledger->my_doa_shares()};
        });
    };
    const Counts one = counts();
    const auto again = mine(ioc, node_raw, *ws, port, login, 1, 7);
    const Counts still = counts();
    const bool on_no_share = on_io(ioc, [&] {
        return std::all_of(declined->begin() + static_cast<std::ptrdiff_t>(one.refused), declined->end(),
                           [](const uint256& prev) { return prev.IsNull(); });
    });
    expect("[22d] a second solve on no share reaches the mint", still.asked > one.asked);
    expect("[22d] a second solve on no share makes no share: the mint returns null",
           again.empty() && on_no_share && still.refused - one.refused == still.asked - one.asked);
    expect("[22d] the chain still holds R only", one.stored == 1 && still.stored == 1);
    expect("[22d] the ledger's counts do not change",
           one.mine == 1 && still.mine == 1 && still.doa == one.doa && still.pending == one.pending);

    // Two shares A and B on R from two sessions.
    *best = R;
    const auto first = mine(ioc, node_raw, *ws, port, login, 1, 1);
    const auto second = mine(ioc, node_raw, *ws, port, login, 1, 2);
    expect("[22d] two shares minted on R", first.size() == 1 && second.size() == 1);
    if (root.size() == 1 && first.size() == 1 && second.size() == 1) {
        const uint256 A = first[0], B = second[0];
        expect("[22d] A and B build on R", prev_of(ioc, node_raw, A) == R && prev_of(ioc, node_raw, B) == R);
        expect("[22d] A and B announce nothing", stale_byte_of(ioc, node_raw, A) == 0 && stale_byte_of(ioc, node_raw, B) == 0);
        expect("[22d] the ledger holds the three mints", ledger->my_shares() == 3);

        // B is elected: A is an orphan nobody announced.
        *best = B;
        // The seam alone: with the ledger the job on B announces orphan, and the
        // byte is in the ref (it differs from the same job without the ledger).
        const auto with = bip110::stratum::job_ref_hash(node_raw, B, {0x01, 0x02}, std::vector<unsigned char>(22, 0x00),
                                                        5000000000ULL, 0x207fffff, 1700000000, 66, ledger.get());
        const auto without = bip110::stratum::job_ref_hash(node_raw, B, {0x01, 0x02}, std::vector<unsigned char>(22, 0x00),
                                                           5000000000ULL, 0x207fffff, 1700000000, 66, nullptr);
        expect("[22d] job_ref_hash on B returns orphan (253)", with.stale_info == 253);
        expect("[22d] without the ledger: none", without.stale_info == 0);
        expect("[22d] the byte is committed in the ref hash", with.ref_hash != without.ref_hash);

        const auto third = mine(ioc, node_raw, *ws, port, login, 1, 3);
        expect("[22d] a share minted on B", third.size() == 1);
        if (third.size() == 1) {
            const uint256 C = third[0];
            expect("[22d] C builds on B", prev_of(ioc, node_raw, C) == B);
            expect("[22d] C's job carried orphan", !job_bytes->empty() && job_bytes->back() == 253);
            expect("[22d] C announces orphan (253)", stale_byte_of(ioc, node_raw, C) == 253);
            expect("[22d] C is verified on the node", on_io(ioc, [&] { return node_raw->tracker().verified.contains(C); }));
            // A peer rebuilds C from its fields: the ref commits C's byte (253).
            const MintedJob c_mint = mint_of(C);
            const PeerCheck c_peer = peer_check(ioc, node_raw, C, c_mint.coinbase);
            expect("[22g] C's job committed orphan (253)", c_mint.job_byte == 253);
            expect("[22g] a peer rebuilds C's hash from its fields", c_peer.hash);
            expect("[22g] a peer's generation tx for C is the mined coinbase", c_peer.gentx);

            // C is elected: its own announcement covers A; the next job is clean.
            *best = C;
            const auto fourth = mine(ioc, node_raw, *ws, port, login, 1, 4);
            expect("[22d] a share minted on C", fourth.size() == 1);
            if (fourth.size() == 1) {
                const uint256 D = fourth[0];
                expect("[22d] D builds on C", prev_of(ioc, node_raw, D) == C);
                expect("[22d] D announces nothing (A already announced)", stale_byte_of(ioc, node_raw, D) == 0);
                expect("[22d] the ledger holds five mints", ledger->my_shares() == 5);

                // [22f] D is elected. A job is taken on D (announces nothing);
                // before its submit the node mints E on C, beside D: a job
                // built on D now announces orphan. The share from the first
                // job carries that job's byte.
                const auto byte_on = [&](const uint256& prev) -> int {
                    return bip110::stratum::job_ref_hash(node_raw, prev, {0x01, 0x02},
                                                         std::vector<unsigned char>(22, 0x00), 5000000000ULL,
                                                         0x207fffff, 1700000000, 66, ledger.get()).stale_info;
                };
                *best = D;
                int at_job = -1, at_submit = -1;
                std::vector<uint256> beside;
                const auto late = mine(ioc, node_raw, *ws, port, login, 1, 5, [&] {
                    at_job = byte_on(D);
                    *best = C;
                    beside = mine(ioc, node_raw, *ws, port, login, 1, 6);
                    *best = D;
                    at_submit = byte_on(D);
                });
                expect("[22f] a share minted beside D while the job on D is out", beside.size() == 1);
                expect("[22f] the job's share minted", late.size() == 1);
                if (beside.size() == 1 && late.size() == 1) {
                    const uint256 E = beside[0], F = late[0];
                    expect("[22f] E builds on C", prev_of(ioc, node_raw, E) == C);
                    expect("[22f] F builds on D", prev_of(ioc, node_raw, F) == D);
                    expect("[22f] at job time a job on D announces nothing", at_job == 0);
                    expect("[22f] at submit time a job on D announces orphan (253)", at_submit == 253);
                    const MintedJob f_mint = mint_of(F);
                    expect("[22f] F's job committed none (0)", f_mint.job_byte == 0);
                    expect("[22f] F carries its job's byte (0)", stale_byte_of(ioc, node_raw, F) == 0);
                    const PeerCheck f_peer = peer_check(ioc, node_raw, F, f_mint.coinbase);
                    expect("[22g] a peer rebuilds F's hash from its fields", f_peer.hash);
                    expect("[22g] a peer's generation tx for F is the mined coinbase", f_peer.gentx);
                    expect("[22f] the ledger holds seven mints", ledger->my_shares() == 7);
                }
            }
        }
    }

    std::promise<void> done;
    boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
    done.get_future().wait();
    work.reset();
    ioc.stop();
    io.join();
    srv.reset();
    ws.reset();
    node.reset();
    PoolConfig::override_max_target.reset();
    std::filesystem::remove_all(tmp, rec);
}

// ── (22e) the production wiring ─────────────────────────────────────────────

std::string read_stripped(const std::string& rel)
{
    std::ifstream in(std::string(BIP110_STALE_KAT_SRC) + "/" + rel);
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string s = ss.str();
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '/' && i + 1 < s.size() && s[i + 1] == '/') {
            while (i < s.size() && s[i] != '\n') ++i;
            continue;
        }
        if (!std::isspace(static_cast<unsigned char>(s[i]))) out.push_back(s[i]);
    }
    return out;
}

size_t count_of(const std::string& hay, const std::string& needle)
{
    size_t n = 0;
    for (size_t at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + needle.size())) ++n;
    return n;
}

void production_wiring()
{
    std::printf("(22e) main_bip110 and the work source carry the byte\n");
    const std::string main = read_stripped("c2pool/main_bip110.cpp");
    const std::string ws = read_stripped("impl/bip110/stratum/work_source.cpp");
    const std::string wiring = read_stripped("impl/bip110/stratum/sharechain_wiring.hpp");
    expect("[22e] main_bip110.cpp read", !main.empty());
    expect("[22e] one ledger in main",
           count_of(main, "autostale_ledger=std::make_shared<bip110::pool::stale::LocalStaleLedger>();") == 1);
    expect("[22e] the shares' donation is --give-author",
           count_of(main, "constuint16_tshare_donation=core::donation_percent_to_u16(give_author_pct);") == 1);
    expect("[22e] the ref seam gets the donation and the ledger",
           count_of(main, "subsidy,block_bits,timestamp,share_donation,stale_ledger.get());") == 1);
    expect("[22e] DOA is the block change since the job",
           count_of(main, "constboolsolve_doa=bip110::pool::stale::prevhash_changed(job.gbt_prevhash,ws->get_current_gbt_prevhash());") == 1);
    expect("[22e] the mint seam gets the donation, the ledger and the DOA flag",
           count_of(main, "job,payout_script,share_donation,stale_ledger.get(),solve_doa);") == 1);
    expect("[22e] the ledger settles periodically",
           count_of(main, "bip110::stratum::arm_stale_settle(std::make_shared<boost::asio::steady_timer>(ioc),stale_ledger,node_raw);") == 1
               && count_of(wiring, "if(guard)ledger->settle(guard->chain,best);") == 1);
    expect("[22e] the work source freezes the job's byte",
           count_of(ws, "s.frozen_ref.stale_info=rh_result.stale_info;") == 1);
    expect("[22e] the ref commits the ledger's byte",
           count_of(wiring, "p.stale_info=static_cast<uint8_t>(bip110::pool::stale::job_stale_info(*stale_ledger,tracker.chain,prev_share_hash));") == 1);
    expect("[22e] the ref returns the byte", count_of(wiring, "result.stale_info=p.stale_info;") == 1);
    expect("[22e] the mint uses the job's byte",
           count_of(wiring, "static_cast<bip110::pool::StaleInfo>(job.frozen_ref.stale_info),") == 1);
    expect("[22e] every mint is recorded",
           count_of(wiring, "stale_ledger->record_mint(share_hash,solve_doa,static_cast<bip110::pool::StaleInfo>(job.frozen_ref.stale_info));") == 1);
}

} // namespace

int run_stale_info_kat()
{
    fails = 0;
    table_rows();
    ledger_over_a_chain();
    doa_rule();
    real_node_announces_its_orphan();
    production_wiring();
    return fails;
}
