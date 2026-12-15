// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// An all-upper-case bech32 address reads as its lower-case form (BIP173)
// (rides core_test).
//
// Rules pinned:
//   - bech32::decode_segwit: for an all-upper-case address the expected hrp
//     is compared lower-cased; any other address keeps the exact compare.
//   - core::address_to_script, address_to_hash160, classify_address_for_coin
//     and is_address_for_chain read an all-upper-case address as its
//     lower-case form, on every coin and on a merged chain.
//   - Mixed case is unchanged: a lower-case hrp with upper-case data reads as
//     the case-folded address; an upper-case hrp with lower-case data is no
//     bech32 address.
//   - An all-upper-case base58 address that starts with a bech32 hrp and
//     "1" stays a base58 address: is_address_for_chain takes an all-upper-case
//     string by its hrp only if it decodes under it.
//   - mining.authorize with an all-upper-case own address: the job pays the
//     script of its lower-case form under the address's 20-byte login key
//     (LTC with redistribute_unusable_logins, BTC, BIP110), through a real
//     core::StratumServer on 127.0.0.1.
//   - The segwit rule at the door (core/segwit_login.hpp): a wrong checksum
//     constant for the witness version (BIP350), or witness version 2-16,
//     is refused at mining.authorize and mining.set_merged_addresses.
// ---------------------------------------------------------------------------

#include <core/address_utils.hpp>
#include <core/known_key_payout.hpp>
#include <core/segwit_login.hpp>
#include <core/merged_chain_addr.hpp>
#include <core/stratum_server.hpp>
#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>

#include <impl/bip110/params.hpp>
#include <impl/btc/config_coin.hpp>
#include <impl/dgb/params.hpp>
#include <impl/ltc/params.hpp>

#include <btclibs/bech32.h>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cctype>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

const std::vector<uint8_t> kProg20 = {0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94,
                                      0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6};
const std::string kProg20Hex = "751e76e8199196d454941c45d1b3a323f1433bd6";

// The 20-byte program of the stratum rows: mining.authorize refuses kProg20
// (core/known_key_payout.hpp), so the logins pay this one.
const std::vector<uint8_t> kLoginProg20 = {0x3a, 0x8f, 0x52, 0x1c, 0x9e, 0x04, 0x7b, 0xd6, 0x61, 0x2f,
                                           0xa8, 0x35, 0xc9, 0x70, 0x0e, 0xb4, 0x4d, 0x96, 0x13, 0xe7};

// An LTC P2PKH address (version 0x30) in base58 that is all upper case and
// starts with "LTC1", and its hash160.
const std::string kLtcUpperBase58 = "LTC1YBEVYCG48TH96416VKFPG94Y61LC5Y";
const std::vector<uint8_t> kLtcUpperBase58Hash = {0x57, 0x62, 0xe8, 0x8b, 0xd6, 0x42, 0xd9, 0xad, 0x75, 0x82,
                                                  0xc2, 0x4c, 0x53, 0x5f, 0x15, 0x63, 0x25, 0xe8, 0xc1, 0xaf};
const std::string kLtcUpperBase58HashHex = "5762e88bd642d9ad7582c24c535f156325e8c1af";

std::vector<uint8_t> prog32()
{
    std::vector<uint8_t> p(32);
    for (size_t i = 0; i < p.size(); ++i)
        p[i] = static_cast<uint8_t>(0x30 + i);
    return p;
}

Bytes witness_script(const std::vector<uint8_t>& prog)
{
    Bytes s{0x00, static_cast<unsigned char>(prog.size())};
    s.insert(s.end(), prog.begin(), prog.end());
    return s;
}

Bytes p2pkh_script(const std::vector<uint8_t>& hash)
{
    Bytes s{0x76, 0xa9, 0x14};
    s.insert(s.end(), hash.begin(), hash.end());
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

std::string to_upper(std::string s)
{
    for (auto& c : s)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

// The four spellings of one address: lower case, upper case, a lower-case hrp
// with upper-case data, an upper-case hrp with lower-case data.
struct Spellings {
    std::string lower, all_upper, lower_hrp_mixed, upper_hrp_mixed;
};

Spellings spellings(const std::string& hrp, const std::vector<uint8_t>& prog)
{
    Spellings s;
    s.lower = bech32::encode_segwit(hrp, 0, prog);
    s.all_upper = to_upper(s.lower);
    s.lower_hrp_mixed = hrp + "1" + to_upper(s.lower.substr(hrp.size() + 1));
    s.upper_hrp_mixed = to_upper(hrp) + "1" + s.lower.substr(hrp.size() + 1);
    return s;
}

std::vector<uint8_t> parent_versions(const core::CoinAddressAcceptance& a)
{
    std::vector<uint8_t> v = a.p2pkh_versions;
    v.insert(v.end(), a.p2sh_versions.begin(), a.p2sh_versions.end());
    return v;
}

} // namespace

TEST(Bech32AllUpper, FoldReadsOnlyAnAllUpperCaseString)
{
    EXPECT_EQ(bech32::fold_all_upper("BC1QW508"), "bc1qw508");
    EXPECT_EQ(bech32::fold_all_upper("bc1qw508"), "bc1qw508");
    EXPECT_EQ(bech32::fold_all_upper("bc1QW508"), "bc1QW508");
    EXPECT_EQ(bech32::fold_all_upper("BC1qw508"), "BC1qw508");
    EXPECT_EQ(bech32::fold_all_upper("1234"), "1234");
    EXPECT_EQ(bech32::fold_all_upper(""), "");
}

TEST(Bech32AllUpper, DecoderComparesTheHrpOfAnAllUpperAddressLowerCased)
{
    for (const std::string hrp : {"bc", "tb", "ltc", "tltc"}) {
        SCOPED_TRACE(hrp);
        const auto s = spellings(hrp, kProg20);
        int witver = -1;
        std::vector<uint8_t> prog;
        ASSERT_TRUE(bech32::decode_segwit(hrp, s.lower, witver, prog)) << s.lower;
        EXPECT_EQ(prog, kProg20);
        prog.clear();
        ASSERT_TRUE(bech32::decode_segwit(hrp, s.all_upper, witver, prog)) << s.all_upper;
        EXPECT_EQ(prog, kProg20);
        prog.clear();
        ASSERT_TRUE(bech32::decode_segwit(to_upper(hrp), s.all_upper, witver, prog)) << s.all_upper;
        EXPECT_EQ(witver, 0);
        EXPECT_EQ(prog, kProg20);
        // Unchanged: a mixed-case address keeps the exact hrp compare. (Under
        // the lower-case hrp the decoder itself reads an upper-case hrp with
        // lower-case data, as before; the readers refuse that address, see
        // AddressToScriptAndHash160ReadAnAllUpperAddressAsLowerCase.)
        EXPECT_FALSE(bech32::decode_segwit(to_upper(hrp), s.upper_hrp_mixed, witver, prog)) << s.upper_hrp_mixed;
        prog.clear();
        ASSERT_TRUE(bech32::decode_segwit(hrp, s.lower_hrp_mixed, witver, prog)) << s.lower_hrp_mixed;
        EXPECT_EQ(prog, kProg20);
    }
}

TEST(Bech32AllUpper, AddressToScriptAndHash160ReadAnAllUpperAddressAsLowerCase)
{
    const Bytes wpkh = witness_script(kProg20);
    const Bytes wsh = witness_script(prog32());
    for (const std::string hrp : {"bc", "tb", "ltc", "tltc"}) {
        SCOPED_TRACE(hrp);
        const auto s = spellings(hrp, kProg20);
        for (const auto* a : {&s.lower, &s.all_upper, &s.lower_hrp_mixed}) {
            SCOPED_TRACE(*a);
            EXPECT_EQ(core::address_to_script(*a), wpkh);
            std::string type;
            EXPECT_EQ(core::address_to_hash160(*a, type), kProg20Hex);
            EXPECT_EQ(type, "p2wpkh");
        }
        // Unchanged: an upper-case hrp with lower-case data is no address.
        EXPECT_TRUE(core::address_to_script(s.upper_hrp_mixed).empty()) << s.upper_hrp_mixed;
        std::string type;
        EXPECT_TRUE(core::address_to_hash160(s.upper_hrp_mixed, type).empty()) << s.upper_hrp_mixed;
        EXPECT_FALSE(core::is_address_for_chain(s.upper_hrp_mixed, {hrp}, {})) << s.upper_hrp_mixed;

        const auto w = spellings(hrp, prog32());
        EXPECT_EQ(core::address_to_script(w.all_upper), wsh) << w.all_upper;
        type.clear();
        EXPECT_TRUE(core::address_to_hash160(w.all_upper, type).empty()) << w.all_upper;
        EXPECT_EQ(type, "p2wsh") << w.all_upper;
    }
}

TEST(Bech32AllUpper, EveryCoinReadsItsOwnAllUpperAddressAsOwn)
{
    struct Coin {
        const char* name;
        core::CoinAddressAcceptance acc;
    };
    const std::vector<Coin> coins = {
        {"LTC", ltc::address_acceptance(/*testnet=*/false)},
        {"LTC testnet", ltc::address_acceptance(/*testnet=*/true)},
        {"BTC", btc::address_acceptance(/*testnet=*/false, /*regtest=*/false)},
        {"BTC testnet", btc::address_acceptance(/*testnet=*/true, /*regtest=*/false)},
        {"BIP110", bip110::address_acceptance(/*testnet=*/false, /*regtest=*/false)},
        {"DGB", dgb::address_acceptance(/*testnet=*/false, /*regtest=*/false)},
    };
    const Bytes wpkh = witness_script(kProg20);
    for (const auto& c : coins) {
        SCOPED_TRACE(c.name);
        ASSERT_FALSE(c.acc.bech32_hrps.empty());
        const auto s = spellings(c.acc.bech32_hrps.front(), kProg20);
        for (const auto* a : {&s.all_upper, &s.lower, &s.lower_hrp_mixed}) {
            SCOPED_TRACE(*a);
            Bytes script;
            EXPECT_EQ(core::classify_address_for_coin(*a, c.acc, script), core::AddressCoinMatch::Own);
            EXPECT_EQ(script, wpkh);
            EXPECT_EQ(core::decide_payout_address(*a, c.acc, {}), core::PayoutAddressDecision::AcceptOwn);
            EXPECT_EQ(core::accepted_payout_script(*a, c.acc), wpkh);
        }
        // Unchanged: an upper-case hrp with lower-case data is no address.
        Bytes script;
        EXPECT_EQ(core::classify_address_for_coin(s.upper_hrp_mixed, c.acc, script), core::AddressCoinMatch::Invalid)
            << s.upper_hrp_mixed;
        EXPECT_EQ(core::decide_payout_address(s.upper_hrp_mixed, c.acc, {}), core::PayoutAddressDecision::Reject)
            << s.upper_hrp_mixed;
    }

    // Another coin's all-upper-case address is that coin's: refused.
    const auto btc = btc::address_acceptance(false, false);
    const std::string ltc_upper = to_upper(bech32::encode_segwit("ltc", 0, kProg20));
    Bytes script;
    EXPECT_EQ(core::classify_address_for_coin(ltc_upper, btc, script), core::AddressCoinMatch::Foreign);
    EXPECT_EQ(core::decide_payout_address(ltc_upper, btc, {}), core::PayoutAddressDecision::Reject);
}

TEST(Bech32AllUpper, MergedChainAllUpperAddressIsThatChains)
{
    const auto ltc = ltc::address_acceptance(/*testnet=*/false);
    const auto table = core::merged_addr::merged_chain_table(/*testnet=*/false, parent_versions(ltc));
    const auto* bells = core::merged_addr::find_chain(table, 16);
    ASSERT_NE(bells, nullptr);
    ASSERT_FALSE(bells->own_hrps.empty());
    const auto bel = spellings(bells->own_hrps.front(), kProg20);
    const Bytes wpkh = witness_script(kProg20);

    EXPECT_TRUE(core::is_address_for_chain(bel.all_upper, bells->hrps, bells->versions)) << bel.all_upper;
    EXPECT_EQ(core::merged_addr::merged_payout_script(bells, bel.all_upper), wpkh) << bel.all_upper;
    EXPECT_EQ(core::decide_payout_address(bel.all_upper, ltc,
                                          std::vector<core::MergedChainAddr>{core::MergedChainAddr{bells->hrps, bells->versions}}),
              core::PayoutAddressDecision::AcceptMerged);

    const std::string ltc_addr = bech32::encode_segwit("ltc", 0, kProg20);
    const auto r = core::merged_addr::resolve_merged_login(
        ltc_addr, bel.all_upper, {}, table, [](uint32_t id) { return id == 16; }, parent_versions(ltc),
        ltc.bech32_hrps);
    ASSERT_EQ(r.addresses.count(16), 1u);
    EXPECT_EQ(r.addresses.at(16), bel.all_upper);
    EXPECT_TRUE(r.usable_primary);

    // An all-upper-case parent address is a usable primary.
    const auto r2 = core::merged_addr::resolve_merged_login(
        to_upper(ltc_addr), "", {}, table, [](uint32_t id) { return id == 16; }, parent_versions(ltc),
        ltc.bech32_hrps);
    EXPECT_TRUE(r2.usable_primary);
    EXPECT_EQ(r2.primary, to_upper(ltc_addr));
}

// An all-upper-case base58 address that starts with a bech32 hrp and "1" is
// no bech32 address: every reader takes it as base58, as typed.
TEST(Bech32AllUpper, AllUpperBase58AddressStartingWithAnHrpReadsAsBase58)
{
    const std::string& a = kLtcUpperBase58;
    const Bytes p2pkh = p2pkh_script(kLtcUpperBase58Hash);
    std::string type;
    EXPECT_EQ(core::address_to_hash160(a, type), kLtcUpperBase58HashHex);
    EXPECT_EQ(type, "p2pkh");
    EXPECT_EQ(core::address_to_script(a), p2pkh);

    const auto ltc = ltc::address_acceptance(/*testnet=*/false);
    Bytes script;
    EXPECT_EQ(core::classify_address_for_coin(a, ltc, script), core::AddressCoinMatch::Own);
    EXPECT_EQ(script, p2pkh);
    EXPECT_EQ(core::decide_payout_address(a, ltc, {}), core::PayoutAddressDecision::AcceptOwn);
    EXPECT_EQ(core::accepted_payout_script(a, ltc), p2pkh);

    // A chain whose hrp is "ltc" takes it by its base58 version only; an
    // all-upper-case bech32 address of that hrp it takes by the hrp.
    EXPECT_TRUE(core::is_address_for_chain(a, {"ltc"}, {0x30}));
    EXPECT_FALSE(core::is_address_for_chain(a, {"ltc"}, {0x1e}));
    EXPECT_FALSE(core::is_address_for_chain(a, {"ltc"}, {}));
    EXPECT_TRUE(core::is_address_for_chain(to_upper(bech32::encode_segwit("ltc", 0, kProg20)), {"ltc"}, {}));
}

// ── mining.authorize through a real StratumServer ─────────────────────────

namespace {

// Records the payout script of every job it builds.
struct PayoutSource : core::stratum::IWorkSource {
    core::stratum::StratumConfig cfg;
    mutable std::mutex mu;
    mutable std::vector<Bytes> payouts;
    mutable std::vector<core::stratum::PayoutKey> keys;   // the login key of every job

    const core::stratum::StratumConfig& get_stratum_config() const override { return cfg; }
    std::function<uint256()> get_best_share_hash_fn() const override
    {
        return [] { return uint256(std::vector<unsigned char>(32, 0x5b)); };
    }
    std::string get_current_gbt_prevhash() const override { return std::string(64, '1'); }
    uint64_t get_work_generation() const override { return 1; }
    bool has_merged_chain(uint32_t) const override { return false; }
    void register_stratum_worker(const std::string&, const core::stratum::WorkerInfo&) override {}
    void unregister_stratum_worker(const std::string&) override {}
    void update_stratum_worker(const std::string&, double, double, double, uint64_t, uint64_t, uint64_t) override {}
    nlohmann::json get_current_work_template() const override
    {
        return {{"bits", "207fffff"}, {"previousblockhash", std::string(64, '1')}, {"version", 0x20000000},
                {"curtime", 1793210000}, {"height", 100}};
    }
    std::vector<std::string> get_stratum_merkle_branches() const override { return {}; }
    std::pair<std::string, std::string> get_coinbase_parts() const override { return {"01000000", "00000000"}; }
    core::stratum::CoinbaseResult build_connection_coinbase_for(
        const core::stratum::PayoutKey& key, const uint256& prev, const std::string& extranonce1,
        const std::vector<unsigned char>& payout,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged, const std::optional<uint16_t>&,
        const std::optional<double>&) const override
    {
        {
            std::lock_guard<std::mutex> l(mu);
            keys.push_back(key);
        }
        return build_connection_coinbase(prev, extranonce1, payout, merged);
    }
    core::stratum::CoinbaseResult build_connection_coinbase(
        const uint256&, const std::string&, const std::vector<unsigned char>& payout,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>&) const override
    {
        {
            std::lock_guard<std::mutex> l(mu);
            payouts.push_back(payout);
        }
        core::stratum::CoinbaseResult r;
        r.coinb1 = "01000000";
        r.coinb2 = "00000000";
        r.snapshot.frozen_ref.bits = 0x207fffff;
        r.snapshot.frozen_ref.max_bits = 0x207fffff;
        return r;
    }
    nlohmann::json mining_submit(const std::string&, const std::string&, const std::string&, const std::string&,
                                 const std::string&, const std::string&, const std::string&,
                                 const std::map<uint32_t, std::vector<unsigned char>>&,
                                 const core::stratum::JobSnapshot*) override
    {
        return nlohmann::json(true);
    }
    uint32_t get_share_bits() const override { return 0x207fffff; }
    uint32_t get_share_max_bits() const override { return 0x207fffff; }
    double compute_share_difficulty(const std::string&, const std::string&, const std::string&, const std::string&,
                                    const std::string&, const std::string&, uint32_t, const std::string&,
                                    const std::string&, const std::vector<std::string>&) const override
    {
        return 0.0;
    }
    void record_best_pseudoshare(double, const std::string&, const std::string&, const std::string&,
                                 const std::string&, const std::string&, const std::string&, const std::string&,
                                 uint32_t, const std::string&, const std::string&,
                                 const std::vector<std::string>&) override {}
};

uint16_t free_port_upper()
{
    boost::asio::io_context io;
    boost::asio::ip::tcp::acceptor a(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
    return a.local_endpoint().port();
}

struct UpperClient {
    int fd = -1;
    std::string buf;
    int notifies = 0;   // mining.notify messages read
    explicit UpperClient(uint16_t port)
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
        if (fd >= 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    ~UpperClient()
    {
        if (fd >= 0)
            ::close(fd);
    }
    void send(const nlohmann::json& j)
    {
        const std::string line = j.dump() + "\n";
        (void)::send(fd, line.data(), line.size(), MSG_NOSIGNAL);
    }
    // The reply to request `id` (-1: none, read until `ms` passes).
    std::optional<nlohmann::json> wait(int id, int ms = 3000)
    {
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < until) {
            size_t nl;
            while ((nl = buf.find('\n')) != std::string::npos) {
                const std::string line = buf.substr(0, nl);
                buf.erase(0, nl + 1);
                nlohmann::json j;
                try { j = nlohmann::json::parse(line); } catch (...) { continue; }
                if (j.contains("method") && j["method"] == "mining.notify")
                    ++notifies;
                if (id >= 0 && j.contains("id") && j["id"].is_number() && j["id"].get<int>() == id)
                    return j;
            }
            char tmp[16384];
            const ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
            if (n > 0)
                buf.append(tmp, static_cast<size_t>(n));
            if (n == 0)
                break;
        }
        return std::nullopt;
    }
};

struct LoginOutcome {
    bool authorized{false};
    bool notified{false};          // a job was sent on authorize
    std::optional<Bytes> payout;   // the payout script of the last job (the one sent on authorize)
    std::optional<core::stratum::PayoutKey> key;   // that job's login key
};

LoginOutcome authorize_and_job(const std::shared_ptr<PayoutSource>& ws, const std::string& user)
{
    LoginOutcome out;
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    const uint16_t port = free_port_upper();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    EXPECT_TRUE(srv->start());
    std::thread io([&] { ioc.run(); });
    {
        UpperClient c(port);
        EXPECT_GE(c.fd, 0);
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        c.wait(1);
        c.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {user, "x"}}});
        if (auto r = c.wait(2))
            out.authorized = r->contains("result") && (*r)["result"].is_boolean() && (*r)["result"].get<bool>();
        // The first job, sent on subscribe, is built with no login; the
        // second, sent on authorize, carries the login's payout.
        for (int i = 0; i < 40 && c.notifies < 2; ++i)
            c.wait(-1, 100);
        out.notified = c.notifies >= 2;
    }
    std::promise<void> done;
    boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
    done.get_future().wait();
    guard.reset();
    ioc.stop();
    io.join();
    std::lock_guard<std::mutex> l(ws->mu);
    if (!ws->payouts.empty())
        out.payout = ws->payouts.back();
    if (!ws->keys.empty())
        out.key = ws->keys.back();
    return out;
}

std::shared_ptr<PayoutSource> payout_source(const core::CoinAddressAcceptance& acc, bool redistribute)
{
    auto ws = std::make_shared<PayoutSource>();
    ws->cfg.payout_p2pkh_versions = acc.p2pkh_versions;
    ws->cfg.payout_p2sh_versions = acc.p2sh_versions;
    ws->cfg.payout_bech32_hrps = acc.bech32_hrps;
    ws->cfg.redistribute_unusable_logins = redistribute;
    return ws;
}

// One login through a real StratumServer: authorized, and the job sent on
// authorize pays `script` under the login key `key` (the address's 20 bytes).
void expect_job_pays(const core::CoinAddressAcceptance& acc, bool redistribute, const std::string& login,
                     const Bytes& script, const std::vector<uint8_t>& key)
{
    SCOPED_TRACE(login);
    const auto o = authorize_and_job(payout_source(acc, redistribute), login);
    EXPECT_TRUE(o.authorized);
    ASSERT_TRUE(o.notified) << "no job";
    ASSERT_TRUE(o.payout.has_value());
    EXPECT_EQ(*o.payout, script);
    ASSERT_TRUE(o.key.has_value());
    EXPECT_EQ(std::vector<uint8_t>(o.key->begin(), o.key->end()), key);
}

// The P2WPKH script of kLoginProg20, under the login key kLoginProg20.
void expect_job_pays_the_address_script(const core::CoinAddressAcceptance& acc, bool redistribute,
                                        const std::string& login)
{
    ASSERT_FALSE(core::is_known_key_payout_address(login)) << login;
    expect_job_pays(acc, redistribute, login, witness_script(kLoginProg20), kLoginProg20);
}

const core::CoinAddressAcceptance& ltc_acc()
{
    static const auto a = ltc::address_acceptance(/*testnet=*/false);
    return a;
}
const core::CoinAddressAcceptance& btc_acc()
{
    static const auto a = btc::address_acceptance(false, false);
    return a;
}
const core::CoinAddressAcceptance& bip110_acc()
{
    static const auto a = bip110::address_acceptance(false, false);
    return a;
}

} // namespace

// LTC (redistribute_unusable_logins): an all-upper-case own address is the
// job's payout, as its lower-case form is. A lower-case hrp with upper-case
// data pays the case-folded script, as before.
TEST(StratumAllUpperLogin, LtcAllUpper)
{
    expect_job_pays_the_address_script(ltc_acc(), /*redistribute=*/true, spellings("ltc", kLoginProg20).all_upper);
}

TEST(StratumAllUpperLogin, LtcLower)
{
    expect_job_pays_the_address_script(ltc_acc(), /*redistribute=*/true, spellings("ltc", kLoginProg20).lower);
}

TEST(StratumAllUpperLogin, LtcLowerHrpMixed)
{
    expect_job_pays_the_address_script(ltc_acc(), /*redistribute=*/true,
                                       spellings("ltc", kLoginProg20).lower_hrp_mixed);
}

// An all-upper-case base58 LTC address that starts with "LTC1": the job pays
// its P2PKH script under its hash160.
TEST(StratumAllUpperLogin, LtcAllUpperBase58)
{
    expect_job_pays(ltc_acc(), /*redistribute=*/true, kLtcUpperBase58, p2pkh_script(kLtcUpperBase58Hash),
                    kLtcUpperBase58Hash);
}

// BTC and BIP110: an all-upper-case own address is authorized and is the
// job's payout, as its lower-case form is.
TEST(StratumAllUpperLogin, BtcAllUpper)
{
    expect_job_pays_the_address_script(btc_acc(), /*redistribute=*/false,
                                       spellings(btc_acc().bech32_hrps.front(), kLoginProg20).all_upper);
}

TEST(StratumAllUpperLogin, BtcLower)
{
    expect_job_pays_the_address_script(btc_acc(), /*redistribute=*/false,
                                       spellings(btc_acc().bech32_hrps.front(), kLoginProg20).lower);
}

TEST(StratumAllUpperLogin, Bip110AllUpper)
{
    expect_job_pays_the_address_script(bip110_acc(), /*redistribute=*/false,
                                       spellings(bip110_acc().bech32_hrps.front(), kLoginProg20).all_upper);
}

TEST(StratumAllUpperLogin, Bip110Lower)
{
    expect_job_pays_the_address_script(bip110_acc(), /*redistribute=*/false,
                                       spellings(bip110_acc().bech32_hrps.front(), kLoginProg20).lower);
}

// ── The segwit rule at the door (core/segwit_login.hpp) ────────────────────
// A login address whose checksum constant is not its witness version's
// (BIP350), or whose witness version is 2-16, or 1 with a program other than
// 32 bytes, is refused at mining.authorize and mining.set_merged_addresses,
// on every lane. Strings computed apart from c2pool.

namespace {

// P2TR of the generator x-only key: the bech32 constant, then bech32m.
const char* kDoorP2trBech32  = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd";
const char* kDoorP2trBech32m = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
// P2WPKH of 0x33 x20 with bech32m; LTC P2TR of 0x55 x32 with bech32.
const char* kDoorV0Bech32m   = "bc1qxvenxvenxvenxvenxvenxvenxvenxvenlct7w9";
const char* kDoorLtcP2trBech32 = "ltc1p242424242424242424242424242424242424242424242424242s2az7rq";
// Witness version 2, 16 bytes (a valid BIP350 string).
const char* kDoorV2 = "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs";

// The result of mining.set_merged_addresses {"1": addr} on a fresh connection.
bool set_merged_accepted(const std::string& addr)
{
    bool accepted = false;
    auto ws = payout_source(btc_acc(), false);
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    const uint16_t port = free_port_upper();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    EXPECT_TRUE(srv->start());
    std::thread io([&] { ioc.run(); });
    {
        UpperClient c(port);
        EXPECT_GE(c.fd, 0);
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        c.wait(1);
        nlohmann::json chains = nlohmann::json::object();
        chains["1"] = addr;
        nlohmann::json req = {{"id", 2}, {"method", "mining.set_merged_addresses"}};
        req["params"] = nlohmann::json::array({chains});
        c.send(req);
        if (auto r = c.wait(2))
            accepted = r->contains("result") && (*r)["result"].is_boolean() && (*r)["result"].get<bool>();
    }
    std::promise<void> done;
    boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
    done.get_future().wait();
    guard.reset();
    ioc.stop();
    io.join();
    return accepted;
}

} // namespace

TEST(StratumSegwitLogin, WrongConstantIsRefused)
{
    EXPECT_FALSE(authorize_and_job(payout_source(btc_acc(), false), kDoorP2trBech32).authorized);
    EXPECT_FALSE(authorize_and_job(payout_source(btc_acc(), false), kDoorV0Bech32m).authorized);
    EXPECT_FALSE(authorize_and_job(payout_source(bip110_acc(), false), kDoorP2trBech32).authorized);
    // LTC redistributes the logins it cannot pay; this one is refused all the same.
    EXPECT_FALSE(authorize_and_job(payout_source(ltc_acc(), true), kDoorLtcP2trBech32).authorized);
}

TEST(StratumSegwitLogin, VersionTwoIsRefused)
{
    EXPECT_FALSE(authorize_and_job(payout_source(btc_acc(), false), kDoorV2).authorized);
}

TEST(StratumSegwitLogin, TheBip350SpellingIsAuthorized)
{
    EXPECT_TRUE(authorize_and_job(payout_source(btc_acc(), false), kDoorP2trBech32m).authorized);
}

TEST(StratumSegwitLogin, SetMergedAddressesRefusesTheWrongConstant)
{
    EXPECT_FALSE(set_merged_accepted(kDoorV0Bech32m));
    EXPECT_FALSE(set_merged_accepted(kDoorP2trBech32));
    // The rule passes a BIP350 string on (what happens to it next is the
    // handler's: chain 1 is not configured here).
    EXPECT_EQ(core::segwit_login_refusal(kDoorP2trBech32m), "");
}
