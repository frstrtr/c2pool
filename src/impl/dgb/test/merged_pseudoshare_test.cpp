// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The merged (DOGE) check of a DGB stratum submission that is not a pool share
// (rides dgb_work_source_test).
//
// core::StratumSession hands an accepted submission that is neither a pool
// share nor a block, and whose difficulty is at or above
// IWorkSource::merged_check_difficulty(), to check_merged_submission.
// Pinned on dgb::stratum::DGBWorkSource:
//   - merged_check_difficulty() is the merged manager's check_difficulty(),
//     0 without a manager or a chain, and follows the aux work;
//   - check_merged_submission of a hash at the aux target and below the pool
//     share target submits one DOGE block whose AuxPoW carries the
//     submission's parent coinbase, scrypt hash, merkle branches and header
//     (an independent rebuild); it mints no share and sends no DGB block;
//   - a hash above the aux target, no job, no extranonce1, no manager or a
//     manager without chains: nothing;
//   - the gate's digest of the same 80 bytes is taken (no scrypt), any other
//     gate digest costs one scrypt;
//   - mining_submit of a pool share submits the same DOGE block, once;
//   - through a real core::StratumServer: a pseudoshare between the aux and
//     the pool target reaches the merged check, a pool share mining_submit.
// A real c2pool::merged::MergedMiningManager over a fake DOGE backend that
// records the blocks it is handed. The DGB template carries three legacy
// transactions, so the job has merkle branches.
// ---------------------------------------------------------------------------

#include "doge_backend_fixture.hpp"
#include "oracle_txset.hpp"

#include <impl/dgb/address_encoding.hpp>
#include <impl/dgb/coin/connection_coinbase.hpp>
#include <impl/dgb/coin/header_chain.hpp>
#include <impl/dgb/coin/mempool.hpp>
#include <impl/dgb/coin/scrypt_pow.hpp>
#include <impl/dgb/config_coin.hpp>
#include <impl/dgb/config_pool.hpp>
#include <impl/dgb/stratum/work_source.hpp>

#include <c2pool/merged/merged_mining.hpp>
#include <core/address_utils.hpp>
#include <core/hash.hpp>
#include <core/pow.hpp>
#include <core/stratum_server.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>

#include <btclibs/util/strencodings.h>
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

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;
using dgb::stratum::DGBWorkSource;

constexpr uint32_t kAuxBits = 0x207fffffu;       // DOGE target ~2^255: one hash in two
constexpr uint32_t kHardAuxBits = 0x1d00ffffu;   // a harder DOGE target
constexpr uint32_t kShareBits = 0x20100000u;     // pool share target 2^252: one hash in 16
constexpr uint32_t kHeight = 20000000;
const std::string kTipPrev = std::string(56, '0') + "0badf00d";
const std::string kEn1 = "cafef00d", kEn2 = "0000002a", kNtime = "6a1b2c3d";
const core::SubsidyFunc kSubsidy = [](uint32_t h) -> uint64_t { return dgb::CoinParams::subsidy(h); };

Bytes p2pkh(unsigned char fill)
{
    Bytes s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

template <class C>
std::string hex(const C& bytes)
{
    static const char* H = "0123456789abcdef";
    std::string s;
    for (unsigned char c : bytes) {
        s += H[c >> 4];
        s += H[c & 0xf];
    }
    return s;
}

std::string hex8(uint32_t n)
{
    char buf[9];
    std::snprintf(buf, sizeof buf, "%08x", n);
    return buf;
}

// The miner's login: a DGB mainnet P2PKH ("D...").
std::string miner_login() { return core::script_to_address(p2pkh(0xa1), "", 30, 63); }

// The fixture's DOGE backend at a chosen target, recording every block the
// manager hands its daemon.
struct RecordingDoge : dgb_test::DogeBackend {
    std::atomic<uint32_t> bits{kAuxBits};
    std::mutex mu;
    std::vector<std::string> blocks;
    c2pool::merged::AuxWork get_work_template() override
    {
        auto w = DogeBackend::get_work_template();
        w.target = chain::bits_to_target(bits.load());
        w.block_template["bits"] = hex8(bits.load());
        return w;
    }
    bool submit_block(const std::string& block_hex) override
    {
        std::lock_guard<std::mutex> l(mu);
        blocks.push_back(block_hex);
        return true;
    }
    std::vector<std::string> submitted()
    {
        std::lock_guard<std::mutex> l(mu);
        return blocks;
    }
};

// The producer's inputs with the DOGE commitment ending the scriptSig (as
// conn_job_producer.hpp puts it); the job's share bits are kShareBits.
dgb::coin::ConnCoinbasePplnsInputs inputs_with(const Bytes& aux)
{
    dgb::coin::ConnCoinbasePplnsInputs in;
    in.coinbase_script = Bytes{0x03, 0x01, 0x02, 0x03};
    in.coinbase_script.insert(in.coinbase_script.end(), aux.begin(), aux.end());
    in.weights = {{p2pkh(0xa1), uint288(1)}};
    in.total_weight = uint288(1);
    in.subsidy = 72000000000ULL;
    in.use_v36_pplns = true;
    in.donation_script = dgb::PoolConfig::get_donation_script(36);
    in.ref_hash = uint256(Bytes(32, 0xab));
    in.frozen_absheight = 1234;
    in.frozen_bits = kShareBits;
    in.frozen_max_bits = kShareBits;
    in.frozen_timestamp = 1793210001;
    return in;
}

// A DGBWorkSource on digibyted's template (three legacy transactions) with a
// DOGE chain at kAuxBits; it counts the DGB blocks it sends and the shares
// it mints.
struct Rig {
    c2pool::dgb::HeaderChain chain;
    dgb::coin::Mempool mempool;
    boost::asio::io_context ioc;
    c2pool::merged::MergedMiningManager mm{ioc};
    RecordingDoge* doge = nullptr;
    std::atomic<int> dgb_blocks{0};
    std::atomic<int> mints{0};
    std::shared_ptr<DGBWorkSource> ws;

    explicit Rig(core::stratum::StratumConfig cfg = {})
    {
        auto backend = std::make_unique<RecordingDoge>();
        doge = backend.get();
        mm.add_chain(doge->cfg, std::move(backend));
        mm.set_payout_provider([](uint32_t, uint64_t value) -> std::vector<std::pair<Bytes, uint64_t>> {
            return {{p2pkh(0x5c), value}};
        });
        mm.refresh_aux_work();
        auto submit = [this](const std::vector<unsigned char>&, uint32_t) -> bool {
            ++dgb_blocks;
            return true;
        };
        ws = std::make_shared<DGBWorkSource>(chain, mempool, /*is_testnet=*/false, submit, kSubsidy, cfg);
        ws->set_gbt_tip_fn([]() -> std::optional<DGBWorkSource::GbtTip> {
            DGBWorkSource::GbtTip t{kTipPrev, "1b0404cb", kHeight};
            for (std::size_t i : {0u, 2u, 4u})
                t.transactions.push_back({{"data", dgb_test::kOracleTxs[i].data}, {"fee", 1000}, {"sigops", 4}});
            t.coinbasevalue = kSubsidy(kHeight) + 3000;
            return t;
        });
        ws->set_pplns_inputs_fn([](const uint256&, const std::string&, const Bytes&,
                                   const std::vector<std::pair<uint32_t, Bytes>>&, const Bytes& aux,
                                   const DGBWorkSource::JobBlock&) -> std::optional<dgb::coin::ConnCoinbasePplnsInputs> {
            return inputs_with(aux);
        });
        ws->set_mint_share_fn([this](const DGBWorkSource::MintShareInputs&) -> uint256 {
            ++mints;
            return uint256(Bytes(32, 0x77));
        });
        ws->set_merged_mining_manager(&mm);
    }

    // The job core::StratumServer freezes from this work source's coinbase.
    core::stratum::JobSnapshot job()
    {
        const auto cbr = ws->build_connection_coinbase(uint256(Bytes(32, 0x5b)), kEn1, p2pkh(0xa1), {});
        EXPECT_FALSE(cbr.held);
        EXPECT_NE((cbr.coinb1 + cbr.coinb2).find("fabe6d6d"), std::string::npos)
            << "the coinbase does not commit to the DOGE block";
        core::stratum::JobSnapshot j;
        j.coinb1 = cbr.coinb1;
        j.coinb2 = cbr.coinb2;
        j.gbt_prevhash = cbr.snapshot.gbt_prevhash;
        j.nbits = cbr.snapshot.block_nbits_hex;
        j.block_nbits = cbr.snapshot.block_nbits_hex;
        j.version = cbr.snapshot.header_version;
        j.merkle_branches = cbr.snapshot.merkle_branches;
        j.tx_data = cbr.snapshot.tx_data;
        j.segwit_active = cbr.snapshot.segwit_active;
        j.subsidy = cbr.snapshot.subsidy;
        j.witness_root = cbr.snapshot.witness_root;
        j.frozen_ref = cbr.snapshot.frozen_ref;
        j.share_bits = cbr.snapshot.frozen_ref.bits;   // core::stratum::pool_share_bits
        j.share_max_bits = cbr.snapshot.frozen_ref.max_bits;
        EXPECT_FALSE(j.merkle_branches.empty()) << "the job carries no transactions";
        return j;
    }
};

// A submission rebuilt independently: coinb1||en1||en2||coinb2, its txid up
// the job's branches, the 80-byte header, and the header's scrypt digest.
struct Solve {
    Bytes coinbase;
    Bytes header;
    std::array<unsigned char, 32> digest{};
};

Solve solve(const core::stratum::JobSnapshot& j, const std::string& en1, const std::string& en2,
            const std::string& ntime, const std::string& nonce)
{
    Solve s;
    s.coinbase = ParseHex(j.coinb1 + en1 + en2 + j.coinb2);
    uint256 root = Hash(std::span<const unsigned char>(s.coinbase.data(), s.coinbase.size()));
    for (const auto& b : j.merkle_branches) {
        const Bytes bb = ParseHex(b);
        root = Hash(std::span<const unsigned char>(root.data(), 32), std::span<const unsigned char>(bb.data(), 32));
    }
    const auto u32 = [&s](uint32_t v) {
        for (int i = 0; i < 4; ++i)
            s.header.push_back(static_cast<unsigned char>(v >> (8 * i)));
    };
    const auto be = [](const std::string& h) { return static_cast<uint32_t>(std::stoul(h, nullptr, 16)); };
    u32(j.version);
    const Bytes prev = ParseHex(j.gbt_prevhash);
    s.header.insert(s.header.end(), prev.rbegin(), prev.rend());
    s.header.insert(s.header.end(), root.data(), root.data() + 32);
    u32(be(ntime));
    u32(be(j.nbits));
    u32(be(nonce));
    dgb::coin::scrypt_pow_hash(s.header.data(), s.digest.data());
    return s;
}

bool meets(const Solve& s, uint32_t bits)
{
    return uint256(Bytes(s.digest.begin(), s.digest.end())) <= chain::bits_to_target(bits);
}
bool aux_not_share(const Solve& s) { return meets(s, kAuxBits) && !meets(s, kShareBits); }
bool above_aux(const Solve& s) { return !meets(s, kAuxBits); }
bool pool_share(const Solve& s) { return meets(s, kShareBits); }

// The first nonce whose rebuilt submission satisfies `want`.
std::string find_nonce(const core::stratum::JobSnapshot& j, const std::function<bool(const Solve&)>& want,
                       const std::string& en1 = kEn1, const std::string& en2 = kEn2,
                       const std::string& ntime = kNtime)
{
    for (uint32_t n = 0; n < 512; ++n)
        if (want(solve(j, en1, en2, ntime, hex8(n))))
            return hex8(n);
    ADD_FAILURE() << "no nonce in 512";
    return hex8(0);
}

// The AuxPoW of a DOGE block as build_auxpow_proof writes it, after the aux
// header: parent coinbase | parent hash (32, LE) | coinbase branch + index |
// chain branch + index | parent header (80).
struct AuxPow {
    std::string parent_hash;
    std::vector<std::string> coinbase_branch;
    std::string parent_header;
};

std::optional<AuxPow> parse_auxpow(const std::string& block_hex, const std::string& parent_coinbase_hex)
{
    size_t at = 160;
    if (block_hex.size() < at + parent_coinbase_hex.size()
        || block_hex.compare(at, parent_coinbase_hex.size(), parent_coinbase_hex) != 0)
        return std::nullopt;
    at += parent_coinbase_hex.size();
    AuxPow p;
    p.parent_hash = block_hex.substr(at, 64);
    at += 64;
    for (int branch = 0; branch < 2; ++branch) {
        const unsigned long count = std::stoul(block_hex.substr(at, 2), nullptr, 16);
        if (count >= 0xfd)
            return std::nullopt;
        at += 2;
        for (unsigned long i = 0; i < count; ++i, at += 64)
            if (branch == 0)
                p.coinbase_branch.push_back(block_hex.substr(at, 64));
        at += 8;
    }
    p.parent_header = block_hex.substr(at, 160);
    return p;
}

// The DOGE block's AuxPoW is the submission `s` on a job with `branches`.
void expect_parent(const std::string& block_hex, const Solve& s, const std::vector<std::string>& branches)
{
    const auto p = parse_auxpow(block_hex, hex(s.coinbase));
    ASSERT_TRUE(p.has_value()) << "the DOGE block does not carry the submission's coinbase";
    EXPECT_EQ(p->parent_hash, hex(s.digest));
    EXPECT_EQ(p->coinbase_branch, branches);
    EXPECT_EQ(p->parent_header, hex(s.header));
}

} // namespace

// The gate: the manager's check_difficulty() (the easiest aux target's
// difficulty less kCheckDifficultyMargin), 0 without a manager or a chain; it
// moves with the aux work.
TEST(DgbMergedPseudoshare, GateIsTheManagersCheckDifficultyAndFollowsTheAuxWork)
{
    Rig rig;
    boost::asio::io_context empty_ioc;
    c2pool::merged::MergedMiningManager empty(empty_ioc);
    rig.ws->set_merged_mining_manager(nullptr);
    EXPECT_EQ(rig.ws->merged_check_difficulty(), 0.0) << "no merged manager";
    rig.ws->set_merged_mining_manager(&empty);
    EXPECT_EQ(rig.ws->merged_check_difficulty(), 0.0) << "a manager without chains";
    rig.ws->set_merged_mining_manager(&rig.mm);

    constexpr double kMargin = c2pool::merged::MergedMiningManager::kCheckDifficultyMargin;
    const double easy = chain::target_to_difficulty(chain::bits_to_target(kAuxBits)) * (1.0 - kMargin);
    EXPECT_GT(rig.mm.check_difficulty(), 0.0);
    EXPECT_EQ(rig.ws->merged_check_difficulty(), rig.mm.check_difficulty());
    EXPECT_EQ(rig.ws->merged_check_difficulty(), easy);

    rig.doge->bits = kHardAuxBits;
    rig.doge->tip = std::string(62, '0') + "c2";
    rig.mm.refresh_aux_work();
    const double hard = chain::target_to_difficulty(chain::bits_to_target(kHardAuxBits)) * (1.0 - kMargin);
    EXPECT_EQ(rig.ws->merged_check_difficulty(), hard) << "the gate did not rise with the aux work";
    EXPECT_GT(hard, easy);

    rig.doge->bits = kAuxBits;
    rig.doge->tip = std::string(62, '0') + "c3";
    rig.mm.refresh_aux_work();
    EXPECT_EQ(rig.ws->merged_check_difficulty(), easy) << "the gate did not drop with the aux work";
}

// A hash at the aux target and below the pool share target: one DOGE block,
// with the submission's parent coinbase, scrypt hash, merkle branches and
// header; no share, no DGB block. mining_submit refuses the same submission
// as a low-difficulty share and submits nothing.
TEST(DgbMergedPseudoshare, AuxHitBelowThePoolTargetSubmitsOneDogeBlockAndNoShareOrDgbBlock)
{
    Rig rig;
    const auto j = rig.job();
    ASSERT_EQ(j.share_bits, kShareBits);
    const std::string nonce = find_nonce(j, aux_not_share);
    const Solve s = solve(j, kEn1, kEn2, kNtime, nonce);

    rig.ws->check_merged_submission(miner_login(), kEn1, kEn2, kNtime, nonce, &j);
    const auto blocks = rig.doge->submitted();
    ASSERT_EQ(blocks.size(), 1u) << "the aux-target hash submitted no DOGE block";
    expect_parent(blocks[0], s, j.merkle_branches);
    EXPECT_EQ(rig.mints.load(), 0) << "the merged check minted a share";
    EXPECT_EQ(rig.dgb_blocks.load(), 0) << "the merged check sent a DGB block";

    const auto r = rig.ws->mining_submit(miner_login(), "job", kEn1, kEn2, kNtime, nonce, "rid", {}, &j);
    ASSERT_TRUE(r.is_array()) << r.dump();
    EXPECT_EQ(r[1][0].get<int>(), 23);
    EXPECT_EQ(rig.doge->submitted().size(), 1u);
}

// A hash above the aux target: nothing.
TEST(DgbMergedPseudoshare, HashAboveTheAuxTargetSubmitsNothing)
{
    Rig rig;
    const auto j = rig.job();
    const std::string nonce = find_nonce(j, above_aux);
    rig.ws->check_merged_submission(miner_login(), kEn1, kEn2, kNtime, nonce, &j);
    EXPECT_TRUE(rig.doge->submitted().empty());
    EXPECT_EQ(rig.mints.load(), 0);
    EXPECT_EQ(rig.dgb_blocks.load(), 0);
}

// No job, no extranonce1, no manager or a manager without chains: nothing,
// no scrypt, no throw. The same submission with all of them is a DOGE block.
TEST(DgbMergedPseudoshare, NoJobNoExtranonce1OrNoManagerDoesNothing)
{
    Rig rig;
    const auto j = rig.job();
    const std::string nonce = find_nonce(j, aux_not_share);
    const uint64_t c0 = DGBWorkSource::header_scrypt_count();
    EXPECT_NO_THROW(rig.ws->check_merged_submission(miner_login(), kEn1, kEn2, kNtime, nonce, nullptr));
    EXPECT_NO_THROW(rig.ws->check_merged_submission(miner_login(), "", kEn2, kNtime, nonce, &j));
    rig.ws->set_merged_mining_manager(nullptr);
    EXPECT_NO_THROW(rig.ws->check_merged_submission(miner_login(), kEn1, kEn2, kNtime, nonce, &j));
    boost::asio::io_context empty_ioc;
    c2pool::merged::MergedMiningManager empty(empty_ioc);
    rig.ws->set_merged_mining_manager(&empty);
    EXPECT_NO_THROW(rig.ws->check_merged_submission(miner_login(), kEn1, kEn2, kNtime, nonce, &j));
    EXPECT_EQ(DGBWorkSource::header_scrypt_count() - c0, 0u);
    EXPECT_TRUE(rig.doge->submitted().empty());

    rig.ws->set_merged_mining_manager(&rig.mm);
    rig.ws->check_merged_submission(miner_login(), kEn1, kEn2, kNtime, nonce, &j);
    EXPECT_EQ(rig.doge->submitted().size(), 1u);
    EXPECT_EQ(rig.mints.load(), 0);
    EXPECT_EQ(rig.dgb_blocks.load(), 0);
}

// The gate's digest of exactly these 80 bytes is the PoW hash: no scrypt. A
// gate digest of other bytes (another nonce) is not: one scrypt. Both submit
// the DOGE block of the submission.
TEST(DgbMergedPseudoshare, TakesTheGateDigestOfTheSameHeaderAndOneScryptOtherwise)
{
    Rig rig;
    auto j = rig.job();
    const std::string nonce = find_nonce(j, aux_not_share);
    const Solve s = solve(j, kEn1, kEn2, kNtime, nonce);
    const auto gate = [&](core::stratum::JobSnapshot& job, const std::string& n) {
        rig.ws->compute_share_difficulty_pow(job.coinb1, job.coinb2, kEn1, kEn2, kNtime, n, job.version,
                                             job.gbt_prevhash, job.nbits, job.merkle_branches, job.gate_pow);
        ASSERT_TRUE(job.gate_pow.valid);
    };

    gate(j, nonce);
    const uint64_t c0 = DGBWorkSource::header_scrypt_count();
    rig.ws->check_merged_submission(miner_login(), kEn1, kEn2, kNtime, nonce, &j);
    EXPECT_EQ(DGBWorkSource::header_scrypt_count() - c0, 0u) << "the header the gate hashed was hashed again";
    auto blocks = rig.doge->submitted();
    ASSERT_EQ(blocks.size(), 1u);
    expect_parent(blocks[0], s, j.merkle_branches);

    auto k = rig.job();
    gate(k, nonce == "00000000" ? "00000001" : "00000000");
    const uint64_t c1 = DGBWorkSource::header_scrypt_count();
    rig.ws->check_merged_submission(miner_login(), kEn1, kEn2, kNtime, nonce, &k);
    EXPECT_EQ(DGBWorkSource::header_scrypt_count() - c1, 1u) << "a gate digest of other bytes";
    blocks = rig.doge->submitted();
    ASSERT_EQ(blocks.size(), 2u);
    expect_parent(blocks[1], s, k.merkle_branches);
}

// A pool share through mining_submit: one share and one DOGE block, the one
// check_merged_submission submits for the same submission.
TEST(DgbMergedPseudoshare, PoolShareThroughMiningSubmitSubmitsTheSameDogeBlockOnce)
{
    Rig rig;
    const auto j = rig.job();
    const std::string nonce = find_nonce(j, pool_share);
    const Solve s = solve(j, kEn1, kEn2, kNtime, nonce);

    const auto r = rig.ws->mining_submit(miner_login(), "job", kEn1, kEn2, kNtime, nonce, "rid", {}, &j);
    ASSERT_TRUE(r.is_boolean() && r.get<bool>()) << r.dump();
    EXPECT_EQ(rig.mints.load(), 1);
    EXPECT_EQ(rig.dgb_blocks.load(), 0);
    const auto by_submit = rig.doge->submitted();
    ASSERT_EQ(by_submit.size(), 1u) << "mining_submit's merged submit did not run once";
    expect_parent(by_submit[0], s, j.merkle_branches);

    rig.ws->check_merged_submission(miner_login(), kEn1, kEn2, kNtime, nonce, &j);
    const auto both = rig.doge->submitted();
    ASSERT_EQ(both.size(), 2u);
    EXPECT_EQ(both[1], both[0]) << "the two paths submit different DOGE blocks for one submission";
    EXPECT_EQ(rig.mints.load(), 1);
}

namespace {

// A loopback stratum miner: JSON lines out, replies and the last job in.
struct Miner {
    int fd = -1;
    std::string buf;
    nlohmann::json job;   // the last mining.notify params
    explicit Miner(uint16_t port)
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
    ~Miner()
    {
        if (fd >= 0)
            ::close(fd);
    }
    void send(const nlohmann::json& j)
    {
        const std::string line = j.dump() + "\n";
        (void)::send(fd, line.data(), line.size(), MSG_NOSIGNAL);
    }
    std::optional<nlohmann::json> wait(int id, int ms = 3000)
    {
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < until) {
            for (size_t nl; (nl = buf.find('\n')) != std::string::npos;) {
                nlohmann::json j = nlohmann::json::parse(buf.substr(0, nl), nullptr, false);
                buf.erase(0, nl + 1);
                if (j.is_object() && j.value("method", "") == "mining.notify" && j["params"].is_array())
                    job = j["params"];
                if (id >= 0 && j.is_object() && j.contains("id") && j["id"] == id)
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

// A core::StratumServer on 127.0.0.1 over the rig's work source.
struct Server {
    boost::asio::io_context ioc;
    std::optional<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>> guard;
    std::unique_ptr<core::StratumServer> srv;
    std::thread io;
    uint16_t port = 0;
    explicit Server(std::shared_ptr<DGBWorkSource> ws)
    {
        {
            boost::asio::ip::tcp::acceptor a(ioc, {boost::asio::ip::make_address("127.0.0.1"), 0});
            port = a.local_endpoint().port();
        }
        guard.emplace(boost::asio::make_work_guard(ioc));
        srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, std::move(ws));
        srv->start();
        io = std::thread([this] { ioc.run(); });
    }
    ~Server()
    {
        std::promise<void> done;
        boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
        done.get_future().wait();
        guard.reset();
        ioc.stop();
        io.join();
    }
};

} // namespace

// Through a real core::StratumServer: a pseudoshare at the aux target and
// below the pool share target reaches check_merged_submission (one DOGE block,
// the submission's; no share, no DGB block); a pool share reaches
// mining_submit (a share and a second DOGE block). The login's password d=
// sets a session difficulty every hash meets.
TEST(DgbMergedPseudoshare, StratumPseudoshareBetweenAuxAndPoolTargetReachesTheMergedCheck)
{
    core::stratum::StratumConfig cfg;
    cfg.min_difficulty = 1e-12;
    cfg.vardiff_enabled = false;
    Rig rig(cfg);
    const auto acc = dgb::address_acceptance(false, false);
    rig.ws->set_payout_acceptance(acc.p2pkh_versions, acc.p2sh_versions, acc.bech32_hrps);
    rig.ws->set_best_share_hash_fn([] { return uint256(Bytes(32, 0x5b)); });
    const std::string user = miner_login();

    Server server(rig.ws);
    Miner m(server.port);
    ASSERT_GE(m.fd, 0);
    m.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
    const auto sub = m.wait(1);
    ASSERT_TRUE(sub.has_value());
    const std::string en1 = (*sub)["result"][1].get<std::string>();
    const std::string en2(static_cast<size_t>((*sub)["result"][2].get<int>()) * 2, '0');
    m.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {user, "d=0.00000001"}}});
    const auto auth = m.wait(2);
    ASSERT_TRUE(auth.has_value() && (*auth)["result"] == true) << (auth ? auth->dump() : "no reply");
    for (int i = 0; i < 40 && m.job.is_null(); ++i)
        m.wait(-1, 100);
    ASSERT_TRUE(m.job.is_array() && m.job.size() >= 8) << "no job";

    core::stratum::JobSnapshot j;   // the job as the miner hashes it
    j.coinb1 = m.job[2].get<std::string>();
    j.coinb2 = m.job[3].get<std::string>();
    for (const auto& b : m.job[4])
        j.merkle_branches.push_back(b.get<std::string>());
    j.version = static_cast<uint32_t>(std::stoul(m.job[5].get<std::string>(), nullptr, 16));
    j.nbits = m.job[6].get<std::string>();
    j.gbt_prevhash = kTipPrev;
    const std::string ntime = m.job[7].get<std::string>();
    const std::string job_id = m.job[0].get<std::string>();

    const std::string aux_nonce = find_nonce(j, aux_not_share, en1, en2, ntime);
    m.send({{"id", 3}, {"method", "mining.submit"}, {"params", {user, job_id, en2, ntime, aux_nonce}}});
    const auto r3 = m.wait(3);
    ASSERT_TRUE(r3.has_value() && (*r3)["result"] == true) << (r3 ? r3->dump() : "no reply");
    auto blocks = rig.doge->submitted();
    ASSERT_EQ(blocks.size(), 1u) << "the pseudoshare never reached the merged check";
    expect_parent(blocks[0], solve(j, en1, en2, ntime, aux_nonce), j.merkle_branches);
    EXPECT_EQ(rig.mints.load(), 0) << "a pseudoshare below the pool target was minted";
    EXPECT_EQ(rig.dgb_blocks.load(), 0);

    const std::string share_nonce = find_nonce(j, pool_share, en1, en2, ntime);
    m.send({{"id", 4}, {"method", "mining.submit"}, {"params", {user, job_id, en2, ntime, share_nonce}}});
    const auto r4 = m.wait(4);
    ASSERT_TRUE(r4.has_value() && (*r4)["result"] == true) << (r4 ? r4->dump() : "no reply");
    EXPECT_EQ(rig.mints.load(), 1) << "the pool share did not reach mining_submit";
    blocks = rig.doge->submitted();
    ASSERT_EQ(blocks.size(), 2u) << "mining_submit's merged submit did not run once for the pool share";
    expect_parent(blocks[1], solve(j, en1, en2, ntime, share_nonce), j.merkle_branches);
    EXPECT_EQ(rig.dgb_blocks.load(), 0);
}
