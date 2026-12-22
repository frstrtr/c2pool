// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A share this node makes is in its LevelDB store when it is made
// (NodeImpl::persist_local_share), so it is there after any end of the
// process. A received share is stored in processing_shares_phase2.
//
// The test process makes two shares with the mint's own function, one on the
// other, with no peer, and is ended by SIGKILL: no destructor and no flush
// runs. A second node opens the same store and must hold both, linked. A third
// share, added to the chain only, is the control: it is not there.
//
// The mint path (pool_entrypoint.hpp) is read as source: the share is stored after
// create_local_share and before the tracker lock is released, that is before
// broadcast_share.

#include <csignal>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

#include <c2pool/storage/sharechain_storage.hpp>
#include <core/filesystem.hpp>
#include <core/uint256.hpp>
#include <impl/bch/node.hpp>
#include <impl/bch/share.hpp>
#include <impl/bch/share_check.hpp>

#ifndef BCH_POOL_ENTRYPOINT_SRC
#error "BCH_POOL_ENTRYPOINT_SRC must be defined (the source that wires the mint)"
#endif

namespace {

int g_failures = 0;

#define CHECK(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_failures; } } while (0)
#define REQUIRE(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_failures; return; } } while (0)

uint256 H(uint64_t n) { return uint256(n); }

constexpr const char* kStore = "kat_own_share";

struct StoreNode : public bch::Legacy
{
    StoreNode()
    {
        m_chain = &m_tracker.chain;
        m_storage = std::make_unique<c2pool::storage::SharechainStorage>(kStore);
    }
    using bch::Legacy::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using bch::NodeImpl::load_persisted_shares;
    using bch::NodeImpl::m_storage;
    using bch::NodeImpl::m_tracker;

    // A share of this node on `prev`, by the mint's own function: V35, no
    // peer. Not stored: that is the test's step.
    uint256 mint(const uint256& prev, uint32_t absheight)
    {
        constexpr uint32_t kEasyBits = 0x207fffffu;   // about half the nonces pass
        std::vector<unsigned char> script{0x76, 0xa9, 0x14};
        script.insert(script.end(), 20, 0x11);
        script.insert(script.end(), {0x88, 0xac});
        bch::coin::SmallBlockHeaderType hdr;
        hdr.m_version = 0x20000000;
        hdr.m_timestamp = 1700000000u + absheight;
        hdr.m_bits = kEasyBits;
        BaseScript coinbase;
        coinbase.m_data = {0x03, 0x01, 0x02, 0x03};
        uint256 h;
        for (uint32_t nonce = 0; nonce < 128 && h.IsNull(); ++nonce) {
            hdr.m_nonce = nonce;
            h = bch::create_local_share_v35(m_tracker, hdr, coinbase, /*subsidy=*/5000000000ull, prev, {}, script,
                                            /*donation=*/66, bch::StaleInfo::none, false, {}, {}, uint256(),
                                            kEasyBits, kEasyBits, absheight, uint128(absheight), uint256(),
                                            1700000000u + absheight, /*has_frozen=*/true);
        }
        return h;
    }
};

struct StoreDir
{
    std::filesystem::path p;
    StoreDir() : p(std::filesystem::temp_directory_path() / ("c2pool_bch_own_share_" + std::to_string(::getpid())))
    {
        std::filesystem::remove_all(p);
        std::filesystem::create_directories(p);
        core::filesystem::set_data_dir(p);
    }
    ~StoreDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(p, ec);
    }
};

std::string read_source(const char* path)
{
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// The process that makes the shares and writes their hashes to `out`. It never
// returns.
[[noreturn]] void make_shares_and_die(const std::filesystem::path& out)
{
    StoreNode node;
    const uint256 first = node.mint(uint256::ZERO, 1);
    if (first.IsNull() || !node.persist_local_share(first)) ::_exit(3);
    const uint256 second = node.mint(first, 2);
    if (second.IsNull() || !node.persist_local_share(second)) ::_exit(4);
    const uint256 third = node.mint(second, 3);          // the control: never stored
    if (third.IsNull()) ::_exit(5);
    if (node.persist_local_share(H(999))) ::_exit(6);    // not in the chain
    {
        std::ofstream f(out);
        for (const auto& h : {first, second, third}) f << h.GetHex() << "\n";
    }
    ::raise(SIGKILL);
    ::_exit(7);
}

} // namespace

static void test_own_share_is_back_after_the_process_was_killed()
{
    StoreDir dir;
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0, "fork");
    if (pid == 0)
        make_shares_and_die(dir.p / "hashes");
    int status = 0;
    REQUIRE(::waitpid(pid, &status, 0) == pid, "waitpid");
    REQUIRE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "the process stored both shares and was killed");

    uint256 hashes[3];
    {
        std::ifstream f(dir.p / "hashes");
        for (auto& h : hashes) {
            std::string hex;
            f >> hex;
            h.SetHex(hex);
        }
    }
    REQUIRE(!hashes[2].IsNull(), "three shares were made");

    StoreNode node;
    REQUIRE(node.m_storage->is_available(), "the store opens again");
    node.load_persisted_shares();
    auto& chain = node.m_tracker.chain;
    REQUIRE(chain.contains(hashes[0]), "the first own share is back");
    REQUIRE(chain.contains(hashes[1]), "the second own share is back");
    CHECK(!chain.contains(hashes[2]), "the control was never stored");
    uint256 prev;
    chain.get_share(hashes[1]).invoke([&](auto* s) { prev = s->m_prev_hash; });
    CHECK(prev == hashes[0], "the parent link");
    CHECK(chain.get_height(hashes[1]) == 2, "linked into one chain");

    // The row beside the bytes.
    uint64_t absheight = 0, timestamp = 0;
    chain.get_share(hashes[1]).invoke([&](auto* s) { absheight = s->m_absheight; timestamp = s->m_timestamp; });
    std::vector<uint8_t> bytes;
    core::ShareMetadata row;
    REQUIRE(node.m_storage->load_share(hashes[1], bytes, row), "its row");
    CHECK(row.prev_hash == hashes[0], "the row names the parent");
    CHECK(row.height == absheight && row.timestamp == timestamp, "its height and time");
}

static void test_the_mint_stores_it_before_a_peer_has_it()
{
    const auto src = read_source(BCH_POOL_ENTRYPOINT_SRC);
    REQUIRE(!src.empty(), "the source is readable");
    const auto mint = src.find("share_hash = bch::create_local_share(");
    REQUIRE(mint != std::string::npos, "the mint");
    const auto unlock = src.find("lk.unlock();", mint);
    REQUIRE(unlock != std::string::npos, "the lock is released");
    const auto store = src.find("persist_local_share(share_hash)", mint);
    REQUIRE(store != std::string::npos, "the mint stores its share");
    CHECK(store < unlock, "stored under the tracker lock");
    const auto sent = src.find("broadcast_share(share_hash);", mint);
    REQUIRE(sent != std::string::npos, "the broadcast");
    CHECK(store < sent, "stored before a peer has it");
}

int run_own_share_store_checks()
{
    test_own_share_is_back_after_the_process_was_killed();
    test_the_mint_stores_it_before_a_peer_has_it();
    if (g_failures == 0)
        std::cout << "own_share_store: ok\n";
    return g_failures;
}
