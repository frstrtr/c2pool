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
// The mint path (main_dgb.cpp) is read as source: the share is stored after
// create_local_share and before the tracker lock is released, that is before
// broadcast_share.

#include <gtest/gtest.h>

#include <csignal>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <sstream>
#include <string>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

#include <c2pool/storage/sharechain_storage.hpp>
#include <core/filesystem.hpp>
#include <core/uint256.hpp>
#include <impl/dgb/node.hpp>
#include <impl/dgb/params.hpp>
#include <impl/dgb/run_loop_mint.hpp>
#include <impl/dgb/share.hpp>

#ifndef DGB_MAIN_SRC
#error "DGB_MAIN_SRC must be defined (the source that wires the mint)"
#endif

namespace {

uint256 H(uint64_t n) { return uint256(n); }

constexpr const char* kStore = "kat_own_share";

struct StoreNode : public dgb::NodeImpl
{
    StoreNode()
    {
        m_chain = &m_tracker.chain;
        m_storage = std::make_unique<c2pool::storage::SharechainStorage>(kStore);
    }
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using dgb::NodeImpl::load_persisted_shares;
    using dgb::NodeImpl::m_storage;
    using dgb::NodeImpl::m_tracker;

    // A share of this node on `prev`, by the mint's own function: no peer. The
    // PoW function is stubbed, so the fixed header clears the share target.
    // Not stored: that is the test's step.
    uint256 mint(const uint256& prev, uint32_t absheight)
    {
        struct {
            std::vector<unsigned char> header_bytes, coinbase_bytes;
            uint64_t subsidy = 72000000000ull;
            uint256 prev_share;
            std::vector<uint256> merkle_branches;
            std::vector<unsigned char> payout_script{0x76, 0xa9, 0x14};
            bool segwit_active = false;
            int64_t share_version = 35;
            uint64_t desired_version = 36;
        } in;
        in.payout_script.insert(in.payout_script.end(), 20, 0x11);
        in.payout_script.insert(in.payout_script.end(), {0x88, 0xac});
        in.coinbase_bytes = {0x03, 0x01, 0x02, 0x03};
        in.prev_share = prev;
        dgb::coin::SmallBlockHeaderType hdr;
        hdr.m_version = 0x20000002;
        hdr.m_timestamp = 1700000000u + absheight;
        hdr.m_bits = 0x1e0ffff0u;
        auto params = dgb::make_coin_params(/*testnet=*/false);
        params.pow_func = [](std::span<const unsigned char>) { return uint256(); };
        return dgb::mint_local_share_at_frozen_version(in, hdr, m_tracker, params, /*donation=*/66);
    }
};

struct StoreDir
{
    std::filesystem::path p;
    StoreDir() : p(std::filesystem::temp_directory_path() / ("c2pool_dgb_own_share_" + std::to_string(::getpid())))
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

TEST(DgbOwnShareStore, IsBackAfterTheProcessWasKilled)
{
    StoreDir dir;
    const pid_t pid = ::fork();
    ASSERT_TRUE(pid >= 0) << "fork";
    if (pid == 0)
        make_shares_and_die(dir.p / "hashes");
    int status = 0;
    ASSERT_EQ(::waitpid(pid, &status, 0), pid);
    ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) << "the process stored both shares and was killed";

    uint256 hashes[3];
    {
        std::ifstream f(dir.p / "hashes");
        for (auto& h : hashes) {
            std::string hex;
            f >> hex;
            h.SetHex(hex);
        }
    }
    ASSERT_FALSE(hashes[2].IsNull());

    StoreNode node;
    ASSERT_TRUE(node.m_storage->is_available()) << "the store opens again";
    node.load_persisted_shares();
    auto& chain = node.m_tracker.chain;
    ASSERT_TRUE(chain.contains(hashes[0])) << "the first own share is back";
    ASSERT_TRUE(chain.contains(hashes[1])) << "the second own share is back";
    EXPECT_TRUE(!chain.contains(hashes[2])) << "the control was never stored";
    uint256 prev;
    chain.get_share(hashes[1]).invoke([&](auto* s) { prev = s->m_prev_hash; });
    EXPECT_TRUE(prev == hashes[0]) << "the parent link";
    EXPECT_TRUE(chain.get_height(hashes[1]) == 2) << "linked into one chain";

    // The row beside the bytes.
    uint64_t absheight = 0, timestamp = 0;
    chain.get_share(hashes[1]).invoke([&](auto* s) { absheight = s->m_absheight; timestamp = s->m_timestamp; });
    std::vector<uint8_t> bytes;
    core::ShareMetadata row;
    ASSERT_TRUE(node.m_storage->load_share(hashes[1], bytes, row)) << "its row";
    EXPECT_TRUE(row.prev_hash == hashes[0]) << "the row names the parent";
    EXPECT_TRUE(row.height == absheight && row.timestamp == timestamp) << "its height and time";
}

TEST(DgbOwnShareStore, TheMintStoresItBeforeAPeerHasIt)
{
    const auto src = read_source(DGB_MAIN_SRC);
    ASSERT_TRUE(!src.empty()) << "the source is readable";
    const auto mint = src.find("share_hash = dgb::mint_local_share_at_frozen_version(");
    ASSERT_TRUE(mint != std::string::npos) << "the mint";
    const auto unlock = src.find("lk.unlock();", mint);
    ASSERT_TRUE(unlock != std::string::npos) << "the lock is released";
    const auto store = src.find("persist_local_share(share_hash)", mint);
    ASSERT_TRUE(store != std::string::npos) << "the mint stores its share";
    EXPECT_TRUE(store < unlock) << "stored under the tracker lock";
    const auto sent = src.find("broadcast_share(share_hash);", mint);
    ASSERT_TRUE(sent != std::string::npos) << "the broadcast";
    EXPECT_TRUE(store < sent) << "stored before a peer has it";
}
