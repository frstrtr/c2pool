// UTXOViewCache::generation(): every call that can change what get_coin
// returns (or the anchor) bumps it, on every branch; flush, prune_undo and the
// reads do not. A caller that loads it before and after a run of lookups and
// sees one value knows every lookup saw one state of the view (the mempool's
// unlocked lookups rely on this). ExclusiveHoldForTest blocks get_coin.

#include <core/coin/utxo_view_cache.hpp>
#include <core/coin/utxo_view_db.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#if !defined(_WIN32)
#include <unistd.h>
#endif

using core::coin::BlockUndo;
using core::coin::Coin;
using core::coin::Outpoint;
using core::coin::SyncState;
using core::coin::UTXOViewCache;
using core::coin::UTXOViewDB;

namespace {

struct GIn {
    struct {
        uint256 hash;
        uint32_t index{0};
    } prevout;
};
struct GOut {
    int64_t value{0};
    OPScript scriptPubKey;
};
struct GTx {
    uint256 id;
    std::vector<GIn> vin;
    std::vector<GOut> vout;
};
struct GBlock {
    std::vector<GTx> m_txs;
};

uint256 h(uint8_t tag, uint8_t n = 0)
{
    uint256 r;
    std::memset(r.data(), 0, 32);
    r.data()[0] = tag;
    r.data()[1] = n;
    return r;
}

OPScript p2pkh_like(uint8_t n)
{
    OPScript s;
    s.m_data = {0x76, 0xa9, 0x14};
    for (int i = 0; i < 20; ++i) s.m_data.push_back(static_cast<unsigned char>(n + i));
    s.m_data.push_back(0x88);
    s.m_data.push_back(0xac);
    return s;
}

Coin coin_of(int64_t v, uint32_t height = 10) { return Coin(v, p2pkh_like(static_cast<uint8_t>(v)), height, false); }

const auto kTxid = [](const GTx& t) { return t.id; };

// A block: a coinbase (one output) and one tx spending `spend` with one output.
GBlock block_spending(uint8_t tag, const Outpoint& spend)
{
    GBlock b;
    GTx cb;
    cb.id = h(tag, 0);
    cb.vout.push_back({5000, p2pkh_like(tag)});
    GTx tx;
    tx.id = h(tag, 1);
    GIn in;
    in.prevout.hash = spend.txid;
    in.prevout.index = spend.index;
    tx.vin.push_back(in);
    tx.vout.push_back({700, p2pkh_like(static_cast<uint8_t>(tag + 1))});
    b.m_txs = {cb, tx};
    return b;
}

std::string unique_dir(const char* name)
{
    namespace fs = std::filesystem;
#if !defined(_WIN32)
    const std::string pid = std::to_string(::getpid());
#else
    const std::string pid = "w";
#endif
    const fs::path p = fs::temp_directory_path() / ("c2pool-utxo-gen-" + pid + "-" + name);
    fs::remove_all(p);
    return p.string();
}

#define EXPECT_BUMPS(view, call)                                                      \
    do {                                                                              \
        const uint64_t g_before_ = (view).generation();                               \
        call;                                                                         \
        EXPECT_GT((view).generation(), g_before_) << "no bump: " #call;               \
    } while (0)

#define EXPECT_NO_BUMP(view, call)                                                    \
    do {                                                                              \
        const uint64_t g_before_ = (view).generation();                               \
        call;                                                                         \
        EXPECT_EQ((view).generation(), g_before_) << "bumped: " #call;                \
    } while (0)

}  // namespace

// Every mutator, every branch, on an in-memory view.
TEST(UtxoViewGeneration, EveryMutatorBumpsOnEveryBranch)
{
    UTXOViewCache v(nullptr);
    const Outpoint a(h(0xA0), 0), b(h(0xB0), 0);

    EXPECT_BUMPS(v, v.add_coin(a, coin_of(100)));
    EXPECT_BUMPS(v, v.add_coin(b, coin_of(200)));
    EXPECT_BUMPS(v, (void)v.spend_coin(b));

    // connect_block (partial view), then its disconnects.
    const GBlock b1 = block_spending(0x10, a);
    BlockUndo u1;
    EXPECT_BUMPS(v, u1 = v.connect_block(b1, 11, kTxid, h(0x11)));
    EXPECT_BUMPS(v, EXPECT_TRUE(v.disconnect_from_undo(u1)));
    BlockUndo u1b;
    EXPECT_BUMPS(v, u1b = v.connect_block(b1, 11, kTxid, h(0x11)));
    EXPECT_BUMPS(v, EXPECT_TRUE(v.disconnect_block(b1, u1b, kTxid)));  // record with outpoints

    // disconnect_block with a legacy record (outpoints taken from the block).
    BlockUndo u1c;
    EXPECT_BUMPS(v, u1c = v.connect_block(b1, 11, kTxid, h(0x11)));
    BlockUndo legacy = u1c;
    for (auto& tu : legacy.tx_undos) tu.spent_outpoints.clear();
    legacy.format = 1;
    ASSERT_FALSE(legacy.restorable());
    EXPECT_BUMPS(v, EXPECT_TRUE(v.disconnect_block(b1, legacy, kTxid)));

    // disconnect_from_undo's legacy branch: writes the cache, returns false.
    BlockUndo u1d;
    EXPECT_BUMPS(v, u1d = v.connect_block(b1, 11, kTxid, h(0x11)));
    BlockUndo legacy2 = u1d;
    for (auto& tu : legacy2.tx_undos) tu.spent_outpoints.clear();
    legacy2.format = 1;
    ASSERT_FALSE(legacy2.restorable());
    Coin out;
    ASSERT_TRUE(v.get_coin(Outpoint(h(0x10, 0), 0), out));  // the block's coinbase output
    EXPECT_BUMPS(v, EXPECT_FALSE(v.disconnect_from_undo(legacy2)));
    EXPECT_FALSE(v.get_coin(Outpoint(h(0x10, 0), 0), out)) << "the legacy branch removes the block's outputs";

    // connect_block_outputs_first.
    v.add_coin(a, coin_of(100));
    EXPECT_BUMPS(v, (void)v.connect_block_outputs_first(block_spending(0x20, a), 12, kTxid, h(0x21)));

    // Strict connect: an accepted block, and a refused one (nothing changes;
    // a spurious bump only costs a caller one re-run).
    v.add_coin(b, coin_of(200));
    EXPECT_BUMPS(v, EXPECT_TRUE(v.connect_block(block_spending(0x30, b), 13, kTxid, h(0x31), true).has_value()));
    EXPECT_BUMPS(v, EXPECT_FALSE(v.connect_block(block_spending(0x40, Outpoint(h(0xEE), 9)), 14, kTxid, h(0x41), true)
                                     .has_value()));

    EXPECT_BUMPS(v, v.discard_pending());
    EXPECT_BUMPS(v, EXPECT_TRUE(v.reanchor()));  // no store: the cache is still reset
}

// set_sync_state and reanchor with a store; flush (success and failure),
// prune_undo and every read leave the stamp alone, and a successful flush
// leaves every get_coin answer as it was.
TEST(UtxoViewGeneration, StoreMutatorsBumpFlushAndReadsDoNot)
{
    const std::string dir = unique_dir("store");
    {
        UTXOViewDB db(dir);
        ASSERT_TRUE(db.open());
        UTXOViewCache v(&db);
        const Outpoint a(h(0xA1), 0), b(h(0xB1), 1), gone(h(0xC1), 2);

        EXPECT_BUMPS(v, v.add_coin(a, coin_of(101)));
        EXPECT_BUMPS(v, v.add_coin(b, coin_of(202)));
        EXPECT_BUMPS(v, v.add_coin(gone, coin_of(303)));
        EXPECT_BUMPS(v, (void)v.spend_coin(gone));

        SyncState s;
        s.anchor_height = 0;
        EXPECT_BUMPS(v, EXPECT_TRUE(v.set_sync_state(s)));

        Coin ca, cb, cg;
        EXPECT_NO_BUMP(v, EXPECT_TRUE(v.flush(h(0xF1), 20)));
        ASSERT_TRUE(v.get_coin(a, ca));
        ASSERT_TRUE(v.get_coin(b, cb));
        EXPECT_EQ(ca.value, 101);
        EXPECT_EQ(cb.value, 202);
        EXPECT_FALSE(v.get_coin(gone, cg));
        EXPECT_EQ(v.cache_size(), 0u) << "the answers above came from the store";

        EXPECT_NO_BUMP(v, (void)v.prune_undo(10000, 288));
        EXPECT_NO_BUMP(v, (void)v.prune_undo(10600, 288));
        EXPECT_NO_BUMP(v, {
            Coin c;
            (void)v.get_coin(a, c);
            (void)v.have_coin(b);
            (void)v.get_output_value(a);
            (void)v.sync_state();
            (void)v.anchor_height();
            (void)v.complete(20, h(0xF1));
            (void)v.cache_size();
            (void)v.get_best_block();
            (void)v.get_best_height();
            (void)v.get_best();
            (void)v.blocks_connected();
        });

        EXPECT_BUMPS(v, EXPECT_TRUE(v.reanchor()));
    }
    std::filesystem::remove_all(dir);

    // A failed flush (no store) applies nothing and does not bump.
    UTXOViewCache mem(nullptr);
    mem.add_coin(Outpoint(h(0xD1), 0), coin_of(1));
    EXPECT_NO_BUMP(mem, EXPECT_FALSE(mem.flush(h(0xF2), 1)));
}

// The memory-order contract, with a writer and a reader on two threads: a
// lookup that sees a mutator's effect is followed by a load that sees its
// bump. The writer's k-th add_coin is the view's k-th mutation, so
// generation() == k right after it.
TEST(UtxoViewGeneration, LookupThatSeesAChangeSeesItsBump)
{
    UTXOViewCache v(nullptr);
    constexpr uint32_t N = 20000;
    auto op = [](uint32_t k) { return Outpoint(h(0x55, static_cast<uint8_t>(k & 0xff)), k); };
    std::atomic<bool> done{false};
    std::thread writer([&] {
        for (uint32_t k = 1; k <= N; ++k) v.add_coin(op(k), coin_of(static_cast<int64_t>(k)));
        done = true;
    });
    uint64_t checks = 0;
    do {  // at least once, even if the writer is already done
        const uint64_t g0 = v.generation();
        Coin c;
        const bool next_seen = v.get_coin(op(static_cast<uint32_t>(g0) + 1), c);
        const bool cur_seen = g0 == 0 || v.get_coin(op(static_cast<uint32_t>(g0)), c);
        const uint64_t g1 = v.generation();
        ++checks;
        // No ASSERT here: returning with the writer running would terminate.
        if (!cur_seen) {
            ADD_FAILURE() << "g0=" << g0 << ": the bumped mutation's write is not visible";
            break;
        }
        if (next_seen && g1 <= g0) {
            ADD_FAILURE() << "a lookup saw add #" << g0 + 1 << " but the stamp did not move";
            break;
        }
    } while (!done.load());
    writer.join();
    EXPECT_EQ(v.generation(), uint64_t{N});
    EXPECT_GT(checks, 0u);
}

// ExclusiveHoldForTest holds the lock: a get_coin on another thread waits
// until the guard goes.
TEST(UtxoViewGeneration, ExclusiveHoldBlocksLookups)
{
    UTXOViewCache v(nullptr);
    const Outpoint a(h(0xA2), 0);
    v.add_coin(a, coin_of(7));
    std::atomic<bool> looked{false};
    std::thread reader;
    {
        UTXOViewCache::ExclusiveHoldForTest hold(v);
        reader = std::thread([&] {
            Coin c;
            EXPECT_TRUE(v.get_coin(a, c));
            looked = true;
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        EXPECT_FALSE(looked.load()) << "get_coin ran while the view was held";
    }
    reader.join();
    EXPECT_TRUE(looked.load());
    EXPECT_NO_BUMP(v, { UTXOViewCache::ExclusiveHoldForTest hold2(v); });
}
