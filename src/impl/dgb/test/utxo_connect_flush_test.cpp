// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The full_block connect of the DGB fee-proof view, all or nothing
// (coin/utxo_accrual.hpp connect_and_flush; rides dgb_mempool_ingest_test).
// A real UTXOViewDB in a fresh temp dir under a UTXOViewCache:
//   - an anchor block A at 100 connects and flushes: best = A, its coinbase
//     coin O_A is in the view;
//   - block B at 101 (spends O_A, creates O_B) whose undo write throws, or is
//     refused: the connect fails, the view is still at A with O_A and
//     without O_B, and nothing is left in the cache;
//   - then a sibling B' at 101 (creates O_B') connects: best = B', O_B'
//     exists, O_B never did; a mempool tx spending O_B is not priced, one
//     spending O_B' is;
//   - an in-memory view (no DB: its flush fails) keeps no coin of a block
//     the helper could not flush;
//   - main_dgb connects through the helper only.
// ---------------------------------------------------------------------------

#include <impl/dgb/coin/block.hpp>
#include <impl/dgb/coin/mempool.hpp>
#include <impl/dgb/coin/transaction.hpp>
#include <impl/dgb/coin/utxo_accrual.hpp>

#include <core/coin/utxo.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/coin/utxo_view_db.hpp>
#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#ifndef DGB_MAIN_SRC
#error "DGB_MAIN_SRC must name src/c2pool/main_dgb.cpp"
#endif

namespace {

using core::coin::BlockUndo;
using core::coin::Coin;
using core::coin::Outpoint;
using core::coin::UTXOViewCache;
using core::coin::UTXOViewDB;
using dgb::coin::BlockType;
using dgb::coin::MutableTransaction;
using dgb::coin::compute_txid;

using Bytes = std::vector<unsigned char>;

// A UTXOViewDB in a fresh temp dir and a UTXOViewCache over it; the dir is
// removed at the end (the same open as main_dgb's fee-proof lane).
struct TempView {
    std::filesystem::path dir;
    std::unique_ptr<UTXOViewDB> db;
    std::unique_ptr<UTXOViewCache> view;

    TempView()
    {
        std::mt19937_64 rng(std::random_device{}());
        dir = std::filesystem::temp_directory_path() / ("dgb_utxo_connect_flush_" + std::to_string(rng()));
        std::filesystem::create_directories(dir);
        db = std::make_unique<UTXOViewDB>(dir.string());
        EXPECT_TRUE(db->open());
        view = std::make_unique<UTXOViewCache>(db.get());
    }
    ~TempView()
    {
        view.reset();
        db.reset();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

Bytes p2pkh(unsigned char tag)
{
    Bytes s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, tag);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

MutableTransaction coinbase(uint32_t height, unsigned char tag)
{
    MutableTransaction tx;
    tx.version = 1;
    tx.locktime = 0;
    dgb::coin::TxIn in;
    in.prevout.hash.SetNull();
    in.prevout.index = 0xffffffff;
    in.scriptSig.m_data = {0x03, static_cast<unsigned char>(height), static_cast<unsigned char>(height >> 8), tag};
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    dgb::coin::TxOut out;
    out.value = 72'000'000'000;
    out.scriptPubKey.m_data = p2pkh(tag);
    tx.vout.push_back(out);
    return tx;
}

MutableTransaction spend(const Outpoint& op, int64_t value, unsigned char tag)
{
    MutableTransaction tx;
    tx.version = 1;
    tx.locktime = 0;
    dgb::coin::TxIn in;
    in.prevout.hash = op.txid;
    in.prevout.index = op.index;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    dgb::coin::TxOut out;
    out.value = value;
    out.scriptPubKey.m_data = p2pkh(tag);
    tx.vout.push_back(out);
    return tx;
}

BlockType block_of(const uint256& prev, uint32_t time, std::vector<MutableTransaction> txs)
{
    BlockType b;
    b.m_version = 0x20000002;
    b.m_previous_block = prev;
    b.m_timestamp = time;
    b.m_bits = 0x1a01d9f9;
    b.m_nonce = 0;
    b.m_txs = std::move(txs);
    b.m_merkle_root = compute_txid(b.m_txs[0]);   // a test block: the field only feeds its id
    return b;
}

// The block's id as main_dgb computes it: sha256d of its 80-byte header.
uint256 id_of(const BlockType& b)
{
    auto packed = pack(static_cast<const dgb::coin::BlockHeaderType&>(b));
    return Hash(packed.get_span());
}

// main_dgb's txid: sha256d of the stripped serialization.
uint256 dgb_txid(const MutableTransaction& tx)
{
    return compute_txid(tx);
}

bool has(UTXOViewCache& v, const Outpoint& op)
{
    Coin c;
    return v.get_coin(op, c);
}

// The record writer main_dgb passes: UTXOViewDB::put_block_undo.
auto db_put_undo(UTXOViewDB& db)
{
    return [&db](uint32_t h, const BlockUndo& u) { return db.put_block_undo(h, u); };
}

// Blocks A (100), B (101, on A) and B' (101, on A, other txs).
struct Chain {
    BlockType a, b, b2;
    uint256 id_a, id_b, id_b2;
    Outpoint o_a, o_b, o_b2;

    Chain()
    {
        a = block_of(uint256(), 1'788'581'092, {coinbase(100, 0xa0)});
        id_a = id_of(a);
        o_a = Outpoint(compute_txid(a.m_txs[0]), 0);
        const MutableTransaction tb = spend(o_a, 71'999'990'000, 0xb0);
        b = block_of(id_a, 1'788'581'160, {coinbase(101, 0xb1), tb});
        id_b = id_of(b);
        o_b = Outpoint(compute_txid(tb), 0);
        const MutableTransaction tb2 = spend(o_a, 71'999'980'000, 0xc0);
        b2 = block_of(id_a, 1'788'581'161, {coinbase(101, 0xc1), tb2});
        id_b2 = id_of(b2);
        o_b2 = Outpoint(compute_txid(tb2), 0);
    }
};

// The view still at A: O_A there, O_B not, nothing pending.
void expect_held_at_a(UTXOViewCache& v, const Chain& c, const char* why)
{
    EXPECT_EQ(v.get_best_block(), c.id_a) << why;
    EXPECT_EQ(v.get_best_height(), 100u) << why;
    EXPECT_TRUE(has(v, c.o_a)) << why << ": the failed block's spend of O_A is still in the view";
    EXPECT_FALSE(has(v, c.o_b)) << why << ": the failed block's coin O_B is in the view";
    EXPECT_EQ(v.cache_size(), 0u) << why << ": the failed block's changes are still pending";
}

std::string main_dgb_code()
{
    std::ifstream in(DGB_MAIN_SRC);
    EXPECT_TRUE(in.good()) << "cannot open " << DGB_MAIN_SRC;
    std::stringstream ss;
    ss << in.rdbuf();
    // Without // comments: a commented-out call is no wiring.
    std::string out;
    std::istringstream lines(ss.str());
    std::string line;
    while (std::getline(lines, line)) {
        const auto c = line.find("//");
        out += (c == std::string::npos ? line : line.substr(0, c)) + "\n";
    }
    return out;
}

std::size_t count_of(const std::string& s, const std::string& needle)
{
    std::size_t n = 0;
    for (std::size_t at = 0; (at = s.find(needle, at)) != std::string::npos; ++at)
        ++n;
    return n;
}

} // namespace

// 1. The anchor block A at 100 connects and flushes: best = A, O_A in the view.
TEST(DgbUtxoConnectFlush, AnAnchorBlockConnectsAndFlushes)
{
    TempView t;
    const Chain c;
    ASSERT_TRUE(dgb::coin::connect_and_flush(*t.view, c.a, 100, dgb_txid, c.id_a, db_put_undo(*t.db)));
    EXPECT_EQ(t.view->get_best_block(), c.id_a);
    EXPECT_EQ(t.view->get_best_height(), 100u);
    EXPECT_TRUE(has(*t.view, c.o_a));
    EXPECT_EQ(t.view->cache_size(), 0u) << "a flushed block left changes pending";
    BlockUndo rec;
    EXPECT_TRUE(t.db->get_block_undo(100, rec)) << "no undo record for A";
}

// 2. B's undo write throws: the throw reaches the caller, the view is the
//    DB's at A again (O_A unspent, no O_B, nothing pending).
TEST(DgbUtxoConnectFlush, AThrowingUndoWriteLeavesTheViewAtItsParent)
{
    TempView t;
    const Chain c;
    ASSERT_TRUE(dgb::coin::connect_and_flush(*t.view, c.a, 100, dgb_txid, c.id_a, db_put_undo(*t.db)));
    bool asked = false;
    EXPECT_THROW(dgb::coin::connect_and_flush(*t.view, c.b, 101, dgb_txid, c.id_b,
                                              [&](uint32_t, const BlockUndo&) -> bool {
                                                  asked = true;
                                                  throw std::runtime_error("undo write failed");
                                              }),
                 std::runtime_error);
    EXPECT_TRUE(asked) << "the undo write was not attempted";
    expect_held_at_a(*t.view, c, "a throwing undo write");
}

// 3. B's undo write is refused (false): the connect fails, same state.
TEST(DgbUtxoConnectFlush, ARefusedUndoWriteLeavesTheViewAtItsParent)
{
    TempView t;
    const Chain c;
    ASSERT_TRUE(dgb::coin::connect_and_flush(*t.view, c.a, 100, dgb_txid, c.id_a, db_put_undo(*t.db)));
    EXPECT_FALSE(dgb::coin::connect_and_flush(*t.view, c.b, 101, dgb_txid, c.id_b,
                                              [](uint32_t, const BlockUndo&) { return false; }));
    expect_held_at_a(*t.view, c, "a refused undo write");
}

// 4. After B failed, its sibling B' at 101 connects on A's state: best = B',
//    O_B' exists and O_B never does. The mempool prices a tx spending O_B'
//    against the view, not one spending O_B.
TEST(DgbUtxoConnectFlush, ASiblingConnectsOnTheParentNotOnTheFailedBlock)
{
    TempView t;
    const Chain c;
    ASSERT_TRUE(dgb::coin::connect_and_flush(*t.view, c.a, 100, dgb_txid, c.id_a, db_put_undo(*t.db)));
    EXPECT_FALSE(dgb::coin::connect_and_flush(*t.view, c.b, 101, dgb_txid, c.id_b,
                                              [](uint32_t, const BlockUndo&) { return false; }));
    ASSERT_TRUE(dgb::coin::connect_and_flush(*t.view, c.b2, 101, dgb_txid, c.id_b2, db_put_undo(*t.db)))
        << "the sibling did not connect on A";
    EXPECT_EQ(t.view->get_best_block(), c.id_b2);
    EXPECT_EQ(t.view->get_best_height(), 101u);
    EXPECT_TRUE(has(*t.view, c.o_b2));
    EXPECT_FALSE(has(*t.view, c.o_b)) << "the failed block's coin reached the sibling's state";
    EXPECT_FALSE(has(*t.view, c.o_a)) << "the sibling's spend of O_A is not in the view";
    EXPECT_EQ(t.view->cache_size(), 0u);

    dgb::coin::Mempool pool(core::coin::DGB_LIMITS);
    const MutableTransaction on_b = spend(c.o_b, 71'999'900'000, 0xd0);
    const MutableTransaction on_b2 = spend(c.o_b2, 71'999'900'000, 0xd1);
    ASSERT_TRUE(pool.add_tx(on_b, t.view.get()));
    ASSERT_TRUE(pool.add_tx(on_b2, t.view.get()));
    const auto e_b = pool.get_entry(compute_txid(on_b));
    const auto e_b2 = pool.get_entry(compute_txid(on_b2));
    ASSERT_TRUE(e_b.has_value());
    ASSERT_TRUE(e_b2.has_value());
    EXPECT_FALSE(e_b->fee_known) << "a tx spending the failed block's coin was priced";
    EXPECT_TRUE(e_b2->fee_known) << "a tx spending the sibling's coin was not priced";
    EXPECT_EQ(e_b2->fee, 80'000u);
}

// 5. A view with no DB (its flush always fails): the helper fails and no
//    coin of the block is left in the view.
TEST(DgbUtxoConnectFlush, AFailedFlushLeavesNoCoinInTheView)
{
    UTXOViewCache view(nullptr);
    const Chain c;
    bool written = false;
    EXPECT_FALSE(dgb::coin::connect_and_flush(view, c.a, 100, dgb_txid, c.id_a,
                                              [&](uint32_t, const BlockUndo&) {
                                                  written = true;
                                                  return true;
                                              }));
    EXPECT_TRUE(written) << "the undo write was not attempted";
    EXPECT_EQ(view.cache_size(), 0u) << "the unflushed block's changes are still pending";
    EXPECT_FALSE(has(view, c.o_a)) << "a coin of the block that was not flushed is in the view";
}

// main_dgb's full_block handler connects through connect_and_flush only (no
// flush of its own), and a failed connect returns before the post-tip
// mempool maintenance and the body request.
TEST(DgbUtxoConnectFlush, MainDgbConnectsThroughTheHelper)
{
    const std::string s = main_dgb_code();
    ASSERT_FALSE(s.empty());
    EXPECT_EQ(count_of(s, "connect_and_flush("), 1u);
    EXPECT_EQ(s.find("dgb_utxo_ptr->flush("), std::string::npos) << "main_dgb flushes the view outside the helper";
    EXPECT_EQ(s.find("dgb_utxo_ptr->connect_block("), std::string::npos)
        << "main_dgb connects a block outside the helper";
    const auto call = s.find("connect_and_flush(");
    ASSERT_NE(call, std::string::npos);
    const auto ret = s.find("return;", call);
    const auto tip = s.find("mempool.on_block_connected(block, height, dgb_utxo_ptr);", call);
    const auto req = s.find("mempool_body_pub->request();", call);
    ASSERT_NE(ret, std::string::npos);
    ASSERT_NE(tip, std::string::npos);
    ASSERT_NE(req, std::string::npos);
    EXPECT_LT(ret, tip) << "a failed connect does not return before the mempool maintenance";
    EXPECT_LT(tip, req);
}
