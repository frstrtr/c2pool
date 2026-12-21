// SPDX-License-Identifier: AGPL-3.0-or-later
// The MWEB state (../mweb_native/mweb_state.hpp): blocks connected and
// undone by Litecoin Core's code, flushes that stop at every step, stored
// data that is wrong, and every refusal leaving the state as it was.
// Chains come from mweb_state_chain.hpp.

#include "mweb_power_cut_env.hpp"
#include "mweb_state_test_util.hpp"

#include "../mweb_check/state_store_leveldb.hpp"
#include "../mweb_native/state_db.hpp"

#include <consensus/params.h>
#include <hash.h>

#include <mw/consensus/Aggregation.h>
#include <mw/crypto/Schnorr.h>
#include <mw/mmr/LeafSet.h>
#include <mw/mmr/MMR.h>
#include <mw/mmr/MMRUtil.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace mweb_state_test;
using ltc::mweb_check::LevelDbStateStore;
using native::MwebState;
using native::StateParams;
using native::StateResult;
using native::StateStatus;
using native::StateStore;

// ── calls into the kernel, counted ──────────────────────────────────────
//
// The test links with --wrap for these: libmw's file class and LevelDB
// reach the disk through them. A test can end the process at the Nth one.
namespace {
struct Calls {
    bool armed = false;
    int kill_at = -1;       // SIGKILL before this event, counted from 0
    int seen = 0;
    std::vector<std::string> synced;   // files given to fdatasync
    std::function<void()> after_fsync;
    void event()
    {
        if (armed && seen++ == kill_at) {
            ::kill(::getpid(), SIGKILL);
            ::pause();
        }
    }
} g_calls;

std::string fd_path(int fd)
{
    char link[64], path[4096];
    std::snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    const ssize_t n = ::readlink(link, path, sizeof path - 1);
    return n > 0 ? std::string(path, static_cast<size_t>(n)) : std::string();
}
} // namespace

extern "C" {
int __real_fdatasync(int);
int __real_fsync(int);
int __real_truncate(const char*, off_t);
int __real_remove(const char*);
int __real_unlink(const char*);
int __real_rename(const char*, const char*);
int __wrap_fdatasync(int fd)
{
    g_calls.event();
    if (g_calls.armed) g_calls.synced.push_back(fd_path(fd));
    return __real_fdatasync(fd);
}
int __wrap_fsync(int fd)
{
    g_calls.event();
    const int r = __real_fsync(fd);
    if (g_calls.after_fsync) g_calls.after_fsync();
    return r;
}
int __wrap_truncate(const char* p, off_t n) { g_calls.event(); return __real_truncate(p, n); }
int __wrap_remove(const char* p) { g_calls.event(); return __real_remove(p); }
int __wrap_unlink(const char* p) { g_calls.event(); return __real_unlink(p); }
int __wrap_rename(const char* a, const char* b) { g_calls.event(); return __real_rename(a, b); }
}

namespace {

class MemStore final : public StateStore
{
public:
    std::map<std::string, std::vector<uint8_t>> rows;

    Get get(const std::string& key, std::vector<uint8_t>& value) override
    {
        const auto it = rows.find(key);
        if (it == rows.end()) return Get::Missing;
        value = it->second;
        return Get::Found;
    }
    bool write(const std::vector<Op>& ops) override
    {
        for (const Op& op : ops) {
            if (op.erase) {
                rows.erase(op.key);
            } else {
                rows[op.key] = op.value;
            }
        }
        return true;
    }
    bool replace_all(const std::vector<Op>& ops) override
    {
        rows.clear();
        return write(ops);
    }
    bool count(char prefix, uint64_t& n) override
    {
        n = 0;
        for (const auto& row : rows) n += !row.first.empty() && row.first[0] == prefix;
        return true;
    }
};

// Another store with calls that fail, and a look at each one.
class HookStore final : public StateStore
{
public:
    explicit HookStore(StateStore& below) : m_below(below) {}

    int fail_get_at = -1;
    int gets = 0;
    bool fail_write = false;
    bool fail_replace = false;
    bool fail_count = false;
    std::function<void(const std::string& key)> on_get;
    std::function<void()> on_write;

    Get get(const std::string& key, std::vector<uint8_t>& value) override
    {
        if (on_get) on_get(key);
        if (gets++ == fail_get_at) return Get::Error;
        return m_below.get(key, value);
    }
    bool write(const std::vector<Op>& ops) override
    {
        g_calls.event();
        if (on_write) on_write();
        if (fail_write) return false;
        const bool ok = m_below.write(ops);
        g_calls.event();
        return ok;
    }
    bool replace_all(const std::vector<Op>& ops) override
    {
        g_calls.event();
        if (fail_replace) return false;
        const bool ok = m_below.replace_all(ops);
        g_calls.event();
        return ok;
    }
    bool count(char prefix, uint64_t& n) override { return !fail_count && m_below.count(prefix, n); }

private:
    StateStore& m_below;
};

std::string text(const StateResult& r)
{
    static const char* const names[] = {"Ok",         "NotNext",    "BadCopy",  "Consensus",
                                        "NoUndoData", "UndoFailed", "BadState", "Fatal"};
    return std::string(names[static_cast<int>(r.status)]) + " " + r.reason
        + (r.detail.empty() ? std::string() : " (" + r.detail + ")");
}

::testing::AssertionResult is(const StateResult& r, StateStatus status, const std::string& reason = {})
{
    if (r.status == status && r.reason == reason) return ::testing::AssertionSuccess();
    return ::testing::AssertionFailure() << "got " << text(r) << ", expected " << text({status, reason, {}});
}
::testing::AssertionResult ok(const StateResult& r) { return is(r, StateStatus::Ok); }

std::unique_ptr<MwebState> open(const std::string& dir, StateStore& store, const StateParams& p,
                                StateResult* out = nullptr)
{
    StateResult r;
    auto state = native::open_state(dir, store, p, &r);
    EXPECT_EQ(state != nullptr, r.status == StateStatus::Ok) << text(r);
    if (out != nullptr) {
        *out = r;
    } else {
        EXPECT_TRUE(ok(r));
    }
    return state;
}

StateResult connect(MwebState& s, const Made& m)
{
    return s.connect(m.hash(), m.prev(), m.height, m.bytes.data(), m.bytes.size());
}

// The state is the one after block `height` of `c`. `others` are outputs
// of another chain: unspent here only if this chain has them too.
void expect_at(const MwebState& s, const Chain& c, int32_t height, const std::set<Id>& others = {})
{
    const Made& m = c.at(height);
    const native::StateTip t = s.tip();
    ASSERT_TRUE(t.present);
    ASSERT_EQ(t.height, height);
    EXPECT_EQ(t.hash, m.hash());
    EXPECT_EQ(t.hogex_txid, m.hogex_txid());
    EXPECT_EQ(t.amount, m.amount());
    ASSERT_EQ(t.has_header, m.has_mweb());
    if (t.has_header) {
        const mw::Header::CPtr& h = m.block.mweb_block.m_block->GetHeader();
        EXPECT_EQ(t.mweb_header_hash, to_id(h->GetHash()));
        EXPECT_EQ(t.num_outputs, h->GetNumTXOs());
    }
    EXPECT_EQ(s.counts().unspent, m.unspent.size());
    std::set<Id> all = c.all_outputs();
    all.insert(others.begin(), others.end());
    for (const Id& id : all) ASSERT_EQ(s.has_output(id), m.unspent.count(id) ? 1 : 0);
}

StateResult self_check(MwebState& s, const Chain& c)
{
    const Made& m = c.at(s.tip().height);
    return s.self_check(m.bytes.data(), m.bytes.size());
}

void start(MwebState& s, const Chain& c) { ASSERT_TRUE(ok(s.start(c.at(kPin - 1).hash(), kPin - 1))); }

void connect_to(MwebState& s, const Chain& c, int32_t height)
{
    for (int32_t h = s.tip().height + 1; h <= height; ++h) ASSERT_TRUE(ok(connect(s, c.at(h)))) << "height " << h;
}
void undo_to(MwebState& s, int32_t height)
{
    while (s.tip().height > height) ASSERT_TRUE(ok(s.disconnect(s.tip().hash))) << "height " << s.tip().height;
}

// ── a chain, its undo, reorgs ───────────────────────────────────────────

enum class StoreKind { Memory, LevelDb };

class MwebStateOnStore : public ::testing::TestWithParam<StoreKind>
{
protected:
    TempDir m_dir;
    MemStore m_mem;
    std::unique_ptr<LevelDbStateStore> m_level;

    StateStore& store()
    {
        if (GetParam() == StoreKind::Memory) return m_mem;
        if (!m_level) {
            std::string why;
            m_level = LevelDbStateStore::open(m_dir.sub("db"), why);
            if (!m_level) throw std::runtime_error(why);
        }
        return *m_level;
    }
    void close_store() { m_level.reset(); }
};

TEST_P(MwebStateOnStore, FollowsAChainAcrossFlushesAndReopens)
{
    const Chain& c = shared_chain();
    auto s = open(m_dir.sub("s"), store(), params());
    ASSERT_TRUE(s);
    EXPECT_FALSE(s->tip().present);
    start(*s, c);
    expect_at(*s, c, kPin - 1);
    for (int32_t h = kPin; h <= kTop; ++h) {
        ASSERT_TRUE(ok(connect(*s, c.at(h)))) << "height " << h;
        expect_at(*s, c, h);
        if (h % 11 == 0) {
            ASSERT_TRUE(ok(s->flush()));
            EXPECT_EQ(s->tip().flushed_height, h);
            expect_at(*s, c, h);
        }
        if (h % 13 == 0) {
            ASSERT_TRUE(ok(s->flush()));
            s.reset();
            close_store();
            s = open(m_dir.sub("s"), store(), params());
            ASSERT_TRUE(s);
            EXPECT_EQ(s->tip().flushed_height, h);
            expect_at(*s, c, h);
            EXPECT_EQ(s->counts().undo_records, static_cast<uint32_t>(h - kPin + 1));
        }
        if (h % 9 == 0) ASSERT_TRUE(ok(self_check(*s, c))) << "height " << h;
    }
    ASSERT_TRUE(ok(self_check(*s, c)));
    expect_at(*s, c, kTop);
    EXPECT_EQ(s->counts().failures, 0u);

    // libmw's files hold the tree and the leafset of the tip's header, and
    // the files before them are gone.
    const uint32_t index = s->counts().file_index;
    int leaf_files = 0, hash_files = 0;
    for (const auto& e : fs::directory_iterator(m_dir.sub("s"))) {
        leaf_files += e.path().filename().string().compare(0, 4, "leaf") == 0;
        hash_files += e.path().filename().string()[0] == 'O';
    }
    EXPECT_EQ(leaf_files, 1);
    EXPECT_EQ(hash_files, 1);
    const std::vector<uint8_t> leafset = read_file(file_of(m_dir.sub("s"), 'l', index));
    const mw::Header::CPtr& header = c.at(kTop).block.mweb_block.m_block->GetHeader();
    EXPECT_EQ(to_id(Hashed(std::vector<uint8_t>(leafset.begin() + 8, leafset.end()))), to_id(header->GetLeafsetRoot()));
    EXPECT_EQ(read_file(file_of(m_dir.sub("s"), 'O', index)).size(),
              mmr::LeafIndex::At(header->GetNumTXOs()).GetPosition() * 32);
}

// Reorgs of 1, 10 and all the blocks the undo data reaches, with the
// flushes in every place they can be.
TEST(MwebState, ReorgsEndAtTheStateOfTheOtherChain)
{
    TempDir tmp;
    const Chain& a = shared_chain();
    const uint32_t depth = 20;
    const std::set<Id> of_a = a.all_outputs();
    for (const int undone : {1, 10, static_cast<int>(depth)}) {
        Chain b = a.fork(kTop - undone, tmp.sub("gen" + std::to_string(undone)));
        b.grow(undone + 1);
        for (int mode = 0; mode < 8; ++mode) {
            const std::string tag = "undone " + std::to_string(undone) + " mode " + std::to_string(mode);
            SCOPED_TRACE(tag);
            const std::string dir = tmp.sub("r" + std::to_string(undone) + "_" + std::to_string(mode));

            MemStore mem;
            auto s = open(dir, mem, params(depth));
            start(*s, a);
            connect_to(*s, a, kTop - undone / 2 - 1);
            if (mode & 1) ASSERT_TRUE(ok(s->flush()));
            connect_to(*s, a, kTop);
            if (mode & 2) ASSERT_TRUE(ok(s->flush()));
            EXPECT_EQ(s->counts().undo_records, depth);
            undo_to(*s, kTop - undone);
            expect_at(*s, b, kTop - undone, of_a);
            if (mode & 4) {
                ASSERT_TRUE(ok(self_check(*s, b)));
                s.reset();
                s = open(dir, mem, params(depth));
                expect_at(*s, b, kTop - undone, of_a);
            }
            EXPECT_EQ(s->counts().undo_records, depth - static_cast<uint32_t>(undone));
            connect_to(*s, b, b.tip_height());
            expect_at(*s, b, b.tip_height(), of_a);
            ASSERT_TRUE(ok(self_check(*s, b)));
            s.reset();
            s = open(dir, mem, params(depth));
            expect_at(*s, b, b.tip_height(), of_a);

            // The stored rows are those of a state that never saw `a`'s end.
            MemStore plain;
            auto p = open(dir + "_plain", plain, params(depth));
            start(*p, b);
            connect_to(*p, b, b.tip_height());
            ASSERT_TRUE(ok(p->flush()));
            for (const char table : {'U', 'O'}) {
                std::map<std::string, std::vector<uint8_t>> one, two;
                for (const auto& row : mem.rows) if (row.first[0] == table) one.insert(row);
                for (const auto& row : plain.rows) if (row.first[0] == table) two.insert(row);
                if (table == 'U') {
                    EXPECT_EQ(one, two);
                } else {
                    // Leaves above a rewind are overwritten, not erased.
                    for (const auto& row : two) EXPECT_EQ(one[row.first], row.second);
                }
            }
        }
    }
}

TEST(MwebState, OneBlockDeeperThanTheUndoDataIsRefused)
{
    TempDir tmp;
    const Chain& c = shared_chain();
    const uint32_t depth = 5;
    for (const bool flushed : {false, true}) {
        const std::string dir = tmp.sub(flushed ? "f" : "n");
        MemStore mem;
        auto s = open(dir, mem, params(depth));
        start(*s, c);
        connect_to(*s, c, kPin + 20);
        if (flushed) {
            ASSERT_TRUE(ok(s->flush()));
            uint64_t rows = 0;
            ASSERT_TRUE(mem.count('c', rows));
            EXPECT_EQ(rows, depth + 1u);   // the undo records and the tip's
            s.reset();
            s = open(dir, mem, params(depth));
        }
        EXPECT_EQ(s->counts().undo_records, depth);
        undo_to(*s, kPin + 20 - static_cast<int32_t>(depth));
        EXPECT_EQ(s->counts().undo_records, 0u);
        EXPECT_TRUE(is(s->disconnect(s->tip().hash), StateStatus::NoUndoData, "no-undo-data"));
        expect_at(*s, c, kPin + 20 - static_cast<int32_t>(depth));
        ASSERT_TRUE(ok(self_check(*s, c)));
        uint64_t rows = 0;
        ASSERT_TRUE(mem.count('c', rows));
        EXPECT_EQ(rows, 1u);
        connect_to(*s, c, kTop);
        expect_at(*s, c, kTop);
        ASSERT_TRUE(ok(self_check(*s, c)));
    }
}

TEST_P(MwebStateOnStore, ReorgAcrossTheFirstBlock)
{
    const Chain& a = shared_chain();
    Chain b = a.fork(kPin - 1, m_dir.sub("gen"));
    b.grow(6);
    const std::set<Id> of_a = a.all_outputs();
    for (const bool flush_before : {false, true}) {
        for (const bool reopen_at_start : {false, true}) {
            SCOPED_TRACE(std::to_string(flush_before) + std::to_string(reopen_at_start));
            const std::string dir = m_dir.sub("s" + std::to_string(flush_before) + std::to_string(reopen_at_start));
            MemStore mem;
            auto s = open(dir, mem, params());
            start(*s, a);
            connect_to(*s, a, kPin + 3);
            if (flush_before) ASSERT_TRUE(ok(s->flush()));
            undo_to(*s, kPin - 1);
            expect_at(*s, b, kPin - 1, of_a);
            EXPECT_EQ(mem.rows.size(), 1u);   // the tip's row
            EXPECT_EQ(flushed_files(dir), 0);
            EXPECT_TRUE(is(s->disconnect(s->tip().hash), StateStatus::NoUndoData, "no-undo-data"));
            if (reopen_at_start) {
                s.reset();
                s = open(dir, mem, params());
                expect_at(*s, b, kPin - 1, of_a);
            }
            ASSERT_TRUE(ok(self_check(*s, b)));
            connect_to(*s, b, b.tip_height());
            expect_at(*s, b, b.tip_height(), of_a);
            ASSERT_TRUE(ok(self_check(*s, b)));
            s.reset();
            s = open(dir, mem, params());
            expect_at(*s, b, b.tip_height(), of_a);
        }
    }
}

INSTANTIATE_TEST_SUITE_P(Stores, MwebStateOnStore, ::testing::Values(StoreKind::Memory, StoreKind::LevelDb),
                         [](const ::testing::TestParamInfo<StoreKind>& i) {
                             return std::string(i.param == StoreKind::Memory ? "Memory" : "LevelDb");
                         });

// ── what is refused ─────────────────────────────────────────────────────

TEST(MwebState, StartAndOrderOfRequests)
{
    TempDir dir;
    const Chain& c = shared_chain();
    MemStore mem;
    auto s = open(dir.sub("s"), mem, params());
    EXPECT_TRUE(is(connect(*s, c.at(kPin)), StateStatus::NotNext, "no-state"));
    EXPECT_TRUE(is(s->disconnect(c.at(kPin).hash()), StateStatus::NotNext, "not-the-tip"));
    EXPECT_TRUE(is(s->self_check(c.at(kPin).bytes.data(), c.at(kPin).bytes.size()), StateStatus::NotNext, "no-state"));
    EXPECT_TRUE(is(s->start(c.at(kPin).hash(), kPin), StateStatus::NotNext, "wrong-height"));
    EXPECT_TRUE(is(s->start(c.at(kPin).hash(), kPin - 2), StateStatus::NotNext, "wrong-height"));
    EXPECT_TRUE(ok(s->flush()));
    EXPECT_TRUE(mem.rows.empty());
    start(*s, c);
    EXPECT_TRUE(is(s->start(c.at(kPin - 1).hash(), kPin - 1), StateStatus::NotNext, "has-a-tip"));
    s.reset();
    s = open(dir.sub("s"), mem, params());
    expect_at(*s, c, kPin - 1);

    connect_to(*s, c, kPin + 4);
    const Made& next = c.at(kPin + 5);
    const uint8_t* const data = next.bytes.data();
    const size_t size = next.bytes.size();
    EXPECT_TRUE(is(s->connect(next.hash(), next.prev(), kPin + 6, data, size), StateStatus::NotNext, "not-next"));
    EXPECT_TRUE(is(s->connect(next.hash(), next.prev(), kPin + 4, data, size), StateStatus::NotNext, "not-next"));
    EXPECT_TRUE(is(s->connect(next.hash(), next.hash(), kPin + 5, data, size), StateStatus::NotNext, "not-next"));
    EXPECT_TRUE(is(connect(*s, c.at(kPin + 4)), StateStatus::NotNext, "not-next"));
    EXPECT_TRUE(is(s->disconnect(next.hash()), StateStatus::NotNext, "not-the-tip"));
    // The caller's word on the hashes is checked against the bytes.
    EXPECT_TRUE(is(s->connect(next.prev(), next.prev(), kPin + 5, data, size), StateStatus::BadCopy, "wrong-block-hash"));
    const Made& later = c.at(kPin + 6);
    EXPECT_TRUE(is(s->connect(later.hash(), next.prev(), kPin + 5, later.bytes.data(), later.bytes.size()),
                   StateStatus::NotNext, "wrong-prev-hash"));
    const Made& wrong = c.at(kPin + 3);
    EXPECT_TRUE(is(s->self_check(wrong.bytes.data(), wrong.bytes.size()), StateStatus::BadCopy, "wrong-block-hash"));
    expect_at(*s, c, kPin + 4);
    connect_to(*s, c, kTop);
    ASSERT_TRUE(ok(self_check(*s, c)));
}

TEST(MwebState, BytesThatAreNotOneBlockAreABadCopy)
{
    TempDir dir;
    const Chain& c = shared_chain();
    MemStore mem;
    auto s = open(dir.sub("s"), mem, params());
    start(*s, c);
    connect_to(*s, c, kPin + 4);
    const Made& next = c.at(kPin + 5);
    const auto send = [&](const std::vector<uint8_t>& bytes) {
        return s->connect(next.hash(), next.prev(), next.height, bytes.data(), bytes.size());
    };
    for (size_t n = 0; n < next.bytes.size(); n += n < 400 ? 1 : 97) {
        const StateResult r = send(std::vector<uint8_t>(next.bytes.begin(), next.bytes.begin() + static_cast<long>(n)));
        ASSERT_TRUE(is(r, StateStatus::BadCopy, "bad-bytes")) << n;
    }
    std::vector<uint8_t> longer = next.bytes;
    longer.push_back(0);
    const StateResult extra = send(longer);
    EXPECT_TRUE(is(extra, StateStatus::BadCopy, "bad-bytes"));
    EXPECT_EQ(extra.detail, "bytes after the block");
    CBlock none = next.block;
    none.vtx.clear();
    none.mweb_block.SetNull();
    const StateResult empty = send(network_bytes(none));
    EXPECT_TRUE(is(empty, StateStatus::BadCopy, "bad-bytes"));
    EXPECT_EQ(empty.detail, "no transactions");
    expect_at(*s, c, kPin + 4);
    connect_to(*s, c, kTop);
    ASSERT_TRUE(ok(self_check(*s, c)));
}

// A kernel with any feature byte, signed as Kernel::Create signs its own.
Kernel signed_kernel(const BlindingFactor& blind, uint8_t features, CAmount fee)
{
    const Commitment excess = Commitment::Blinded(blind, 0);
    const mw::Hash message = Kernel::GetSignatureMessage(features, excess, boost::none, fee, boost::none,
                                                         std::vector<PegOutCoin>{}, boost::none, {});
    return Kernel(features, fee, boost::none, {}, boost::none, boost::none, {}, excess, Schnorr::Sign(blind.data(), message));
}

// `in` spent into one output with the fee 10, the kernel as given.
test::Tx spend_with_features(const test::TxOutput& in, uint8_t features)
{
    const CAmount fee = 10;
    const SecretKey sender = SecretKey::Random(), input_key = SecretKey::Random();
    const test::TxOutput out = test::TxOutput::Create(sender, SecretKey::Random(), SecretKey::Random(), in.GetAmount() - fee);
    const BlindingFactor excess = BlindingFactor::Random();
    Blinds kernel_offset, stealth_offset;
    kernel_offset.Add(out.GetBlind()).Sub(in.GetBlind()).Sub(excess);
    stealth_offset.Add(sender).Add(input_key).Sub(in.GetSpendKey());
    const Input input = Input::Create(in.GetOutputID(), in.GetCommitment(), input_key, in.GetSpendKey());
    const auto tx = mw::Transaction::Create(kernel_offset.Total(), stealth_offset.Total(), {input}, {out.GetOutput()},
                                            {signed_kernel(excess, features, fee)});
    return test::Tx(tx, {out});
}

CMutableTransaction hogex_of(const CBlock& b) { return CMutableTransaction(*b.vtx.back()); }
void set_hogex(CBlock& b, CMutableTransaction t) { b.vtx.back() = MakeTransactionRef(std::move(t)); }

// The HogEx commits to the header the block carries.
void recommit(CBlock& b)
{
    CMutableTransaction t = hogex_of(b);
    t.vout.front().scriptPubKey = witness_script(OP_8, b.mweb_block.m_block->GetHeader()->GetHash().vec());
    set_hogex(b, std::move(t));
}

TEST(MwebState, EveryRefusalLeavesTheStateAsItWas)
{
    TempDir dir;
    Chain c(kPin, dir.sub("gen"));
    c.grow(16);
    // Coins the cases spend; the blocks above hold none of this kind.
    const test::Tx a = test::Tx::CreatePegIn(700000), b = test::Tx::CreatePegIn(800000);
    c.add({a, b});
    const test::TxOutput coin_a = a.GetOutputs()[0], coin_b = b.GetOutputs()[0];

    // The next block: two peg-ins, a spend and a peg-out.
    const std::vector<test::Tx> txs = {test::Tx::CreatePegIn(1000), test::Tx::CreatePegIn(2000), Chain::split(coin_a, 5000),
                                       test::Tx::CreatePegOut(coin_b, 5)};
    const CBlock good = c.assemble(c.build_mweb(Chain::transactions(txs)));
    const mw::Block& mweb = *good.mweb_block.m_block;

    struct Case {
        std::string name;
        CBlock block;
        StateStatus status;
        std::string reason;
    };
    std::vector<Case> cases;
    const auto add = [&](const std::string& name, CBlock block, StateStatus status, const std::string& reason) {
        cases.push_back({name, std::move(block), status, reason});
    };

    // Copies of the good block: another may connect.
    {
        CBlock t = good;
        t.mweb_block.SetNull();
        add("no extension block", t, StateStatus::BadCopy, "mweb-missing");
    }
    {
        CBlock t = good;
        CMutableTransaction marked(*t.vtx[1]);
        marked.m_hogEx = true;
        t.vtx[1] = MakeTransactionRef(marked);
        add("a second HogEx marker", t, StateStatus::BadCopy, "bad-hogex-position");
    }
    {
        CBlock t = good;
        CMutableTransaction with(*t.vtx[1]);
        with.mweb_tx = MWEB::Tx(txs[0].GetTransaction());
        t.vtx[1] = MakeTransactionRef(with);
        add("a transaction with MWEB data", t, StateStatus::BadCopy, "unexpected-mweb-data");
    }
    {
        CBlock t = good;
        t.mweb_block = MWEB::Block(std::make_shared<mw::Block>(
            mw::MutHeader(mweb.GetHeader()).SetNumKernels(mweb.GetKernels().size() + 1).Build(), mweb.GetTxBody()));
        add("another header", t, StateStatus::BadCopy, "mweb-hash-mismatch");
    }
    {
        CBlock t = good;
        std::vector<Kernel> kernels = mweb.GetKernels();
        kernels.pop_back();
        t.mweb_block = MWEB::Block(std::make_shared<mw::Block>(
            mweb.GetHeader(), TxBody(mweb.GetInputs(), mweb.GetOutputs(), kernels)));
        add("a kernel less", t, StateStatus::BadCopy, "bad-blk-mweb");
    }
    {
        CBlock t = good;
        std::vector<Output> outputs = mweb.GetOutputs();
        outputs.pop_back();
        t.mweb_block = MWEB::Block(std::make_shared<mw::Block>(
            mweb.GetHeader(), TxBody(mweb.GetInputs(), outputs, mweb.GetKernels())));
        add("an output less", t, StateStatus::BadCopy, "bad-blk-mweb");
    }
    {
        CBlock t = good;
        t.mweb_block = MWEB::Block(std::make_shared<mw::Block>(
            mw::MutHeader(mweb.GetHeader()).SetLeafsetRoot(SecretKey::Random().GetBigInt()).Build(), mweb.GetTxBody()));
        recommit(t);
        add("another leafset root", t, StateStatus::BadCopy, "mweb-connect-failed");
    }
    {
        CBlock t = good;
        t.mweb_block = MWEB::Block(std::make_shared<mw::Block>(
            mw::MutHeader(mweb.GetHeader()).SetOutputRoot(SecretKey::Random().GetBigInt()).Build(), mweb.GetTxBody()));
        recommit(t);
        add("another output root", t, StateStatus::BadCopy, "mweb-connect-failed");
    }
    {
        // A coin that is not there: built on a view that has it.
        Chain other = c.fork(c.tip_height() - 1, dir.sub("gen2"));
        const test::Tx p = test::Tx::CreatePegIn(700000);
        other.add({p});
        const mw::Block::CPtr m = other.build_mweb({Chain::split(p.GetOutputs()[0], 5000).GetTransaction()});
        add("an output nobody created", c.assemble(m), StateStatus::BadCopy, "mweb-connect-failed");
    }
    {
        // Other inputs' commitment for a coin that is there.
        const test::Tx p = test::TxBuilder()
                               .AddInput(coin_a.GetAmount(), SecretKey::Random(), BlindingFactor::Random(), coin_a.GetOutputID())
                               .AddOutput(coin_a.GetAmount() - 7)
                               .AddPlainKernel(7, true)
                               .Build();
        add("an input with other coin data", c.assemble(c.build_mweb({p.GetTransaction()})), StateStatus::BadCopy,
            "mweb-connect-failed");
    }

    // Rules that fail in every copy.
    {
        CBlock t = good;
        CMutableTransaction coinbase(*t.vtx[0]);
        coinbase.vout.push_back(CTxOut(1, witness_script(OP_9, std::vector<uint8_t>(32, 7))));
        t.vtx[0] = MakeTransactionRef(coinbase);
        add("a peg-in in the coinbase", t, StateStatus::Consensus, "bad-tx-unexpected-pegin");
    }
    {
        CBlock t = good;
        CMutableTransaction h = hogex_of(t);
        h.vout.push_back(CTxOut(1, witness_script(OP_9, std::vector<uint8_t>(32, 7))));
        set_hogex(t, h);
        add("a peg-in in the HogEx", t, StateStatus::Consensus, "bad-tx-unexpected-pegin");
    }
    {
        CBlock t = good;
        CMutableTransaction h = hogex_of(t);
        h.vout.front().scriptPubKey = CScript() << OP_TRUE;
        set_hogex(t, h);
        add("a HogEx without the header hash", t, StateStatus::Consensus, "bad-hogex");
    }
    {
        CBlock t = good;
        t.mweb_block = MWEB::Block(std::make_shared<mw::Block>(
            mw::MutHeader(mweb.GetHeader()).SetHeight(mweb.GetHeight() + 1).Build(), mweb.GetTxBody()));
        recommit(t);
        add("another height", t, StateStatus::Consensus, "mweb-height-mismatch");
    }
    {
        CBlock t = good;
        CMutableTransaction h = hogex_of(t);
        h.vin.pop_back();
        set_hogex(t, h);
        add("a peg-in missing from the HogEx", t, StateStatus::Consensus, "pegins-missing");
    }
    {
        CBlock t = good;
        CMutableTransaction h = hogex_of(t);
        std::swap(h.vin[1], h.vin[2]);
        set_hogex(t, h);
        add("peg-ins in another order", t, StateStatus::Consensus, "pegin-mismatch");
    }
    {
        CBlock t = good;
        CMutableTransaction h = hogex_of(t);
        h.vin.push_back(h.vin.back());
        set_hogex(t, h);
        add("one input too many", t, StateStatus::Consensus, "extra-hogex-input");
    }
    {
        CBlock t = good;
        CMutableTransaction h = hogex_of(t);
        h.vin[0].prevout.n = 1;
        set_hogex(t, h);
        add("the HogEx spends another output", t, StateStatus::Consensus, "invalid-hogex-input");
        h.vin[0].prevout = COutPoint(t.vtx[0]->GetHash(), 0);
        set_hogex(t, h);
        add("the HogEx spends another transaction", t, StateStatus::Consensus, "invalid-hogex-input");
    }
    {
        CBlock t = good;
        CMutableTransaction h = hogex_of(t);
        h.vout.front().nValue += 1;
        set_hogex(t, h);
        add("one unit more in the HogEx", t, StateStatus::Consensus, "bad-txns-mweb-fee-mismatch");
        h.vout.front().nValue -= 2;
        set_hogex(t, h);
        add("one unit less in the HogEx", t, StateStatus::Consensus, "bad-txns-mweb-fee-mismatch");
    }
    {
        const CAmount all = 8400000000000000;   // each peg-in is a valid amount, with the balance before it is not
        CBlock t = c.assemble(c.build_mweb({test::Tx::CreatePegIn(all).GetTransaction()}));
        add("a peg-in past the supply", t, StateStatus::Consensus, "accumulated-pegin-outofrange");
    }

    StateParams p = params();
    p.frozen_ids = {to_id(SecretKey::Random().GetBigInt().vec()), to_id(coin_b.GetOutputID())};
    {
        const mw::Block::CPtr m = c.build_mweb({Chain::split(coin_b, 5000).GetTransaction()});
        add("a frozen output spent", c.assemble(m), StateStatus::Consensus, "frozen-mweb-output-spent");
    }
    const CBlock allowed = c.assemble(c.build_mweb({Chain::split(coin_a, 5000).GetTransaction()}));

    for (const bool flushed : {false, true}) {
        const std::string sdir = dir.sub(flushed ? "f" : "n");
        MemStore mem;
        auto s = open(sdir, mem, p);
        start(*s, c);
        connect_to(*s, c, c.tip_height());
        if (flushed) ASSERT_TRUE(ok(s->flush()));
        uint64_t failures = 0;
        for (const Case& k : cases) {
            SCOPED_TRACE(k.name);
            const Made m = c.made(k.block.mweb_block.IsNull() ? good : k.block);
            const std::vector<uint8_t> bytes = network_bytes(k.block);
            const auto rows = mem.rows;
            EXPECT_TRUE(is(s->connect(to_id(k.block.GetHash()), m.prev(), m.height, bytes.data(), bytes.size()), k.status,
                           k.reason));
            EXPECT_EQ(s->counts().failures, ++failures);
            EXPECT_EQ(mem.rows, rows);
            expect_at(*s, c, c.tip_height());
            EXPECT_EQ(s->has_output(to_id(txs[0].GetOutputs()[0].GetOutputID())), 0);
        }
        ASSERT_TRUE(ok(self_check(*s, c)));
        // The same parent takes a block that keeps every rule.
        const Made next = c.made(allowed);
        ASSERT_TRUE(ok(connect(*s, next)));
        EXPECT_EQ(s->counts().unspent, next.unspent.size());
        ASSERT_TRUE(ok(s->self_check(next.bytes.data(), next.bytes.size())));
        ASSERT_TRUE(ok(s->disconnect(next.hash())));
        expect_at(*s, c, c.tip_height());
        ASSERT_TRUE(ok(self_check(*s, c)));
    }

    // Without the frozen id the block the cases are copies of connects.
    MemStore mem;
    auto s = open(dir.sub("good"), mem, params());
    start(*s, c);
    connect_to(*s, c, c.tip_height());
    const Made next = c.made(good);
    ASSERT_TRUE(ok(connect(*s, next)));
    ASSERT_TRUE(ok(s->self_check(next.bytes.data(), next.bytes.size())));
}

TEST(MwebState, KernelFeatureRulesStartAtTheirHeights)
{
    TempDir dir;
    Chain c(kPin, dir.sub("gen"));
    c.grow(3);
    const test::Tx a = test::Tx::CreatePegIn(700000);
    c.add({a});
    const int32_t next = c.tip_height() + 1;
    const struct {
        uint8_t feature;
        const char* reason;
    } rules[] = {{Kernel::PEGOUT_FEATURE_BIT, "bad-mweb-empty-pegout"},
                 {Kernel::EXTRA_DATA_FEATURE_BIT, "bad-mweb-empty-extradata"}};
    for (const auto& rule : rules) {
        const test::Tx tx = spend_with_features(a.GetOutputs()[0], static_cast<uint8_t>(Kernel::FEE_FEATURE_BIT | rule.feature));
        Made m = c.made(c.assemble(c.build_mweb({tx.GetTransaction()})));
        // libmw reads a list the features name and writes none that is
        // empty: its count goes behind the features and the fee.
        const std::vector<uint8_t> kernel = tx.GetKernels()[0].Serialized();
        const auto at = std::search(m.bytes.begin(), m.bytes.end(), kernel.begin(), kernel.end());
        ASSERT_TRUE(at != m.bytes.end());
        m.bytes.insert(at + 2, uint8_t{0});
        for (const int32_t from : {next - 1, next, next + 1}) {
            SCOPED_TRACE(std::string(rule.reason) + " from " + std::to_string(from));
            StateParams p = params();
            const bool pegout = rule.feature == Kernel::PEGOUT_FEATURE_BIT;
            p.pegout_feature_height = pegout ? static_cast<uint32_t>(from) : 0;
            p.extradata_feature_height = pegout ? 0 : static_cast<uint32_t>(from);
            MemStore mem;
            auto s = open(dir.sub(std::to_string(rule.feature) + "_" + std::to_string(from)), mem, p);
            start(*s, c);
            connect_to(*s, c, c.tip_height());
            if (from > next) {
                EXPECT_TRUE(ok(connect(*s, m)));
                EXPECT_TRUE(ok(s->self_check(m.bytes.data(), m.bytes.size())));
            } else {
                EXPECT_TRUE(is(connect(*s, m), StateStatus::BadCopy, rule.reason));
                expect_at(*s, c, c.tip_height());
            }
        }
    }
}

// One mainnet block has an input whose coin data is not the coin's.
TEST(MwebState, TheGrandfatheredBlockConnectsAndNoOther)
{
    TempDir dir;
    Chain c(kPin, dir.sub("gen"));
    c.grow(2);
    const test::Tx a = test::Tx::CreatePegIn(700000);
    c.add({a});
    const test::TxOutput& coin = a.GetOutputs()[0];
    const test::Tx tx = test::TxBuilder()
                            .AddInput(coin.GetAmount(), SecretKey::Random(), BlindingFactor::Random(), coin.GetOutputID())
                            .AddOutput(coin.GetAmount() - 7)
                            .AddPlainKernel(7, true)
                            .Build();
    const int32_t below = c.tip_height();
    c.add(c.assemble(c.build_mweb({tx.GetTransaction()})), {tx}, true);
    const int32_t height = c.tip_height();
    c.grow(3);

    StateParams p = params();
    {
        MemStore mem;
        auto s = open(dir.sub("none"), mem, p);
        start(*s, c);
        connect_to(*s, c, below);
        EXPECT_TRUE(is(connect(*s, c.at(height)), StateStatus::BadCopy, "mweb-connect-failed"));
    }
    p.has_grandfathered = true;
    p.grandfathered_block = c.at(below).hash();
    {
        MemStore mem;
        auto s = open(dir.sub("other"), mem, p);
        start(*s, c);
        connect_to(*s, c, below);
        EXPECT_TRUE(is(connect(*s, c.at(height)), StateStatus::BadCopy, "mweb-connect-failed"));
        expect_at(*s, c, below);
    }
    p.grandfathered_block = c.at(height).hash();
    MemStore mem;
    auto s = open(dir.sub("that"), mem, p);
    start(*s, c);
    connect_to(*s, c, c.tip_height());
    expect_at(*s, c, c.tip_height());
    ASSERT_TRUE(ok(self_check(*s, c)));
    undo_to(*s, below);
    expect_at(*s, c, below);
    ASSERT_TRUE(ok(self_check(*s, c)));
}

// ── the store fails ─────────────────────────────────────────────────────

TEST(MwebState, AFailedReadEndsTheStateAndTheLastFlushStays)
{
    TempDir dir;
    const Chain& c = shared_chain();
    const int32_t flushed = kPin + 20;
    MemStore mem;
    {
        auto s = open(dir.sub("base"), mem, params());
        start(*s, c);
        connect_to(*s, c, flushed);
        ASSERT_TRUE(ok(s->flush()));
    }
    const auto rows = mem.rows;
    enum What { Open, Connect, Disconnect, Flush, Output };
    for (const What what : {Open, Connect, Disconnect, Flush, Output}) {
        int refused = 0, written_after = 0;
        for (int n = 0;; ++n) {
            SCOPED_TRACE("call " + std::to_string(what) + " read " + std::to_string(n));
            mem.rows = rows;
            copy_dir(dir.sub("base"), dir.sub("s"));
            HookStore hook(mem);
            if (what == Open) {
                hook.fail_get_at = n;
                StateResult r;
                auto s = open(dir.sub("s"), hook, params(), &r);
                if (s) break;
                ++refused;
                EXPECT_TRUE(r.status == StateStatus::Fatal && r.reason == "store-read") << text(r);
                continue;
            }
            auto s = open(dir.sub("s"), hook, params());
            ASSERT_TRUE(s);
            if (what == Flush) {
                undo_to(*s, flushed - 3);
                connect_to(*s, c, flushed + 5);
            }
            hook.gets = 0;
            hook.fail_get_at = n;
            StateResult r;
            if (what == Connect) r = connect(*s, c.at(flushed + 1));
            if (what == Disconnect) r = s->disconnect(c.at(flushed).hash());
            if (what == Flush) r = s->flush();
            if (what == Output) {
                // Found in the store: one read.
                const int got = s->has_output(*c.at(flushed).unspent.begin());
                if (hook.gets <= n) {
                    EXPECT_EQ(got, 1);
                    break;
                }
                ++refused;
                EXPECT_EQ(got, -1);
                EXPECT_TRUE(is(s->flush(), StateStatus::Fatal, "store-read"));
                continue;
            }
            if (hook.gets <= n) {
                EXPECT_TRUE(ok(r));
                break;
            }
            ++refused;
            EXPECT_EQ(r.status, StateStatus::Fatal) << text(r);
            hook.fail_get_at = -1;
            EXPECT_TRUE(is(s->flush(), StateStatus::Fatal, "closed"));
            EXPECT_TRUE(is(connect(*s, c.at(flushed + 1)), StateStatus::Fatal, "closed"));
            EXPECT_TRUE(is(s->disconnect(s->tip().hash), StateStatus::Fatal, "closed"));
            EXPECT_TRUE(is(self_check(*s, c), StateStatus::Fatal, "closed"));
            EXPECT_EQ(s->has_output(*c.at(flushed).unspent.begin()), -1);
            s.reset();
            // The last read of a flush comes after its batch.
            const bool written = mem.rows != rows;
            EXPECT_TRUE(!written || what == Flush);
            written_after += written;
            s = open(dir.sub("s"), mem, params());
            ASSERT_TRUE(s);
            expect_at(*s, c, written ? flushed + 5 : flushed);
            connect_to(*s, c, flushed + 5);
            ASSERT_TRUE(ok(self_check(*s, c)));
        }
        EXPECT_GT(refused, what == Flush ? 2 : 0) << what;
        EXPECT_LE(written_after, 1);
    }
}

TEST(MwebState, AFailedWriteEndsTheStateAndTheLastFlushStays)
{
    TempDir dir;
    const Chain& c = shared_chain();
    const int32_t flushed = kPin + 12;
    MemStore mem;
    HookStore hook(mem);
    auto s = open(dir.sub("s"), hook, params());
    hook.fail_replace = true;
    EXPECT_TRUE(is(s->start(c.at(kPin - 1).hash(), kPin - 1), StateStatus::Fatal, "store-write"));
    EXPECT_TRUE(is(s->flush(), StateStatus::Fatal, "closed"));
    hook.fail_replace = false;
    s = open(dir.sub("s"), hook, params());
    start(*s, c);
    connect_to(*s, c, flushed);
    ASSERT_TRUE(ok(s->flush()));
    const auto rows = mem.rows;

    connect_to(*s, c, flushed + 9);
    hook.fail_write = true;
    EXPECT_TRUE(is(s->flush(), StateStatus::Fatal, "flush-exception"));
    EXPECT_TRUE(is(connect(*s, c.at(flushed + 10)), StateStatus::Fatal, "closed"));
    EXPECT_EQ(mem.rows, rows);
    s.reset();
    hook.fail_write = false;
    s = open(dir.sub("s"), hook, params());
    ASSERT_TRUE(s);
    expect_at(*s, c, flushed);
    // The files of the failed flush have the number the next one takes.
    connect_to(*s, c, flushed + 4);
    ASSERT_TRUE(ok(self_check(*s, c)));
    s.reset();
    s = open(dir.sub("s"), hook, params());
    expect_at(*s, c, flushed + 4);

    hook.fail_count = true;
    EXPECT_TRUE(is(self_check(*s, c), StateStatus::Fatal, "store-read"));
    EXPECT_TRUE(is(s->flush(), StateStatus::Fatal, "closed"));

    // The way back to before the first block is one batch too.
    hook.fail_count = false;
    s = open(dir.sub("s"), hook, params());
    undo_to(*s, kPin);
    hook.fail_replace = true;
    EXPECT_TRUE(is(s->disconnect(s->tip().hash), StateStatus::Fatal, "store-write"));
    s.reset();
    hook.fail_replace = false;
    s = open(dir.sub("s"), hook, params());
    ASSERT_TRUE(s);
    expect_at(*s, c, flushed + 4);
    ASSERT_TRUE(ok(self_check(*s, c)));
}

// libmw's file class does not report a write that failed or stopped short.
TEST(MwebState, NewFilesAreReadBackBeforeTheBatch)
{
    TempDir dir;
    const Chain& c = shared_chain();
    const int32_t flushed = kPin + 12;
    MemStore mem;
    uint32_t index = 0;
    {
        auto s = open(dir.sub("base"), mem, params());
        start(*s, c);
        connect_to(*s, c, flushed);
        ASSERT_TRUE(ok(s->flush()));
        index = s->counts().file_index;
    }
    const auto rows = mem.rows;
    const std::string sdir = dir.sub("s");
    const auto shorten = [](const std::string& path, size_t by) { fs::resize_file(path, fs::file_size(path) - by); };
    const std::vector<std::pair<std::string, std::function<void()>>> damage = {
        {"the hash file ends 32 bytes short", [&] { shorten(file_of(sdir, 'O', index + 1), 32); }},
        {"the hash file ends in zeros",
         [&] {
             const std::string f = file_of(sdir, 'O', index + 1);
             patch_file(f, fs::file_size(f) - 32, std::vector<uint8_t>(32, 0));
         }},
        {"the hash file is missing", [&] { fs::remove(file_of(sdir, 'O', index + 1)); }},
        {"the leafset ends a byte short", [&] { shorten(file_of(sdir, 'l', index + 1), 1); }},
        {"the leafset has another bit",
         [&] {
             const std::string f = file_of(sdir, 'l', index + 1);
             std::vector<uint8_t> b = read_file(f);
             patch_file(f, 9, {static_cast<uint8_t>(b[9] ^ 1)});
         }},
        {"the leafset is missing", [&] { fs::remove(file_of(sdir, 'l', index + 1)); }},
    };
    for (const auto& d : damage) {
        SCOPED_TRACE(d.first);
        mem.rows = rows;
        copy_dir(dir.sub("base"), sdir);
        auto s = open(sdir, mem, params());
        connect_to(*s, c, flushed + 9);
        bool done = false;
        // The last sync of libmw's own: both files are there.
        g_calls.after_fsync = [&] {
            if (done || !fs::exists(file_of(sdir, 'O', index + 1)) || !fs::exists(file_of(sdir, 'l', index + 1))) return;
            done = true;
            d.second();
        };
        const StateResult flushed_to = s->flush();
        g_calls.after_fsync = nullptr;
        EXPECT_TRUE(is(flushed_to, StateStatus::Fatal, "read-back"));
        EXPECT_TRUE(done);
        EXPECT_EQ(mem.rows, rows);
        s.reset();
        s = open(sdir, mem, params());
        ASSERT_TRUE(s);
        expect_at(*s, c, flushed);
        connect_to(*s, c, flushed + 9);
        ASSERT_TRUE(ok(self_check(*s, c)));
    }
}

TEST(MwebState, TheFilesAreOnTheDiskBeforeTheBatch)
{
    TempDir dir;
    const Chain& c = shared_chain();
    MemStore mem;
    HookStore hook(mem);
    auto s = open(dir.sub("s"), hook, params());
    start(*s, c);
    connect_to(*s, c, kPin + 9);
    std::vector<std::string> synced;
    hook.on_write = [&] { synced = g_calls.synced; };
    g_calls = Calls();
    g_calls.armed = true;
    ASSERT_TRUE(ok(s->flush()));
    g_calls = Calls();
    for (const char kind : {'l', 'O'}) {
        const std::string f = fs::canonical(file_of(dir.sub("s"), kind, s->counts().file_index)).string();
        EXPECT_EQ(std::count(synced.begin(), synced.end(), f), 1) << f;
    }
}

// ── the process ends during a flush ─────────────────────────────────────

// Runs `work` in a child that is killed at its Nth event. False: the child
// came to its end.
bool killed_at(int n, const std::function<bool()>& work)
{
    const pid_t pid = ::fork();
    if (pid == 0) {
        g_calls = Calls();
        g_calls.kill_at = n;
        ::_exit(work() ? 0 : 1);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (WIFSIGNALED(status)) {
        EXPECT_EQ(WTERMSIG(status), SIGKILL);
        return true;
    }
    EXPECT_EQ(WEXITSTATUS(status), 0);
    return false;
}

TEST(MwebState, KilledAtEveryStepOfAFlush)
{
    TempDir dir;
    const Chain& a = shared_chain();
    const int32_t flushed = kPin + 15;
    Chain b = a.fork(flushed - 2, dir.sub("gen"));
    b.grow(5);
    Chain z = a.fork(kPin - 1, dir.sub("gen2"));
    z.grow(3);
    const std::set<Id> of_a = a.all_outputs();
    std::string why;
    {
        auto db = LevelDbStateStore::open(dir.sub("base_db"), why);
        ASSERT_TRUE(db) << why;
        auto s = open(dir.sub("base"), *db, params());
        start(*s, a);
        connect_to(*s, a, flushed);
        ASSERT_TRUE(ok(s->flush()));
    }
    // More blocks; a reorg; back to before the first block.
    struct Plan {
        const char* name;
        const Chain* to;
        int32_t undo_to, top;
    };
    for (const Plan& plan : {Plan{"blocks", &a, flushed, flushed + 4}, Plan{"reorg", &b, flushed - 2, b.tip_height()},
                             Plan{"start", &z, kPin - 1, kPin - 1}}) {
        SCOPED_TRACE(plan.name);
        int at_old = 0, at_new = 0, n = 0;
        for (bool killed = true; killed; ++n) {
            SCOPED_TRACE("event " + std::to_string(n));
            ASSERT_LT(n, 200);
            copy_dir(dir.sub("base"), dir.sub("s"));
            copy_dir(dir.sub("base_db"), dir.sub("db"));
            killed = killed_at(n, [&] {
                std::string e;
                auto db = LevelDbStateStore::open(dir.sub("db"), e);
                if (!db) return false;
                HookStore hook(*db);
                auto s = native::open_state(dir.sub("s"), hook, params(), nullptr);
                if (!s) return false;
                const int32_t last = plan.undo_to < kPin ? kPin : plan.undo_to;
                while (s->tip().height > last)
                    if (s->disconnect(s->tip().hash).status != StateStatus::Ok) return false;
                for (int32_t h = last + 1; h <= plan.top; ++h)
                    if (connect(*s, plan.to->at(h)).status != StateStatus::Ok) return false;
                g_calls.armed = true;
                return (plan.undo_to < kPin ? s->disconnect(s->tip().hash) : s->flush()).status == StateStatus::Ok;
            });
            auto db = LevelDbStateStore::open(dir.sub("db"), why);
            ASSERT_TRUE(db) << why;
            auto s = open(dir.sub("s"), *db, params());
            ASSERT_TRUE(s);
            const bool is_new = s->tip().hash == plan.to->at(plan.top).hash();
            ++(is_new ? at_new : at_old);
            EXPECT_TRUE(killed || is_new);
            // Once the batch is written it stays written.
            EXPECT_TRUE(is_new || at_new == 0);
            expect_at(*s, is_new ? *plan.to : a, is_new ? plan.top : flushed, plan.to->all_outputs());
            ASSERT_TRUE(ok(self_check(*s, is_new ? *plan.to : a)));
            // An empty state has none of the files of the one before it.
            if (!s->tip().has_header) EXPECT_EQ(flushed_files(dir.sub("s")), 0);
            // The way on is the same from either.
            if (!is_new) {
                undo_to(*s, plan.undo_to);
                connect_to(*s, *plan.to, plan.top);
            }
            const int32_t on = std::min(plan.top + 3, plan.to->tip_height());
            connect_to(*s, *plan.to, on);
            expect_at(*s, *plan.to, on, of_a);
            ASSERT_TRUE(ok(self_check(*s, *plan.to)));
        }
        EXPECT_GT(at_old, 0);
        EXPECT_GT(at_new, 1);
    }
}

TEST(MwebState, APowerCutAfterAFlushLosesNothingOfIt)
{
    TempDir dir;
    const Chain& c = shared_chain();
    const std::unique_ptr<PowerCut> env = PowerCut::create();
    std::string why;
    for (int32_t h = kPin - 1; h < kTop; h += 8) {
        SCOPED_TRACE(h);
        {
            auto db = LevelDbStateStore::open(dir.sub("db"), why, env->env());
            ASSERT_TRUE(db) << why;
            auto s = open(dir.sub("s"), *db, params());
            ASSERT_TRUE(s);
            if (h == kPin - 1) {
                start(*s, c);
            } else {
                expect_at(*s, c, h - 1);
            }
            connect_to(*s, c, h + 7);
            ASSERT_TRUE(ok(s->flush()));
        }
        env->cut();
    }
    // The way back to before the first block as well.
    {
        auto db = LevelDbStateStore::open(dir.sub("db"), why, env->env());
        auto s = open(dir.sub("s"), *db, params());
        ASSERT_TRUE(s);
        undo_to(*s, kPin - 1);
    }
    env->cut();
    auto db = LevelDbStateStore::open(dir.sub("db"), why, env->env());
    ASSERT_TRUE(db) << why;
    auto s = open(dir.sub("s"), *db, params());
    ASSERT_TRUE(s);
    expect_at(*s, c, kPin - 1);
}

// ── stored data that is wrong ───────────────────────────────────────────

class MwebStateDamage : public ::testing::Test
{
protected:
    const Chain& c = shared_chain();
    const int32_t m_tip = kPin + 20;
    TempDir dir;
    MemStore mem;
    uint32_t index = 0;
    std::map<std::string, std::vector<uint8_t>> rows;

    void SetUp() override
    {
        auto s = open(dir.sub("base"), mem, params());
        start(*s, c);
        connect_to(*s, c, m_tip);
        ASSERT_TRUE(ok(s->flush()));
        index = s->counts().file_index;
        rows = mem.rows;
        reset();
    }
    void reset()
    {
        mem.rows = rows;
        copy_dir(dir.sub("base"), dir.sub("s"));
    }
    std::string file(char kind) const { return file_of(dir.sub("s"), kind, index); }
    StateResult try_open()
    {
        StateResult r;
        auto s = open(dir.sub("s"), mem, params(), &r);
        return r;
    }
    std::string undo_key(int32_t height) const
    {
        char k[32];
        std::snprintf(k, sizeof k, "cundo/%08x", static_cast<unsigned>(height));
        return k;
    }
};

// The tip's row: version 1, hash 32, height 4, HogEx txid 32, amount 8, then
// the optional header.
const size_t kRowHash = 1, kRowHogex = 37, kRowAmount = 69, kRowHeader = 77;

TEST_F(MwebStateDamage, OpenRefusesFilesThatAreNotTheTips)
{
    EXPECT_TRUE(ok(try_open()));
    fs::remove(file('O'));
    EXPECT_TRUE(is(try_open(), StateStatus::BadState, "files"));
    EXPECT_FALSE(fs::exists(file('O')));
    reset();
    fs::remove(file('l'));
    EXPECT_TRUE(is(try_open(), StateStatus::BadState, "files"));
    EXPECT_FALSE(fs::exists(file('l')));
    reset();
    for (const uint64_t lost : {uint64_t{1}, uint64_t{32}, uint64_t{64}, uint64_t{96}, uint64_t{fs::file_size(file('O'))}}) {
        reset();
        fs::resize_file(file('O'), fs::file_size(file('O')) - lost);
        EXPECT_TRUE(is(try_open(), StateStatus::BadState, "files")) << lost;
    }
    reset();
    std::vector<uint8_t> bytes = read_file(file('O'));
    bytes.insert(bytes.end(), 32, 1);
    write_file(file('O'), bytes);
    EXPECT_TRUE(is(try_open(), StateStatus::BadState, "files"));
    // Each peak, each byte of the leafset and its length.
    const uint64_t nodes = bytes.size() / 32 - 1;
    for (const mmr::Index& peak : MMRUtil::CalcPeakIndices(nodes)) {
        reset();
        patch_file(file('O'), peak.GetPosition() * 32 + 5, {0xaa, 0xbb});
        EXPECT_TRUE(is(try_open(), StateStatus::BadState, "roots")) << peak.GetPosition();
    }
    reset();
    const std::vector<uint8_t> leafset = read_file(file('l'));
    for (size_t i = 0; i < leafset.size(); ++i) {
        reset();
        patch_file(file('l'), i, {static_cast<uint8_t>(leafset[i] ^ 0x10)});
        EXPECT_TRUE(is(try_open(), StateStatus::BadState, i < 8 ? "files" : "roots")) << i;
    }
    reset();
    fs::resize_file(file('l'), leafset.size() - 1);
    EXPECT_TRUE(is(try_open(), StateStatus::BadState, "files"));
    reset();
    EXPECT_TRUE(ok(try_open()));
}

TEST_F(MwebStateDamage, OpenRefusesRowsThatAreNotTheTips)
{
    const std::vector<uint8_t> tip = rows.at("ctip");
    for (const size_t n : {size_t{0}, size_t{1}, size_t{40}, tip.size() - 1}) {
        reset();
        mem.rows["ctip"].resize(n);
        EXPECT_TRUE(is(try_open(), StateStatus::BadState, "tip-row")) << n;
    }
    reset();
    mem.rows["ctip"].push_back(0);
    EXPECT_TRUE(is(try_open(), StateStatus::BadState, "tip-row"));
    reset();
    mem.rows["ctip"][0] ^= 3;
    EXPECT_TRUE(is(try_open(), StateStatus::BadState, "tip-row"));
    // The tip names a header and the store no files, and the other way round.
    reset();
    for (auto it = mem.rows.begin(); it != mem.rows.end();) it = it->first[0] == 'M' ? mem.rows.erase(it) : std::next(it);
    EXPECT_TRUE(is(try_open(), StateStatus::BadState, "file-number"));
    reset();
    ASSERT_EQ(tip[kRowHeader], 1);
    mem.rows["ctip"].resize(kRowHeader);
    mem.rows["ctip"].push_back(0);
    EXPECT_TRUE(is(try_open(), StateStatus::BadState, "file-number"));
    // Another state's header.
    reset();
    MemStore other;
    {
        auto s = open(dir.sub("other"), other, params());
        start(*s, c);
        connect_to(*s, c, m_tip + 1);
        ASSERT_TRUE(ok(s->flush()));
    }
    mem.rows["ctip"] = other.rows.at("ctip");
    EXPECT_TRUE(is(try_open(), StateStatus::BadState, "files"));
}

// libmw decodes rows inside a noexcept function.
TEST_F(MwebStateDamage, ARowThatDoesNotDecodeIsABadState)
{
    const auto key_of = [](const Id& id) { return "U" + mw::Hash(id).ToHex(); };
    const auto ended = [&](MwebState& s) {
        EXPECT_TRUE(is(connect(s, c.at(m_tip + 1)), StateStatus::Fatal, "closed"));
        EXPECT_TRUE(is(s.flush(), StateStatus::Fatal, "closed"));
        EXPECT_EQ(s.has_output(*c.at(m_tip).unspent.begin()), -1);
    };
    // An output the next block spends, and one made last, in block `maker`.
    const auto only_in = [&](int32_t there, int32_t not_there) {
        for (const Id& id : c.at(there).unspent)
            if (c.at(not_there).unspent.count(id) == 0) return id;
        ADD_FAILURE() << "no such output";
        return Id{};
    };
    const std::string spent = key_of(only_in(m_tip, m_tip + 1));
    int32_t maker = m_tip;
    const auto all_there_before = [&](int32_t h) {
        const auto &now = c.at(m_tip).unspent, &then = c.at(h - 1).unspent;
        return std::includes(then.begin(), then.end(), now.begin(), now.end());
    };
    while (all_there_before(maker)) --maker;
    const std::string made = key_of(only_in(m_tip, maker - 1));
    const size_t size = rows.at(spent).size();
    for (const size_t n : {size_t{0}, size_t{1}, size / 2, size - 1}) {
        SCOPED_TRACE(n);
        mem.rows[spent].resize(n);
        auto s = open(dir.sub("s"), mem, params());
        ASSERT_TRUE(s);
        EXPECT_TRUE(is(connect(*s, c.at(m_tip + 1)), StateStatus::BadState, "stored-row"));
        ended(*s);
        reset();
        mem.rows[spent].resize(n);
        s = open(dir.sub("s"), mem, params());
        ASSERT_TRUE(s);
        EXPECT_EQ(s->has_output(only_in(m_tip, m_tip + 1)), -1);
        EXPECT_TRUE(is(s->flush(), StateStatus::BadState, "stored-row"));
        ended(*s);
        reset();
    }
    // Read by the flush that takes it away again.
    {
        auto s = open(dir.sub("s"), mem, params());
        ASSERT_TRUE(s);
        for (int32_t h = m_tip; h >= maker; --h) ASSERT_TRUE(ok(s->disconnect(c.at(h).hash())));
        mem.rows[made].resize(1);
        const auto before = mem.rows;
        EXPECT_TRUE(is(s->flush(), StateStatus::BadState, "stored-row"));
        EXPECT_EQ(mem.rows, before);
        ended(*s);
    }
    // The row with the file numbers.
    const std::string last_files = "M4294967295";
    for (const size_t n : {size_t{0}, size_t{1}, rows.at(last_files).size() - 1}) {
        reset();
        mem.rows[last_files].resize(n);
        EXPECT_TRUE(is(try_open(), StateStatus::BadState, "stored-row")) << n;
        reset();
        auto s = open(dir.sub("s"), mem, params());
        ASSERT_TRUE(s);
        ASSERT_TRUE(ok(connect(*s, c.at(m_tip + 1))));
        mem.rows[last_files].resize(n);
        EXPECT_TRUE(is(s->flush(), StateStatus::BadState, "stored-row")) << n;
        ended(*s);
    }
    reset();
    EXPECT_TRUE(ok(try_open()));
}

// Every table of libmw, and nothing else but the state's own rows.
TEST(MwebStateRows, EachTablesRowsAreDecodedBeforeLibmwSeesThem)
{
    MemStore mem;
    const std::string id(64, 'a');
    const auto read = [&](const std::string& key, const std::vector<uint8_t>& row) {
        mem.rows[key] = row;
        native::StateDb db(mem);
        std::vector<uint8_t> got;
        const bool found = db.Read(key, got);
        EXPECT_EQ(found, !db.not_a_row()) << key;
        EXPECT_EQ(found, !db.failed()) << key;
        if (found) {
            EXPECT_EQ(got, row) << key;
        }
        return found;
    };
    // Version, index, hash, compact index, no second hash.
    std::vector<uint8_t> files(1 + 4 + 32 + 4 + 1, 0);
    EXPECT_TRUE(read("M7", files));
    files.pop_back();
    EXPECT_FALSE(read("M7", files));
    EXPECT_TRUE(read("O12", {3, 1, 2, 3}));
    EXPECT_FALSE(read("O12", {3, 1, 2}));
    EXPECT_FALSE(read("O12", {}));
    EXPECT_FALSE(read("U" + id, {3, 1, 2, 3}));
    EXPECT_TRUE(read("cundo/00000001", {1, 2}));
    EXPECT_TRUE(read("ctip", {}));
    EXPECT_FALSE(read("X1", {1, 2}));
    // A row that is not there is neither.
    native::StateDb db(mem);
    std::vector<uint8_t> got;
    EXPECT_FALSE(db.Read("O13", got));
    EXPECT_FALSE(db.failed());
    EXPECT_FALSE(db.not_a_row());
}

TEST_F(MwebStateDamage, SelfCheckNamesThePartThatDiffers)
{
    const auto check = [&] {
        auto s = open(dir.sub("s"), mem, params());
        return s ? self_check(*s, c) : StateResult{};
    };
    EXPECT_TRUE(ok(check()));
    // One coin record less, one more.
    for (auto it = mem.rows.begin(); it != mem.rows.end(); ++it) {
        if (it->first[0] != 'U') continue;
        mem.rows.erase(it);
        break;
    }
    EXPECT_TRUE(is(check(), StateStatus::BadState, "output-count"));
    reset();
    mem.rows["Uffff"] = {1};
    EXPECT_TRUE(is(check(), StateStatus::BadState, "output-count"));
    reset();
    mem.rows["ctip"][kRowHogex + 3] ^= 1;
    EXPECT_TRUE(is(check(), StateStatus::BadState, "tip-hogex"));
    reset();
    mem.rows["ctip"][kRowAmount] ^= 1;
    EXPECT_TRUE(is(check(), StateStatus::BadState, "tip-amount"));
    // In the stored header: a field no root shows (the kernel root, after
    // the height's varint and the output root).
    reset();
    mem.rows["ctip"][kRowHeader + 1 + 1 + 32 + 4] ^= 1;
    EXPECT_TRUE(is(check(), StateStatus::BadState, "tip-header"));
    reset();
    mem.rows["ctip"][kRowHash] ^= 1;
    EXPECT_TRUE(is(check(), StateStatus::BadCopy, "wrong-block-hash"));
    // A tree or a leafset that changed under an open state.
    reset();
    {
        auto s = open(dir.sub("s"), mem, params());
        const uint64_t nodes = fs::file_size(file('O')) / 32;
        patch_file(file('O'), MMRUtil::CalcPeakIndices(nodes).front().GetPosition() * 32, {1, 2, 3});
        EXPECT_TRUE(is(self_check(*s, c), StateStatus::BadState, "roots"));
    }
    reset();
    {
        auto s = open(dir.sub("s"), mem, params());
        const std::vector<uint8_t> leafset = read_file(file('l'));
        patch_file(file('l'), 9, {static_cast<uint8_t>(leafset[9] ^ 1)});
        EXPECT_TRUE(is(self_check(*s, c), StateStatus::BadState, "roots"));
    }
}

TEST_F(MwebStateDamage, UndoDataThatIsNotTheTipsIsRefused)
{
    const std::string key = undo_key(m_tip);
    const std::vector<uint8_t> row = rows.at(key);
    const auto undo = [&](StateStatus status, const std::string& reason) {
        auto s = open(dir.sub("s"), mem, params());
        ASSERT_TRUE(s);
        EXPECT_TRUE(is(s->disconnect(c.at(m_tip).hash()), status, reason));
        expect_at(*s, c, m_tip);
        ASSERT_TRUE(ok(self_check(*s, c)));
        // The state goes on.
        ASSERT_TRUE(ok(connect(*s, c.at(m_tip + 1))));
        ASSERT_TRUE(ok(self_check(*s, c)));
        reset();
    };
    mem.rows[key].resize(row.size() - 1);
    undo(StateStatus::BadState, "undo-row");
    mem.rows[key].push_back(0);
    undo(StateStatus::BadState, "undo-row");
    mem.rows[key][0] ^= 1;
    undo(StateStatus::BadState, "undo-row");
    mem.rows[key][1 + 5] ^= 1;          // the block it belongs to
    undo(StateStatus::BadState, "undo-row");
    mem.rows[key][1 + 32 + 32] ^= 1;    // the parent's height
    undo(StateStatus::BadState, "undo-row");
    mem.rows[key] = rows.at(undo_key(m_tip - 1));
    undo(StateStatus::BadState, "undo-row");
    mem.rows.erase(key);
    undo(StateStatus::NoUndoData, "no-undo-data");
    // The parent's MWEB header with another output root: libmw compares the
    // tree it goes back to with it.
    const size_t header = 1 + 32 + (32 + 4 + 32 + 8);
    const std::vector<uint8_t> root =
        c.at(m_tip - 1).block.mweb_block.m_block->GetHeader()->GetOutputRoot().vec();
    const auto at = std::search(mem.rows[key].begin() + static_cast<long>(header), mem.rows[key].end(), root.begin(), root.end());
    ASSERT_TRUE(at != mem.rows[key].end());
    const auto root_at = static_cast<size_t>(at - mem.rows[key].begin());
    *at ^= 1;
    undo(StateStatus::UndoFailed, "undo-failed");
    // Or with more outputs than the tip has: their count follows the three
    // roots and the two offsets.
    mem.rows[key].at(root_at + 5 * 32) |= 0x7f;
    undo(StateStatus::BadState, "undo-row");
}

// A state built from segments knows every peak of its own tree and not
// every older node (P3 note, section 5). Both ways are looked at first.
TEST_F(MwebStateDamage, AnUnknownPeakStopsConnectAndDisconnect)
{
    const std::vector<uint8_t> unknown(32, native::kUnknownNodeByte);
    const auto peaks = [&](int32_t height) {
        const uint64_t leaves = c.at(height).block.mweb_block.m_block->GetHeader()->GetNumTXOs();
        return MMRUtil::CalcPeakIndices(mmr::LeafIndex::At(leaves).GetPosition());
    };
    // A peak of the block below that is none of the tip's: the next block to
    // join one of them is the tip here.
    const auto joined = [&](int32_t height) {
        std::vector<mmr::Index> gone;
        const std::vector<mmr::Index> at = peaks(height);
        for (const mmr::Index& peak : peaks(height - 1))
            if (std::find(at.begin(), at.end(), peak) == at.end()) gone.push_back(peak);
        return gone;
    };
    int32_t top = m_tip + 1;
    while (top <= kTop && joined(top).empty()) ++top;
    ASSERT_LE(top, kTop);
    reset();
    {
        auto s = open(dir.sub("s"), mem, params());
        connect_to(*s, c, top);
        ASSERT_TRUE(ok(s->flush()));
        const uint32_t files = s->counts().file_index;
        s.reset();
        const auto top_rows = mem.rows;
        copy_dir(dir.sub("s"), dir.sub("top"));
        for (const mmr::Index& peak : joined(top)) {
            mem.rows = top_rows;
            copy_dir(dir.sub("top"), dir.sub("s"));
            patch_file(file_of(dir.sub("s"), 'O', files), peak.GetPosition() * 32, unknown);
            s = open(dir.sub("s"), mem, params());   // the tip's own roots are right
            ASSERT_TRUE(s);
            EXPECT_TRUE(is(s->disconnect(c.at(top).hash()), StateStatus::BadState, "unknown-peak"));
            expect_at(*s, c, top);
            s.reset();
        }
    }
    const std::vector<mmr::Index> now = peaks(m_tip);
    for (const mmr::Index& peak : now) {
        reset();
        auto s = open(dir.sub("s"), mem, params());
        ASSERT_TRUE(s);
        patch_file(file('O'), peak.GetPosition() * 32, unknown);
        EXPECT_TRUE(is(connect(*s, c.at(m_tip + 1)), StateStatus::BadState, "unknown-peak"));
        EXPECT_EQ(s->tip().height, m_tip);
    }
    // 31 bytes of it are a hash like any other: the 32nd is not the mark.
    reset();
    auto s = open(dir.sub("s"), mem, params());
    std::vector<uint8_t> almost(32, native::kUnknownNodeByte);
    almost.front() = 0x00;
    patch_file(file('O'), now.front().GetPosition() * 32, almost);
    EXPECT_FALSE(is(connect(*s, c.at(m_tip + 1)), StateStatus::BadState, "unknown-peak"));
}

// ── the LevelDB store ───────────────────────────────────────────────────

TEST(MwebStateStore, RowsBatchesAndCounts)
{
    TempDir dir;
    std::string why;
    auto db = LevelDbStateStore::open(dir.sub("db"), why);
    ASSERT_TRUE(db) << why;
    const auto put = [](const std::string& k, std::vector<uint8_t> v) {
        StateStore::Op op;
        op.key = k;
        op.value = std::move(v);
        return op;
    };
    const auto del = [](const std::string& k) {
        StateStore::Op op;
        op.erase = true;
        op.key = k;
        return op;
    };
    std::vector<uint8_t> v;
    EXPECT_EQ(db->get("a", v), StateStore::Get::Missing);
    ASSERT_TRUE(db->write({put("U1", {1}), put("U2", {2, 0, 2}), put("V", {}), put("T", {9}), put("U1", {7}), del("T")}));
    EXPECT_EQ(db->get("U1", v), StateStore::Get::Found);
    EXPECT_EQ(v, std::vector<uint8_t>({7}));
    EXPECT_EQ(db->get("U2", v), StateStore::Get::Found);
    EXPECT_EQ(v, std::vector<uint8_t>({2, 0, 2}));
    EXPECT_EQ(db->get("V", v), StateStore::Get::Found);
    EXPECT_TRUE(v.empty());
    EXPECT_EQ(db->get("T", v), StateStore::Get::Missing);
    uint64_t n = 9;
    EXPECT_TRUE(db->count('U', n));
    EXPECT_EQ(n, 2u);
    EXPECT_TRUE(db->count('T', n));
    EXPECT_EQ(n, 0u);
    // A second process must not open it: LevelDB's own lock.
    EXPECT_FALSE(LevelDbStateStore::open(dir.sub("db"), why));
    EXPECT_FALSE(why.empty());
    db.reset();
    db = LevelDbStateStore::open(dir.sub("db"), why);
    ASSERT_TRUE(db);
    EXPECT_EQ(db->get("U1", v), StateStore::Get::Found);
    ASSERT_TRUE(db->replace_all({put("X", {5})}));
    EXPECT_EQ(db->get("U1", v), StateStore::Get::Missing);
    EXPECT_EQ(db->get("X", v), StateStore::Get::Found);
    EXPECT_TRUE(db->count('U', n));
    EXPECT_EQ(n, 0u);
}

// A read the disk refuses is a failure of the process, not a damaged
// store: only LevelDB's corruption is the state's fault.
TEST(MwebStateStore, OnlyACorruptionMarksItDamaged)
{
    const auto reads = RefusedReads::create();
    TempDir dir;
    std::string why;
    StateStore::Op op;
    op.key = "key";
    op.value = std::vector<uint8_t>(400, 0x5a);
    {
        auto db = LevelDbStateStore::open(dir.sub("db"), why, reads->env());
        ASSERT_TRUE(db) << why;
        ASSERT_TRUE(db->write({op}));
    }
    // Opening moves the log into a table file; the next one reads it.
    ASSERT_TRUE(LevelDbStateStore::open(dir.sub("db"), why, reads->env())) << why;
    auto db = LevelDbStateStore::open(dir.sub("db"), why, reads->env());
    ASSERT_TRUE(db) << why;
    reads->refuse();
    std::vector<uint8_t> v;
    EXPECT_EQ(db->get("key", v), StateStore::Get::Error);
    EXPECT_NE(db->last_error().find("refused by the test"), std::string::npos) << db->last_error();
    EXPECT_FALSE(db->damaged());
}

TEST(MwebStateStore, ChangedBytesAreAnErrorNotAnAnswer)
{
    TempDir dir;
    std::string why;
    const std::vector<uint8_t> value(400, 0x5a);
    {
        auto db = LevelDbStateStore::open(dir.sub("db"), why);
        StateStore::Op op;
        op.key = "key";
        op.value = value;
        ASSERT_TRUE(db->write({op}));
    }
    // Opening moves the log into a table file.
    ASSERT_TRUE(LevelDbStateStore::open(dir.sub("db"), why));
    std::string table;
    for (const auto& e : fs::directory_iterator(dir.sub("db")))
        if (e.path().extension() == ".ldb" && fs::file_size(e.path()) > value.size()) table = e.path().string();
    ASSERT_FALSE(table.empty());
    patch_file(table, 100, {0});
    auto db = LevelDbStateStore::open(dir.sub("db"), why);
    if (!db) return;   // refused at once: as good
    std::vector<uint8_t> v;
    EXPECT_EQ(db->get("key", v), StateStore::Get::Error);
    EXPECT_FALSE(db->last_error().empty());
    EXPECT_TRUE(db->damaged());
    uint64_t n = 0;
    EXPECT_FALSE(db->count('k', n));
    EXPECT_FALSE(db->replace_all({}));
}

} // namespace
