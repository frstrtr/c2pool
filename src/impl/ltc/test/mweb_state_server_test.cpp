// SPDX-License-Identifier: AGPL-3.0-or-later
// The helper's state mode (../mweb_check/mweb_state_server.hpp), tested on
// the program itself: started as the node starts it, driven over its
// socket, ended in every way it can end.

#include "mweb_helper_process.hpp"
#include "mweb_state_test_util.hpp"

#include "../mweb_check/mweb_state_protocol.hpp"
#include "../mweb_check/state_store_leveldb.hpp"

#include <gtest/gtest.h>

#include <csignal>
#include <string>
#include <utility>
#include <vector>

#include <unistd.h>

using namespace mweb_state_test;
namespace mc = ltc::mweb_check;
namespace ms = ltc::mweb_check::state;

namespace {

#if defined(__SANITIZE_ADDRESS__)
const bool kAsan = true;
#else
const bool kAsan = false;
#endif

ms::Open open_message(uint32_t flush_blocks = 60, uint32_t undo_depth = 288)
{
    ms::Open m;
    m.pin = static_cast<uint32_t>(kPin);
    m.undo_depth = undo_depth;
    m.flush_blocks = flush_blocks;
    return m;
}

// The helper in its state mode.
class Helper : public mweb_helper_test::HelperProcess
{
public:
    void start_process(const std::string& dir, bool fresh = false, uint64_t cap = uint64_t{1} << 30)
    {
        std::vector<std::string> mode = {"--state", dir};
        if (fresh) mode.push_back("--fresh");
        spawn(ms::kStateProtocolVersion, mode, cap);
    }

    bool ready(ms::ReadyMessage& m)
    {
        std::vector<uint8_t> b(ms::kReadyFixedSize);
        size_t n = 0;
        if (!receive(b) || !ms::decode_ready_fixed(b.data(), m, n)) return false;
        m.reason = receive_text(n);
        return true;
    }
    // Started, opened and ready.
    ms::ReadyMessage open(const std::string& dir, const ms::Open& m = open_message(), bool fresh = false,
                          uint64_t cap = uint64_t{1} << 30)
    {
        ms::ReadyMessage r;
        start_process(dir, fresh, cap);
        EXPECT_TRUE(send(ms::encode_open(m)));
        EXPECT_TRUE(ready(r)) << "exit " << exit_status();
        return r;
    }

    bool answer(ms::Answer& a)
    {
        std::vector<uint8_t> b(ms::kAnswerFixedSize);
        size_t reason = 0, text = 0;
        if (!receive(b) || !ms::decode_answer_fixed(b.data(), a, reason, text)) return false;
        a.reason = receive_text(reason);
        a.detail = receive_text(text);
        return true;
    }
    ms::Answer ask(ms::RequestHeader req, const std::vector<uint8_t>& bytes = {})
    {
        req.id = ++m_id;
        req.length = static_cast<uint32_t>(bytes.size());
        ms::Answer a;
        EXPECT_TRUE(send(ms::encode_request(req)) && send(bytes));
        EXPECT_TRUE(answer(a)) << "exit " << exit_status();
        EXPECT_EQ(a.id, req.id);
        return a;
    }
    ms::Answer tip() { return ask(request(ms::Request::Tip)); }
    ms::Answer flush() { return ask(request(ms::Request::Flush)); }
    ms::Answer start(const Chain& c)
    {
        ms::RequestHeader r = request(ms::Request::Start);
        r.height = kPin - 1;
        r.hash = c.at(kPin - 1).hash();
        return ask(r);
    }
    ms::Answer connect(const Made& m, std::vector<uint8_t> bytes = {})
    {
        ms::RequestHeader r = request(ms::Request::Connect);
        r.height = m.height;
        r.hash = m.hash();
        r.prev_hash = m.prev();
        return ask(r, bytes.empty() ? m.bytes : bytes);
    }
    ms::Answer disconnect(const Id& hash)
    {
        ms::RequestHeader r = request(ms::Request::Disconnect);
        r.hash = hash;
        return ask(r);
    }
    void connect_to(const Chain& c, int32_t height)
    {
        for (int32_t h = tip().tip.height + 1; h <= height; ++h)
            ASSERT_EQ(connect(c.at(h)).status, ms::Status::Ok) << "height " << h;
    }
    static ms::RequestHeader request(ms::Request kind)
    {
        ms::RequestHeader r;
        r.kind = kind;
        return r;
    }

private:
    uint64_t m_id = 0;
};

void expect_tip(const ms::Tip& t, const Chain& c, int32_t height)
{
    const Made& m = c.at(height);
    ASSERT_TRUE(t.present);
    EXPECT_EQ(t.height, height);
    EXPECT_EQ(t.hash, m.hash());
    EXPECT_EQ(t.hogex_txid, m.hogex_txid());
    EXPECT_EQ(t.amount, m.amount());
    EXPECT_EQ(t.has_header, m.has_mweb());
    if (m.has_mweb()) {
        const mw::Header::CPtr& h = m.block.mweb_block.m_block->GetHeader();
        EXPECT_EQ(t.mweb_header_hash, to_id(h->GetHash()));
        EXPECT_EQ(t.num_outputs, h->GetNumTXOs());
    }
}

class MwebStateServer : public ::testing::Test
{
protected:
    TempDir tmp;
    const std::string dir = tmp.sub("state");
    const Chain& c = shared_chain();
    Helper h;

    // A stored state with the tip `height`.
    void store(int32_t height)
    {
        Helper first;
        EXPECT_FALSE(first.open(dir).tip.present);
        EXPECT_EQ(first.start(c).status, ms::Status::Ok);
        first.connect_to(c, height);
        EXPECT_EQ(first.close_and_wait(), 0);
    }
};

} // namespace

TEST(MwebStateProtocol, MessagesComeBackAsTheyWere)
{
    const auto hash = [](uint8_t b) { mc::Hash32 h; h.fill(b); h[0] = 1; return h; };
    ms::Open open;
    open.pin = 2265984;
    open.pegout_feature_height = 3154440;
    open.extradata_feature_height = 3172640;
    open.undo_depth = 288;
    open.flush_blocks = 60;
    open.has_grandfathered = true;
    open.grandfathered_block = hash(7);
    open.frozen_ids = {hash(8), hash(9)};
    const std::vector<uint8_t> o = ms::encode_open(open);
    ASSERT_EQ(o.size(), ms::kOpenSize);
    ms::Open o2;
    ASSERT_TRUE(ms::decode_open(o.data(), o2));
    EXPECT_EQ(ms::encode_open(o2), o);
    EXPECT_EQ(o2.frozen_ids, open.frozen_ids);
    EXPECT_EQ(o2.extradata_feature_height, open.extradata_feature_height);

    ms::ReadyMessage ready;
    ready.process.version = ms::kStateProtocolVersion;
    ready.process.nice = 10;
    ready.bad = true;
    ready.tip.present = true;
    ready.tip.height = -5;
    ready.tip.amount = int64_t{1} << 50;
    ready.reason = "roots";
    const std::vector<uint8_t> r = ms::encode_ready_message(ready);
    ms::ReadyMessage r2;
    size_t n = 0, d = 0;
    ASSERT_TRUE(ms::decode_ready_fixed(r.data(), r2, n));
    ASSERT_EQ(r.size(), ms::kReadyFixedSize + n);
    r2.reason.assign(r.end() - static_cast<std::ptrdiff_t>(n), r.end());
    EXPECT_EQ(ms::encode_ready_message(r2), r);
    EXPECT_EQ(r2.reason, "roots");

    ms::RequestHeader q;
    q.id = 1234567890123;
    q.kind = ms::Request::Connect;
    q.height = 3232057;
    q.hash = hash(2);
    q.prev_hash = hash(3);
    q.length = ms::kMaxFullBlockBytes;
    const std::vector<uint8_t> e = ms::encode_request(q);
    ASSERT_EQ(e.size(), ms::kRequestSize);
    ms::RequestHeader q2;
    ASSERT_TRUE(ms::decode_request(e.data(), q2));
    EXPECT_EQ(ms::encode_request(q2), e);

    ms::Answer a;
    a.id = 9;
    a.status = ms::Status::Consensus;
    a.tip = ready.tip;
    a.counters.connects = 1;
    a.counters.disconnects = 2;
    a.counters.failures = 3;
    a.counters.flushes = 4;
    a.counters.unspent = 5;
    a.counters.undo_records = 6;
    a.counters.flush_us_last = 7;
    a.counters.flush_us_max = 8;
    a.counters.vm_peak_kb = 9;
    a.counters.vm_hwm_kb = 10;
    a.reason = std::string(400, 'r');
    a.detail = "text";
    const std::vector<uint8_t> b = ms::encode_answer(a);
    ms::Answer a2;
    ASSERT_TRUE(ms::decode_answer_fixed(b.data(), a2, n, d));
    EXPECT_EQ(n, mc::kMaxMessage);
    ASSERT_EQ(b.size(), ms::kAnswerFixedSize + n + d);
    a2.reason.assign(b.begin() + ms::kAnswerFixedSize, b.begin() + static_cast<std::ptrdiff_t>(ms::kAnswerFixedSize + n));
    a2.detail = "text";
    EXPECT_EQ(ms::encode_answer(a2), b);
    EXPECT_EQ(a2.counters.vm_hwm_kb, 10u);
    EXPECT_EQ(a2.counters.undo_records, 6u);
}

TEST(MwebStateProtocol, ValuesOutOfRangeAreRefused)
{
    const auto changed = [](std::vector<uint8_t> b, size_t at, uint8_t v) { b.at(at) = v; return b; };
    ms::Open m;
    const std::vector<uint8_t> o = ms::encode_open(open_message());
    EXPECT_TRUE(ms::decode_open(o.data(), m));
    EXPECT_FALSE(ms::decode_open(changed(o, 0, 'X').data(), m));
    EXPECT_FALSE(ms::decode_open(changed(o, 4, 0).data(), m));      // pin 0
    EXPECT_FALSE(ms::decode_open(changed(o, 7, 0x80).data(), m));   // no height
    EXPECT_FALSE(ms::decode_open(changed(changed(o, 16, 0), 17, 0).data(), m));   // undo depth 0
    EXPECT_FALSE(ms::decode_open(changed(o, 20, 0).data(), m));     // flush interval 0
    EXPECT_FALSE(ms::decode_open(changed(o, 24, 2).data(), m));     // a flag
    EXPECT_FALSE(ms::decode_open(changed(o, 57, 5).data(), m));     // frozen ids

    ms::RequestHeader q;
    const std::vector<uint8_t> e = ms::encode_request(Helper::request(ms::Request::Tip));
    EXPECT_TRUE(ms::decode_request(e.data(), q));
    EXPECT_FALSE(ms::decode_request(changed(e, 1, 'X').data(), q));
    EXPECT_FALSE(ms::decode_request(changed(e, 12, 0).data(), q));
    EXPECT_FALSE(ms::decode_request(changed(e, 12, 7).data(), q));
    EXPECT_FALSE(ms::decode_request(changed(e, e.size() - 4, 1).data(), q));   // bytes after a tip request

    ms::Answer a;
    size_t n = 0, d = 0;
    const std::vector<uint8_t> b = ms::encode_answer(a);
    EXPECT_TRUE(ms::decode_answer_fixed(b.data(), a, n, d));
    EXPECT_FALSE(ms::decode_answer_fixed(changed(b, 3, 'X').data(), a, n, d));
    EXPECT_FALSE(ms::decode_answer_fixed(changed(b, 12, 8).data(), a, n, d));
    EXPECT_FALSE(ms::decode_answer_fixed(changed(b, 13, 2).data(), a, n, d));
    EXPECT_FALSE(ms::decode_answer_fixed(changed(b, b.size() - 1, 2).data(), a, n, d));   // 512 bytes of text
}

TEST_F(MwebStateServer, FollowsAChainAndKeepsItOnACleanEnd)
{
    ms::ReadyMessage r = h.open(dir);
    EXPECT_FALSE(r.bad);
    EXPECT_FALSE(r.tip.present);
    EXPECT_EQ(r.process.version, ms::kStateProtocolVersion);
    EXPECT_EQ(r.process.nice, 10);
    EXPECT_EQ(r.process.oom_score_adj, 1000);
    EXPECT_EQ(r.process.dumpable, 0);
    EXPECT_EQ(r.process.core_limit, 0u);
    if (!kAsan) {
        EXPECT_EQ(r.process.as_cap, uint64_t{1} << 30);
    }

    expect_tip(h.start(c).tip, c, kPin - 1);
    for (int32_t i = kPin; i < kPin + 10; ++i) {
        const ms::Answer a = h.connect(c.at(i));
        ASSERT_EQ(a.status, ms::Status::Ok) << a.reason;
        expect_tip(a.tip, c, i);
        EXPECT_EQ(a.counters.unspent, c.at(i).unspent.size());
        EXPECT_EQ(a.counters.undo_records, static_cast<uint32_t>(i - kPin + 1));
        EXPECT_GT(a.elapsed_us, 0u);
        EXPECT_GT(a.counters.vm_peak_kb, 0u);
    }
    expect_tip(h.disconnect(c.at(kPin + 9).hash()).tip, c, kPin + 8);
    ms::RequestHeader check = Helper::request(ms::Request::SelfCheck);
    EXPECT_EQ(h.ask(check, c.at(kPin + 8).bytes).status, ms::Status::Ok);
    const ms::Answer t = h.tip();
    EXPECT_EQ(t.counters.connects, 10u);
    EXPECT_EQ(t.counters.disconnects, 1u);
    EXPECT_EQ(t.counters.flushes, 1u);
    EXPECT_EQ(t.counters.flush_us_last, t.counters.flush_us_max);
    h.connect_to(c, kPin + 11);
    EXPECT_EQ(h.tip().tip.flushed_height, kPin + 8);
    // Closing the socket flushes.
    EXPECT_EQ(h.close_and_wait(), 0);
    r = h.open(dir);
    EXPECT_FALSE(r.bad);
    expect_tip(r.tip, c, kPin + 11);
    EXPECT_EQ(r.tip.flushed_height, kPin + 11);
    h.connect_to(c, kPin + 12);
}

TEST_F(MwebStateServer, FlushesAfterTheGivenNumberOfBlocks)
{
    h.open(dir, open_message(/*flush_blocks=*/3));
    h.start(c);
    h.connect_to(c, kPin + 1);
    EXPECT_EQ(h.tip().tip.flushed_height, kPin - 1);
    EXPECT_EQ(h.connect(c.at(kPin + 2)).tip.flushed_height, kPin + 2);
    h.connect_to(c, kPin + 4);
    // Undone blocks count as well.
    EXPECT_EQ(h.disconnect(c.at(kPin + 4).hash()).tip.flushed_height, kPin + 3);
    const uint64_t flushes = h.tip().counters.flushes;
    EXPECT_GT(h.tip().counters.flush_us_max, 0u);
    h.connect_to(c, kPin + 5);
    // A refused block does not count.
    EXPECT_EQ(h.connect(c.at(kPin + 1)).status, ms::Status::NotNext);
    EXPECT_EQ(h.tip().counters.flushes, flushes);
    h.kill();
    expect_tip(h.open(dir).tip, c, kPin + 3);
}

TEST_F(MwebStateServer, RefusalsHaveTheirResultAndChangeNothing)
{
    h.open(dir);
    EXPECT_EQ(h.connect(c.at(kPin)).reason, "no-state");
    h.start(c);
    h.connect_to(c, kPin + 3);
    const Made& next = c.at(kPin + 4);
    std::vector<uint8_t> cut(next.bytes.begin(), next.bytes.end() - 1);
    ms::Answer a = h.connect(next, cut);
    EXPECT_EQ(a.status, ms::Status::BadCopy);
    EXPECT_EQ(a.reason, "bad-bytes");
    EXPECT_FALSE(a.detail.empty());
    a = h.connect(c.at(kPin + 5));
    EXPECT_EQ(a.status, ms::Status::NotNext);
    a = h.disconnect(c.at(kPin + 2).hash());
    EXPECT_EQ(a.status, ms::Status::NotNext);
    EXPECT_EQ(a.reason, "not-the-tip");
    EXPECT_FALSE(a.bad);
    expect_tip(a.tip, c, kPin + 3);
    EXPECT_EQ(a.counters.failures, 4u);
    EXPECT_EQ(h.connect(next).status, ms::Status::Ok);
}

TEST_F(MwebStateServer, OneProcessHoldsTheDirectory)
{
    h.open(dir);
    h.start(c);
    h.connect_to(c, kPin + 2);
    Helper second;
    second.start_process(dir);
    second.send(ms::encode_open(open_message()));
    EXPECT_EQ(second.exit_status(), ms::kExitLocked);
    // Nothing is moved or removed by the one that is refused.
    fs::create_directory(dir + ".new");
    second.start_process(dir, /*fresh=*/true);
    second.send(ms::encode_open(open_message()));
    EXPECT_EQ(second.exit_status(), ms::kExitLocked);
    EXPECT_TRUE(fs::exists(dir + "/db"));
    EXPECT_TRUE(fs::exists(dir + ".new"));
    // The lock is beside the directory: moving it away frees nothing.
    fs::rename(dir, tmp.sub("away"));
    second.start_process(dir);
    second.send(ms::encode_open(open_message()));
    EXPECT_EQ(second.exit_status(), ms::kExitLocked);
    fs::rename(tmp.sub("away"), dir);
    EXPECT_EQ(h.flush().status, ms::Status::Ok);
    h.kill();
    expect_tip(second.open(dir).tip, c, kPin + 2);
    EXPECT_FALSE(fs::exists(dir + ".new"));
}

TEST_F(MwebStateServer, AFreshStartMovesTheStateAside)
{
    store(kPin + 2);
    fs::create_directory(dir + ".bad");
    write_file(dir + ".bad/older", {1});
    const ms::ReadyMessage r = h.open(dir, open_message(), /*fresh=*/true);
    EXPECT_TRUE(r.bad);
    EXPECT_EQ(r.reason, "fresh");
    EXPECT_FALSE(r.tip.present);
    EXPECT_TRUE(fs::exists(dir + ".bad/db"));
    EXPECT_FALSE(fs::exists(dir + ".bad/older"));
    EXPECT_EQ(h.start(c).status, ms::Status::Ok);
    h.kill();
    // Without a directory there is nothing to move.
    fs::remove_all(dir);
    EXPECT_FALSE(h.open(dir, open_message(), /*fresh=*/true).tip.present);
    EXPECT_TRUE(fs::exists(dir + ".bad/db"));
}

TEST_F(MwebStateServer, AWrongStateIsMovedAsideAtTheStart)
{
    store(kPin + 2);
    const std::string hashes = file_of(dir + "/mmr", 'O', 1);
    ASSERT_TRUE(fs::exists(hashes));
    fs::resize_file(hashes, fs::file_size(hashes) - 32);
    ms::ReadyMessage r = h.open(dir);
    EXPECT_TRUE(r.bad);
    EXPECT_EQ(r.reason, "files");
    EXPECT_FALSE(r.tip.present);
    EXPECT_TRUE(fs::exists(file_of(dir + ".bad/mmr", 'O', 1)));
    EXPECT_EQ(h.start(c).status, ms::Status::Ok);
    h.connect_to(c, kPin + 4);
    EXPECT_EQ(h.close_and_wait(), 0);
    r = h.open(dir);
    EXPECT_FALSE(r.bad);
    expect_tip(r.tip, c, kPin + 4);
}

TEST_F(MwebStateServer, ADamagedDatabaseIsMovedAsideAtTheStart)
{
    store(kPin + 2);
    for (const auto& f : fs::directory_iterator(dir + "/db"))
        if (f.path().filename().string().rfind("MANIFEST", 0) == 0) write_file(f.path().string(), {1, 2, 3});
    const ms::ReadyMessage r = h.open(dir);
    EXPECT_TRUE(r.bad);
    EXPECT_EQ(r.reason, "database");
    EXPECT_FALSE(r.tip.present);
    EXPECT_EQ(h.start(c).status, ms::Status::Ok);
}

// LevelDB opens the database, and finds a table damaged when it reads it.
TEST_F(MwebStateServer, ATableFoundDamagedWhenReadIsMovedAside)
{
    store(kPin + 20);
    {
        // Opening it once moves the log into a table.
        std::string error;
        ASSERT_TRUE(mc::LevelDbStateStore::open(dir + "/db", error)) << error;
    }
    size_t tables = 0;
    for (const auto& f : fs::directory_iterator(dir + "/db")) {
        if (f.path().extension() != ".ldb") continue;
        // One byte in each 1 KiB of the data blocks; the index and the
        // footer, in the last 2 KiB, stay as they are.
        const std::string path = f.path().string();
        const std::vector<uint8_t> bytes = read_file(path);
        for (size_t at = 20; at == 20 || at + 2048 < bytes.size(); at += 1024)
            patch_file(path, at, {static_cast<uint8_t>(bytes.at(at) ^ 0xff)});
        ++tables;
    }
    ASSERT_GT(tables, 0u);
    const ms::ReadyMessage r = h.open(dir);
    EXPECT_TRUE(r.bad);
    EXPECT_EQ(r.reason, "store-read");
    EXPECT_FALSE(r.tip.present);
    EXPECT_TRUE(fs::exists(dir + ".bad/db"));
    EXPECT_EQ(h.start(c).status, ms::Status::Ok);
}

// A table the disk refuses to read is a failure of the process, not a bad
// state: nothing is moved, and the next process reads the state again.
TEST_F(MwebStateServer, ATableTheDiskRefusesIsNoBadState)
{
    if (::geteuid() == 0) GTEST_SKIP() << "root reads a file without read permission";
    store(kPin + 20);
    {
        // Opening it once moves the log into a table.
        std::string error;
        ASSERT_TRUE(mc::LevelDbStateStore::open(dir + "/db", error)) << error;
    }
    std::vector<std::string> tables;
    for (const auto& f : fs::directory_iterator(dir + "/db"))
        if (f.path().extension() == ".ldb") tables.push_back(f.path().string());
    ASSERT_FALSE(tables.empty());
    for (const std::string& t : tables) fs::permissions(t, fs::perms::none);
    Helper refused;
    refused.start_process(dir);
    refused.send(ms::encode_open(open_message()));
    refused.hang_up();
    EXPECT_EQ(refused.exit_status(), ms::kExitState);
    EXPECT_FALSE(fs::exists(dir + ".bad"));
    for (const std::string& t : tables) fs::permissions(t, fs::perms::owner_read | fs::perms::owner_write);
    expect_tip(h.open(dir).tip, c, kPin + 20);
}

TEST_F(MwebStateServer, AStateFoundWrongLaterIsMovedAside)
{
    store(kPin + 20);
    h.open(dir);
    const std::string hashes = file_of(dir + "/mmr", 'O', 1);
    // Every node becomes "not known"; libmw has the file mapped.
    patch_file(hashes, 0, std::vector<uint8_t>(fs::file_size(hashes), native::kUnknownNodeByte));
    ms::Answer a = h.connect(c.at(kPin + 21));
    EXPECT_EQ(a.status, ms::Status::BadState);
    EXPECT_EQ(a.reason, "unknown-peak");
    EXPECT_TRUE(a.bad);
    EXPECT_FALSE(a.tip.present);
    EXPECT_TRUE(fs::exists(dir + ".bad/db"));
    // The same process goes on with an empty state.
    EXPECT_EQ(h.start(c).status, ms::Status::Ok);
    h.connect_to(c, kPin + 1);
    EXPECT_EQ(h.close_and_wait(), 0);
    expect_tip(h.open(dir).tip, c, kPin + 1);
}

// A row LevelDB reads without an error and libmw cannot decode.
TEST_F(MwebStateServer, AStateWithARowThatDoesNotDecodeIsMovedAside)
{
    store(kPin + 20);
    ASSERT_FALSE(c.at(kPin + 20).unspent.empty());
    {
        std::string error;
        auto db = mc::LevelDbStateStore::open(dir + "/db", error);
        ASSERT_TRUE(db) << error;
        std::vector<native::StateStore::Op> ops;
        for (const native::Id& id : c.at(kPin + 20).unspent) {
            ops.emplace_back();
            ops.back().key = "U" + mw::Hash(id).ToHex();
            ops.back().value = {1, 2, 3};
        }
        ASSERT_TRUE(db->write(ops));
    }
    const ms::ReadyMessage r = h.open(dir);
    EXPECT_FALSE(r.bad);
    expect_tip(r.tip, c, kPin + 20);
    const ms::Answer a = h.connect(c.at(kPin + 21));
    EXPECT_EQ(a.status, ms::Status::BadState);
    EXPECT_EQ(a.reason, "stored-row");
    EXPECT_TRUE(a.bad);
    EXPECT_FALSE(a.tip.present);
    EXPECT_TRUE(fs::exists(dir + ".bad/db"));
    EXPECT_EQ(h.start(c).status, ms::Status::Ok);
    h.connect_to(c, kPin + 1);
    EXPECT_EQ(h.close_and_wait(), 0);
    expect_tip(h.open(dir).tip, c, kPin + 1);
}

TEST_F(MwebStateServer, AFailedFlushIsAnsweredAndEndsIt)
{
    const std::string hashes = file_of(dir + "/mmr", 'O', 1), kept = tmp.sub("kept");
    store(kPin + 2);
    h.open(dir);
    h.connect_to(c, kPin + 5);
    // libmw makes the next hash file from a copy of this one.
    fs::rename(hashes, kept);
    const ms::Answer a = h.flush();
    EXPECT_EQ(a.status, ms::Status::Fatal);
    EXPECT_EQ(h.exit_status(), ms::kExitFatal);
    h.kill();
    fs::rename(kept, hashes);
    // The same at the end: the exit status says so.
    h.open(dir);
    h.connect_to(c, kPin + 3);
    fs::rename(hashes, kept);
    EXPECT_EQ(h.close_and_wait(), ms::kExitFatal);
    fs::rename(kept, hashes);
    expect_tip(h.open(dir).tip, c, kPin + 2);
    h.connect_to(c, kPin + 5);
    EXPECT_EQ(h.close_and_wait(), 0);
}

TEST_F(MwebStateServer, KilledInTheMiddleItStartsFromTheLastFlush)
{
    h.open(dir);
    h.start(c);
    h.connect_to(c, kPin + 4);
    h.flush();
    h.connect_to(c, kPin + 9);
    h.kill();
    const ms::ReadyMessage r = h.open(dir);
    EXPECT_FALSE(r.bad);
    expect_tip(r.tip, c, kPin + 4);
    h.connect_to(c, kPin + 9);
    ms::RequestHeader check = Helper::request(ms::Request::SelfCheck);
    EXPECT_EQ(h.ask(check, c.at(kPin + 9).bytes).status, ms::Status::Ok);
}

TEST_F(MwebStateServer, TheMemoryCapEndsItWithItsOwnStatus)
{
    if (kAsan) GTEST_SKIP() << "no address-space cap in a sanitizer build";
    store(kPin + 2);
    h.open(dir);
    const uint64_t peak = h.tip().counters.vm_peak_kb * 1024;
    h.kill();
    // Enough to open the state, not enough for the largest block.
    h.open(dir, open_message(), false, peak + (4 << 20));
    ms::RequestHeader r = Helper::request(ms::Request::Connect);
    r.length = ms::kMaxFullBlockBytes;
    h.send(ms::encode_request(r));
    EXPECT_EQ(h.exit_status(), ms::kExitMemory);
    h.kill();
    expect_tip(h.open(dir).tip, c, kPin + 2);
}

TEST_F(MwebStateServer, MessagesItDoesNotKnowEndIt)
{
    std::vector<uint8_t> bytes = ms::encode_open(open_message());
    h.start_process(dir);
    bytes[0] = 'X';
    h.send(bytes);
    EXPECT_EQ(h.exit_status(), mc::kExitUsage);
    EXPECT_FALSE(fs::exists(dir));
    h.kill();

    store(kPin + 1);
    h.open(dir);
    bytes = ms::encode_request(Helper::request(ms::Request::Tip));
    bytes[0] = 'X';
    h.send(bytes);
    EXPECT_EQ(h.exit_status(), mc::kExitUsage);
    h.kill();
    h.open(dir);
    ms::RequestHeader r = Helper::request(ms::Request::Connect);
    r.length = ms::kMaxFullBlockBytes + 1;
    h.send(ms::encode_request(r));
    EXPECT_EQ(h.exit_status(), mc::kExitOversize);
    h.kill();
    // The end of the stream inside a request is an end like any other.
    h.open(dir);
    h.connect_to(c, kPin + 2);
    r = Helper::request(ms::Request::Connect);
    r.length = 1000;
    h.send(ms::encode_request(r));
    h.send(std::vector<uint8_t>(10));
    EXPECT_EQ(h.close_and_wait(), 0);
    expect_tip(h.open(dir).tip, c, kPin + 2);
}

// A service manager sends SIGTERM to every process of the node's unit: the
// helper stays until the node has asked for its last flush.
TEST_F(MwebStateServer, ItOutlivesTheNodesStopSignal)
{
    h.open(dir);
    h.start(c);
    for (const int sig : {SIGTERM, SIGINT, SIGHUP}) ASSERT_TRUE(h.signal(sig));
    h.connect_to(c, kPin + 2);
    EXPECT_EQ(h.flush().tip.flushed_height, kPin + 2);
    EXPECT_EQ(h.close_and_wait(), 0);
}
