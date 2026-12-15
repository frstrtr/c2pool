// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The parked version-message checks (rides btc_share_test). On the IO thread
// handle_version hands the peer's best share to check_version_best_share,
// which reads the chain only under the tracker try-lock (io_chain_contains)
// and acts after the lock is released: a known share runs think() again, an
// unknown one is asked for (request_or_park). A busy tracker parks the check
// (defer_tracker_busy), as does a request whose stops build finds the
// tracker busy (download_shares returns false). Pinned here:
//   - a busy handshake parks one entry, keyed by hash, and is counted; no
//     download is tried, so no stops build is abandoned;
//   - at kDownloadRetryPendingCap (256) entries room comes first from entries
//     whose peer has gone, then from the oldest live entry; a share named
//     again becomes the newest; the new share is never turned away;
//   - an entry waits on a live peer that named it: a later namer leaving does
//     not end it, and an entry whose peer has gone is taken over by the next
//     namer;
//   - the drain (run_download_retries) drops and counts an entry whose peer
//     has gone; with no peers it keeps the queue; busy, it keeps every entry
//     and counts the cycle; free, a share the chain holds is done and any
//     other is asked for, and a busy stops build parks it again with its age;
//   - source: handle_version reads no chain; the check and the drain read it
//     only under the try-lock, released before any request or think();
//     download_shares' false is parked; both IO phases drain.
// ---------------------------------------------------------------------------

#include "version_check_rig.hpp"

#include <cctype>
#include <fstream>
#include <sstream>

using namespace btc_version_check;

namespace {

struct ParkNode : public CheckNode
{
    using CheckNode::CheckNode;
    using btc::NodeImpl::check_version_best_share;
    using btc::NodeImpl::request_or_park;
    using btc::NodeImpl::run_download_retries;
    using btc::NodeImpl::m_download_retry_pending;
    using btc::NodeImpl::kDownloadRetryPendingCap;
    using btc::NodeImpl::m_download_busy_deferrals;
    using btc::NodeImpl::m_download_retry_dropped;
    using btc::NodeImpl::m_download_retry_peer_gone;
    using btc::NodeImpl::m_download_target_held;
    using btc::NodeImpl::m_io_chain_busy;
};

bool was_asked(const ParkNode& node, const uint256& h)
{
    return std::find(node.asked.begin(), node.asked.end(), h) != node.asked.end();
}

std::string slurp(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// `src` without comments, string literals or whitespace.
std::string code_only(const std::string& src)
{
    std::string out;
    for (size_t i = 0; i < src.size(); ++i) {
        if (src.compare(i, 2, "//") == 0) {
            i = src.find('\n', i);
            if (i == std::string::npos) break;
        } else if (src.compare(i, 2, "/*") == 0) {
            i = src.find("*/", i + 2);
            if (i == std::string::npos) break;
            ++i;
        } else if (src[i] == '"') {
            for (++i; i < src.size() && src[i] != '"'; ++i)
                if (src[i] == '\\') ++i;
            out += "\"\"";
        } else if (src[i] == '\'' && (i == 0 || !std::isalnum(static_cast<unsigned char>(src[i - 1])))) {
            // a character literal, not a digit separator
            for (++i; i < src.size() && src[i] != '\''; ++i)
                if (src[i] == '\\') ++i;
            out += "''";
        } else if (!std::isspace(static_cast<unsigned char>(src[i]))) {
            out += src[i];
        }
    }
    return out;
}

// From `code` at `open` (a '{'), the index of its matching '}', or npos.
size_t match_brace(const std::string& code, size_t open)
{
    int depth = 0;
    for (size_t i = open; i < code.size(); ++i) {
        if (code[i] == '{') ++depth;
        else if (code[i] == '}' && --depth == 0) return i;
    }
    return std::string::npos;
}

// The body of the function whose definition starts with `head`, or "".
std::string body_of(const std::string& code, const std::string& head)
{
    const size_t at = code.find(head);
    if (at == std::string::npos) return {};
    const size_t open = code.find('{', at);
    const size_t close = open == std::string::npos ? open : match_brace(code, open);
    if (close == std::string::npos) return {};
    return code.substr(open, close - open + 1);
}

size_t count_of(const std::string& s, const std::string& what)
{
    size_t n = 0;
    for (size_t at = s.find(what); at != std::string::npos; at = s.find(what, at + 1))
        ++n;
    return n;
}

// The body of the lambda posted by `post` inside the function `head`, or "".
std::string io_phase_of(const std::string& code, const std::string& head, const std::string& post)
{
    const std::string fn = body_of(code, head);
    const size_t at = fn.find(post);
    if (at == std::string::npos) return {};
    const size_t open = fn.find('{', at);
    const size_t close = open == std::string::npos ? open : match_brace(fn, open);
    if (close == std::string::npos) return {};
    return fn.substr(open, close - open + 1);
}

} // namespace

// A busy handshake: the chain read is counted as busy, the check is parked
// and counted, and no download is tried (no stops build abandoned).
TEST(BtcHandshakeBestSharePark, ABusyHandshakeParksOneCountedEntryAndTriesNoDownload)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    ParkNode node(ioc);

    const uint256 best = H(0x401);
    {
        Holder hold(node.tracker_mutex());
        handshake(node, sp, best, 0x1401);
    }
    EXPECT_EQ(node.m_io_chain_busy.load(), 1u);
    EXPECT_EQ(node.m_stops_lock_busy.load(), 0u)
        << "the share was taken as unknown off a busy read and a download tried";
    EXPECT_EQ(node.m_download_busy_deferrals.load(), 1u) << "the park was not counted";
    EXPECT_TRUE(node.asked.empty());
    ASSERT_EQ(node.m_download_retry_pending.count(best), 1u) << "the check was dropped, not parked";

    node.run_download_retries();
    EXPECT_EQ(node.asked, std::vector<uint256>{best});
    EXPECT_TRUE(node.m_download_retry_pending.empty());
    EXPECT_EQ(node.m_download_retry_dropped.load(), 0u);
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 0u);
}

TEST(BtcHandshakeBestSharePark, TwoPeersNamingOneBestShareParkOneEntry)
{
    QuietLog quiet;
    SocketPeer a, b;                   // outlive the node
    boost::asio::io_context ioc;
    ParkNode node(ioc);

    const uint256 best = H(0x501);
    {
        Holder hold(node.tracker_mutex());
        handshake(node, a, best, 0x1501);
        handshake(node, b, best, 0x1502);
    }
    EXPECT_EQ(node.m_download_busy_deferrals.load(), 2u) << "both parks count";
    ASSERT_EQ(node.m_download_retry_pending.size(), 1u) << "one share parked twice";
    node.run_download_retries();
    EXPECT_EQ(node.asked, std::vector<uint256>{best});
}

// The queue is bounded, and its age is the park order, not the hash order:
// kDownloadRetryPendingCap checks are parked in descending hash order, the
// first one is named again (it becomes the newest), and 3 more are parked.
// The 3 oldest not named again are dropped and counted; only the kept ones
// are asked for at the drain.
TEST(BtcHandshakeBestSharePark, TheParkedQueueDropsItsOldestAtTheCap)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;
    ParkNode node(ioc);
    node.m_peers[1] = sp.peer;

    const size_t cap = ParkNode::kDownloadRetryPendingCap;
    ASSERT_EQ(cap, 256u);
    const auto nth = [](size_t i) { return H(0x90000 - i); };   // park order i: descending hashes
    {
        Holder hold(node.tracker_mutex());
        for (size_t i = 0; i < cap; ++i)
            node.check_version_best_share(sp.peer, nth(i));
        node.check_version_best_share(sp.peer, nth(0));   // named again: now the newest
        for (size_t i = cap; i < cap + 3; ++i)
            node.check_version_best_share(sp.peer, nth(i));
    }
    EXPECT_EQ(node.m_download_busy_deferrals.load(), cap + 4);
    EXPECT_EQ(node.m_download_retry_dropped.load(), 3u) << "the drops at the cap were not counted";
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 0u);
    ASSERT_EQ(node.m_download_retry_pending.size(), cap) << "the queue grew past its cap";
    EXPECT_EQ(node.m_download_retry_pending.count(nth(0)), 1u)
        << "the entry named again was dropped: naming it again did not make it the newest";
    for (size_t i = 1; i < 4; ++i)
        EXPECT_EQ(node.m_download_retry_pending.count(nth(i)), 0u) << "entry " << i << " (one of the oldest) kept";
    for (size_t i = 4; i < cap + 3; ++i)
        EXPECT_EQ(node.m_download_retry_pending.count(nth(i)), 1u) << "entry " << i << " dropped, not the oldest";

    node.run_download_retries();
    EXPECT_EQ(node.asked.size(), cap);
    for (size_t i = 1; i < 4; ++i)
        EXPECT_FALSE(was_asked(node, nth(i))) << "dropped entry " << i << " was asked for";
    EXPECT_TRUE(node.m_download_retry_pending.empty());
}

// At the cap, room comes first from entries whose peer has gone: one such
// entry, parked last (the newest), is dropped and counted as gone, and the
// oldest live entry is kept.
TEST(BtcHandshakeBestSharePark, AnEntryWhosePeerHasGoneMakesRoomBeforeAnOlderLiveOne)
{
    QuietLog quiet;
    SocketPeer stays;                  // outlives the node
    auto leaves = std::make_unique<SocketPeer>();
    boost::asio::io_context ioc;
    ParkNode node(ioc);
    node.m_peers[1] = stays.peer;

    const size_t cap = ParkNode::kDownloadRetryPendingCap;
    const auto nth = [](size_t i) { return H(0xa0000 - i); };
    const uint256 gone_hash = H(0xb0001);
    const uint256 next_hash = H(0xb0002);
    {
        Holder hold(node.tracker_mutex());
        for (size_t i = 0; i + 1 < cap; ++i)
            node.check_version_best_share(stays.peer, nth(i));
        node.check_version_best_share(leaves->peer, gone_hash);
        ASSERT_EQ(node.m_download_retry_pending.size(), cap);
        leaves.reset();
        node.check_version_best_share(stays.peer, next_hash);
    }
    EXPECT_EQ(node.m_download_retry_pending.count(gone_hash), 0u) << "the entry whose peer had gone was kept";
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 1u) << "the entry whose peer had gone was not counted as such";
    EXPECT_EQ(node.m_download_retry_dropped.load(), 0u) << "a live entry was dropped while one whose peer had gone was there";
    EXPECT_EQ(node.m_download_retry_pending.count(nth(0)), 1u) << "the oldest live entry was dropped";
    EXPECT_EQ(node.m_download_retry_pending.count(next_hash), 1u) << "the new share was turned away";
    EXPECT_EQ(node.m_download_retry_pending.size(), cap);
}

// Two peers name one share; the later one leaves. The entry keeps waiting on
// the earlier, still connected peer and is asked for at the drain. An entry
// whose peer has gone is taken over by the next peer naming it.
TEST(BtcHandshakeBestSharePark, AnEarlierNamerOutlivesTheLaterNamerLeaving)
{
    QuietLog quiet;
    SocketPeer first;                  // outlives the node
    auto later = std::make_unique<SocketPeer>();
    auto gone = std::make_unique<SocketPeer>();
    boost::asio::io_context ioc;
    ParkNode node(ioc);
    node.m_peers[1] = first.peer;

    const uint256 x = H(0x701), y = H(0x702);
    {
        Holder hold(node.tracker_mutex());
        node.check_version_best_share(first.peer, x);
        node.check_version_best_share(later->peer, x);
        node.check_version_best_share(gone->peer, y);
        gone.reset();
        node.check_version_best_share(first.peer, y);   // y's peer has gone: first takes it over
    }
    later.reset();
    ASSERT_EQ(node.m_download_retry_pending.size(), 2u);

    node.run_download_retries();
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 0u)
        << "a check was dropped as gone while a peer naming it is still connected";
    EXPECT_EQ(node.asked.size(), 2u);
    EXPECT_TRUE(was_asked(node, x)) << "the share the earlier peer named was not asked for";
    EXPECT_TRUE(was_asked(node, y)) << "the entry was not taken over by the next peer naming it";
    EXPECT_TRUE(node.m_download_retry_pending.empty());
}

// A drain whose request finds the tracker busy at the stops build parks the
// share again with the age it had: after the first request goes out another
// thread takes the lock, and the second share's stops build is abandoned.
TEST(BtcHandshakeBestSharePark, ADrainReParkKeepsItsAge)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;
    ParkNode node(ioc);
    node.m_peers[1] = sp.peer;

    const uint256 x = H(0x801), y = H(0x802);
    {
        Holder hold(node.tracker_mutex());
        node.check_version_best_share(sp.peer, x);
        node.check_version_best_share(sp.peer, y);
    }
    const uint64_t seq_x = node.m_download_retry_pending.find(x)->second.seq;
    const uint64_t seq_y = node.m_download_retry_pending.find(y)->second.seq;
    ASSERT_NE(seq_x, seq_y);

    std::unique_ptr<Holder> late;   // takes the lock once the first request is out
    node.on_send = [&] {
        if (!late)
            late = std::make_unique<Holder>(node.tracker_mutex());
    };
    node.run_download_retries();
    node.on_send = nullptr;
    late.reset();

    ASSERT_EQ(node.asked.size(), 1u);
    const uint256 reparked = node.asked[0] == x ? y : x;
    ASSERT_EQ(node.m_download_retry_pending.size(), 1u) << "the abandoned request was not parked again";
    ASSERT_EQ(node.m_download_retry_pending.count(reparked), 1u);
    EXPECT_EQ(node.m_download_retry_pending.find(reparked)->second.seq, reparked == x ? seq_x : seq_y)
        << "the re-park took a new age: a check that keeps meeting a busy tracker would never be the oldest";
    EXPECT_EQ(node.m_stops_lock_busy.load(), 1u);
    EXPECT_EQ(node.m_download_busy_deferrals.load(), 3u) << "two parks and the re-park";
}

// A parked check whose peer has gone by the drain is dropped there and
// counted, not asked for, even when the drain finds the tracker busy (the
// live entry is kept then); the live one is asked for once the tracker is
// free.
TEST(BtcHandshakeBestSharePark, AParkedCheckWhosePeerLeftIsDroppedAtTheDrain)
{
    QuietLog quiet;
    SocketPeer stays;                  // outlives the node
    auto leaves = std::make_unique<SocketPeer>();
    boost::asio::io_context ioc;
    ParkNode node(ioc);
    node.m_peers[1] = stays.peer;

    const std::weak_ptr<btc::NodeImpl::peer_t> gone = leaves->peer;
    {
        Holder hold(node.tracker_mutex());
        node.check_version_best_share(leaves->peer, H(0x901));
        node.check_version_best_share(stays.peer, H(0x902));
        leaves.reset();
        ASSERT_TRUE(gone.expired()) << "the leaving peer is still held elsewhere";
        node.run_download_retries();   // busy
    }
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 1u) << "the busy drain did not drop the check whose peer had gone";
    ASSERT_EQ(node.m_download_retry_pending.size(), 1u);
    EXPECT_EQ(node.m_download_retry_pending.count(H(0x902)), 1u) << "the busy drain dropped the live check";
    EXPECT_TRUE(node.asked.empty());

    node.run_download_retries();
    EXPECT_EQ(node.asked, std::vector<uint256>{H(0x902)}) << "a check whose peer had gone was asked for";
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 1u);
    EXPECT_TRUE(node.m_download_retry_pending.empty());
}

// A drain with no peers keeps the queue as it is: no entry dropped, no
// counter moved, nothing sent.
TEST(BtcHandshakeBestSharePark, ADrainWithNoPeersKeepsTheQueue)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node; never one of its peers
    boost::asio::io_context ioc;
    ParkNode node(ioc);

    {
        Holder hold(node.tracker_mutex());
        node.check_version_best_share(sp.peer, H(0xa01));
        node.check_version_best_share(sp.peer, H(0xa02));
    }
    ASSERT_TRUE(node.m_peers.empty());
    ASSERT_EQ(node.m_download_retry_pending.size(), 2u);
    const uint64_t busy = node.m_download_busy_deferrals.load();

    node.run_download_retries();
    EXPECT_EQ(node.m_download_retry_pending.size(), 2u) << "a drain with no peers dropped parked checks";
    EXPECT_EQ(node.m_download_busy_deferrals.load(), busy);
    EXPECT_EQ(node.m_download_retry_dropped.load(), 0u);
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 0u);
    EXPECT_EQ(node.m_stops_lock_busy.load(), 0u);
    EXPECT_TRUE(node.asked.empty());
}

// The check found the tracker free, and the stops build finds it held:
// download_shares returns false, request_or_park parks the share, and the
// drain asks for it.
TEST(BtcHandshakeBestSharePark, AStopsBuildFoundBusyParksTheShareForTheDrain)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;
    ParkNode node(ioc);
    node.m_peers[1] = sp.peer;

    const uint256 best = H(0xb01);
    {
        Holder hold(node.tracker_mutex());
        node.request_or_park(sp.peer, best);
    }
    EXPECT_EQ(node.m_stops_lock_busy.load(), 1u) << "the stops build was not tried";
    EXPECT_TRUE(node.asked.empty());
    EXPECT_EQ(node.m_downloading_shares.count(best), 0u) << "the abandoned hash stayed marked in flight";
    ASSERT_EQ(node.m_download_retry_pending.count(best), 1u)
        << "the request abandoned on a busy tracker was dropped, not parked";
    EXPECT_EQ(node.m_download_busy_deferrals.load(), 1u);

    node.run_download_retries();
    EXPECT_EQ(node.asked, std::vector<uint256>{best});
    EXPECT_TRUE(node.m_download_retry_pending.empty());
}

// A drain that finds the tracker busy keeps every entry and counts the
// cycle; a free drain does not ask for a share the chain has come to hold.
TEST(BtcHandshakeBestSharePark, ABusyDrainKeepsTheQueueAndAHeldShareIsNotAskedFor)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;
    ParkNode node(ioc);
    node.m_peers[1] = sp.peer;

    {
        Holder hold(node.tracker_mutex());
        node.check_version_best_share(sp.peer, H(0xc01));
        node.check_version_best_share(sp.peer, H(0xc02));
        node.run_download_retries();
    }
    EXPECT_EQ(node.m_download_retry_pending.size(), 2u) << "a busy drain dropped parked checks";
    EXPECT_EQ(node.m_download_busy_deferrals.load(), 3u) << "two parks and one busy drain";
    EXPECT_TRUE(node.asked.empty()) << "a busy drain asked for a share";

    node.add_raw(H(0xc01), uint256());
    node.run_download_retries();
    EXPECT_EQ(node.asked, std::vector<uint256>{H(0xc02)}) << "a share the chain holds was asked for";
    EXPECT_EQ(node.m_download_target_held.load(), 0u) << "the held share reached download_shares";
    EXPECT_TRUE(node.m_download_retry_pending.empty());
}

// download_shares asks for no share the chain holds (counted), and returns
// false only when its stops build found the tracker busy.
TEST(BtcHandshakeBestSharePark, DownloadSharesReturnsFalseOnlyForABusyStopsBuild)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;
    ParkNode node(ioc);
    node.m_peers[1] = sp.peer;
    node.add_raw(H(0xd01), uint256());

    EXPECT_TRUE(node.download_shares(sp.peer, H(0xd01))) << "a held share";
    EXPECT_EQ(node.m_download_target_held.load(), 1u);
    EXPECT_TRUE(node.asked.empty());
    {
        Holder hold(node.tracker_mutex());
        EXPECT_FALSE(node.download_shares(sp.peer, H(0xd02))) << "a busy stops build";
    }
    EXPECT_TRUE(node.download_shares(sp.peer, H(0xd02))) << "sent";
    EXPECT_TRUE(node.download_shares(sp.peer, H(0xd02))) << "already in flight";
    EXPECT_EQ(node.asked, std::vector<uint256>{H(0xd02)});
}

// Source: handle_version reads no chain and hands the best share on. The
// check reads the chain once, through io_chain_contains (the try-lock is
// released when it returns), before any action; the drain reads it only
// inside the scope of a tested read_tracker() guard and requests after that
// scope. Neither calls download_shares directly: request_or_park parks its
// false. Comments, string literals and whitespace are ignored.
TEST(BtcHandshakeBestSharePark, TheVersionCheckReadsTheChainOnlyUnderTheTryLock)
{
    const std::string code = code_only(slurp(BTC_NODE_SRC));
    ASSERT_FALSE(code.empty()) << "cannot read " << BTC_NODE_SRC;

    const std::string hv = body_of(code, "NodeImpl::handle_version(");
    ASSERT_FALSE(hv.empty()) << "handle_version not found";
    EXPECT_EQ(count_of(hv, "m_chain"), 0u) << "handle_version reads the chain itself";
    EXPECT_EQ(count_of(hv, "m_tracker"), 0u) << "handle_version reads the tracker itself";
    EXPECT_EQ(count_of(hv, "download_shares("), 0u) << "handle_version asks for a share itself";
    EXPECT_EQ(count_of(hv, "check_version_best_share("), 1u) << "handle_version does not hand the best share on";

    const std::string check = body_of(code, "voidNodeImpl::check_version_best_share(");
    ASSERT_FALSE(check.empty()) << "check_version_best_share not found";
    EXPECT_EQ(count_of(check, "m_chain"), 0u);
    EXPECT_EQ(count_of(check, "m_tracker"), 0u);
    EXPECT_EQ(count_of(check, "download_shares("), 0u) << "download_shares called directly: its false is not parked";
    ASSERT_EQ(count_of(check, "io_chain_contains("), 1u) << "one chain read, through the try-lock helper";
    const size_t read = check.find("io_chain_contains(");
    for (const char* call : {"defer_tracker_busy(", "run_think(", "request_or_park("}) {
        const size_t at = check.find(call);
        EXPECT_NE(at, std::string::npos) << call << " not called";
        EXPECT_GT(at, read) << call << " comes before the chain read";
    }

    const std::string drain = body_of(code, "voidNodeImpl::run_download_retries(");
    ASSERT_FALSE(drain.empty()) << "run_download_retries not found";
    EXPECT_EQ(count_of(drain, "download_shares("), 0u) << "download_shares called directly: its false is not parked";
    ASSERT_EQ(count_of(drain, "m_chain"), 1u) << "one chain read expected";
    const size_t take = drain.find("autoguard=read_tracker();");
    ASSERT_NE(take, std::string::npos) << "no read_tracker() guard named guard";
    size_t open = std::string::npos;
    for (size_t i = take, depth = 0; i-- > 0;) {
        if (drain[i] == '}') ++depth;
        else if (drain[i] == '{') {
            if (depth == 0) { open = i; break; }
            --depth;
        }
    }
    ASSERT_NE(open, std::string::npos);
    ASSERT_NE(open, 0u) << "the guard lives for the whole function";
    const size_t close = match_brace(drain, open);
    ASSERT_NE(close, std::string::npos);
    const size_t chain_read = drain.find("m_chain");
    EXPECT_TRUE(chain_read > take && chain_read < close) << "the chain is read outside the guard's scope";
    const size_t tested = drain.find("if(!guard)", take);
    EXPECT_LT(tested, chain_read) << "the chain is read before the guard is tested";
    const size_t ask = drain.find("request_or_park(");
    ASSERT_NE(ask, std::string::npos) << "request_or_park not called";
    EXPECT_GT(ask, close) << "a request is made with the guard still held";

    const std::string rp = body_of(code, "voidNodeImpl::request_or_park(");
    ASSERT_FALSE(rp.empty()) << "request_or_park not found";
    const size_t dl = rp.find("if(!download_shares(");
    ASSERT_NE(dl, std::string::npos) << "download_shares' result is not tested";
    EXPECT_NE(rp.find("defer_tracker_busy(", dl), std::string::npos)
        << "a request abandoned on a busy tracker is not parked";

    // download_shares: false only from the busy stops build.
    const std::string ds = body_of(code, "boolNodeImpl::download_shares(");
    ASSERT_FALSE(ds.empty()) << "download_shares not found";
    ASSERT_EQ(count_of(ds, "returnfalse;"), 1u);
    const size_t busy = ds.find("if(!lock.owns_lock()){");
    ASSERT_NE(busy, std::string::npos);
    const size_t busy_end = match_brace(ds, busy + std::string("if(!lock.owns_lock())").size());
    const size_t f = ds.find("returnfalse;");
    EXPECT_TRUE(f > busy && f < busy_end) << "false returned outside the busy stops build";
}

// Source: the IO phases of both run_think() and clean_tracker() run the
// parked checks again.
TEST(BtcHandshakeBestSharePark, TheParkedChecksAreDrainedInBothIOPhases)
{
    const std::string code = code_only(slurp(BTC_NODE_SRC));
    ASSERT_FALSE(code.empty()) << "cannot read " << BTC_NODE_SRC;
    const std::string think = io_phase_of(code, "voidNodeImpl::run_think(",
                                          "boost::asio::post(*m_context,[this,result=std::move(result)");
    const std::string clean = io_phase_of(code, "voidNodeImpl::clean_tracker(",
                                          "boost::asio::post(*m_context,[this,clean_best_changed,clean_dropped_tails]");
    ASSERT_FALSE(think.empty()) << "run_think()'s IO phase not found";
    ASSERT_FALSE(clean.empty()) << "clean_tracker()'s IO phase not found";
    EXPECT_EQ(count_of(think, "run_download_retries();"), 1u) << "think()'s IO phase does not drain";
    EXPECT_EQ(count_of(clean, "run_download_retries();"), 1u) << "clean_tracker()'s IO phase does not drain";
}
