// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Every share object the ingest path loads ends with exactly one owner.
//
// bip110::pool::ShareType is a std::variant of RAW POINTERS
// (sharechain/share.hpp: `new` on load, freed only by an explicit destroy()),
// and the only other container that frees a share is the sharechain. Pinned
// on the real bip110::pool::NodeImpl (default ctor: no LevelDB):
//
//   [1] the share the chain ADOPTS is handed over and NOT freed by the batch:
//       the chain holds the same object, readable;
//   [1b] of two objects under ONE hash in one batch, the batch gives up
//       exactly the one the chain keeps and frees the other;
//   [2] a duplicate is freed, the chain's own object survives;
//   [3] a share whose phase-1 verification failed is freed;
//   [4] a sharereply whose request already ended is freed with the reply;
//   [5] a batch queued while the tracker is held moves into the queue whole
//       and is adopted when drained;
//   [6] a queued batch nobody drains is freed with the node;
//   [7] through both phases (verify pool, then the IO thread) only the shares
//       the chain does not take are freed;
//   [8] a batch phase 2 drops at the m_pending_adds limit is freed, and the
//       queue does not grow;
//   [9] a downloaded reply hands its shares to the batch once: the reply
//       frees none of them, phase 2 adopts the new one (the same object) and
//       the batch frees only the duplicate.
//
// ORACLE: bip110::pool::orphan_share_destroy_counter(), one per object a
// container frees because nobody adopted it, and bip110::pool::
// live_share_count(), the number of share objects alive: for [2], [3], [4],
// [6] and [8] it is the same before the case and once the node and the batch
// are gone (the sanitizer CI leg runs with leak detection off, so it does not
// see this class).
//
// Rides bip110_peer_info_snapshot_kat; its main() calls
// run_bip110_ingest_ownership_checks().
// ---------------------------------------------------------------------------

#include "../node.hpp"
#include "../peer.hpp"
#include "../share.hpp"

#include <core/netaddress.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <thread>
#include <vector>

namespace {

namespace bp = bip110::pool;

int g_ofail = 0;
void oexpect(const char* name, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "ok" : "FAIL", name);
    if (!ok) ++g_ofail;
}

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

uint256 H(uint64_t n) { return uint256(0x300000 + n); }

std::uint64_t destroyed()
{
    return bp::orphan_share_destroy_counter().load(std::memory_order_relaxed);
}

std::int64_t live()
{
    return bp::live_share_count().load(std::memory_order_relaxed);
}

// The share getter's request timers wait here. Never run; outlives every node.
boost::asio::io_context& idle_context()
{
    static boost::asio::io_context ioc;
    return ioc;
}

// The io_context is declared before the node in every case, so the node goes
// first.
struct OwnNode : public bp::NodeImpl
{
    explicit OwnNode(boost::asio::io_context& ioc) : bp::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        // processing_shares_phase2 ends with run_think(); a held slot makes
        // it return at once.
        m_think_running.store(true);
        m_context = &ioc;
        m_share_getter.m_context = &idle_context();
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using bp::NodeImpl::processing_shares;
    using bp::NodeImpl::processing_shares_phase2;
    using bp::NodeImpl::drain_pending_adds;
    using bp::NodeImpl::download_shares;
    using bp::NodeImpl::got_share_reply;
    using bp::NodeImpl::m_pending_adds;
    using bp::NodeImpl::m_pending_share_reqs;
    using bp::NodeImpl::m_share_getter;
    using bp::NodeImpl::m_peers;
    using bp::NodeImpl::m_tracker;
    using bp::NodeImpl::m_tracker_mutex;

    static constexpr std::size_t kPendingLimit = bp::NodeImpl::MAX_PENDING_ADDS;

    // Fills the deferred queue to its limit with empty batches.
    void fill_pending_to_limit()
    {
        while (m_pending_adds.size() < kPendingLimit)
            m_pending_adds.push_back(PendingShareBatch{
                std::make_unique<bp::HandleSharesData>(), NetService{}});
    }
};

bp::MergedMiningShare* mk(const uint256& hash, const uint256& prev)
{
    auto* s = new bp::MergedMiningShare(hash, prev);
    s->m_bits = 0x1e0fffff;
    s->m_max_bits = 0x1e0fffff;
    s->m_absheight = 1;
    return s;
}

bp::ShareType var(bp::MergedMiningShare* s)
{
    bp::ShareType v;
    v = s;
    return v;
}

bool chain_holds(OwnNode& node, const uint256& h, const void* obj)
{
    return node.m_tracker.chain.contains(h) &&
           bp::share_ptr_id(node.m_tracker.chain.get_share(h)) == obj;
}

template <typename Done>
bool run_until(boost::asio::io_context& ioc, Done done, std::chrono::milliseconds limit)
{
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!done() && std::chrono::steady_clock::now() < end) {
        ioc.run_for(std::chrono::milliseconds(5));
        if (ioc.stopped())
            ioc.restart();
    }
    return done();
}

// A thread holding the exclusive tracker lock (think() on the compute
// thread) until release().
class Holder {
public:
    explicit Holder(OwnNode& node)
        : t_([this, &node] {
              std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex);
              {
                  std::lock_guard<std::mutex> g(m_);
                  held_ = true;
              }
              cv_.notify_all();
              std::unique_lock<std::mutex> g(m_);
              cv_.wait(g, [this] { return release_; });
          })
    {
        std::unique_lock<std::mutex> g(m_);
        cv_.wait(g, [this] { return held_; });
    }
    void release()
    {
        {
            std::lock_guard<std::mutex> g(m_);
            release_ = true;
        }
        cv_.notify_all();
        if (t_.joinable())
            t_.join();
    }
    ~Holder() { release(); }

private:
    std::mutex m_;
    std::condition_variable cv_;
    bool held_ = false;
    bool release_ = false;
    std::thread t_;
};

struct StubCommunicator : public core::ICommunicator
{
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override
    {
        static const std::vector<std::byte> p{
            std::byte{0xfc}, std::byte{0xc1}, std::byte{0xb7}, std::byte{0xdc}};
        return p;
    }
};

// A peer over a loopback socket pair whose io_context never runs. Declared
// before the node: the node's m_peers may hold the peer.
struct SocketPeer
{
    boost::asio::io_context ioc;
    std::unique_ptr<boost::asio::ip::tcp::acceptor> acceptor;
    std::unique_ptr<boost::asio::ip::tcp::socket> theirs;
    StubCommunicator stub;
    bp::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        using boost::asio::ip::tcp;
        acceptor = std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
        acceptor->listen();
        auto ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<bp::NodeImpl::peer_t>(sock);
    }
};

} // namespace

int run_bip110_ingest_ownership_checks()
{
    std::int64_t live_before = 0;
    std::printf("bip110 ingest ownership: every loaded share ends with one owner\n");
    QuietLog quiet;

    // [1] The key half: the batch must NOT free a share the chain adopted. If
    // the hand-over were dropped, the batch would free memory the chain owns
    // and frees again. (A hand-over keyed by hash is caught by [1b].)
    {
        boost::asio::io_context ioc;
        OwnNode node(ioc);
        auto* a = mk(H(5), uint256());
        auto* b = mk(H(6), H(5));
        const std::uint64_t before = destroyed();
        {
            bp::HandleSharesData d;
            d.add(var(a), {});
            d.add(var(b), {});
            node.processing_shares_phase2(d, NetService{});
        }
        oexpect("[1] the batch frees no share the sharechain adopted", destroyed() - before == 0);
        oexpect("[1] the chain holds the same two objects",
                chain_holds(node, H(5), a) && chain_holds(node, H(6), b));
        oexpect("[1] the adopted share is intact (read through the chain)",
                node.m_tracker.chain.contains(H(6)) &&
                node.m_tracker.chain.get_share(H(6)).prev_hash() == H(5));
    }

    // [1b] Two objects under ONE hash in the same batch: the topological
    // build keeps one, the chain adopts it, and the batch must give up THAT
    // object's slot. A hand-over keyed by hash would give up the other slot,
    // free the object the chain now holds and keep the one it left out.
    {
        boost::asio::io_context ioc;
        OwnNode node(ioc);
        auto* first = mk(H(7), uint256());
        auto* second = mk(H(7), uint256());
        first->m_absheight = 71;
        second->m_absheight = 72;
        const std::uint64_t before = destroyed();
        const void* kept = nullptr;
        bool slots_ok = false;
        bool none_freed_yet = false;
        {
            bp::HandleSharesData d;
            d.add(var(first), {});
            d.add(var(second), {});
            node.processing_shares_phase2(d, NetService{});
            if (node.m_tracker.chain.contains(H(7)))
                kept = bp::share_ptr_id(node.m_tracker.chain.get_share(H(7)));
            if (kept == first || kept == second)
            {
                // Before the batch frees anything: the kept object's slot is
                // released, the other slot still owns its object.
                const std::size_t kept_slot = (kept == first) ? 0 : 1;
                const void* other = (kept_slot == 0) ? static_cast<const void*>(second)
                                                     : static_cast<const void*>(first);
                slots_ok = bp::share_ptr_id(d.m_items[kept_slot]) == nullptr &&
                           bp::share_ptr_id(d.m_items[1 - kept_slot]) == other;
            }
            none_freed_yet = destroyed() - before == 0;
        }
        oexpect("[1b] the chain holds one of the two objects",
                kept == first || kept == second);
        oexpect("[1b] the batch gives up the slot of the object the chain keeps, only that one",
                slots_ok && none_freed_yet);
        oexpect("[1b] the object the chain left out is freed", destroyed() - before == 1);
        int absheight = 0;
        if (node.m_tracker.chain.contains(H(7)) && kept)
            node.m_tracker.chain.get_share(H(7)).invoke([&](auto* s) {
                if constexpr (requires { s->m_absheight; })
                    absheight = static_cast<int>(s->m_absheight);
            });
        oexpect("[1b] the chain's object is the one it kept, intact",
                kept && chain_holds(node, H(7), kept) &&
                absheight == (kept == first ? 71 : 72));
    }

    // [2] A duplicate is another allocation under the same hash: freed, while
    // the chain's own object stays.
    live_before = live();
    {
        boost::asio::io_context ioc;
        OwnNode node(ioc);
        auto* original = mk(H(1), uint256());
        node.m_tracker.chain.add(original);
        const std::uint64_t before = destroyed();
        {
            bp::HandleSharesData d;
            d.add(var(mk(H(1), uint256())), {});
            node.processing_shares_phase2(d, NetService{});
        }
        oexpect("[2] the duplicate phase 2 skips is freed", destroyed() - before == 1);
        oexpect("[2] the chain's own object survives, intact",
                chain_holds(node, H(1), original) &&
                node.m_tracker.chain.get_share(H(1)).hash() == H(1));
    }
    oexpect("[2] no share outlives the node and the batch", live() == live_before);

    // [3] Phase 1 left the hash null (its verification threw): freed.
    live_before = live();
    {
        boost::asio::io_context ioc;
        OwnNode node(ioc);
        const std::uint64_t before = destroyed();
        {
            bp::HandleSharesData d;
            d.add(var(new bp::MergedMiningShare()), {});
            node.processing_shares_phase2(d, NetService{});
        }
        oexpect("[3] a share that failed phase 1 is freed", destroyed() - before == 1);
        oexpect("[3] and the chain stays empty", node.m_tracker.chain.size() == 0);
    }
    oexpect("[3] no share outlives the node and the batch", live() == live_before);

    // [4] The share getter no longer holds the request (it timed out, or was
    // cancelled on disconnect): got_share_reply drops the reply, which frees.
    live_before = live();
    {
        boost::asio::io_context ioc;
        OwnNode node(ioc);
        const std::uint64_t before = destroyed();
        bool sized = false;
        {
            bp::ShareReplyData reply;
            auto& owned = reply.owned();
            owned.m_items.push_back(var(mk(H(7), H(6))));
            owned.m_items.push_back(var(mk(H(8), H(7))));
            sized = reply.size() == 2;
            node.got_share_reply(H(4242), reply);
        }
        oexpect("[4] the reply holds its two shares", sized);
        oexpect("[4] a reply whose request had ended frees its shares", destroyed() - before == 2);
    }
    oexpect("[4] no share outlives the node and the reply", live() == live_before);

    // [5] A batch queued while the tracker is held moves into the queue whole
    // and is adopted when drained; only what the chain does not take is
    // freed.
    {
        boost::asio::io_context ioc;
        OwnNode node(ioc);
        auto* original = mk(H(10), uint256());
        node.m_tracker.chain.add(original);
        const std::uint64_t before = destroyed();
        auto* fresh = mk(H(11), H(10));
        bool queued = false, moved_out = false;
        {
            Holder hold(node);
            bp::HandleSharesData d;
            d.add(var(mk(H(10), uint256())), {});          // duplicate -> freed
            d.add(var(new bp::MergedMiningShare()), {});    // phase-1 failure -> freed
            d.add(var(fresh), {});                          // new -> adopted
            node.processing_shares_phase2(d, NetService{});
            queued = node.m_pending_adds.size() == 1;
            moved_out = d.m_items.empty();
        }
        oexpect("[5] the batch is queued while the tracker is held", queued);
        oexpect("[5] the moved-from batch holds no share", moved_out);
        oexpect("[5] queueing frees no share", destroyed() - before == 0);

        node.drain_pending_adds();
        oexpect("[5] the drain empties the queue", node.m_pending_adds.empty());
        oexpect("[5] the drain frees the duplicate and the phase-1 failure", destroyed() - before == 2);
        oexpect("[5] the chain adopts the new share (same object) and keeps its own",
                chain_holds(node, H(11), fresh) && chain_holds(node, H(10), original) &&
                node.m_tracker.chain.size() == 2);
    }

    // [6] A queued batch nobody drains is freed with the node.
    live_before = live();
    {
        const std::uint64_t before = destroyed();
        bool queued = false;
        {
            boost::asio::io_context ioc;
            OwnNode node(ioc);
            Holder hold(node);
            bp::HandleSharesData d;
            d.add(var(mk(H(20), uint256())), {});
            d.add(var(mk(H(21), H(20))), {});
            node.processing_shares_phase2(d, NetService{});
            queued = node.m_pending_adds.size() == 1;
            hold.release();
        }
        oexpect("[6] the batch was queued", queued);
        oexpect("[6] a queued batch nobody drains is freed with the node", destroyed() - before == 2);
    }
    oexpect("[6] no share outlives the node and the queued batch", live() == live_before);

    // [7] Through both phases: phase 1 on the verify pool, phase 2 posted to
    // the IO thread. The batch lives until both are done and then frees
    // exactly the shares the chain did not take.
    {
        boost::asio::io_context ioc;
        OwnNode node(ioc);
        node.m_tracker.chain.add(mk(H(30), uint256()));
        const std::uint64_t before = destroyed();
        auto* fresh = mk(H(31), H(30));
        {
            bp::HandleSharesData d;
            d.add(var(mk(H(30), uint256())), {});          // duplicate -> freed
            d.add(var(new bp::MergedMiningShare()), {});    // phase 1 throws -> freed
            d.add(var(fresh), {});                          // new -> adopted
            node.processing_shares(d, NetService{});
        }
        const bool done = run_until(ioc, [&] { return destroyed() - before >= 2; },
                                    std::chrono::seconds(10));
        oexpect("[7] both phases ran", done);
        oexpect("[7] exactly the duplicate and the phase-1 failure are freed", destroyed() - before == 2);
        oexpect("[7] the new share is adopted (same object, intact)",
                chain_holds(node, H(31), fresh) &&
                node.m_tracker.chain.get_share(H(31)).prev_hash() == H(30));
    }

    // [8] The deferred queue is at its limit while the tracker is held: phase
    // 2 drops the new batch, and its shares are freed when phase 1's batch
    // goes; the queue does not grow.
    live_before = live();
    {
        boost::asio::io_context ioc;
        OwnNode node(ioc);
        node.fill_pending_to_limit();
        const std::uint64_t before = destroyed();
        bool done = false;
        std::size_t queue = 0;
        {
            Holder hold(node);
            {
                bp::HandleSharesData d;
                d.add(var(mk(H(40), uint256())), {});
                d.add(var(mk(H(41), H(40))), {});
                node.processing_shares(d, NetService{});
            }
            done = run_until(ioc, [&] { return destroyed() - before >= 2; },
                             std::chrono::seconds(10));
            queue = node.m_pending_adds.size();
            hold.release();
        }
        oexpect("[8] a batch dropped at the queue limit is freed", done && destroyed() - before == 2);
        oexpect("[8] the queue stays at its limit", queue == OwnNode::kPendingLimit);
        oexpect("[8] nothing of the dropped batch reaches the chain",
                !node.m_tracker.chain.contains(H(40)) && !node.m_tracker.chain.contains(H(41)));
    }
    oexpect("[8] no share outlives the node and the dropped batch", live() == live_before);

    // [9] The download callback moves the reply's shares into the batch and
    // clears the reply: the reply frees none of them, phase 2 adopts the new
    // share (the same object) and the batch frees only the duplicate.
    {
        SocketPeer sp;   // outlives the node
        boost::asio::io_context ioc;
        OwnNode node(ioc);
        auto* original = mk(H(50), uint256());
        node.m_tracker.add(var(original));
        node.m_peers[1] = sp.peer;
        node.download_shares(sp.peer, H(51));
        const bool asked = node.m_pending_share_reqs.size() == 1;
        oexpect("[9] download_shares asks for the missing share", asked);
        if (asked) {
            const uint256 req = node.m_pending_share_reqs.begin()->first;
            const std::uint64_t before = destroyed();
            auto* fresh = mk(H(51), H(50));
            {
                bp::ShareReplyData r;
                r.owned().m_items.push_back(var(fresh));
                r.owned().m_items.push_back(var(mk(H(50), uint256())));   // a duplicate, oldest
                node.m_share_getter.got_response(req, r);
            }
            oexpect("[9] the reply frees none of the shares it handed to the batch",
                    destroyed() - before == 0);
            const bool ran = run_until(ioc, [&] { return destroyed() - before >= 1; },
                                       std::chrono::seconds(10));
            oexpect("[9] phase 2 ran", ran);
            oexpect("[9] only the duplicate is the batch's to free", destroyed() - before == 1);
            oexpect("[9] the chain adopts the new share (same object, intact) and keeps its own",
                    chain_holds(node, H(51), fresh) && chain_holds(node, H(50), original) &&
                    node.m_tracker.chain.get_share(H(51)).prev_hash() == H(50));
        }
        node.m_peers.clear();
    }

    std::printf("bip110 ingest ownership: %s (%d failed)\n",
                g_ofail == 0 ? "PASS" : "FAIL", g_ofail);
    return g_ofail;
}
