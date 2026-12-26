// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The share gate (core/share_gate.hpp) on a lane's node and work source: the
// KATs shared by BTC, BCH and BIP110. The rule itself is tested in core
// (core/test/share_gate_test.cpp).
//
// Each check drives the lane's REAL NodeImpl (version handler, share requests
// with their replies, the store, think() and clean_tracker() on the compute
// thread, the load of a LevelDB store, the end of a connection) and its REAL
// work source over a header chain with a tip, wired as the node binary wires
// them (pool/share_gate_wiring.hpp). The peers are loopback links; the
// share-request sender is a recorder, and each check answers the requests
// itself.
//
//   [A]  a peer names a best share, the store is empty: a login is refused, no
//        template and no job is given, a solve on no share makes none. With no
//        peer, and with a peer that names none, the node serves.
//   [O]  a solve on a job from before the hold makes no share during it; its
//        block is submitted.
//   [T]  two empty nodes linked to each other both serve; the first share
//        starts the chain of both. The node that made it serves on while its
//        tracker is busy, and makes no second first share.
//   [B]  stored shares of which none is verified: with no peer the tallest
//        head is the best share and miners are served, also while the tracker
//        is busy. From the first peer on neither it nor no share is built on,
//        until the chain is verified; the next look serves. A share that comes
//        in counts as waiting from the moment it is stored.
//   [R]  a stored verified chain serves at once after a restart; stored shares
//        none of which is verified wait from the load.
//   [N]  a named share is asked of the peer that named it, also with other
//        peers connected, and not while a request for it is in flight; only the
//        failures at that peer end its claim, three of them; then the node
//        serves and may start a chain.
//   [E]  three empty answers within 3 s keep the claim: it ends at 30 s.
//   [S]  a silent peer's claim ends at 45 s, three request timeouts.
//   [P]  a missing parent: three busy peers asked within 1 s keep the wait, it
//        ends at 30 s; found by run_think() and by clean_tracker(); the node
//        then starts its own chain beside the share it could not verify.
//   [W]  a reply without the share asked for is a failed request.
//   [D]  so is a reply dropped before the store.
//   [L]  a peer that leaves takes its claim with it.
//   [H]  a start with an empty store: no work until the first handshake with a
//        peer, dialled or not, or until every address of the first dial round
//        has failed, was refused or lost its link, or the store holds a share,
//        or 20 s for each address have passed in the running io_context. A
//        connection that has not spoken ends nothing, a later dial adds
//        nothing. With stored shares, or nobody to dial, there is no such wait.
//
// Framework-neutral: run<Traits>() returns the failed checks. Traits:
//
//   using Impl      = <coin NodeImpl>;
//   using Version   = <coin message_version>;
//   using Reply     = <coin ShareReplyData>;
//   using ShareType = <coin ShareType>;
//   static const char* name();
//   static uint32_t version();                 // advertised protocol version
//   static uint16_t p2p_port();
//   static ShareType share(hash, prev);        // a new share object
//   struct Miner {                             // the lane's work source, and one rig
//       std::shared_ptr<WorkSource> ws;
//       std::string login;                     // a payout address the lane accepts
//       std::vector<unsigned char> payout;     // its script
//       int blocks = 0;                        // blocks handed to the network
//       void on_mint(std::function<uint256(const core::stratum::JobSnapshot&)>);
//       void submit_block(const uint256& prev);   // a solve that is a block, on a job on `prev`
//   };
// ---------------------------------------------------------------------------

#include <pool/share_gate_wiring.hpp>

#include <c2pool/storage/sharechain_storage.hpp>
#include <core/filesystem.hpp>
#include <core/netaddress.hpp>
#include <core/socket.hpp>
#include <core/stratum_server.hpp>
#include <core/core_util.hpp>   // core::timestamp
#include <core/stratum_types.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <functional>
#include <istream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <source_location>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace pool::share_gate_kat {

namespace gate = core::share_gate;
using boost::asio::ip::tcp;

constexpr int kMaxFailed = ShareGateFeed::record_t::kMaxFailed;

inline uint256 H(std::uint64_t n) { return uint256(0x6a7e0000000000ull + n); }

struct Report {
    int checks = 0;
    std::vector<std::string> failures;
    void check(bool ok, const std::string& what)
    {
        ++checks;
        if (!ok)
            failures.push_back(what);
    }
};

struct Stub : public core::ICommunicator {
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override
    {
        static const std::vector<std::byte> p{std::byte{0xfc}, std::byte{0xc1}, std::byte{0xb7}, std::byte{0xdc}};
        return p;
    }
};

// One end of a real loopback TCP pair, so peer->addr() is a real address.
struct Link {
    boost::asio::io_context ioc;
    tcp::acceptor acceptor{ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0)};
    std::unique_ptr<tcp::socket> ours = std::make_unique<tcp::socket>(ioc);
    std::unique_ptr<tcp::socket> theirs;
    Link()
    {
        ours->connect(acceptor.local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor.accept());
    }
};

// The tracker lock held by another thread, as think() holds it.
class TrackerBusy {
public:
    explicit TrackerBusy(std::shared_mutex& m)
    {
        t_ = std::thread([this, &m] {
            std::unique_lock<std::shared_mutex> lk(m);
            held_.store(true);
            while (!go_.load())
                std::this_thread::sleep_for(std::chrono::microseconds(200));
        });
        while (!held_.load())
            std::this_thread::sleep_for(std::chrono::microseconds(100));
    }
    ~TrackerBusy()
    {
        go_.store(true);
        t_.join();
    }

private:
    std::atomic<bool> held_{false}, go_{false};
    std::thread t_;
};

template <typename T>
struct Node : public T::Impl {
    using Impl = typename T::Impl;
    using peer_ptr = typename Impl::peer_ptr;
    struct Asked {
        uint256 id, hash;
        NetService peer;
    };
    std::vector<Asked> asked;

    explicit Node(boost::asio::io_context& ioc) : Impl()
    {
        this->m_chain = &this->m_tracker.chain;
        this->m_context = &ioc;
        this->m_nonce = 0x5e1f;
        this->m_share_gate.set_clock([this] { return now; });
        this->m_share_getter = decltype(this->m_share_getter)(
            &ioc,
            [this](uint256 id, peer_ptr to, std::vector<uint256> hashes, std::uint64_t, std::vector<uint256>) {
                asked.push_back({id, hashes.at(0), to->addr()});
            },
            3600);   // no timeout inside a check: the check ends each request
    }
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    // The clock of the gate's requests.
    std::chrono::steady_clock::time_point start{std::chrono::hours(1)}, now = start;
    void at(double seconds)
    {
        now = start + std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                          std::chrono::duration<double>(seconds));
    }
    // The queue of batches behind a busy tracker, full or empty.
    void fill_queue() { this->m_pending_adds.resize(Impl::MAX_PENDING_ADDS); }
    void clear_queue() { this->m_pending_adds.clear(); }

    using Impl::m_storage;
    using Impl::m_tracker;

    // The start of the node binary: its first dial round.
    void dial_first(const std::vector<NetService>& peers)
    {
        if constexpr (requires { this->set_seed_escalation_enabled(false); })
            this->set_seed_escalation_enabled(false);
        for (const auto& p : peers)
            this->got_addr(p, 0, core::timestamp());
        this->start_outbound_connections();
    }
    peer_ptr connection(const NetService& a)
    {
        const auto it = this->m_connections.find(a);
        return it == this->m_connections.end() ? nullptr : it->second;
    }
    bool starting() const { return this->share_gate().starting(); }

    void hold_think(bool hold)
    {
        this->m_think_running.store(hold);
        if (!hold)
            this->m_rethink_pending.store(false);
    }
    bool idle() const { return !this->m_think_running.load() && !this->m_clean_running.load(); }
    bool claim() const { return this->share_gate().record().waits().peer_claims_best; }
    bool unverified() const { return this->share_gate().record().waits().unverified_shares; }

    static typename T::ShareType fresh(const uint256& hash, const uint256& prev)
    {
        auto v = T::share(hash, prev);
        v.invoke([](auto* s) {
            const auto now = static_cast<std::uint32_t>(std::time(nullptr));
            s->m_bits = s->m_max_bits = 0x1e0fffff;
            s->m_timestamp = now;
            s->m_absheight = 1;   // the store's height index, which the load reads, lists no share at 0
            s->m_hash_link.m_state.m_data.assign(32, 0);   // a fixed size on the wire
            s->m_hash_link.m_length = 0;
            if constexpr (requires { s->m_desired_version; })
                s->m_desired_version = 36;
            s->m_min_header.m_bits = 0x1b0fffff;
            s->m_min_header.m_timestamp = now;
        });
        return v;
    }
    // A share in the store; a verified one also in the verified chain.
    void add(const uint256& hash, const uint256& prev, bool verified)
    {
        auto v = fresh(hash, prev);
        m_tracker.add(v);
        m_tracker.chain.get_index(hash)->time_seen = std::time(nullptr);
        if (verified)
            verify(hash);
    }
    void verify(const uint256& hash) { m_tracker.verified.add(m_tracker.chain.get_share(hash)); }

    // Answer the last request, if any: with nothing, or with one share.
    void answer()
    {
        if (!asked.empty())
            this->got_share_reply(asked.back().id, typename T::Reply{});
    }
    void answer(const uint256& hash, const uint256& prev)
    {
        if (asked.empty())
            return;
        typename T::Reply reply;
        reply.owned().m_items.push_back(fresh(hash, prev));
        this->got_share_reply(asked.back().id, reply);
    }
};

// A node with its work source, wired as the node binary wires them.
template <typename T>
struct Rig {
    Stub stub;
    std::vector<std::unique_ptr<Link>> links;   // outlive the node
    boost::asio::io_context ioc;
    Node<T> node{ioc};
    typename T::Miner miner;
    gate::HoldWatch watch;
    std::uint64_t nonce = 0xa1;
    int mints = 0;       // times the mint was asked
    int shares = 0;      // shares it made

    Rig()
    {
        miner.ws->set_best_share_hash_fn([this] { return node.best_share_hash(); });
        miner.ws->set_chain_start_fn([this] { return gate::solve_makes_share(true, node.share_gate_inputs()); });
        // The node binary's mint, up to the share itself.
        miner.on_mint([this](const core::stratum::JobSnapshot& job) -> uint256 {
            ++mints;
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex(), std::try_to_lock);
            if (!lk.owns_lock() || !mint_makes_share("KAT", job.prev_share_hash, node.share_gate_inputs(lk)))
                return uint256();
            ++shares;
            const uint256 made = H(0x5000 + shares);
            node.add(made, job.prev_share_hash, /*verified=*/true);
            return made;
        });
    }

    // One look at the gate (run_share_gate does one a second).
    void look() { share_gate_step(watch, node, *miner.ws, static_cast<core::StratumServer*>(nullptr), 0); }
    std::string login() { return miner.ws->authorize_refusal(miner.login); }
    bool job_held()
    {
        return miner.ws->build_connection_coinbase(miner.ws->get_best_share_hash_fn()(), "00000001", miner.payout, {})
            .held;
    }
    bool serves() { return login().empty() && !miner.ws->get_current_work_template().empty() && !job_held(); }
    bool refuses()
    {
        return login() == gate::kDownloadingReason && miner.ws->get_current_work_template().empty() && job_held();
    }

    // A peer's version message, naming `best`.
    typename Node<T>::peer_ptr link(const uint256& best)
    {
        links.push_back(std::make_unique<Link>());
        auto sock = std::make_shared<core::Socket>(std::move(links.back()->ours), core::outgoing, &stub,
                                                   std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        auto peer = std::make_shared<typename Node<T>::Impl::peer_t>(sock);
        hello(peer, best);
        return peer;
    }
    void hello(const typename Node<T>::peer_ptr& peer, const uint256& best)
    {
        const bool in = node.handle_version(
                                T::Version::make_raw(T::version(), 1, addr_t{1, NetService{"0.0.0.0", 0}},
                                                     addr_t{1, NetService{"0.0.0.0", T::p2p_port()}}, nonce++,
                                                     std::string("/c2pool:test/"), 1, best),
                                peer)
                            .has_value();
        if (!in)
            throw std::runtime_error("the handshake was refused");
    }

    // A start that dials `peers`, and the first look.
    void start(const std::vector<NetService>& peers)
    {
        node.dial_first(peers);
        look();
    }
    bool waits()
    {
        return login() == gate::kNoPeersReason && miner.ws->get_current_work_template().empty() && job_held();
    }
    // A peer to dial, and the connection the dial of `target` made to it.
    NetService listener()
    {
        links.push_back(std::make_unique<Link>());
        return NetService{"127.0.0.1", links.back()->acceptor.local_endpoint().port()};
    }
    void arrive(const NetService& target, bool second = false)
    {
        if (second) {   // another connection to the same listener
            links.back()->ours = std::make_unique<tcp::socket>(links.back()->ioc);
            links.back()->ours->connect(links.back()->acceptor.local_endpoint());
        }
        auto sock = std::make_shared<core::Socket>(std::move(links.back()->ours), core::outgoing, &stub,
                                                   std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->set_dial_target(target);
        sock->init();
        node.connected(sock);
    }

    template <typename Pred>
    bool until(Pred pred)
    {
        const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        while (!pred()) {
            if (std::chrono::steady_clock::now() > limit)
                return false;
            ioc.restart();
            ioc.run_for(std::chrono::milliseconds(5));
        }
        return true;
    }
    // Run the io_context until no cycle is in flight and nothing ran for a while.
    bool settle()
    {
        const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        for (int quiet = 0; quiet < 40;) {
            if (std::chrono::steady_clock::now() > limit)
                return false;
            ioc.restart();
            quiet = ioc.poll() == 0 && node.idle() ? quiet + 1 : 0;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        return true;
    }
};

// The node's address store and LevelDB are files of one check only.
struct DataDir {
    std::filesystem::path saved = core::filesystem::data_dir_override();
    std::filesystem::path dir;
    DataDir()
    {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path()
            / ("c2pool-share-gate-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count())
               + "-" + std::to_string(seq++));
        std::filesystem::create_directories(dir);
        core::filesystem::set_data_dir(dir);
    }
    ~DataDir()
    {
        core::filesystem::set_data_dir(saved);
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

template <typename T>
Report run()
{
    Report r;
    auto check = [&r](bool ok, const char* what) { r.check(ok, std::string(T::name()) + ": " + what); };

    {   // [A]
        DataDir dir;
        Rig<T> x;
        x.look();
        check(x.serves(), "[A] an empty node with no peer serves");
        x.node.run_think();
        check(x.settle(), "[A] a think over an empty store ends");
        x.look();
        check(x.serves(), "[A] and serves on");
        x.link(uint256());
        x.look();
        check(x.serves(), "[A] a peer that names no best share: the node serves");
        x.link(H(1));
        check(x.job_held(), "[A] a job on no share asks the gate when it is built");
        x.look();
        check(x.refuses(), "[A] a peer names a best share, the store is empty: miners are refused");
        std::unique_lock<std::shared_mutex> lk(x.node.tracker_mutex());
        check(!mint_makes_share("KAT", uint256(), x.node.share_gate_inputs(lk)), "[A] a solve starts no chain");
    }
    for (const bool hold : {false, true}) {   // [O]
        DataDir dir;
        Rig<T> x;
        x.node.hold_think(true);
        x.link(hold ? H(2) : uint256());
        x.look();
        x.miner.submit_block(uint256());
        check(x.miner.blocks == 1, "[O] the block of a job from before the hold is submitted");
        check(x.mints == 1, "[O] its mint is asked");
        check(x.shares == (hold ? 0 : 1), hold ? "[O] no share is made of it during a hold"
                                               : "[O] without a hold a share is made of it");
        x.node.hold_think(false);
    }
    {   // [T]
        DataDir dir;
        Rig<T> a, b;
        a.link(uint256());
        b.link(uint256());
        a.look();
        b.look();
        check(a.serves() && b.serves(), "[T] two empty linked nodes both serve");
        a.node.hold_think(true);
        b.node.hold_think(true);
        a.miner.submit_block(uint256());
        check(a.shares == 1, "[T] the first share is made");
        {
            // A reader that finds the tracker busy may not know that share yet.
            TrackerBusy busy(a.node.tracker_mutex());
            a.look();
            check(a.serves(), "[T] the node serves on while the tracker is busy right after it");
            const int blocks = a.miner.blocks;
            a.miner.submit_block(uint256());
            check(a.miner.blocks == blocks + 1 && a.shares == 1,
                  "[T] a block solved on no share meanwhile is submitted, no share is made of it");
        }
        a.look();
        check(a.serves() && !a.node.best_share_hash().IsNull(), "[T] the node that made it serves on it");
        a.miner.submit_block(uint256());
        check(a.shares == 1, "[T] a chain takes no second first share");
        // The other node gets it, and verifies it.
        const uint256 made = a.node.best_share_hash();
        b.node.add(made, uint256(), /*verified=*/true);
        b.look();
        check(b.serves() && b.node.best_share_hash() == made, "[T] the other node serves on it");
        a.node.hold_think(false);
        b.node.hold_think(false);
    }
    {   // [B]
        DataDir dir;
        Rig<T> x;
        x.node.add(H(0x72), H(0x71), /*verified=*/false);
        x.node.run_think();   // names the missing parent; no peer to ask
        check(x.settle(), "[B] the think ends");
        x.look();
        check(x.node.best_share_hash() == H(0x72), "[B] no peer: the tallest stored head is the best share");
        check(x.serves(), "[B] no peer: the node serves");
        {
            TrackerBusy busy(x.node.tracker_mutex());
            x.look();
            check(x.login().empty(), "[B] no peer: no hold while the tracker is busy");
        }
        x.link(uint256());
        check(x.node.best_share_hash().IsNull(), "[B] with a peer that head is no best share");
        check(x.job_held(), "[B] with a peer no job is built on no share either");
        x.look();
        check(x.refuses(), "[B] with a peer miners are refused");
        {
            TrackerBusy busy(x.node.tracker_mutex());
            check(x.node.best_share_hash().IsNull(), "[B] nor is it one while the tracker is busy");
            x.look();
            check(x.login() == gate::kDownloadingReason, "[B] the hold stays while the tracker is busy");
        }
        x.node.hold_think(true);
        check(x.node.asked.size() == 1 && x.node.asked.back().hash == H(0x71), "[B] the missing parent is asked for");
        x.node.answer(H(0x71), uint256());
        check(x.until([&] { return x.node.m_tracker.chain.contains(H(0x71)); }), "[B] the parent is stored");
        x.look();
        check(x.refuses(), "[B] stored, not verified yet: still refused");
        x.node.verify(H(0x71));
        x.node.verify(H(0x72));
        x.node.hold_think(false);
        x.node.run_think();
        check(x.settle(), "[B] the second think ends");
        x.look();
        check(x.node.best_share_hash() == H(0x72), "[B] the verified chain has the best share");
        check(x.serves(), "[B] the next look serves");
    }
    {   // [B] a share comes in whose parent is missing
        DataDir dir;
        Rig<T> x;
        x.link(uint256());
        x.look();
        check(x.serves(), "[B] an empty store, a peer that names no best share: the node serves");
        x.node.hold_think(true);
        x.node.download_shares(nullptr, H(0x75));
        x.node.answer(H(0x75), H(0x74));
        check(x.until([&] { return x.node.m_tracker.chain.contains(H(0x75)); }), "[B] a share that comes in is stored");
        x.look();
        check(x.refuses(), "[B] from that moment on miners are refused, before think() has looked at it");
        x.node.hold_think(false);
        x.node.run_think();
        check(x.settle(), "[B] the think over it ends");
        x.look();
        check(x.refuses(), "[B] and while its parent is asked for");
    }
    for (const bool verified : {true, false}) {   // [R]
        DataDir dir;
        auto store = std::make_unique<c2pool::storage::SharechainStorage>("share_gate_kat");
        check(store->is_available(), "[R] a LevelDB store");
        {
            Rig<T> w;
            w.node.hold_think(true);
            w.node.m_storage = std::move(store);
            w.link(H(0x81));
            w.node.answer(H(0x81), H(0x80));
            check(w.until([&] { return w.node.m_tracker.chain.contains(H(0x81)); }), "[R] a share is stored");
            store = std::move(w.node.m_storage);
            if (verified)
                check(store->mark_shares_verified_with_pow({{H(0x81), H(0xabc)}}), "[R] it is marked verified");
            w.node.hold_think(false);
        }
        Rig<T> x;
        x.node.hold_think(true);
        x.node.m_storage = std::move(store);
        x.node.load_persisted_shares();
        check(x.node.m_tracker.chain.contains(H(0x81)), "[R] the share is loaded");
        x.look();
        check(x.serves(), "[R] after the restart, no peer yet: the node serves");
        x.link(uint256());
        x.look();
        check(verified ? x.serves() : x.refuses(),
              verified ? "[R] a verified stored chain serves on" : "[R] stored shares none verified: refused");
        x.link(H(3));
        x.look();
        check(verified == x.serves(), "[R] a peer that names a share this node lacks changes nothing");
        x.node.hold_think(false);
    }
    {   // [N]
        DataDir dir;
        Rig<T> x;
        for (int i = 0; i < 4; ++i)
            x.link(uint256());
        const auto named_by = x.link(H(4));
        // The request of the handshake and two more of the lane's own, each to
        // any peer, all empty: the lane asks no more in this cycle.
        for (int failed = 0; failed < kMaxFailed; ++failed) {
            const auto n = x.node.asked.size();
            check(n == static_cast<std::size_t>(failed + 1), "[N] the lane asks for the share");
            x.look();
            check(x.node.asked.size() == n, "[N] a share in flight is not asked for again");
            x.node.answer();
            if (failed + 1 < kMaxFailed)
                x.node.download_shares(nullptr, H(4));
        }
        int counted = 0;
        for (const auto& a : x.node.asked)
            counted = counted || a.peer == named_by->addr();
        for (int round = 1; counted < kMaxFailed; ++round, ++counted) {
            check(x.node.claim(), "[N] the claim stays until the third failure");
            const auto n = x.node.asked.size();
            x.node.at(15.0 * round);
            x.look();
            check(x.refuses(), "[N] refused meanwhile");
            if (x.node.asked.size() != n + 1 || x.node.asked.back().hash != H(4)
                || !(x.node.asked.back().peer == named_by->addr())) {
                check(false, "[N] the share is asked of the peer that named it");
                break;
            }
            x.node.answer();
        }
        check(!x.node.claim(), "[N] given up after the third failure at that peer");
        const auto n = x.node.asked.size();
        x.node.at(100);
        x.look();
        check(x.node.asked.size() == n, "[N] and not asked for again");
        check(x.serves(), "[N] then the node serves");
        x.node.hold_think(true);
        x.miner.submit_block(uint256());
        check(x.shares == 1, "[N] and may start a chain");
        x.node.hold_think(false);
    }
    {   // [N] a request of the lane's own to another peer is under way when the share is named
        DataDir dir;
        Rig<T> x;
        const auto other = x.link(uint256());
        x.node.download_shares(nullptr, H(4), other);
        const auto named_by = x.link(H(4));
        check(x.node.asked.size() == 1, "[N] one request at a time for a share");
        x.node.answer();
        x.look();
        check(x.node.asked.size() == 2 && x.node.asked.back().peer == named_by->addr(),
              "[N] a failure elsewhere: the peer that named the share is asked at once");
        for (const double t : {15.0, 30.0}) {
            x.node.answer();
            x.node.at(t);
            check(x.node.claim(), "[N] a failure elsewhere does not count");
            x.look();
        }
        x.node.answer();
        check(!x.node.claim(), "[N] three at that peer do");
    }
    {   // [E]
        DataDir dir;
        Rig<T> x;
        x.link(H(4));
        x.node.answer();
        for (const double t : {1.0, 2.0}) {
            x.node.at(t);
            x.look();
            check(x.node.asked.size() == static_cast<std::size_t>(t), "[E] the gate does not ask again at once");
            x.node.download_shares(nullptr, H(4));   // the lane's own request
            check(x.node.asked.size() == static_cast<std::size_t>(t) + 1, "[E] the lane may");
            x.node.answer();
        }
        x.look();
        check(x.node.claim() && x.refuses(), "[E] three empty answers within 3 s keep the claim");
        std::size_t n = x.node.asked.size();
        for (const double sent : {17.0, 32.0}) {   // 15 s after the last send
            x.node.at(sent - 0.001);
            x.look();
            check(x.node.asked.size() == n, "[E] not asked for again within the request timeout of the last send");
            check(x.node.claim(), "[E] the claim is open");
            x.node.at(sent);
            x.look();
            check(x.node.asked.size() == ++n, "[E] asked for again after it");
            x.node.answer();
        }
        check(!x.node.claim(), "[E] the third counted failure ends the claim, past 30 s");
    }
    {   // [E] at the earliest: a request every 15 s
        DataDir dir;
        Rig<T> x;
        x.link(H(4));
        for (const double sent : {0.0, 15.0, 30.0}) {
            x.node.at(sent);
            x.look();
            check(x.node.claim() && x.refuses(), "[E] the claim is open until 30 s");
            x.node.answer();
        }
        check(!x.node.claim(), "[E] and ends at 30 s");
    }
    {   // [S]
        DataDir dir;
        Rig<T> x;
        x.link(H(4));
        for (const double ends : {15.0, 30.0, 45.0}) {
            x.node.at(ends - 0.001);
            x.look();
            check(x.node.claim() && x.refuses(), "[S] a silent peer's claim is open until 45 s");
            check(x.node.asked.size() == static_cast<std::size_t>(ends / 15), "[S] one request at a time");
            x.node.at(ends);
            x.node.answer();   // the request's timeout is an empty reply
            x.look();
        }
        check(!x.node.claim(), "[S] and ends at 45 s");
        check(x.serves(), "[S] then the node serves");
    }
    for (const bool by_clean : {false, true}) {   // [P]
        DataDir dir;
        Rig<T> x;
        typename Node<T>::peer_ptr peers[3] = {x.link(uint256()), x.link(uint256()), x.link(uint256())};
        x.node.add(H(0x92), H(0x91), /*verified=*/false);
        if (by_clean)
            x.node.clean_tracker();
        else
            x.node.run_think();
        check(x.settle(), "[P] the cycle ends");
        check(x.node.unverified(), by_clean ? "[P] clean_tracker() names the missing parent"
                                            : "[P] run_think() names the missing parent");
        x.look();
        check(x.refuses(), "[P] refused while the parent is asked for");
        check(x.node.asked.size() == 1 && x.node.asked.back().hash == H(0x91), "[P] the parent is asked for");
        x.node.answer();
        for (int i = 1; i < 3; ++i) {   // the lane's own requests, to the other peers
            x.node.at(0.3 * i);
            const bool first = x.node.asked.front().peer == peers[0]->addr();
            const bool second = x.node.asked.front().peer == peers[1]->addr();
            const auto& to = i == 1 ? peers[first ? 1 : 0] : peers[first || second ? 2 : 1];
            x.node.download_shares(nullptr, H(0x91), to);
            check(x.node.asked.size() == static_cast<std::size_t>(i + 1), "[P] asked of another peer");
            x.node.answer();
        }
        check(x.node.unverified(), "[P] three busy peers asked within 1 s keep the wait");
        for (const double sent : {15.6, 30.6}) {   // 15 s after the last send
            const auto n = x.node.asked.size();
            x.node.at(sent - 0.001);
            x.look();
            check(x.node.asked.size() == n && x.node.unverified(), "[P] not asked again within the request timeout");
            x.node.at(sent);
            x.look();
            check(x.refuses(), "[P] refused meanwhile");
            check(x.node.asked.size() == n + 1, "[P] asked again after it");
            x.node.answer();
        }
        check(!x.node.unverified(), "[P] nobody has the parent: given up past 30 s");
        x.look();
        check(x.serves(), "[P] then the node serves");
        x.node.run_think();
        check(x.settle(), "[P] another cycle ends");
        check(!x.node.unverified(), "[P] a look at the store restarts no count");
        x.node.hold_think(true);
        x.miner.submit_block(uint256());
        check(x.shares == 1, "[P] the node starts its own chain");
        check(x.node.m_tracker.chain.contains(H(0x92)), "[P] the share it could not verify stays");
        x.node.hold_think(false);
    }
    for (const bool dropped : {false, true}) {   // [W] [D]
        DataDir dir;
        Rig<T> x;
        x.node.hold_think(true);
        x.link(H(5));
        for (int failed = 0; failed < kMaxFailed; ++failed) {
            x.node.at(15.0 * failed);
            x.look();
            check(x.node.claim(), dropped ? "[D] the claim stays until the third dropped reply"
                                          : "[W] the claim stays until the third reply without the share");
            const auto n = x.node.asked.size();
            check(n == static_cast<std::size_t>(failed + 1), "[W] the share is asked for");
            const uint256 stray = H(0xa0 + failed);
            std::unique_ptr<TrackerBusy> busy;
            if (dropped) {
                busy = std::make_unique<TrackerBusy>(x.node.tracker_mutex());
                x.node.fill_queue();
            }
            x.node.answer(stray, uint256());
            x.node.at(15.0 * failed + 15.0);
            x.look();
            check(x.node.asked.size() == n, "[W] a reply on its way to the store is no reason to ask again");
            check(x.until([&] { return !x.node.share_gate().in_flight(H(5)); }), "[W] the reply is through");
            x.node.clear_queue();
            busy.reset();
            check(x.node.m_tracker.chain.contains(stray) == !dropped, dropped ? "[D] the reply was dropped"
                                                                              : "[W] the reply is stored");
        }
        check(!x.node.claim(), dropped ? "[D] three dropped replies end the claim"
                                       : "[W] three replies without the share end the claim");
        x.node.hold_think(false);
    }
    for (const bool by_error : {false, true}) {   // [L]
        DataDir dir;
        Rig<T> x;
        const auto peer = x.link(H(6));
        x.look();
        check(x.refuses(), "[L] refused while the peer is connected");
        if (by_error)
            x.node.error(std::string("the link is gone"), peer->addr());
        else
            x.node.close_connection(peer->addr());
        check(x.node.share_gate().record().tracked_peers() == 0, by_error ? "[L] error() ends the claim"
                                                                          : "[L] close_connection() ends the claim");
        x.look();
        check(x.serves(), "[L] then the node serves");
    }
    {   // [H] nobody answers
        DataDir dir;
        Rig<T> x;
        const NetService a{"127.0.0.1", 1}, b{"127.0.0.1", 2};
        x.start({a, b});
        check(x.waits(), "[H] an empty store waits for the first dials");
        {
            std::unique_lock<std::shared_mutex> lk(x.node.tracker_mutex());
            check(!mint_makes_share("KAT", uint256(), x.node.share_gate_inputs(lk)), "[H] a solve starts no chain");
        }
        x.node.connect_failed(a);
        x.look();
        check(x.waits(), "[H] one of two dials has failed: it still waits");
        x.node.connect_failed(b);
        x.look();
        check(x.serves(), "[H] every dial has failed: the node serves");
        x.node.hold_think(true);
        x.miner.submit_block(uint256());
        check(x.shares == 1, "[H] and may start a chain");
        x.node.hold_think(false);
    }
    for (const bool claims : {false, true}) {   // [H] the first handshake
        DataDir dir;
        Rig<T> x;
        const NetService a = x.listener(), b{"127.0.0.1", 2};
        x.start({a, b});
        x.arrive(a);
        x.look();
        check(x.waits(), "[H] a connection that has not spoken ends nothing");
        x.hello(x.node.connection(a), claims ? H(8) : uint256());
        check(!x.node.starting(), "[H] the first handshake ends it");
        check(x.job_held() == claims, "[H] a share it names holds on from there");
        x.look();
        check(claims ? x.refuses() : x.serves(), claims ? "[H] then miners wait for that share"
                                                        : "[H] a peer that names none: the node serves");
    }
    {   // [H] a peer the node did not dial
        DataDir dir;
        Rig<T> x;
        x.start({NetService{"127.0.0.1", 2}});
        x.link(uint256());
        check(!x.node.starting(), "[H] so does the handshake of a peer it did not dial");
        x.look();
        check(x.serves(), "[H] then the node serves");
    }
    for (const bool by_error : {false, true}) {   // [H] a silent peer, dialled by address and by name
        for (const bool by_name : {false, true}) {
            DataDir dir;
            Rig<T> x;
            const NetService a = x.listener(), dialled = by_name ? NetService{"seed.invalid", 9} : a;
            x.start({dialled});
            x.arrive(dialled);
            x.look();
            check(x.waits(), "[H] a silent peer: it waits");
            if (by_error)
                x.node.error(std::string("peer timeout!"), a);   // the handshake timer's call
            else
                x.node.close_connection(a);
            check(!x.node.starting(), by_error ? "[H] error() on the last link ends it"
                                               : "[H] close_connection() on the last link ends it");
        }
    }
    {   // [H] a connection that is refused
        DataDir dir;
        Rig<T> x;
        const NetService a = x.listener();
        x.start({a});
        x.node.admin_ban_ip("127.0.0.1", 3600);
        x.arrive(a);
        check(!x.node.connection(a), "[H] a banned peer is refused");
        check(!x.node.starting(), "[H] a refused connection ends its dial");
    }
    {   // [H] a name that leads to a peer already linked
        DataDir dir;
        Rig<T> x;
        const NetService a = x.listener(), name{"seed.invalid", 9};
        x.start({a, name});
        x.arrive(a);
        x.arrive(name, /*second=*/true);
        x.look();
        check(x.waits(), "[H] two dials, one link: it waits for the link");
        x.node.close_connection(a);
        check(!x.node.starting(), "[H] the end of the link ends both dials");
    }
    {   // [H] no wait
        DataDir dir;
        Rig<T> none, off, stored;
        none.start({});
        check(!none.node.starting() && none.serves(), "[H] nobody to dial: no wait");
        off.node.set_target_outbound_peers(0);
        off.start({NetService{"127.0.0.1", 1}});
        check(!off.node.starting() && off.serves(), "[H] dialling is off: no wait");
        stored.node.add(H(0x72), H(0x71), /*verified=*/false);
        stored.node.run_think();
        check(stored.settle(), "[H] the think ends");
        stored.start({NetService{"127.0.0.1", 1}});
        check(!stored.node.starting() && stored.serves(), "[H] shares in the store: no wait");
    }
    if constexpr (requires(Node<T>& n, const NetService& a) { n.add_pinned_peer(a); }) {
        DataDir dir;
        Rig<T> x;
        const NetService pin{"127.0.0.1", 1};
        x.node.add_pinned_peer(pin);
        x.node.set_target_outbound_peers(0);
        x.start({});
        check(x.waits(), "[H] a pinned peer is dialled in the first round");
        x.node.connect_failed(pin);
        x.look();
        check(x.serves(), "[H] its failed dial ends the wait");
    }
    {   // [H] a later dial
        DataDir dir;
        Rig<T> x;
        const NetService a{"127.0.0.1", 1};
        x.start({a});
        x.node.admin_dial_peer("127.0.0.1", 3);
        x.node.connect_failed(a);
        check(!x.node.starting(), "[H] a later dial does not join the first round");
        x.look();
        check(x.serves(), "[H] then the node serves");
    }
    {   // [H] a share from anywhere
        DataDir dir;
        Rig<T> x;
        x.start({NetService{"127.0.0.1", 1}});
        x.node.add(H(0x72), H(0x71), /*verified=*/false);
        x.node.run_think();
        check(x.settle(), "[H] the think ends");
        check(!x.node.starting(), "[H] a stored share ends it");
    }
    {   // [H] an end nobody reports
        DataDir dir;
        Rig<T> x;
        x.start({NetService{"127.0.0.1", 1}, NetService{"127.0.0.1", 2}});
        x.node.at(1000);
        x.look();
        check(x.waits(), "[H] the time before the io_context runs does not count");
        x.node.share_gate_running();
        x.node.at(1039.999);
        x.node.share_gate_running();
        x.look();
        check(x.waits(), "[H] 20 s for each of two addresses");
        x.node.at(1040);
        x.node.share_gate_running();
        x.look();
        check(x.serves(), "[H] then it is over");
    }
    return r;
}

// The node binary's source: the gate is started once, after the first dials and
// the stratum server and before the io_context first runs, and the mint asks it under its lock
// before the share is made. `src`: the file(s) without comments and white
// space.
struct MainPins {
    std::string dials, server, gate, run, mint_lock, mint_asks, mint_makes, mint_stores, chain_start_log;
};

inline std::string squeezed(std::istream& in)
{
    std::string line, out;
    while (std::getline(in, line)) {
        if (const auto c = line.find("//"); c != std::string::npos && (c == 0 || line[c - 1] != ':'))
            line.resize(c);
        for (const char ch : line)
            if (!std::isspace(static_cast<unsigned char>(ch)))
                out += ch;
    }
    return out;
}

inline Report check_main(const std::string& main_src, const std::string& mint_src, const MainPins& p)
{
    Report r;
    const auto at = [&r](const std::string& src, const std::string& what, std::size_t from = 0) {
        const auto i = src.find(what, from);
        r.check(i != std::string::npos, "the source has " + what);
        return i;
    };
    const auto server = at(main_src, p.server);
    const auto gate_at = at(main_src, p.gate);
    r.check(server < gate_at, "the gate starts after the stratum server");
    r.check(at(main_src, p.dials) < gate_at, "the first dial round is known when the gate starts");
    r.check(main_src.find(p.gate, gate_at + 1) == std::string::npos, "the gate is started once");
    r.check(gate_at < at(main_src, p.run), "the gate is set before the io_context runs");
    const auto lock = at(mint_src, p.mint_lock);
    const auto asks = at(mint_src, p.mint_asks);
    const auto makes = at(mint_src, p.mint_makes);
    r.check(lock < asks && asks < makes, "the mint asks the gate under its lock, before the share is made");
    r.check(makes < at(mint_src, p.mint_stores), "a share that was not made is not stored");
    r.check(at(mint_src, p.chain_start_log) > makes, "the start of an own chain is logged");
    return r;
}

// The lane's node.cpp: a look at the store that is cut short is told as such.
// `clean`: what clean_tracker() names the parents it wants.
inline Report check_node(const std::string& node_src, const std::string& clean = "result.desired")
{
    Report r;
    for (const std::string& what : {std::string("needs_continue=m_tracker.m_think_needs_continue||m_tracker.m_think_walk_needs_continue;"
                                            "m_share_gate.examined(result.desired,/*complete=*/!needs_continue,"
                                            "m_tracker.chain);"),
                                    "m_share_gate.examined(" + clean + ",/*complete=*/!m_tracker.m_think_needs_continue"
                                    "&&!m_tracker.m_think_walk_needs_continue,m_tracker.chain);"})
        r.check(node_src.find(what) != std::string::npos, "the source has " + what);
    return r;
}

} // namespace pool::share_gate_kat
