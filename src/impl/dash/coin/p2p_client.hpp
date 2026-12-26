// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// DASH embedded coin-network P2P client (E1: instantiate + outbound dial).
//
// Live-dial counterpart of the S8 socket-node skeleton (p2p_node.hpp). Where
// NodeP2P owns only the request/reply lifecycle over an already-attached
// socket, CoinClient owns the WHOLE outbound connection to a dashd peer:
//
//   * dial: core::Factory<core::Client> resolve/connect to a HOST:PORT target
//     (repeatable targets rotate round-robin on reconnect — DialPlan below);
//   * handshake: version/verack (HandshakeTracker below — the KAT'd state
//     machine), advertising protocol 70230, the SAME version the vendored
//     SML/clsig codecs assume (vendor/smldiff.hpp, vendor/quorum_tail.hpp);
//   * keep-alive: Dash-Core-semantics ping/pong liveness (PeerLiveness below)
//     + handshake timeout teardown;
//   * reconnect: 30s retry while below the pool target, rotating the dial plan.
//
// ── MULTI-PEER POOL (why this client holds N connections, not one) ────────
//
// The daemonless template arm must include DKG quorum commitments (qfcommit)
// in the blocks it builds. Those objects exist ONLY in each full node's
// in-memory minableCommitments map until some miner mines them. Upstream
// announces each one EXACTLY ONCE, at DKG finalize —
// RelayInv(MSG_QUORUM_FINAL_COMMITMENT, SerializeHash(fqc)) — and serves it on
// getdata BY COMMITMENT HASH ONLY. There is no request keyed by
// (llmqType, quorumHash), and the inv hash is a digest of the full signed
// object, so it cannot be derived. IF YOU DID NOT WITNESS THE ANNOUNCEMENT,
// YOU CANNOT OBTAIN THE OBJECT. MSG_CLSIG (29) has the identical shape.
//
// dashd has exactly the same hole. It survives it by holding 8+ persistent
// outbound peers for weeks, so it essentially never misses an announcement —
// and THAT is what makes its "I hold no commitment for this slot, therefore I
// mine null" trustworthy. Holding one peer, "we did not hear it" is a guess,
// and the governing rule in dkg_commitments.hpp is explicit that absence of a
// relayed qfcommit is NOT evidence that the commitment is null: absence is not
// a vote. At mainnet 1520106 this client null-served 32 rotated slots while
// dashd mined 29 real ones, diverging merkleRootQuorums, for precisely that
// reason.
//
// So the pool is an EVIDENCE mechanism, not a throughput one. Miss probability
// falls geometrically in the peer count (roughly 1-(1-p)^N witnesses per
// announcement), which is the difference between "we usually miss it" and "we
// essentially never do". Everything below is designed around that:
//
//   * N concurrent peers (default 8, hard cap 16), each with its OWN liveness
//     policy / ping nonce / handshake tracker / unhandled-command set —
//     PeerSession above. No shared mutable per-connection state.
//   * Inbound fan-in dedup (InvDedup above): the same inv now arrives from
//     several peers; ONE getdata is issued, from a bounded expiring set.
//   * A designated PRIMARY peer carries every stateful request/response leg
//     (getheaders / getmnlistd / getqrinfo / getdata-for-block), so
//     a reply is always matched to the peer that was asked and the
//     ReplyMatcher state on that Connection stays coherent. Non-primary peers
//     are witnesses: they deliver inv-pushed traffic and are pulled from, but
//     are never asked a stateful question. Losing the primary promotes another
//     handshaked peer and re-kicks the sync, exactly as a reconnect does today.
//   * A silent peer is dropped on its OWN unanswered-ping deadline and cannot
//     stall the others; the pool refills from the scored candidate set.
//
// Ported 1:1 from the PROVEN per-coin clients (src/impl/dgb/coin/p2p_node.hpp
// mirror lineage btc <- ltc), trimmed to the E1 scope: NO ingest legs. The
// tx/block/headers/inv/clsig/mnlistdiff handlers parse and FIRE the
// dash::interfaces::Node events (new_block / new_tx / full_block / new_headers
// / new_chainlock) — that event surface is the seam later slices (E2+) attach
// CoinStateMaintainer / HeaderChain / Mempool ingest to. With no subscribers
// (the E1 run_node wiring), every event is a no-op and NodeCoinState stays
// default-unpopulated, so get_work() keeps taking the retained dashd-RPC
// fallback — zero behavior change on the mining path.
//
// EXPLICITLY NOT HERE (later slices): getheaders sync driving (E2 — dash
// BlockType serialization is header-only, so multi-entry `headers` batches
// need a raw-payload parser first), getdata pulls, mnlistdiff-driven SML
// maintenance, fee pricing. (BIP 152 compact-block receive landed with #968a:
// on_cmpctblock / apply_cmpct_verdict below.)
//
// Wire magic (pchMessageStart): mainnet bf0c6bbd / testnet cee2caff — supplied
// by run_node via config.coin()->m_p2p.prefix, never hard-coded here. The
// coin-network magic is DISTINCT from the sharechain PREFIX (pool peer
// isolation primitive): different layers, never conflated.
//
// Header-only to match the sibling dash coin leaves.

#include <impl/dash/coin/dash_txid.hpp>
#include "p2p_messages.hpp"
#include "p2p_connection.hpp"
#include "node_interface.hpp"
#include "block.hpp"
#include "transaction.hpp"
#include "spork.hpp"

#include <impl/dash/crypto/hash_x11.hpp>   // block identity on Dash = X11(header)
#include <impl/dash/coin/governance_object.hpp> // govobject_hash / govvote_signature_hash (dashcore-exact digests)
#include <impl/dash/coin/historical_sml.hpp>    // HistoricalMnListDiffDemux (reward-critical tip/historical split)
#include <impl/dash/coin/tip_mnlist_ask_book.hpp> // TipMnlistAskBook + TipDiffContext (solicited tip mnlistdiff replies)
#include <impl/dash/coin/bulk_peer_policy.hpp>   // #154 select_bulk_eligible_keys (LEVER 1 pure logic)
#include <impl/dash/coin/arrival_timing.hpp>     // PR-0: per-peer per-datum-class delivery-latency EWMA (instrumentation only)
#include <impl/dash/coin/fresh_datum_race.hpp>   // PR-2: fresh-datum race (K-way fan-out selector + single-flight dedup; flag/K default-OFF)
#include <impl/dash/coin/getmnlistd_tracker.hpp> // #154: getmnlistd slot tracker (fixed 10s per-slot re-ask, 3 boolean tiers, capability filter; flag default-OFF)
#include <impl/dash/coin/coin_peer_manager.hpp> // PR-2: peer_network_group() for distinct-netgroup racing
#include <impl/dash/coin/compact_block_receive.hpp>      // #968a: BIP152 cmpctblock/blocktxn receive state machine
#include <impl/dash/coin/compact_negotiation.hpp>        // #968a slice 2: BIP152 sendcmpct negotiation
#include <impl/dash/coin/compact_announce.hpp>           // #968: BIP152 cmpctblock push of blocks we found
#include <impl/dash/coin/proactive_rotation_policy.hpp>  // PR-3: LOW-RATE proactive rotation decision helpers (pure, shared with the KAT)
#include <impl/dash/coin/locked_tx_request.hpp>  // asks peers for the tx of a verified lock we hold without it
#include <impl/dash/coin/tip_body_fanout.hpp>            // new tip body asked from up to K peers at once (pure policy + ledger)

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <exception>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <boost/asio.hpp>

#include <core/config.hpp>
#include <core/log_text.hpp>
#include <core/log.hpp>
#include <core/netaddress.hpp>   // classify_address / AddrClass (#154 protected-local primary predicate)
#include <core/p2p_message_stats.hpp>   // core::obs::trim_command (wire command NUL padding)
#include <core/random.hpp>
#include <core/factory.hpp>
#include <core/timer.hpp>

namespace dash
{
namespace coin
{
namespace p2p
{

namespace io = boost::asio;

inline std::string parse_net_error(const boost::system::error_code& ec)
{
    switch (ec.value())
    {
    case boost::asio::error::eof:
        return "EOF, socket disconnected";
    default:
        return ec.message();
    }
}

// ── Handshake state machine (pure, KAT-able) ─────────────────────────────
//
// version/verack progress tracker, extracted from the client so the
// transition rules are unit-testable without sockets:
//
//   Idle --on_connected()--> Connected        (socket up, our version sent)
//   Connected --on_version()--> VersionReceived (peer version seen, verack sent)
//   VersionReceived --on_verack()--> Complete   (peer verack seen)
//
// verack-before-version is tolerated here (Connected --on_verack()-->
// Complete; some implementations ack eagerly), but CoinClient never feeds it
// one: like Dash Core it ignores every message other than version until the
// peer's version is accepted (CoinClient::handle). Events received while Idle
// are ignored (a stray message must not fabricate a session). reset() returns
// to Idle on any disconnect/error.
class HandshakeTracker
{
public:
    enum class State { Idle, Connected, VersionReceived, Complete };

private:
    State m_state{State::Idle};

public:
    State state() const { return m_state; }
    bool complete() const { return m_state == State::Complete; }
    // The peer's version has been accepted (Dash Core pfrom.nVersion != 0).
    // Complete counts: through CoinClient it is reached only after a version.
    bool version_received() const
    { return m_state == State::VersionReceived || m_state == State::Complete; }

    void on_connected() { m_state = State::Connected; }

    // Returns true if this version message is the handshake-advancing one
    // (i.e. we should reply verack); duplicates / pre-connect strays => false.
    bool on_version()
    {
        if (m_state != State::Connected)
            return false;
        m_state = State::VersionReceived;
        return true;
    }

    // Returns true if the handshake just completed.
    bool on_verack()
    {
        if (m_state != State::Connected && m_state != State::VersionReceived)
            return false;
        m_state = State::Complete;
        return true;
    }

    void reset() { m_state = State::Idle; }
};

// ── Dial plan (pure, KAT-able) ───────────────────────────────────────────
//
// Ordered outbound targets for --coin-p2p-connect (repeatable). current() is
// the target being dialed; advance() rotates round-robin so a dead first
// target does not wedge reconnection when alternates were supplied.
class DialPlan
{
    std::vector<NetService> m_targets;
    std::size_t m_index{0};

public:
    void set_targets(std::vector<NetService> targets)
    {
        m_targets = std::move(targets);
        m_index = 0;
    }

    bool empty() const { return m_targets.empty(); }
    std::size_t size() const { return m_targets.size(); }

    // Read-only view of the scored targets — the archival outbound-rotation
    // pump peeks it to decide whether a FRESH (not-already-held, not-in-flight,
    // not-in-cooldown) candidate exists before it evicts a demoted slot-holder.
    // Never mutates the round-robin cursor (a bare check must not consume it).
    const std::vector<NetService>& targets() const { return m_targets; }

    const NetService& current() const { return m_targets.at(m_index); }

    // Rotate to the next target (single-target plans stay put) and return it.
    const NetService& advance()
    {
        if (!m_targets.empty())
            m_index = (m_index + 1) % m_targets.size();
        return current();
    }
};

// ── Peer liveness policy (pure, KAT-able) ────────────────────────────────
//
// Decides, from timestamps alone, whether a peer is still alive. Extracted
// from the client so the rules are unit-testable without sockets or wall
// clocks (test/test_dash_coin_p2p_client.cpp).
//
// WHY THIS EXISTS. The previous rule was a single "no inbound message for
// IDLE_TIMEOUT_SEC (100s) => drop". That rule cannot tell "healthy and quiet"
// from "dead": a peer that is synced with us at the chain tip legitimately
// sends nothing for minutes at a time, so the better-synced we are, the
// faster we killed our own peers. Every inv-PUSHED message type — qfcommit
// (announced once, at DKG finalize) and clsig (announced ~once per block) —
// requires being connected AT THE MOMENT the peer announces, so peer churn
// destroys their acquisition probability. Request/response traffic
// (getmnlistd -> mnlistdiff) survives churn because we re-ask on every fresh
// handshake; inv-push does not. That asymmetry is exactly why the masternode
// bridge completes while the quorum plan never does.
//
// The replacement mirrors Dash Core / Bitcoin Core net.cpp:
//
//   * ping the peer once it has been quiet for m_ping_interval_sec
//     (Dash Core PING_INTERVAL = 2 min);
//   * ANY inbound message — pong included — is liveness evidence and pushes
//     the deadline out;
//   * only drop when a ping has gone UNANSWERED past m_peer_timeout_sec
//     (Dash Core TIMEOUT_INTERVAL = 20 min), or when nothing at all has been
//     received for that same interval.
//
// INVARIANT: liveness is evidence about the PEER. Nothing we SEND may push
// the deadline out — that is what turns a half-open socket into a connection
// we believe is healthy. The only mutator of m_last_recv is on_inbound().
class PeerLiveness
{
public:
    enum class Action
    {
        None,             // nothing to do this tick
        SendPing,         // peer has been quiet for ping_interval; probe it
        DropIdle,         // nothing received at all within peer_timeout
        DropPingTimeout,  // our ping went unanswered past peer_timeout
    };

private:
    time_t m_ping_interval_sec{120};
    time_t m_peer_timeout_sec{1200};

    int64_t  m_last_recv{0};
    bool     m_ping_outstanding{false};
    int64_t  m_ping_sent_at{0};
    uint64_t m_ping_nonce{0};
    uint64_t m_pings_sent{0};
    uint64_t m_pongs_matched{0};

public:
    void configure(time_t ping_interval_sec, time_t peer_timeout_sec)
    {
        if (ping_interval_sec > 0) m_ping_interval_sec = ping_interval_sec;
        if (peer_timeout_sec > 0)  m_peer_timeout_sec = peer_timeout_sec;
    }

    time_t ping_interval_sec() const { return m_ping_interval_sec; }
    time_t peer_timeout_sec() const { return m_peer_timeout_sec; }

    /// Begin (or restart) a session at `now` — call on handshake completion.
    /// Counters are session-scoped and reset with it.
    void start(int64_t now)
    {
        m_last_recv = now;
        m_ping_outstanding = false;
        m_ping_sent_at = 0;
        m_ping_nonce = 0;
        m_pings_sent = 0;
        m_pongs_matched = 0;
    }

    /// ANY inbound message. The ONLY thing that pushes the deadline out.
    void on_inbound(int64_t now) { m_last_recv = now; }

    /// A pong. Only a nonce MATCHING the outstanding ping clears it — a peer
    /// must not be able to hold a link "alive" by replaying an old nonce, and
    /// an unsolicited pong is not an answer to anything. Returns true if this
    /// pong closed the outstanding ping.
    bool on_pong(uint64_t nonce, int64_t now)
    {
        on_inbound(now);
        if (!m_ping_outstanding || nonce != m_ping_nonce)
            return false;
        m_ping_outstanding = false;
        ++m_pongs_matched;
        return true;
    }

    /// Record that a ping with `nonce` was actually written to the wire.
    void note_ping_sent(uint64_t nonce, int64_t now)
    {
        m_ping_outstanding = true;
        m_ping_nonce = nonce;
        m_ping_sent_at = now;
        ++m_pings_sent;
    }

    /// Evaluate the policy. Pure: the caller performs the action and reports
    /// a ping back through note_ping_sent().
    Action tick(int64_t now) const
    {
        if (m_ping_outstanding && (now - m_ping_sent_at) >= m_peer_timeout_sec)
            return Action::DropPingTimeout;
        if ((now - m_last_recv) >= m_peer_timeout_sec)
            return Action::DropIdle;
        if (!m_ping_outstanding && (now - m_last_recv) >= m_ping_interval_sec)
            return Action::SendPing;
        return Action::None;
    }

    bool ping_outstanding() const { return m_ping_outstanding; }
    uint64_t ping_nonce() const { return m_ping_nonce; }
    uint64_t pings_sent() const { return m_pings_sent; }
    uint64_t pongs_matched() const { return m_pongs_matched; }
    int64_t last_recv() const { return m_last_recv; }
};

// ── Inbound inv fan-in dedup (pure, KAT-able) ────────────────────────────
//
// WHY THIS EXISTS. With ONE peer, every inv we saw was the only announcement
// of that object, so answering each one with a getdata was exactly right. With
// a POOL, the same object is announced by every peer that holds it — a single
// DKG finalize is inv'd by all N of them within a few hundred milliseconds. A
// naive port would then issue N getdata for one object and download it N times
// (a full block N times over), for zero extra evidence: the EVIDENCE is having
// WITNESSED the announcement, which we already have from the first inv.
//
// So the fan-in is collapsed here: the FIRST (type, hash) seen is admitted and
// answered; every later announcement of the same (type, hash) inside the TTL is
// suppressed. The announcer count is still tallied, because "this qfcommit was
// announced by 6 of our 8 peers" is precisely the measurement that quantifies
// what the pool bought us.
//
// BOUNDEDNESS IS THE POINT, NOT A DETAIL. This node runs for weeks; an
// unbounded seen-set is a slow leak that only shows up in production. TWO
// independent bounds are enforced, and both are asserted by KATs — neither is
// left as a comment:
//
//   1. TTL (default 600s): entries are inserted in non-decreasing time order,
//      so expiry is a bounded pop_front walk from the oldest end.
//   2. CAPACITY (default 4096 entries): a hard ceiling on set size regardless
//      of arrival rate. Overflow evicts strict-FIFO from the oldest end.
//
// Worst-case residency is therefore capacity entries (~36 bytes each), reached
// and held, never exceeded. size() can never exceed capacity() after admit().
//
// ACCEPTED TRADE-OFF (stated plainly): suppression means one object is pulled
// from ONE peer, so if that peer answers the getdata with nothing we do not
// re-ask a different announcer. That is the SAME exposure the single-peer
// client already had, not a new one — dashd serves what it has just announced
// straight out of its own in-memory map, and the one routinely-observed
// notfound case (a superseded ChainLock) is already handled as benign and
// self-correcting. Re-asking a second announcer would require knowing whether
// the object ever arrived, and for qfcommit/clsig the inv hash is a digest of
// the whole signed object, so there is no key to reconcile an arrival against.
// Deliberately NOT built here.
class InvDedup
{
public:
    static constexpr std::size_t DEFAULT_CAPACITY = 4096;
    static constexpr int64_t     DEFAULT_TTL_SEC  = 600;

    struct Stats
    {
        uint64_t admitted{0};          // getdata actually issued
        uint64_t suppressed{0};        // duplicate announcement collapsed
        uint64_t evicted_capacity{0};  // dropped because the set was full
        uint64_t evicted_ttl{0};       // dropped because the entry aged out
    };

private:
    using key_t = std::pair<uint32_t, uint256>;

    struct Entry
    {
        key_t   key;
        int64_t at;
    };

    std::size_t m_capacity{DEFAULT_CAPACITY};
    int64_t     m_ttl_sec{DEFAULT_TTL_SEC};

    // Insertion-ordered (therefore time-ordered) eviction queue; front is the
    // oldest live entry. m_seen is the O(log n) membership index. The two are
    // maintained in lockstep and always have identical size — that equality is
    // the leak invariant, and it is asserted directly by a KAT.
    std::deque<Entry>   m_order;
    std::map<key_t, int64_t> m_seen;
    Stats m_stats;

    void expire(int64_t now)
    {
        while (!m_order.empty() && (now - m_order.front().at) >= m_ttl_sec)
        {
            m_seen.erase(m_order.front().key);
            m_order.pop_front();
            ++m_stats.evicted_ttl;
        }
    }

    void enforce_capacity()
    {
        while (m_order.size() > m_capacity)
        {
            m_seen.erase(m_order.front().key);
            m_order.pop_front();
            ++m_stats.evicted_capacity;
        }
    }

public:
    /// Both bounds are configurable; capacity is floored at 1 so the set can
    /// never be configured into a state where the entry just admitted is
    /// immediately evicted (which would silently disable dedup entirely).
    void configure(std::size_t capacity, int64_t ttl_sec)
    {
        m_capacity = std::max<std::size_t>(1, capacity);
        if (ttl_sec > 0) m_ttl_sec = ttl_sec;
        enforce_capacity();
    }

    std::size_t capacity() const { return m_capacity; }
    int64_t ttl_sec() const { return m_ttl_sec; }
    std::size_t size() const { return m_order.size(); }
    std::size_t index_size() const { return m_seen.size(); }   // KAT: == size()
    const Stats& stats() const { return m_stats; }

    /// Returns true if THIS announcement is the one to act on (issue the
    /// getdata / fire the event), false if it is a duplicate already covered.
    bool admit(uint32_t type, const uint256& hash, int64_t now)
    {
        expire(now);
        const key_t k{type, hash};
        if (m_seen.find(k) != m_seen.end())
        {
            ++m_stats.suppressed;
            return false;
        }
        m_seen.emplace(k, now);
        m_order.push_back(Entry{k, now});
        ++m_stats.admitted;
        enforce_capacity();
        return true;
    }

    /// Membership probe that does NOT admit (KAT + diagnostics only).
    bool contains(uint32_t type, const uint256& hash) const
    {
        return m_seen.find(key_t{type, hash}) != m_seen.end();
    }

    void clear()
    {
        m_order.clear();
        m_seen.clear();
    }

    /// Forget every entry of one inv type (E-SUPERBLOCK C4): an explicit
    /// per-object vote re-sync asks the peer to re-announce votes we may have
    /// pulled and dropped inside the TTL; without this the re-announcement
    /// would be suppressed and the re-sync would fetch nothing.
    std::size_t forget_type(uint32_t type)
    {
        std::size_t n = 0;
        std::deque<Entry> kept;
        for (auto& e : m_order) {
            if (e.key.first == type) { m_seen.erase(e.key); ++n; }
            else kept.push_back(e);
        }
        m_order.swap(kept);
        return n;
    }
};

// ── Per-peer session state ───────────────────────────────────────────────
//
// EVERY piece of per-connection mutable state lives HERE, one instance per
// peer, and nothing in this struct is shared between peers. That is not a
// stylistic choice: a shared ping nonce across a pool means a pong from peer A
// closes peer B's outstanding ping, so a dead peer is held "alive" forever by
// its healthy neighbours — the same class of bug the 100s-idle-timeout fix
// removed, but harder to see because the peer count still looks right.
//
// The scheduling GRAIN (one repeating pool tick) is shared; the DECISIONS are
// not. PeerLiveness::tick() is a pure function of that peer's own timestamps,
// so evaluating eight of them from one timer is exactly equivalent to eight
// timers, with one timer's worth of asio state.
struct PeerSession
{
    std::unique_ptr<Connection> conn;
    NetService  addr;
    std::string key;                 // addr.to_string() — the demux key
    // Dialed for an operator-pinned --coin-p2p-connect target: the dial target
    // (the plan entry as given; a HOST:PORT name stays a name) is in the
    // protected set. `key` is the address the dial landed on. Set at attach.
    bool        pinned{false};

    HandshakeTracker handshake;      // per-peer
    PeerLiveness     liveness;       // per-peer (own nonce, own deadlines)

    // Pre-handshake deadline, absolute seconds. 0 = not armed (post-handshake:
    // liveness owns the peer from there on). Checked on the pool tick rather
    // than by a per-peer one-shot timer so no timer is ever destroyed from
    // inside its own completion handler.
    int64_t handshake_deadline{0};

    // Version-message metadata, per peer (peers legitimately differ).
    uint64_t    services{0};
    uint32_t    version{0};
    std::string subver;
    uint32_t    start_height{0};

    // First-drop WARNING set for commands outside our Handler set, per peer:
    // one line per (peer, command), not one per message. Bounded by the size of
    // the dashd command vocabulary (tens of entries), and it dies with the
    // session, so it cannot accumulate across reconnects.
    std::set<std::string> unhandled_seen;

    std::chrono::steady_clock::time_point connected_at{
        std::chrono::steady_clock::now()};

    bool primary{false};

    // Messages written TO THIS PEER this session. Per-peer, like everything
    // else here: it is the direct read on "did the fan-in collapse actually
    // stop us issuing N getdata", and on "did the won block reach every peer".
    uint64_t msgs_sent{0};

    // dashcore Peer::m_misbehavior_score / CNode::fDisconnect. Misbehaving()
    // adds to the score; at DISCOURAGEMENT_THRESHOLD the peer is flagged, its
    // further messages are dropped unprocessed, and the next pool tick
    // disconnects it (never from inside its own read handler).
    int misbehavior{0};
    std::string disconnect_reason;   // non-empty = flagged for disconnect

    // Lock drain (CoinClient LOCK DRAIN, service_lock_drain): a `mempool`
    // request sent to this peer to learn the InstantSend locks of its pool.
    // While the drain is open (CoinClient::lock_drain_open) this peer's tx
    // and dstx invs are not pulled and its isdlock invs are (up to the
    // drain's count bound). The counters describe the open (or last) drain;
    // `pending` outlives the drain, so a lock asked for under it is still
    // known as a drained one when it arrives.
    struct LockDrain {
        bool     active{false};     // open (service_lock_drain closes it)
        int64_t  started{0};        // when `mempool` was sent
        uint64_t ping_nonce{0};     // the ping sent right after it
        bool     pong_seen{false};  // its pong came: the peer has read `mempool`
        int64_t  reply_at{0};       // the first inv after that pong carrying a tx, dstx or clsig inv
        int64_t  last_burst_at{0};  // the last inv carrying tx or dstx invs since then
        std::set<uint256> pending;  // isdlock invs asked for, not delivered yet
        uint64_t isdlock_invs{0};   // isdlock invs seen
        uint64_t isdlock_pulled{0}; // isdlock invs asked for (getdata)
        uint64_t isdlock_known{0};  // isdlock invs asked for already (this or another drain, or relay)
        uint64_t isdlock_over{0};   // isdlock invs past the count bound
        uint64_t isdlock_delivered{0};   // asked-for isdlocks that arrived
        uint64_t tx_invs{0};        // tx invs not pulled
        uint64_t dstx_invs{0};      // dstx invs not pulled
        uint64_t other_invs{0};     // other invs (normal handling)
        uint64_t inv_msgs{0};       // inv messages
        uint64_t inv_bytes{0};      // their wire bytes (24-byte header included)
        uint64_t getdata_bytes{0};  // the isdlock getdata we sent, wire bytes
        uint64_t locks_received{0}; // isdlock messages from this peer while open
        uint64_t lock_bytes{0};     // their wire bytes
    } lock_drain;

    // TEST-ONLY write observer, stamped at attach from the client's
    // set_write_tap_for_test(). Empty in production.
    std::function<void(const std::string&, const RawMessage&)> write_tap;

    // PR-0 ARRIVAL INSTRUMENTATION (record-only). Per-datum-class request-sent
    // timestamp (monotonic ms; -1 = none outstanding) and the smoothed
    // delivery-latency EWMA. note_request_sent() stamps when we ask THIS peer;
    // note_reply_received() closes the latency when the matching reply lands on
    // THIS peer and returns it (or -1 if there was no outstanding request of
    // that class — e.g. a rotated fold whose reply came from a different peer).
    // Pure telemetry: nothing here gates selection, fetch, or derivation.
    std::array<int64_t, static_cast<size_t>(DatumClass::Count)> req_sent_at_ms{
        {-1, -1, -1}};
    PeerDeliveryLatency delivery;

    void note_request_sent(DatumClass cls, int64_t now_ms)
    {
        req_sent_at_ms[static_cast<size_t>(cls)] = now_ms;
    }
    // Returns the observed latency (ms), or -1 when no request of this class was
    // outstanding on this peer. Updates the per-class EWMA on a real match.
    int64_t note_reply_received(DatumClass cls, int64_t now_ms)
    {
        const size_t i = static_cast<size_t>(cls);
        const int64_t sent = req_sent_at_ms[i];
        if (sent < 0 || now_ms < sent) return -1;
        req_sent_at_ms[i] = -1;
        const int64_t latency = now_ms - sent;
        delivery.observe(cls, latency);
        return latency;
    }

    int64_t age_sec() const
    {
        return std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - connected_at).count();
    }

    void write(std::unique_ptr<RawMessage>& rmsg)
    {
        ++msgs_sent;
        if (write_tap && rmsg) write_tap(key, *rmsg);
        if (conn) conn->write(rmsg);
    }
};

// PR-0 ARRIVAL INSTRUMENTATION: monotonic milliseconds for delivery-latency
// stamps. Independent of the liveness clock; used only to time request->reply
// round trips for telemetry. Never gates behaviour.
inline int64_t arrival_now_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

#define ADD_P2P_HANDLER(name)\
    void handle(std::unique_ptr<dash::coin::p2p::message_##name> msg)

// Outbound coin-network client: dial, handshake, keep-alive, reconnect.
// Concrete on dash::Config (per-coin isolation — no cross-coin template reuse).
template <typename ConfigType>
class CoinClient : public core::ICommunicator, public core::INetwork, public core::Factory<core::Client>
{
    using config_t = ConfigType;

private:
    static constexpr time_t CONNECT_TIMEOUT_SEC = 10;
    // Dash Core net.h PING_INTERVAL: probe a peer that has been quiet this long.
    static constexpr time_t PING_INTERVAL_SEC = 120;
    // Dash Core net.h TIMEOUT_INTERVAL: drop only when a ping has gone
    // UNANSWERED this long (or nothing at all arrived in that window). This
    // replaces the old 100s "peer sent us nothing => peer is dead" rule, which
    // could not distinguish a healthy tip-synced peer from a dead one.
    static constexpr time_t PEER_TIMEOUT_SEC = 1200;
    // How often the pool tick runs: liveness policy for every peer, pre-handshake
    // deadlines, stale dial-slot reclamation, periodic pool-status log. Only a
    // scheduling grain — every decision is timestamp-based and evaluated from the
    // peer's OWN PeerLiveness, so the grain never changes an outcome, it only
    // makes it punctual. 1s over a pool of 8 is eight integer comparisons a
    // second.
    static constexpr time_t POOL_TICK_SEC = 1;
    static constexpr time_t RECONNECT_INTERVAL_SEC = 30;
    // ── Lost-body watchdog (#1089 208 s tail; same defect class as the
    // #1077 rotated-pending wedge: a request with no timeout). A tracked
    // getdata(block) answered by nothing has NO protocol-level retry, and
    // InvDedup (TTL 600 s) suppresses the same block's inv from every other
    // peer — so a single lost body request can stall the tip body for up to
    // 10 minutes (the 208 s episode measured on soak0804e sits squarely in
    // this class). T = 10 s: ~5x the worst normal same-stream headers→block
    // gap (~1-2 s), far below the 157.5 s block interval, and a false
    // positive costs one duplicate block-sized response — cheap. Re-requests
    // rotate through the pool's OTHER handshaked peers (post-#1082 up to 8),
    // capped at BODY_REREQUEST_MAX consecutive stalls per peer-set, after which
    // the STALLING peer is disconnected so the block is re-requested from a
    // churned peer set — the slot is NEVER abandoned.
    //
    // dashd model (net_processing block download): a needed block stays in
    // mapBlocksInFlight until it is delivered; a peer that stalls its window
    // past BLOCK_STALLING_TIMEOUT (starts ~2 s, doubles, caps at 64 s) loses its
    // in-flight slot and is disconnected, and FindNextBlocksToDownload
    // re-assigns the block to any peer whose announced tip covers it. We mirror
    // that: a tracked slot is removed ONLY when the body actually lands (the
    // block handler), the per-slot stall window doubles per consecutive stall,
    // and a chronic staller is disconnected so the pool churns to a peer that
    // will serve the body. This closes the height-967736 wedge where the old
    // fixed cap erased the slot and left the lane frozen with connected=8/8.
    static constexpr int64_t BODY_STALL_TIMEOUT_INIT = 2;   // dashd start
    static constexpr int64_t BODY_STALL_TIMEOUT_MAX  = 64;  // dashd doubling cap
    // Consecutive stalls against the CURRENT peer set before the blamed peer is
    // disconnected (releasing its slot; the peer-manager backoff keeps it from
    // being re-dialed immediately) so recovery churns to a peer that has it.
    static constexpr int      BODY_REREQUEST_MAX = 4;
    // Tracked slots floor: the tip body plus a short burst of near-tip
    // blocks. The tip-follow path never needs more than this.
    static constexpr size_t PENDING_BODY_CAP  = 8;
    // dashd MAX_BLOCKS_IN_TRANSIT_PER_PEER: the parallel in-flight window it
    // keeps PER PEER during IBD (net_processing.cpp). The tracked-body watchdog
    // now also carries the mn-checkpoint anchor->tip BULK fold (a ~9.5k-block
    // deep replay on a cut cold start), so the in-flight bound is dashd's
    // per-peer window times the handshaked pool size (effective_pending_cap),
    // never below PENDING_BODY_CAP. This lets a full fold window
    // (MnCheckpointLane::kWindow) stay tracked and spread across the pool
    // instead of being evicted at a fixed 8 — the eviction that used to strand
    // bulk-fold slots and leave the whole fold funnelled at one primary.
    static constexpr size_t MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16;
    // Pool-status log cadence (the soak's direct read on peer count + durability).
    static constexpr time_t POOL_STATUS_INTERVAL_SEC = 60;
    // A dial that never calls back (no connected(), no connect_failed()) must not
    // hold a pool slot forever. Slots are reclaimed after this long; the peer
    // manager's own backoff keeps the target from being re-dialed immediately.
    static constexpr time_t DIAL_SLOT_TIMEOUT_SEC = 60;

    // Dash Core PROTOCOL_VERSION we advertise. MUST stay >= 70230: the
    // vendored mnlistdiff/clsig wire codecs (vendor/smldiff.hpp,
    // vendor/quorum_tail.hpp) parse the >=70230 layout.
    static constexpr uint32_t PROTOCOL_VERSION = 70230;
    static constexpr uint64_t NODE_NETWORK = 1;   // no segwit/witness on Dash
    // dashd service-flag classification (net_processing CanServeBlocks /
    // IsLimitedPeer). A PRUNED node advertises NODE_NETWORK_LIMITED (serves
    // only the last ~288 blocks) and CLEARS NODE_NETWORK; a full/archival node
    // sets NODE_NETWORK (usually LIMITED too). The mn-checkpoint anchor->tip
    // bulk fold reaches ~9.5k blocks deep, so a limited-only peer can never
    // serve it — CanServeBlocks convergence must exclude it from selection.
    static constexpr uint64_t NODE_NETWORK_LIMITED = 0x400;
    // dashd NODE_NETWORK_LIMITED_MIN_BLOCKS(288) - 2: the depth beyond which a
    // limited peer is not asked (FindNextBlocksToDownload historical gate).
    static constexpr uint32_t LIMITED_PEER_HISTORY_BLOCKS = 286;
    // A peer that answers NOTFOUND for a bulk body, or that the stall watchdog
    // disconnects for a chronic body stall, is demoted after this many strikes:
    // next_bulk_peer() then skips it so the round-robin CONVERGES onto peers
    // that actually deliver deep history (dashd per-peer download-failure
    // demotion). One clean body delivery from a peer forgives it.
    static constexpr int BULK_NONSERVER_STRIKE_MAX = 2;
    static constexpr uint16_t MAINNET_P2P_PORT = 9999;

public:
    // Concurrent outbound peers held by default. 8 matches what dashd itself
    // keeps, which is the empirical bar for "we essentially never miss an
    // announcement". Raise it and the miss probability keeps falling; the cap
    // exists so a config typo cannot turn this node into a connection storm
    // against the network.
    static constexpr std::size_t DEFAULT_POOL_PEERS = 8;
    static constexpr std::size_t POOL_PEERS_HARD_CAP = 16;

    // ── dashd outbound-acquisition parity (archival rotation pump) ─────────
    // dashd never stays starved on a full-but-shallow peer set: while it is
    // behind it opens EXTRA full-relay outbound (GetExtraFullOutboundCount) and
    // it DISCONNECTS a peer that holds a download slot without serving
    // (BLOCK_STALLING_TIMEOUT) so ThreadOpenConnections refills the freed slot
    // with a FRESH addrman candidate — cycling until every download slot holds
    // an archival (NODE_NETWORK) peer and the block-download window fills. Our
    // pool, in contrast, latched: a full pool early-returns from refill_pool()
    // (a frozen full pool) and the bulk lane only DEMOTES a demonstrated
    // non-server (holds it off fresh ranges) without ever freeing its slot, so
    // the large addrman bank behind the working set was never drawn again and
    // "only 7 peers serve deep bodies" was the frozen first-come set, not the
    // network's ceiling. This pump is the missing acquisition half, and it is
    // connection-management ONLY: the per-block merkleRoot fold self-check +
    // payee cross-check + poison fail-closed are untouched, no block is skipped
    // — it only changes WHICH / HOW-MANY peers the fold fetches from.
    //
    // GetExtraFullOutboundCount analog: while a demonstrated deep-body
    // non-server occupies a slot we are "behind" on archival coverage, so raise
    // the effective dial target by this many (clamped to the hard cap) — dial
    // MORE fresh candidates to reach archival servers beyond the frozen set.
    static constexpr std::size_t OUTBOUND_BEHIND_EXTRA = 2;
    // BLOCK_STALLING_TIMEOUT cadence: minimum seconds between two evict+refill
    // rotations so a transiently-quiet peer is never churned (dashd's stall
    // timeout is seconds, doubling; this is the steady rotation floor).
    static constexpr int64_t OUTBOUND_ROTATE_INTERVAL_SEC = 20;
    // A just-rotated-out address is held OFF redial this long (addrman-backoff
    // analog) so refill_pool() draws a genuinely fresh candidate instead of
    // immediately re-dialing the non-server we just dropped.
    static constexpr int64_t OUTBOUND_ROTATE_COOLDOWN_SEC = 120;
    // PR-3 proactive rotation cadence: a LOW rate (5 min) — far slower than
    // the stall rotation (OUTBOUND_ROTATE_INTERVAL_SEC=20s). Bounds the
    // proactive probe+shed so a HEALTHY pool trends toward the fastest
    // deliverers without churning connections.
    static constexpr int64_t PROACTIVE_ROTATE_INTERVAL_SEC = 300;

private:
    dash::interfaces::Node* m_coin;
    io::io_context* m_context;
    config_t* m_config;
    p2p::Handler m_handler;

    // ── the pool ─────────────────────────────────────────────────────────
    // Stable-address ownership (unique_ptr elements) so PeerSession* cursors
    // survive vector growth; erase is by key, never by index.
    std::vector<std::unique_ptr<PeerSession>> m_pool;
    // The peer carrying every request/response leg. Set when the FIRST peer
    // completes its handshake and re-elected from the surviving handshaked
    // peers when that one is lost. nullptr => no peer is ready to be asked.
    PeerSession* m_primary{nullptr};
    // Round-robin cursor over m_pool for bulk/historical block-body getdata
    // (dashd FindNextBlocksToDownload spreads a deep IBD window across peers,
    // never funnelling it at one peer).
    std::size_t  m_bulk_rr{0};
    // dashd per-peer download-failure demotion (archival convergence). Keyed by
    // peer addr:port so a strike survives the PeerSession object and even a
    // reconnect to the same non-serving address. Incremented on NOTFOUND for a
    // bulk body and on stall-eviction; cleared when that peer delivers a body.
    std::map<std::string, int> m_bulk_nonserver_strikes;
    // ── archival outbound-rotation pump state (dashd acquisition parity) ───
    // Master switch. Default ON (this is an always-on port like the bulk demote
    // #1272 / header stall-disconnect #1283 that precede it); flipping it OFF
    // restores BYTE-IDENTICAL pre-port behaviour (a frozen full pool), which is
    // both the safety escape hatch and the RED arm of the acquisition KATs.
    bool m_outbound_rotate_enabled{true};
    // Rate limit: wall-second of the last evict+refill rotation.
    int64_t m_last_outbound_rotate{0};
    // Just-evicted addresses held OFF redial: addr -> skip-until wall-second.
    std::map<std::string, int64_t> m_rotation_cooldown;
    // Peers disconnected at their version only because the initial block
    // download wanted NODE_NETWORK (they offer NODE_NETWORK_LIMITED): addr ->
    // skip-until. Read only while the IBD flag is false (is_rotation_cooled).
    std::map<std::string, int64_t> m_ibd_service_cooldown;
    // Telemetry: how many demoted slot-holders we have rotated out for a fresh
    // archival dial (asserted by the KATs, surfaced in the pool-status log).
    uint64_t m_outbound_rotations{0};
    // ── PR-3 proactive rotation (LOW-RATE, default OFF) ────────────────────
    // When armed (--embedded-proactive-rotate), a HEALTHY pool periodically
    // probes one fresh candidate and sheds its slowest measured non-primary
    // server (maybe_proactive_rotate). OFF by default => on_pool_tick() runs the
    // stall-only path, BYTE-IDENTICAL to master.
    bool     m_proactive_rotate_enabled{false};
    int64_t  m_last_proactive_rotate{0};
    uint64_t m_proactive_rotations{0};
    // Round-robin cursor for the STATEFUL request legs (the mn-checkpoint
    // anchor->tip fold's getmnlistd snapshot). dashd picks a sync peer for a
    // mnlistdiff and ROTATES to another on stall rather than re-asking one slow
    // peer forever; a live cold soak froze 26 min pinned to a single slow
    // primary waiting for the deep base->anchor fold snapshot. This cursor
    // spreads the fold's getmnlistd (and its re-asks) across the eligible
    // (CanServeBlocks) pool. m_last_stateful_peer lets a re-ask prefer a
    // DIFFERENT carrier so it actually fans out.
    std::size_t  m_stateful_rr{0};
    std::string  m_last_stateful_peer;
    // #154 EMBEDDED getmnlistd SLOT TRACKER (flag default-OFF). Owns TIME for
    // the live stateful re-ask: K slots (K = fresh_datum_race_width), each its
    // OWN fixed 10s timer (no backoff), 3 boolean session-local tiers, the
    // proto>=70214 capability filter, and the 100s expiry->ESCALATE bound. When
    // --embedded-getmnlistd-tracker is ON it GOVERNS which capable carriers a
    // re-ask reaches (reask_via_tracker below); OFF it is never consulted and
    // the existing race+rotating ladder runs verbatim (byte-identical to
    // master). Touched only on the single io_context thread, like every other
    // member here.
    dash::coin::GetmnlistdSlotTracker m_getmnlistd_tracker;

    // ── #968a BIP 152 compact blocks (receive only) ──────────────────────
    // One park per (peer, block) while a getblocktxn is outstanding. Starts
    // with no mempool provider; set_compact_mempool_provider arms it. The
    // bound passed down is Dash Core's MaxBlockSize() in BYTES: InitData
    // divides it by MIN_TRANSACTION_SIZE itself (2'000'000 / 10 = 200'000 tx).
    dash::coin::CompactBlockReceiver m_cmpct_rx{nullptr, dash::coin::DASH_MAX_BLOCK_SIZE};
    // Per-peer sendcmpct state (dashcore m_provides_cmpctblocks /
    // m_requested_hb_cmpctblocks). Read before asking a peer for
    // MSG_CMPCT_BLOCK, and when a block we found goes out: a peer that sent
    // sendcmpct(1, 1) gets it as cmpctblock first (compact_negotiation.hpp).
    dash::coin::CompactPeerNegotiation m_cmpct_neg;
    // #968: the send half (dashcore NewPoWValidBlock / GETBLOCKTXN): one
    // fast announce per height, and the last block announced, which
    // getblocktxn is answered from (compact_announce.hpp).
    dash::coin::CompactAnnouncer m_cmpct_tx;
    uint64_t m_cmpct_announced_blocks{0};  // won blocks that went out as cmpctblock
    uint64_t m_cmpct_announced{0};         // cmpctblock messages pushed (per peer)
    uint64_t m_cmpct_announce_skipped{0};  // won blocks with an hb peer but no cmpctblock
    uint64_t m_cmpct_txn_served{0};        // blocktxn answers sent
    // The header chain as the cmpctblock gate sees it (lookups only). Unset =
    // compact blocks are OFF: nothing is requested as MSG_CMPCT_BLOCK and a
    // cmpctblock is dropped unprocessed.
    dash::coin::CompactChainView m_cmpct_view;
    // getdata(MSG_CMPCT_BLOCK) we sent: block hash -> peer asked. A cmpctblock
    // is processed ONLY when it answers one of these (dashcore
    // "requested_block_from_this_peer"). Erased when the body lands, the
    // watchdog falls back to a full block, or the peer goes.
    struct CmpctAsk { std::string key; int64_t at{0}; };
    std::map<uint256, CmpctAsk> m_cmpct_requested;
    // Block bodies already delivered (dashcore BLOCK_HAVE_DATA, for the gate)
    // and the most-work one among them (dashcore ActiveChain().Tip(): the
    // "more work than our tip" and "height <= tip + 2" checks). Bounded FIFO.
    // Only bodies that bind to their header ever get here.
    static constexpr size_t RECENT_BODIES_CAP = 64;
    std::deque<uint256> m_recent_body_order;
    std::set<uint256>   m_recent_bodies;
    struct BodyTip { uint256 hash; uint32_t height{0}; uint256 work; };
    std::optional<BodyTip> m_body_tip;
    // Who we asked for which body (any getdata MSG_BLOCK / MSG_CMPCT_BLOCK).
    // A delivery credits the peer (bulk forgiveness, delivered tally, TipBody
    // latency) only when we asked THAT peer for THAT body, and consumes only
    // that peer's ask. Bounded FIFO.
    static constexpr size_t BODY_ASK_CAP = 8192;
    std::map<uint256, std::vector<std::string>> m_body_asks;
    std::deque<uint256> m_body_ask_order;
    // dashcore DISCOURAGEMENT_THRESHOLD. Crossing it disconnects the peer and
    // keeps its address off the dial plan for MISBEHAVE_BACKOFF_SEC (not
    // dashcore's day-long discouragement: the triggers are a malformed
    // answer to our own compact request, a body that does not bind to its
    // header, and a getblocktxn index past the block we announced; a backoff
    // this short bounds the damage if the fault is ours, e.g. a codec bug,
    // while a hostile peer that comes back is cut again on its next bad
    // answer). Protected peers
    // (operator-pinned, local) are never disconnected, and neither is our
    // last handshaked peer.
    static constexpr int     DISCOURAGEMENT_THRESHOLD = 100;
    static constexpr int64_t MISBEHAVE_BACKOFF_SEC = 30 * 60;
public:
    // Like Dash Core VERSION, an outbound peer that is not protected and does
    // not offer the desirable services (has_all_desirable_service_flags) is
    // disconnected (version handler). Its address stays off the dial plan this
    // long, the misbehaving() backoff, so the refill does not dial it again at
    // once.
    static constexpr int64_t NO_BLOCK_SERVICE_BACKOFF_SEC = MISBEHAVE_BACKOFF_SEC;
    // A full pool's worth of peers (max_peers()) in a row disconnected at the
    // version for not offering the expected services, with no peer
    // handshaked, logs one WARN, and at most one per this interval
    // (note_no_block_service_drop).
    static constexpr int64_t NO_BLOCK_SERVICE_WARN_INTERVAL_SEC = 10 * 60;
private:
    uint64_t m_no_block_service_disconnects{0};
    // Such drops since a handshake last completed, counted while no peer is
    // handshaked; a completed handshake resets it.
    uint64_t m_unserved_no_block_service_drops{0};
    uint64_t m_no_block_service_warnings{0};
    int64_t  m_last_no_block_service_warn{0};
    // Dash Core g_initial_block_download_completed (protocol.cpp:12): false
    // until set_initial_block_download_completed() says the node has left its
    // initial block download.
    std::atomic<bool> m_initial_block_download_completed{false};
    std::set<std::string> m_protected_peer_keys;
    uint64_t m_cmpct_requests{0};          // getdata(MSG_CMPCT_BLOCK) sent
    uint64_t m_cmpct_reconstructed{0};     // bodies delivered via cmpctblock
    uint64_t m_cmpct_getblocktxn{0};       // getblocktxn sent
    uint64_t m_cmpct_fallbacks{0};         // full-block fallbacks
    uint64_t m_cmpct_rejected{0};          // InitData INVALID (malformed answer)
    uint64_t m_cmpct_unsolicited{0};       // cmpctblock we did not ask for: dropped
    uint64_t m_cmpct_gate_dropped{0};      // answered, but refused by the gate
    uint64_t m_bodies_unbound{0};          // bodies refused: merkle root mismatch
    // N1: tracked bodies latched SELF-BIND-FAULT (>= SELF_BIND_FAULT_PEERS
    // distinct asked peers answered with a body that does not bind).
    uint64_t m_self_bind_faults{0};
    // N1 (F3): `block` messages our codec could not decode (counted as answers).
    uint64_t m_bodies_undecodable{0};
    // N1: peers that answered with a non-binding body, proven wrong once a
    // body for the same header bound (dashcore BLOCK_MUTATED, Misbehaving 100).
    uint64_t m_unbound_blamed{0};
    // N1: distinct asked peers whose non-binding answer latches SELF-BIND-FAULT,
    // and the most answerers remembered per tracked body.
    static constexpr size_t SELF_BIND_FAULT_PEERS = 2;
    // Above POOL_PEERS_HARD_CAP, so a whole pool plus some churn fits; keys no
    // longer in the pool are pruned first. Should it still overflow, the slot
    // stops immediate re-asks and only backs off (answers_overflow), so an
    // unrecorded answerer can never look "fresh" for ever (verify R1).
    static constexpr size_t UNBOUND_FROM_CAP = 32;
    // The pool never holds more than POOL_PEERS_HARD_CAP peers, and a prune
    // keeps only held keys, so answers_overflow is unreachable while this
    // holds (verify round 3, V1: its fallback re-asks one peer).
    static_assert(UNBOUND_FROM_CAP > POOL_PEERS_HARD_CAP,
                  "every pool member must fit in a slot's answerer list");
    uint64_t m_misbehavior_disconnects{0};
    uint64_t m_misbehavior_spared{0};      // would disconnect, but protected / last peer
    // WARNING lines on the compact path are rate-limited: at most
    // CMPCT_WARN_BURST per CMPCT_WARN_WINDOW_SEC, the rest counted and
    // reported on the next line that gets through.
    static constexpr int     CMPCT_WARN_BURST = 10;
    static constexpr int64_t CMPCT_WARN_WINDOW_SEC = 60;
    int64_t  m_cmpct_warn_window{0};
    int      m_cmpct_warn_count{0};
    uint64_t m_cmpct_warn_suppressed{0};
    std::function<void(const std::string&, const RawMessage&)> m_write_tap;
    // dashd TipMayBeStale/SetTryNewOutboundPeer analog for the STATEFUL leg: a
    // bridging getmnlistd (fold / ondemand-mnlist) that the mn-ckpt lane has
    // found outstanding past its wall-clock re-ask grace. While set,
    // outbound_behind() is true so effective_max_peers() expands and refill/
    // rotation dials past the base pool to reach a peer that will answer —
    // exactly as dashd opens an extra OUTBOUND_FULL_RELAY when it falls behind.
    // Set/cleared every lane watchdog tick via note_stateful_stall(), so it
    // self-clears the moment the leg is served. Dial-count only.
    bool         m_stateful_stall{false};
    // The peer select_block_peer() last sent a block getdata to, so
    // request_block_tracked() arms the watchdog against the peer actually
    // asked (not an unrelated primary).
    std::string  m_last_requested_peer;
    // Dispatch cursor: the peer whose message is being handled RIGHT NOW.
    // Valid only inside handle(); this client is single-thread-confined to the
    // io_context (main_dash.cpp:1613), so this is a parameter, not shared state.
    PeerSession* m_active{nullptr};
    std::size_t m_max_peers{DEFAULT_POOL_PEERS};
    // Outbound dials issued but not yet resolved into connected()/connect_failed().
    // key -> issued-at. They hold a pool slot so a refill cannot over-dial, and
    // are reclaimed after DIAL_SLOT_TIMEOUT_SEC so a callback that never comes
    // cannot wedge the pool below target.
    std::map<std::string, int64_t> m_dialing;
    // Collapses the N-peer inv fan-in to one getdata. Bounded + expiring.
    InvDedup m_inv_dedup;

    /// Reclaim tx-pull slots whose getdata was never answered. Without this a
    /// peer that goes quiet after announcing permanently consumes the budget.
    void expire_tx_pulls(int64_t now)
    {
        for (auto it = m_tx_pull_inflight.begin(); it != m_tx_pull_inflight.end(); ) {
            if (now - it->second > TX_PULL_TIMEOUT_SEC) {
                // Kept answerable, once, inside the late window.
                if (now - it->second <= TX_PULL_LATE_WINDOW_SEC)
                    m_tx_pull_recent.emplace_back(it->first, it->second);
                it = m_tx_pull_inflight.erase(it);
                ++m_tx_pull_expired;
            } else {
                ++it;
            }
        }
        prune_tx_pull_recent(now);
    }

    /// Drop late-answer records past the window, then the oldest beyond the cap.
    /// Records enter in expiry order, which is not ask order, so the window is
    /// applied to every record, not just the front.
    void prune_tx_pull_recent(int64_t now)
    {
        m_tx_pull_recent.erase(
            std::remove_if(m_tx_pull_recent.begin(), m_tx_pull_recent.end(),
                           [now](const std::pair<uint256, int64_t>& r) {
                               return now - r.second > TX_PULL_LATE_WINDOW_SEC;
                           }),
            m_tx_pull_recent.end());
        while (m_tx_pull_recent.size() > tx_pull_recent_cap())
            m_tx_pull_recent.pop_front();
    }

    /// How a tx or dstx body relates to this node's own asks.
    enum class TxBodyAsk : uint8_t { asked, wanted, late, unsolicited };

    /// Classify a body BEFORE any slot is freed: matching after the free would
    /// make every answer look unasked. `alt` is the instance hash of a version-2
    /// asset unlock, which may have been asked by either hash. A late match
    /// spends its record: one answer per ask.
    TxBodyAsk classify_tx_body(const uint256& txid, const uint256* alt, int64_t now)
    {
        expire_tx_pulls(now);   // a slot past its timeout answers as late, not in time
        if (m_tx_pull_inflight.count(txid) || (alt && m_tx_pull_inflight.count(*alt)))
            return TxBodyAsk::asked;
        if (m_locked_tx_req.wanted(txid))
            return TxBodyAsk::wanted;
        for (auto it = m_tx_pull_recent.begin(); it != m_tx_pull_recent.end(); ++it) {
            if (it->first == txid || (alt && it->first == *alt)) {
                m_tx_pull_recent.erase(it);
                return TxBodyAsk::late;
            }
        }
        return TxBodyAsk::unsolicited;
    }

    /// Re-issue getdata for tx/dstx invs parked while a tip body was in flight
    /// (mempool-ingest-completeness). One pass per pool tick. The tip body
    /// ALWAYS keeps priority: nothing drains while a body is outstanding, and
    /// the loop bails the instant a body arrives mid-drain. Each retry rides
    /// the SAME inflight budget/cap and txid-keyed dedup as a first-time pull
    /// (the inv hash IS the txid for both lanes), and echoes the ANNOUNCED
    /// type so a DSTX is re-asked as MSG_DSTX. The getdata goes to a
    /// handshaked peer (tx relay is gossiped — any peer holding it in mempool
    /// serves it; a peer that lacks it answers notfound, which is benign and
    /// self-correcting, exactly like the block watchdog's cross-peer re-ask).
    void drain_tx_retry_busy(int64_t now)
    {
        if (m_tx_retry_busy.empty())    return;
        if (!m_pending_bodies.empty())  return;   // tip body still wins
        // A peer to ask: prefer the active session, else any handshaked peer.
        PeerSession* peer = (m_active && m_active->handshake.complete())
                            ? m_active : nullptr;
        if (!peer)
            for (auto& up : m_pool)
                if (up->handshake.complete()) { peer = up.get(); break; }
        if (!peer) return;   // no one to ask yet — keep the queue for next tick
        expire_tx_pulls(now);
        while (!m_tx_retry_busy.empty())
        {
            if (!m_pending_bodies.empty()) break;                 // a body arrived
            if (m_tx_pull_inflight.size() >= m_tx_pull_inflight_cap) break;  // budget
            const TxRetry r = m_tx_retry_busy.front();
            m_tx_retry_busy.pop_front();
            if (m_tx_pull_inflight.count(r.hash)) continue;       // already in flight
            m_tx_pull_inflight.emplace(r.hash, now);
            const bool is_dstx = (r.type == static_cast<uint32_t>(inventory_type::dstx));
            if (is_dstx) ++m_dstx_pull_sent; else ++m_tx_pull_sent;
            ++m_tx_retry_drained;
            auto getdata_msg = message_getdata::make_raw(
                {inventory_type(static_cast<inventory_type::inv_type>(r.type), r.hash)});
            peer->write(getdata_msg);
        }
    }

    /// Locked-tx lane (locked_tx_request.hpp), one pass per pool tick: the
    /// getdata(MSG_TX) for the txs of verified locks we hold without the tx.
    /// Rides the tx-pull lane's rules: strict tip-body priority (nothing goes
    /// out while a tracked body is outstanding) and only while the tx pull is
    /// armed; the tx comes back through the `tx` handler into normal
    /// admission. Its own bounds (per peer, in total, retry interval, max
    /// attempts) keep it off the general tx budget.
    void service_locked_tx_requests(int64_t now)
    {
        if (m_locked_tx_req.tracked() == 0) return;
        if (!m_tx_pull_enabled) return;
        if (!m_pending_bodies.empty()) return;   // tip body still wins
        std::vector<std::string> peers;
        peers.reserve(m_pool.size());
        for (const auto& up : m_pool)
            if (up->handshake.complete() && up->disconnect_reason.empty())
                peers.push_back(up->key);
        const auto before = m_locked_tx_req.counters().gave_up;
        for (const auto& a : m_locked_tx_req.tick(now, peers, m_locked_tx_wanted)) {
            PeerSession* peer = find_peer(a.peer);
            if (peer == nullptr) {
                m_locked_tx_req.on_peer_gone(a.peer);
                continue;
            }
            ++m_locked_tx_getdata;
            auto getdata_msg = message_getdata::make_raw(
                {inventory_type(inventory_type::tx, a.txid)});
            peer->write(getdata_msg);
        }
        if (const auto n = m_locked_tx_req.counters().gave_up - before)
            LOG_INFO << "[" << m_chain_label << "] locked tx: no peer delivered " << n
                     << " tx(s) after " << m_locked_tx_req.limits().max_attempts
                     << " asks each; no longer asking (the locks stay held)";
    }
    LockedTxRequester                   m_locked_tx_req;
    std::function<bool(const uint256&)> m_locked_tx_wanted;
    uint64_t                            m_locked_tx_getdata{0};

    // ── MEMPOOL INGEST (phase 1): the MSG_TX pull ────────────────────────
    // The whole reason every embedded template is EMPTY. inv_type_is_pulled()
    // admits quorum_final_commitment and clsig only, so a peer's inv(MSG_TX)
    // was dropped without a getdata, the `tx` handler below never fired, and
    // Mempool::add_tx was unreachable FROM THE NETWORK. Everything downstream
    // of that handler already exists (#1110).
    //
    // Not simply added to inv_type_is_pulled: tx invs arrive orders of
    // magnitude more often than blocks or clsigs, so an unbudgeted pull lets
    // a peer make us getdata-flood ourselves. This lane is therefore:
    //   * OPT-IN                (m_tx_pull_enabled, --embedded-mempool-ingest)
    //   * BUDGETED              (m_tx_pull_inflight_cap outstanding at once)
    //   * STRICTLY LOWER PRIORITY than the tip body — no tx getdata is issued
    //     while a tracked block body is outstanding, the same invariant the
    //     bulk-fetch lane observes.
    // In-flight slots expire on their own (TX_PULL_TIMEOUT_SEC) so a peer that
    // answers a getdata with silence cannot wedge the budget.
    static constexpr int64_t TX_PULL_TIMEOUT_SEC = 60;
    bool     m_tx_pull_enabled{false};
    // BLS-verified isdlock lane (--embedded-ingest-isdlock): OPT-IN. The
    // getdata itself is NOT gated (the #1230 fee-only-safe new_islock lane
    // rides every received isdlock); OFF only means the handler does not
    // forward to the BLS-verified new_isdlock lane. No budget needed: dashd
    // announces at most one isdlock per locked tx, orders of magnitude rarer
    // than MSG_TX, and the payload is bounded at decode (MAX_ISDLOCK_INPUTS).
    bool     m_isdlock_pull_enabled{false};
    // ── LOCK DRAIN: the InstantSend locks of a peer's pool ───────────────
    // Locks are announced once, when they form. Dash Core re-serves the
    // ISDLOCK invs of its pool only in reply to `mempool`
    // (net_processing.cpp:6635-6673@v24.0.5: an inv per pool tx, an ISDLOCK
    // inv for each locked one, then its best ChainLock's inv at :6668-6673),
    // so a node that starts with no locks knows none of the earlier ones. The
    // reply lists pool txs only (:6636-6665): a lock whose tx is in a block
    // is not in it.
    // The drain sends `mempool` to up to LOCK_DRAIN_PEERS peers, one at a
    // time, and from the reply takes the isdlock invs only:
    //   * a peer is asked only when it offers NODE_BLOOM: Dash Core answers
    //     `mempool` only then and otherwise disconnects the asking peer
    //     (net_processing.cpp:5444-5455@v24.0.5). Among those, peers at the
    //     best height come first, then Dash Core peers, then full
    //     (NODE_NETWORK) ones (lock_drain_rank), once LOCK_DRAIN_SETTLE_SEC
    //     have passed since the first handshake or LOCK_DRAIN_SETTLE_PEERS
    //     peers are handshaked, and once the lock checker is ready
    //     (set_lock_drain_ready_fn: the signing quorums loaded, the header
    //     tip synced), so the locks of the reply are verified when they
    //     arrive; LOCK_DRAIN_READY_WAIT_SEC after the first handshake the
    //     drain starts in any case;
    //   * while the drain is open on a peer, its tx and dstx invs are not
    //     pulled and take no dedup slot, so the pool stays fed by relay only;
    //     its isdlock invs are asked for in one getdata per inv message, at
    //     most LOCK_DRAIN_MAX_LOCKS per drain, each at most once across the
    //     drains and never one relay has asked for (lock_drain_take). These
    //     asks are kept apart from the relay dedup (InvDedup), so a large
    //     reply evicts none of its entries; every other inv type is handled
    //     as always;
    //   * the drain stays open until its reply has come and ended. A ping
    //     goes right after `mempool`: Dash Core reads a peer's messages in
    //     order and holds the next one while that peer's getdata requests are
    //     being served (net_processing.cpp:5899-5915@v24.0.5), sending
    //     relayed tx invs meanwhile, so its pong marks that `mempool` has been
    //     read. The reply starts with the first inv after that pong carrying a
    //     tx, dstx or clsig inv, and the drain closes once LOCK_DRAIN_TAIL_SEC
    //     have passed since then and LOCK_DRAIN_QUIET_SEC since the last inv
    //     carrying tx or dstx invs (lock_drain_open). Dash Core sends tx invs
    //     to an inbound peer only at its inv trickle, 5 s apart on average
    //     (net_processing.cpp:187, :6617-6620), and the whole reply in one
    //     trickle; the tail covers a first marker that is not the reply (a
    //     ChainLock relayed meanwhile). LOCK_DRAIN_CAP_SEC after the request
    //     the drain closes whether or not a reply came;
    //   * a drain counts once it closes with the peer connected; a peer that
    //     leaves first frees the slot for another, at most
    //     LOCK_DRAIN_MAX_ATTEMPTS requests per process. When a drain ends,
    //     its isdlocks not delivered yet may be asked for by the next one;
    //   * an isdlock the drain asked for reaches the isdlock handler like any
    //     other, marked as drained (IsdLockEvent::from_drain): the maintainer
    //     adopts it but never asks peers for its tx, also not when a block
    //     holding the tx later leaves the active chain.
    // OFF by default; main_dash arms it with the MSG_TX pull, which sends no
    // other `mempool`.
public:
    static constexpr int64_t  LOCK_DRAIN_TAIL_SEC     = 30;
    static constexpr int64_t  LOCK_DRAIN_QUIET_SEC    = 3;
    static constexpr int64_t  LOCK_DRAIN_CAP_SEC      = 600;
    static constexpr int64_t  LOCK_DRAIN_SETTLE_SEC   = 10;
    static constexpr int64_t  LOCK_DRAIN_READY_WAIT_SEC = 600;
    static constexpr size_t   LOCK_DRAIN_SETTLE_PEERS = 3;
    static constexpr size_t   LOCK_DRAIN_PEERS        = 2;
    static constexpr size_t   LOCK_DRAIN_MAX_ATTEMPTS = 4;
    static constexpr uint64_t LOCK_DRAIN_MAX_LOCKS    = 50'000;   // Dash Core MAX_INV_SZ (net.h:76)
    static constexpr uint32_t LOCK_DRAIN_SYNC_SLACK   = 3;        // blocks behind the best peer height
    static constexpr uint64_t NODE_BLOOM              = 1u << 2;
    // A tx or dstx inv the drain did not pull is watched this long for the
    // same txid from another peer (announced or received); at most
    // LOCK_DRAIN_WATCH_CAP watched at once.
    static constexpr int64_t  LOCK_DRAIN_WATCH_SEC    = 60;
    static constexpr size_t   LOCK_DRAIN_WATCH_CAP    = 50'000;
private:
    bool     m_lock_drain_enabled{false};
    std::function<bool()> m_lock_drain_ready_fn;   // the lock checker is ready; unset = ready
    int64_t  m_first_handshake_at{0};
    size_t   m_lock_drains_done{0};      // drains closed with the peer connected
    size_t   m_lock_drain_attempts{0};   // `mempool` requests sent by the drain
    std::set<std::string> m_lock_drain_asked;   // peers asked (at most MAX_ATTEMPTS keys)
    // isdlock invs a drain asked for (delivered, or pending on an open drain);
    // cleared once no drain can start any more.
    std::set<uint256> m_lock_drain_known;
    uint64_t m_lock_drain_pulled{0};     // isdlock invs asked for under a drain, in all
    uint64_t m_lock_drain_delivered{0};  // of those, arrived
    uint64_t m_lock_drain_tx_skipped{0}; // tx + dstx invs not pulled under a drain, in all
    // The watch on those (LOCK_DRAIN_WATCH_SEC): oldest first.
    std::deque<std::pair<int64_t, uint256>> m_lock_drain_watch;
    std::set<uint256> m_lock_drain_watched;
    uint64_t m_lock_drain_skipped_seen{0};      // later announced by another peer, or received
    uint64_t m_lock_drain_skipped_unseen{0};    // neither within LOCK_DRAIN_WATCH_SEC
    uint64_t m_lock_drain_skipped_unwatched{0}; // past LOCK_DRAIN_WATCH_CAP
    // DSTX (CoinJoin broadcast tx) lane (--embedded-ingest-dstx): OPT-IN,
    // and — unlike isdlock — the GETDATA ITSELF is gated: a DSTX has no
    // fee-only-safe unconditional consumer (its whole effect is putting a
    // zero-fee tx INTO templates at top priority), so off-flag there is no
    // reason to spend bandwidth. The pull rides the SAME budget/inflight
    // machinery as MSG_TX (the DSTX inv hash IS the plain txid,
    // net_processing.cpp:2567, so the txid-keyed slots are correct).
    bool     m_dstx_pull_enabled{false};
    uint64_t m_dstx_inv_seen{0};     // inv(MSG_DSTX) admitted by the dedup
    uint64_t m_dstx_pull_sent{0};    // getdata(MSG_DSTX) issued
    uint64_t m_dstx_received{0};     // dstx bodies that arrived
    // E-SUPERBLOCK governance sourcing lane (--embedded-govsync observe-only OR
    // --embedded-superblock): OPT-IN, and — like DSTX — the GETDATA ITSELF is
    // gated. A governance inv is otherwise inert: without the pull the
    // govobj/govobjvote handlers never fire and the GovernanceStore stays
    // empty, so a superblock height can never be served daemonlessly. OFF by
    // default => the inv answer is not pulled, the store stays inert, AND the
    // govsync(nProp=0) coverage prime is not emitted at all — the verack handler
    // gates it on m_gov_pull_enabled, so the default-OFF wire is byte-identical
    // to the pre-feature node (no unanswered off-arm request). ARMED, the prime
    // is emitted per session from the verack handler beside getsporks — each
    // handshaked peer asked EXACTLY ONCE per expiry window (send_govsync_prime_to,
    // below) because dashd PUNISHES a repeated full govsync with Misbehaving(20).
    bool     m_gov_pull_enabled{false};
    uint64_t m_gov_inv_offered{0};   // inv(gov) SEEN on the wire, pre-dedup
    uint64_t m_gov_inv_seen{0};      // inv(gov) admitted by the dedup (armed)
    uint64_t m_gov_pull_sent{0};     // getdata(gov) invs issued (batched)
    // E-SUPERBLOCK govsync PRIME bookkeeping: peer_key -> wall-seconds of the
    // last full govsync(nProp=0) we sent that peer. Enforces the EXACTLY-ONCE-
    // per-peer-per-window discipline (routing class 3): a repeated full govsync
    // inside dashd's per-request fulfilled window draws Misbehaving(20) in
    // CGovernanceManager::SyncObjects, so send_govsync_prime() skips any peer
    // whose recorded time is within m_govsync_reprime_secs. Mirrors dashcore's
    // own netfulfilledman HasFulfilledRequest("governance-sync") gate.
    std::map<std::string, int64_t> m_govsync_primed;   // peer_key -> primed-at
    // dashd mainnet fulfilled-request expiry is exactly 3600 s; re-asking AT the
    // edge risks Misbehaving(20), so the window carries the same 60 s margin as
    // the vote-sync window.
    int64_t  m_govsync_reprime_secs{3660};
    // E-SUPERBLOCK per-object vote sync bookkeeping: (peer_key, object) ->
    // wall-seconds of the last vote-sync request. Dash Core v24 tracks a
    // per-object vote sync as a fulfilled request ("govsync-votes-<hash>",
    // net_governance.cpp:116-133) and answers a repeat inside
    // nFulfilledRequestExpireTime with Misbehaving(20): mainnet 1 h, testnet/
    // devnet/regtest 5 min (chainparams.cpp). Default = the mainnet window
    // (+ margin); main_dash lowers it on testnet.
    std::map<std::pair<std::string, uint256>, int64_t> m_govsync_votes_sent;
    int64_t  m_govsync_votes_resync_secs{3660};
    uint64_t m_govsync_votes_skipped{0};               // window-suppressed re-asks
    // E-SUPERBLOCK govsync COVERAGE PROOF (R5 input). A peer covers the
    // governance view only once it has ANSWERED our nProp=0 prime: Dash Core
    // pushes SYNCSTATUSCOUNT(MASTERNODE_SYNC_GOVOBJ, n) and then relays the n
    // object invs (net_governance.cpp:144-153). A pruned / -disablegovernance /
    // not-yet-synced dashd returns before answering (net_governance.cpp:86-91)
    // — so "requested" proves nothing. Covered <=> ssc(GOVOBJ) received since
    // the latest prime AND the peer has announced >= n objects on this
    // connection (its inv-known filter suppresses re-announcing ones it already
    // sent us, so the count is per connection) AND every object it announced
    // has been received.
    struct GovPeerSync {
        bool    primed{false};
        bool    ssc{false};
        int32_t ssc_count{-1};
        bool    covered{false};
        bool    overflow{false};       // announced past the per-peer caps: this
                                       // connection can never cover (MED-B)
        std::set<uint256> announced;   // object invs this peer announced (connection)
        std::set<uint256> pending;     // ...of which not yet received
    };
    std::map<std::string, GovPeerSync> m_gov_peer;
    std::function<void(const std::string&, bool)> m_on_govsync_coverage;
    // Per-(type, hash) governance pull state: ONE request in flight, every
    // announcer remembered, timed-out requests retried from another announcer.
    using GovKey = std::pair<uint32_t, uint256>;
    struct GovInflight {
        std::string           peer;      // asked
        int64_t               at{0};     // asked-at (0 = retry now)
        int64_t               created{0};
        std::set<std::string> tried;      // <= GOV_ANNOUNCERS_CAP
        std::set<std::string> announcers; // <= GOV_ANNOUNCERS_CAP
    };
    std::map<GovKey, GovInflight> m_gov_inflight;
    // Deadline queue (asked-at, key) in non-decreasing order — the pool tick
    // pops only what has timed out instead of walking the whole map. Stale
    // records (the entry was re-asked or is gone) are skipped on pop.
    std::deque<std::pair<int64_t, GovKey>> m_gov_inflight_order;
    std::map<std::string, size_t> m_gov_inflight_per_peer;   // asked-peer -> entries
    std::set<GovKey>   m_gov_received;
    std::deque<GovKey> m_gov_received_order;
    uint64_t m_gov_objects_received_total{0};   // session: any object ever received
    int64_t  m_gov_pull_timeout_secs{20};
    int64_t  m_gov_pull_giveup_secs{600};
    uint64_t m_gov_pull_retried{0};
    uint64_t m_gov_pull_exhausted{0};
    uint64_t m_gov_pull_capped{0};
    size_t   m_gov_getdata_chunk{50000};        // Dash Core MAX_INV_SZ
    // MED-B bounds, sized to the real network with headroom: mainnet carries a
    // few hundred governance objects and a per-trigger vote sync of a few
    // thousand votes; a hostile peer cannot grow any of these past the caps.
    static constexpr size_t GOV_RECEIVED_CAP          = 131072;
    static constexpr size_t GOV_INFLIGHT_CAP          = 50000;
    static constexpr size_t GOV_INFLIGHT_PER_PEER_CAP = 20000;
    static constexpr size_t GOV_ANNOUNCERS_CAP        = 16;
    static constexpr size_t GOV_ANNOUNCED_CAP         = 8192;
    static constexpr size_t GOV_PENDING_CAP           = 4096;
    static constexpr size_t GOV_TICK_BUDGET           = 8192;   // deadline pops per tick
    size_t   m_tx_pull_inflight_cap{64};
    std::map<uint256, int64_t> m_tx_pull_inflight;   // txid -> requested-at
    uint64_t m_tx_inv_offered{0};    // inv(MSG_TX) SEEN on the wire, pre-dedup
    uint64_t m_tx_inv_seen{0};       // inv(MSG_TX) admitted by the dedup
    uint64_t m_tx_pull_sent{0};      // getdata(MSG_TX) issued
    uint64_t m_tx_pull_skipped_budget{0};
    uint64_t m_tx_pull_skipped_busy{0};
    uint64_t m_tx_received{0};       // tx bodies that arrived
    uint64_t m_tx_pull_expired{0};   // getdata that never got an answer

    // ── Asked-for bodies only ────────────────────────────────────────────
    // A tx or dstx body is passed on only when this node asked for it
    // (classify_tx_body). An ask whose slot expired stays answerable, once,
    // until TX_PULL_LATE_WINDOW_SEC (the InvDedup TTL) after it was sent. A
    // slot holds an unanswered ask for more than TX_PULL_TIMEOUT_SEC before
    // it expires, so beside its own ask in flight one slot leaves at most
    // WINDOW / TIMEOUT - 1 expired asks inside the window: asks in flight plus
    // records stay within m_tx_pull_inflight_cap * WINDOW / TIMEOUT (640 at
    // the default cap of 64). The record cap is that bound less the slots
    // (tx_pull_recent_cap). The records go with the slots when the pull is
    // switched off. A notfound frees no slot and adds no record.
    static constexpr int64_t TX_PULL_LATE_WINDOW_SEC = InvDedup::DEFAULT_TTL_SEC;
    static_assert(TX_PULL_LATE_WINDOW_SEC % TX_PULL_TIMEOUT_SEC == 0,
                  "the record bound counts whole slot timeouts per window");
    std::deque<std::pair<uint256, int64_t>> m_tx_pull_recent;   // (hash, requested-at)
    uint64_t m_tx_unsolicited{0};    // tx bodies dropped: not asked for
    uint64_t m_tx_late{0};           // tx bodies taken as a late answer
    uint64_t m_dstx_unsolicited{0};  // dstx bodies dropped: not asked for
    uint64_t m_dstx_late{0};         // dstx bodies taken as a late answer

    // ── Tip-body-busy retry queue (mempool-ingest-completeness) ──────────
    // A tx/dstx inv admitted by InvDedup but then SKIPPED because a tip body
    // was in flight is parked here — NOT dropped. InvDedup holds the (type,
    // hash) for its 600 s TTL, so a re-announcement from any other peer is
    // suppressed and the tx would otherwise be stranded until the entry ages
    // out (by which time it is usually already mined). When the tip body
    // clears, drain_tx_retry_busy() re-issues the getdata, recovering the
    // ~2 % of invs this window costs. Bounded FIFO: a sustained body-in-flight
    // burst drops the OLDEST parked inv, never grows unbounded. Dormant unless
    // the owning lane (m_tx_pull_enabled / m_dstx_pull_enabled) is armed — the
    // park site is downstream of the is_tx/is_dstx flag gate — so a
    // default-configured node parks nothing and its wire is byte-identical.
    struct TxRetry { uint32_t type; uint256 hash; };
    std::deque<TxRetry> m_tx_retry_busy;
    size_t   m_tx_retry_busy_cap{256};
    uint64_t m_tx_retry_requeued{0};   // invs parked while a tip body was busy
    uint64_t m_tx_retry_drained{0};    // parked invs later re-issued as getdata

    // ── SPORK listener (state + telemetry ONLY — nothing gates on it) ────
    // Seeded with the assume-active mainnet defaults (7/7 active, matching
    // dashd's hardened mainnet spork values), refined by VERIFIED spork
    // messages from peers. Verification key defaults to the mainnet spork key
    // ID from dashd chainparams; overridable only by the test seam below.
    SporkState m_spork_state;
    std::array<uint8_t, 20> m_spork_pubkey_id{MAINNET_SPORK_PUBKEY_ID};
    // IS/CL mining-safety hold seam (set_spork_change_callback): fired on the
    // io thread whenever a verified spork applies, so the hold's spork2+spork3
    // arm-bit is recomputed on the SAME thread that owns m_spork_state.
    std::function<void()> m_spork_change_cb;

    // ── Lost-body watchdog state (see BODY_REREQUEST_* above) ────────────
    // One slot per tracked outstanding getdata(block); disarmed by the block
    // handler on receipt (from ANY peer), serviced by the pool tick.
    struct PendingBody
    {
        uint256     hash;
        int64_t     first_req{0};
        int64_t     last_req{0};
        int         rerequests{0};
        std::string last_peer;    // don't re-ask the peer that just failed us
        // dashd BLOCK_STALLING_TIMEOUT: fast first retry, doubling per stall,
        // reset to INIT whenever the slot is (re)assigned to a fresh peer.
        int64_t     stall_timeout{BODY_STALL_TIMEOUT_INIT};
        // Consecutive stall-driven re-requests since the last staller eviction;
        // at BODY_REREQUEST_MAX the blamed peer is disconnected to churn the set.
        int         stalls_since_evict{0};
        // Stallers disconnected to recover THIS body (per-slot telemetry).
        int         evictions{0};
        // dashd nStallingSince (net_processing.cpp FindNextBlocksToDownload):
        // this slot is the FRONT-OF-DOWNLOAD-WINDOW body — the mn-checkpoint
        // fold cursor, whose slow carrier gates the whole ordered fold because
        // apply_block cannot cross the hole it leaves. A HOL slot's carrier is
        // disconnected on its FIRST stall and the body re-homed to the fastest
        // deliverer, instead of waiting BODY_REREQUEST_MAX round-robin rotations
        // like an ordinary buffered-ahead slot.
        bool        hol{false};
        // N1: distinct peers that answered OUR ask for this body with one that
        // does not bind to its header merkle root. An answer is not a stall:
        // the fault may be ours (a txid or codec we do not compute like Dash
        // Core), so nobody is blamed until a body for this header binds.
        std::vector<std::string> unbound_from;
        // N1: the carrier answered with a non-binding body and nobody was
        // re-asked yet: the next watchdog pass is not a stall.
        bool        carrier_answered{false};
        // N1 (R1): an answerer could not be recorded (unbound_from full even
        // after pruning departed peers). From then on: no immediate re-ask,
        // and every watchdog re-ask doubles the window.
        bool        answers_overflow{false};
        // N1: SELF-BIND-FAULT latched for this body (SELF_BIND_FAULT_PEERS
        // distinct asked peers, or the whole smaller pool, answered with
        // bodies that do not bind or decode): a loud alert, and no deferred
        // blame when a body later binds. Answerers are never evicted for this
        // body latched or not; re-asks back off once every peer has answered.
        // Cleared with the slot when a body binds.
        bool        self_bind_fault{false};
    };
    std::vector<PendingBody> m_pending_bodies;
    uint64_t m_body_rerequests_total{0};
    // Stalling peers disconnected to keep a needed body from wedging the lane
    // (dashd disconnect-on-stall). Surfaced as body_stall_evictions.
    uint64_t m_body_stall_evictions{0};

    // ── dashd nStallingSince: head-of-line (front-of-window) staller state ──
    // The mn-checkpoint fold is forward-CONTIGUOUS: the body at the cursor
    // (m_next) gates the WHOLE ordered fold even while up to kWindow-1 later
    // bodies buffer ahead. dashd arms its stall timer against the carrier of
    // the FIRST in-flight block ONLY (net_processing.cpp:1482-1494 nodeStaller),
    // disconnects it on a 2s adaptive timeout, and FindNextBlocksToDownload
    // reassigns the block to another peer. We mirror that: the lane tags ONE
    // block as head-of-line (m_hol_hash) via request_head_of_line(); a HOL stall
    // disconnects that carrier on the FIRST stall and re-homes JUST that block to
    // the fastest-delivering peer. Exactly one HOL slot at a time.
    uint256     m_hol_hash;               // current head-of-line block (null = none)
    uint64_t    m_hol_disconnects{0};     // carriers disconnected for a HOL stall
    uint64_t    m_hol_rehomes{0};         // HOL bodies re-homed to a faster peer
    std::string m_hol_last_rehome_target; // key of the last HOL re-home carrier
    // dashd PeerTally.blocks (the FindNextBlocksToDownload "fastest deliverer"
    // rank source): count of bodies each ADDRESS has actually delivered, keyed
    // by addr:port so the rank survives a PeerSession churn / reconnect.
    // Incremented on body receipt; fastest_bulk_peer() ranks the HOL re-home on
    // it. A blind analog of replay_bulk_fetch.hpp's PeerTally for the live path.
    std::map<std::string, uint64_t> m_peer_bodies_delivered;

    // ── tip-body announcer routing (#1082 pool + #1094 body-first) ───────
    // A block `inv` names a peer that HOLDS the block. The tip-body getdata
    // (and the getheaders that must precede its connect) is fetched from THAT
    // peer — not from an arbitrary primary that, on a WARM node, may be behind
    // or wedged and silently never delivers (no notfound, so the watchdog just
    // exhausts). This mirrors the qfcommit/clsig pull, which already asks the
    // announcer. Bounded FIFO; the announcer is resolved LIVE (never a cached
    // pointer), so pool churn just falls back to the primary.
    struct BlockAnnouncer { uint256 hash; std::string key; };
    std::vector<BlockAnnouncer> m_block_announcers;
    static constexpr std::size_t ANNOUNCER_CAP = 64;

    // ── tip-body fan-out (tip_body_fanout.hpp) ───────────────────────────
    // A new tip body is asked from up to K peers at once besides the
    // announcer; the first body that binds is folded, later copies are
    // dropped before the ingest legs. K = 0 (--coin-p2p-tip-body-fanout 0)
    // leaves every path below unused.
    dash::coin::TipBodyFanoutLedger<uint256> m_tip_fanout;
    int m_tip_fanout_global_cap{dash::coin::kTipBodyFanoutGlobalCap};
    // Peers known to hold a block: every block inv (recorded before the inv
    // fan-in collapse below keeps only the first) and the peer that sent it
    // as the last header of a batch. Bounded FIFO of hashes; each list is
    // bounded by the pool cap.
    struct BlockHolders { uint256 hash; std::vector<std::string> keys; };
    std::deque<BlockHolders> m_block_holders;
    static constexpr std::size_t BLOCK_HOLDERS_CAP = 64;
    uint64_t m_tip_fanout_started{0};     // tip bodies the lane took on
    uint64_t m_tip_fanout_requests{0};    // fan-out getdata(MSG_BLOCK) sent
    uint64_t m_tip_fanout_wins{0};        // first bodies that came from a fan-out peer
    uint64_t m_tip_fanout_duplicates{0};  // later copies dropped before the ingest legs
    uint64_t m_tip_fanout_capped{0};      // fan-out sends held back by the global cap
    uint64_t m_tip_fanout_reports{0};     // latency lines written
    uint64_t m_tip_fanout_reasks{0};      // peers asked once more after they announced the block
public:
    /// The values of the last latency line (KATs and the status page).
    struct TipBodyReport
    {
        uint256     hash;
        uint32_t    height{0};
        int64_t     header_to_body_ms{-1};      // -1 = no body
        int64_t     body_to_template_ms{-1};    // -1 = no template seen
        int64_t     header_to_template_ms{-1};
        bool        won{false};
        bool        won_compact{false};
        std::string won_peer;
        bool        won_by_fanout{false};
        int         fanout_sent{0};
        uint32_t    duplicates{0};
    };
private:
    TipBodyReport m_last_tip_report;
    // Monotonic milliseconds for the fan-out ledger and its latency line.
    // Same clock as arrival_now_ms(); a test may substitute its own.
    std::function<int64_t()> m_now_ms_fn{[] { return arrival_now_ms(); }};

    std::unique_ptr<core::Timer> m_reconnect_timer;
    // ONE repeating tick for the whole pool (liveness, handshake deadlines,
    // dial-slot reclamation, status log). Per-peer STATE stays per-peer.
    std::unique_ptr<core::Timer> m_pool_timer;
    time_t m_pool_tick_sec{POOL_TICK_SEC};
    // Keepalive thresholds STAMPED onto every PeerSession at attach. The client
    // holds the configuration; each peer evaluates its own copy against its own
    // timestamps. Overridable only by set_keepalive_for_test().
    time_t m_ping_interval_sec{PING_INTERVAL_SEC};
    time_t m_peer_timeout_sec{PEER_TIMEOUT_SEC};
    DialPlan m_dial_plan;
    bool m_reconnect_enabled = false;
    std::string m_chain_label = "COIN-P2P";

    // Wall-clock source for EVERY deadline this client evaluates: handshake
    // deadlines, the ping/unanswered-ping policy, dial-slot reclamation.
    // Default is the steady clock; tests inject a fake one (same seam shape as
    // CoinStateMaintainer::set_now_fn).
    std::function<int64_t()> m_now_fn{[]() {
        return std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }};

    int64_t m_last_status_log{0};
    uint64_t m_sessions_started{0};
    // #940 D-EMB.940 dial-reachability observability. io_context-thread writes
    // (connect_failed / attach_peer), benign racy reads from the web hook --
    // same measurement posture as m_sessions_started above.
    uint64_t m_dial_failures{0};
    int64_t  m_last_dial_failed_unix{0};
    int64_t  m_last_dial_ok_unix{0};
    uint64_t m_sessions_lost{0};
    // Keepalive tallies of sessions already torn down. Folded into the
    // pool-wide pings_sent()/pongs_matched() so a reaped peer's evidence is not
    // erased by the reaping.
    uint64_t m_retired_pings_sent{0};
    uint64_t m_retired_pongs_matched{0};
    // Highest peer-advertised height seen across the WHOLE pool. The height
    // callback drives a sync-progress gauge, so it is fed monotonically: a
    // lagging pool member must not be able to walk the target backwards.
    uint32_t m_best_peer_height{0};

    // E2+ seams (callbacks, all optional)
    using AddrCallback = std::function<void(const std::vector<NetService>&)>;
    AddrCallback m_addr_callback;
    /// #154 k-inflight-live gate: reads the mn-checkpoint lane's CURRENTLY
    /// PENDING fold target (hex), or "" when no fold is pending. Wired by
    /// main_dash to MnCheckpointLane::pending_snapshot_hash_hex(). Used ONLY to
    /// gate the getmnlistd slot-tracker bookkeeping so a member-sourcing reply
    /// for a different target cannot clear the mn-ckpt slots. Flag-guarded at
    /// the call site; unset => the gate reads "" and the hook never fires.
    std::function<std::string()> m_active_fold_target_fn;
    using PeerHeightCallback = std::function<void(uint32_t)>;
    PeerHeightCallback m_on_peer_height;
    using HandshakeCallback = std::function<void()>;
    HandshakeCallback m_on_handshake_complete;
    // E-SUPERBLOCK R5 coverage REPORTING seam (NOT a drive hook): fired with a
    // peer_key the moment the verack handler ACTUALLY primed that peer (the
    // helper returned true — window-skips never fire it). The driver is the
    // already-ported verack handshake-complete point; this only transports the
    // primed key to GovSyncStatus (owned by CoinStateMaintainer, outside this
    // class), so an already-primed peer never re-arms the quiescence window.
    std::function<void(const std::string&)> m_on_govsync_primed;
    // Peer lifecycle seams for the DASH-isolated CoinPeerManager scoring feed
    // (coin/coin_peer_manager.hpp). Fired with the peer's "host:port" key so the
    // manager can score connects/disconnects and persist anchors. Both optional;
    // unset on the legacy single-peer --coin-p2p-connect path (no behaviour change).
    // m_on_peer_connected fires when the peer's handshake completes (verack),
    // m_on_peer_disconnected when any session is removed.
    using PeerLifecycleCallback = std::function<void(const NetService&)>;
    PeerLifecycleCallback m_on_peer_connected;
    PeerLifecycleCallback m_on_peer_disconnected;
    // #940: fired when an OUTBOUND DIAL fails before the socket comes up (the
    // core Factory could not connect/resolve the target). Distinct from
    // m_on_peer_disconnected, which only fires AFTER a socket was established —
    // a dial that dies at ECONNREFUSED/ETIMEDOUT never reaches that seam. Feeds
    // the CoinPeerManager scorer so dead targets are penalised instead of
    // re-selected forever. Optional; unset on the legacy single-peer path.
    PeerLifecycleCallback m_on_dial_failed;

    // HISTORICAL mnlistdiff DEMUX: consumes full base=ZERO snapshots at OLD
    // blocks — requested by QuorumMemberSource (quorum work blocks) and by
    // MnCheckpointLane (per-height PoSe fold points) — BEFORE they reach the
    // tip-SML maintainer, which treats any ZERO-base diff as a full snapshot
    // and would overwrite the LIVE tip SML to that historical block. See
    // historical_sml.hpp for the chain semantics (non-short-circuiting: two
    // consumers may legitimately await the same block hash). No filters
    // registered => every diff falls through to the tip feed, as before.
    using MnListDiffFilter = HistoricalMnListDiffDemux::Filter;
    HistoricalMnListDiffDemux m_historical_mnlistdiff_demux;

    // Every getmnlistd we write for the tip feed (AskPurpose::Tip) is
    // recorded here as (target, peer asked), so a tip mnlistdiff reply can be
    // classified as solicited or not (tip_mnlist_ask_book.hpp). Each send
    // site passes the peer the message actually went to. A historical ask
    // (AskPurpose::Historical) is not recorded: a copy of its reply that
    // reaches the tip feed is unsolicited.
    dash::coin::TipMnlistAskBook m_tip_ask_book;
    void note_getmnlistd_ask(dash::coin::AskPurpose purpose, const uint256& target,
                             const std::string& peer_key)
    {
        if (purpose != dash::coin::AskPurpose::Tip) return;
        m_tip_ask_book.note_ask(target, peer_key, tip_ask_now_sec());
    }
    // The context of the tip diff being handled: set in the mnlistdiff
    // handler just before the tip feed runs and reset right after it, so it
    // is valid only for the duration of new_mnlistdiff.happened().
    std::optional<dash::coin::TipDiffContext> m_tip_diff_ctx;
    int64_t tip_ask_now_sec() const { return m_now_ms_fn() / 1000; }

    // DIP-24 qrinfo consumers. Unlike mnlistdiff there is no tip-feed hazard
    // (nothing else consumes qrinfo, so nothing can be corrupted by a stray
    // reply); this is a plain additive fan-out, and no registered consumer
    // means a received qrinfo is logged and dropped.
    using QrInfoConsumer = std::function<void(const vendor::CQuorumRotationInfo&)>;
    std::vector<QrInfoConsumer> m_qrinfo_consumers;

    // ── W2 replay bulk-fetch demux seams (replay_bulk_fetch.hpp) ─────────
    // Registered ONLY under --replay-bulk; unset (the default and every
    // released posture) both are null and the handlers below behave
    // byte-identically to before.
    //
    //   * headers filter: a `headers` batch CLAIMED by the genesis→anchor
    //     backfill walker is consumed BEFORE the new_headers event — the main
    //     HeaderChain must never see pre-anchor batches (they orphan-reject
    //     and pollute the CP2 accepted==0 diagnostic), and the tip lane's
    //     header ingest must never be re-pointed at 2012-era headers.
    //   * block-body filter: a body the bulk scheduler has in flight is
    //     consumed BEFORE the full_block event — bulk bodies must never
    //     enter the live ingest legs (whose deferral buffers assume tip-rate
    //     traffic), and tip bodies must never be swallowed by the bulk lane
    //     (the filter only claims hashes it requested itself).
    //   * block notfound callback: lets the bulk lane requeue an archival
    //     gap on a different peer instead of waiting out its timeout.
    using HeadersFilter =
        std::function<bool(const std::string& peer_key,
                           const std::vector<BlockType>&)>;
    HeadersFilter m_headers_filter;
    using BlockBodyFilter =
        std::function<bool(const uint256&, const BlockType&)>;
    BlockBodyFilter m_block_body_filter;
    // Further lanes that fetch old bodies for themselves. Each claims only what
    // it asked for.
    std::vector<BlockBodyFilter> m_block_body_claims;
    using BlockNotFoundCallback = std::function<void(const uint256&)>;
    BlockNotFoundCallback m_on_block_notfound;

    // Commands already reported as dropped-unhandled, so the WARNING fires
    // once per distinct command instead of once per message. See handle().
    std::set<std::string> m_unhandled_seen;

public:
    CoinClient(io::io_context* context, dash::interfaces::Node* coin, config_t* config,
               const std::string& chain_label = "COIN-P2P")
        : core::Factory<core::Client>(context, this, chain_label)
        , m_coin(coin), m_context(context), m_config(config)
        , m_chain_label(chain_label)
    {
    }

    ~CoinClient()
    {
        m_reconnect_enabled = false;
        if (m_reconnect_timer) m_reconnect_timer->stop();
        if (m_pool_timer) m_pool_timer->stop();
        m_primary = nullptr;
        m_active = nullptr;
        m_pool.clear();
    }

    /// Target number of CONCURRENT peers. Clamped to [1, POOL_PEERS_HARD_CAP].
    /// Call before connect(); raising it later is honoured on the next refill,
    /// lowering it does NOT tear existing peers down (they age out normally).
    void set_max_peers(std::size_t n)
    {
        m_max_peers = std::clamp<std::size_t>(n, 1, POOL_PEERS_HARD_CAP);
    }
    std::size_t max_peers() const { return m_max_peers; }

    /// IS/CL mining-safety hold seam: invoked on the io thread after every
    /// VERIFIED spork APPLIES to SporkState (never for stale/bad-signature
    /// messages). main_dash uses it to recompute the spork2+spork3 conjunction
    /// and push the result into the mempool's hold arm-bit (an atomic), so the
    /// hold tracks live spork flips exactly as dashd's TestPackageTransactions
    /// does (IsInstantSendEnabled / RejectConflictingBlocks). Set once at
    /// wiring time, before the io loop runs; optional (unset = no-op).
    void set_spork_change_callback(std::function<void()> cb)
    {
        m_spork_change_cb = std::move(cb);
    }

    /// Dial the given targets with automatic reconnection (30s interval,
    /// round-robin over the target list on each retry).
    ///
    /// An EMPTY target list is legal in the --coin-p2p-discover cold-start case
    /// (fresh peer-db + DNS unavailable): the reconnect loop is armed anyway and
    /// simply idles (the empty-plan guard below), so when update_dial_targets()
    /// later delivers seed-discovered peers (fixed seeds at t+60s / HTTP at
    /// t+90s) the dial starts — no restart needed. Without this, an initially
    /// empty discover peer set would wedge permanently.
    void connect(std::vector<NetService> targets)
    {
        m_dial_plan.set_targets(std::move(targets));
        m_reconnect_enabled = true;
        if (!m_dial_plan.empty()) {
            LOG_INFO << "[" << m_chain_label << "] dialing up to " << m_max_peers
                     << " concurrent peer[s] from " << m_dial_plan.size()
                     << " target[s] in plan";
            refill_pool();
        } else {
            LOG_INFO << "[" << m_chain_label << "] no initial dial targets; "
                        "reconnect loop armed, awaiting seed discovery";
        }
        arm_reconnect_timer();
        ensure_pool_timer();
    }

    /// Refresh the reconnect dial plan in place WITHOUT tearing the current
    /// connection. The DASH-isolated CoinPeerManager calls this periodically
    /// with a freshly-scored, group-diverse target set (pinned local dashd
    /// first, then the highest-scoring discovered peers) so that on the next
    /// reconnect the single embedded connection rotates onto an INDEPENDENT
    /// peer — the mechanism that graduates the embedded arm to a network-
    /// standalone witness. Empty target lists are ignored (never wedge redial).
    ///
    /// Cold-start kick: if the plan was EMPTY (the discover daemonless case) and
    /// we are currently disconnected with the reconnect loop armed, dial the
    /// first new target immediately rather than waiting up to 30s for the next
    /// reconnect tick — so the arm connects as soon as seeds arrive.
    void update_dial_targets(std::vector<NetService> targets)
    {
        if (targets.empty()) return;
        m_dial_plan.set_targets(std::move(targets));
        LOG_DEBUG_COIND << "[" << m_chain_label << "] dial plan refreshed ("
                        << m_dial_plan.size() << " scored target[s])";
        // Cold-start kick AND steady-state top-up in one: refill_pool() is a
        // no-op when the pool is already at target, so calling it on every
        // refresh both starts the daemonless discover case as soon as seeds
        // land and closes any slot lost since the last 30s reconnect tick.
        if (m_reconnect_enabled)
            refill_pool();
    }

    // INetwork
    void connected(std::shared_ptr<core::Socket> socket) override
    {
        // Factory::Client calls socket->init() then connected() WITHOUT
        // checking status (unlike the Server accept path), so a socket whose
        // local/remote endpoint lookup failed can arrive here already dead —
        // with a default (":0") address that would occupy a pool slot under a
        // bogus key until its handshake deadline matured. Treat it as the dial
        // failure it is.
        if (socket && !socket->status())
        {
            const NetService dead = socket->get_addr();
            LOG_DEBUG_COIND << "[" << m_chain_label
                            << "] connected() on an already-dead socket ("
                            << dead.to_string() << ") — treating as dial failure";
            connect_failed(dead);
            return;
        }
        const NetService addr = socket ? socket->get_addr() : NetService{};
        // The plan entry this socket was dialed for (Factory set_dial_target; a
        // HOST:PORT name stays a name). Read before the socket is handed on.
        const std::optional<NetService> dialed =
            socket ? socket->dial_target() : std::optional<NetService>{};
        attach_peer(std::move(socket), addr, dialed);
    }

    void disconnect() override
    {
        m_primary = nullptr;
        m_active = nullptr;
        m_pool.clear();
        // #968a: per-peer compact state belongs to the sessions just dropped.
        // The delivered-body record and the best-body pointer are chain facts and
        // stay.
        m_cmpct_rx.clear_parked();
        m_cmpct_neg.clear();
        m_cmpct_tx.clear_peers();
        m_cmpct_requested.clear();
    }

    // #940: INetwork hook — an outbound dial failed BEFORE the socket came up
    // (ECONNREFUSED / ETIMEDOUT / DNS-resolve error), so connected() never ran
    // and neither did the m_on_peer_connected/disconnected seams. Feed the dead
    // target to the scored peer manager (attempt_count++/backoff + score drop)
    // so the dial plan rotates onto a fresh target. The 30s reconnect loop
    // (arm_reconnect_timer) already handles the actual redial; this only reports
    // the failure for scoring, so no dial is issued here (no retry-storm).
    void connect_failed(const NetService& addr) override
    {
        // #940 D-EMB.940: count the dead dial so node state / the dashboard can
        // SEE the failure -- m_on_dial_failed only feeds the scorer, which is
        // not observable anywhere. Wall-clock stamp lets the UI show recency.
        ++m_dial_failures;
        m_last_dial_failed_unix = wall_unix_now();
        LOG_DEBUG_COIND << "[" << m_chain_label << "] dial failed to "
                        << addr.to_string() << " — feeding peer scorer";
        if (m_on_dial_failed)
            m_on_dial_failed(addr);
    }

    /// Whether AT LEAST ONE peer has completed version/verack and is therefore
    /// answerable. This is the gate the won-block relay and the E5 readiness
    /// poll ride: with a pool, "ready" means some peer can carry the block,
    /// which is exactly the single-peer meaning generalised.
    bool is_handshake_complete() const { return m_primary != nullptr; }
    bool is_connected() const { return !m_pool.empty(); }

    // ── pool observability (the MEASUREMENT surface) ─────────────────────
    /// Sockets currently held (handshaked or still negotiating).
    std::size_t connected_peer_count() const { return m_pool.size(); }
    /// Peers past version/verack — the ones that can actually deliver an inv.
    std::size_t handshaked_peer_count() const
    {
        std::size_t n = 0;
        for (const auto& p : m_pool) if (p->handshake.complete()) ++n;
        return n;
    }
    /// Outbound dials issued and not yet resolved.
    std::size_t dialing_count() const { return m_dialing.size(); }
    std::vector<std::string> dialing_keys() const
    {
        std::vector<std::string> out;
        out.reserve(m_dialing.size());
        for (const auto& kv : m_dialing) out.push_back(kv.first);
        return out;
    }
    /// Total messages written across the pool this process — the direct read on
    /// whether the inv fan-in actually collapsed.
    uint64_t total_msgs_sent() const
    {
        uint64_t n = 0;
        for (const auto& p : m_pool) n += p->msgs_sent;
        return n;
    }
    /// Distinct remote endpoints in the pool. Equals connected_peer_count()
    /// unless a duplicate address slipped in — which is what makes it worth
    /// publishing separately: "3 connections, 1 address" is the failure the
    /// single-peer rotation produced for 9h and nothing named it.
    std::size_t distinct_peer_addresses() const
    {
        std::set<std::string> keys;
        for (const auto& p : m_pool) keys.insert(p->key);
        return keys.size();
    }
    std::vector<std::string> connected_peer_keys() const
    {
        std::vector<std::string> out;
        out.reserve(m_pool.size());
        for (const auto& p : m_pool) out.push_back(p->key);
        return out;
    }
    // NOTE: handshaked_peer_keys() (the HANDSHAKE-COMPLETE peer set) is defined
    // once below, near the bulk-scheduler peer accessors. The R5 govsync
    // coverage floor is NOT recorded from it — it is recorded per session from
    // the verack handler via m_on_govsync_primed, which fires ONLY for a peer the
    // prime actually wrote (send_govsync_prime_to returned true), so an
    // already-primed peer that is re-visited does not spuriously re-arm the
    // quiescence window / re-count as a fresh request.
    /// Per-peer connection age in seconds, in pool order — durability, direct.
    std::vector<int64_t> peer_ages_sec() const
    {
        std::vector<int64_t> out;
        out.reserve(m_pool.size());
        for (const auto& p : m_pool) out.push_back(p->age_sec());
        return out;
    }
    /// One-call per-peer snapshot for DISPLAY-ONLY consumers (the dashboard
    /// header-sync provider). A single walk over m_pool so addr/subver/
    /// start_height/age describe the SAME peer set — zipping the individual
    /// vector accessors could interleave with a pool mutation between calls.
    /// No pool state is touched.
    struct PeerBrief {
        std::string addr;          // key (addr:port)
        std::string subver;        // version-message user agent
        uint32_t    start_height;  // peer-advertised chain height at connect
        int64_t     age_sec;       // connection age
        bool        handshaked;    // version/verack complete
    };
    std::vector<PeerBrief> peer_briefs() const
    {
        std::vector<PeerBrief> out;
        out.reserve(m_pool.size());
        for (const auto& p : m_pool)
            out.push_back(PeerBrief{p->key, p->subver, p->start_height,
                                    p->age_sec(), p->handshake.complete()});
        return out;
    }
    uint64_t sessions_started() const { return m_sessions_started; }
    // #940 D-EMB.940 dial-reachability reads (see members).
    uint64_t dial_failures() const { return m_dial_failures; }
    int64_t last_dial_failed_unix() const { return m_last_dial_failed_unix; }
    int64_t last_dial_ok_unix() const { return m_last_dial_ok_unix; }
    static int64_t wall_unix_now()
    {
        return std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }
    uint64_t sessions_lost() const { return m_sessions_lost; }
    const InvDedup& inv_dedup() const { return m_inv_dedup; }
    /// Both dedup bounds are configurable (capacity floored at 1, TTL > 0).
    void configure_inv_dedup(std::size_t capacity, int64_t ttl_sec)
    {
        m_inv_dedup.configure(capacity, ttl_sec);
    }

    /// Active-spork map + listener counters (assume-active seed + verified
    /// refinements). Read-only: nothing outside the spork handler mutates it.
    const SporkState& spork_state() const { return m_spork_state; }
    nlohmann::json spork_json() const { return m_spork_state.to_json(now_sec()); }

    /// TEST-ONLY: swap the spork verification key ID so KATs can exercise the
    /// accept path with a synthetic signer. Production always verifies against
    /// the hardcoded mainnet spork key (chainparams vSporkAddresses[0]).
    void set_spork_pubkey_id_for_test(const std::array<uint8_t, 20>& key_id)
    {
        m_spork_pubkey_id = key_id;
    }

    /// The peer the single-peer-shaped accessors below describe: the PRIMARY
    /// when one exists, otherwise the oldest connected peer (the pre-verack
    /// window). nullptr only when the pool is empty.
    const PeerSession* described() const
    {
        if (m_primary) return m_primary;
        return m_pool.empty() ? nullptr : m_pool.front().get();
    }

    /// Peer metadata accessors. These describe the PRIMARY peer — the one the
    /// request/response legs are bound to — which is the peer the single-peer
    /// callers of these accessors were always describing. Before any peer has
    /// completed its handshake they describe the OLDEST connected peer, so the
    /// pre-verack window (version seen, verack pending) reports exactly what the
    /// single-peer client reported there. Empty/zero when the pool is empty.
    uint64_t peer_services() const { auto* p = described(); return p ? p->services : 0; }
    uint32_t peer_version() const { auto* p = described(); return p ? p->version : 0; }
    const std::string& peer_subver() const {
        static const std::string empty;
        auto* p = described();
        return p ? p->subver : empty;
    }
    /// Stable identity of the primary peer (addr:port) — the R5
    /// govsync-completeness tracker keys peer coverage on this. Empty when no
    /// peer is connected.
    std::string peer_key() const {
        auto* p = described();
        return p ? p->key : std::string();
    }
    uint32_t peer_start_height() const {
        auto* p = described(); return p ? p->start_height : 0;
    }
    /// Best height advertised by ANY peer in the pool (monotone). The pool's
    /// honest answer to "how far behind are we" — a single lagging member
    /// cannot walk it backwards.
    uint32_t best_peer_height() const { return m_best_peer_height; }
    /// The median start height of the handshaked peers that announced a
    /// height above 0: the lower middle one for an even count; 0 when there
    /// is none.
    uint32_t median_peer_start_height() const
    {
        std::vector<uint32_t> h;
        for (const auto& p : m_pool)
            if (p->handshake.complete() && p->start_height > 0) h.push_back(p->start_height);
        if (h.empty()) return 0;
        const size_t mid = (h.size() - 1) / 2;
        std::nth_element(h.begin(), h.begin() + static_cast<std::ptrdiff_t>(mid), h.end());
        return h[mid];
    }
    const std::string& chain_label() const { return m_chain_label; }
    int64_t peer_uptime_sec() const {
        auto* p = described(); return p ? p->age_sec() : 0;
    }

    // ── keepalive observability ──────────────────────────────────────────
    /// Whether the ping we sent to the PRIMARY is still waiting for its pong.
    /// Deliberately names ONE peer: the nonce and the deadline are per-session,
    /// and "is a ping outstanding" has no pool-wide meaning. Use
    /// peer_session(key)->liveness for any other peer.
    bool ping_outstanding() const {
        auto* p = described();
        return p && p->liveness.ping_outstanding();
    }
    /// Pings sent / pongs matched ACROSS THE POOL, including the tallies of
    /// sessions already retired. Aggregated (and retained past a drop) because
    /// a per-session counter would read zero the moment the peer it described
    /// was reaped — which is exactly when the number is worth having.
    uint64_t pings_sent() const {
        uint64_t n = m_retired_pings_sent;
        for (const auto& p : m_pool) n += p->liveness.pings_sent();
        return n;
    }
    uint64_t pongs_matched() const {
        uint64_t n = m_retired_pongs_matched;
        for (const auto& p : m_pool) n += p->liveness.pongs_matched();
        return n;
    }
    /// Nonce of the primary's most recent ping (0 before the first one).
    uint64_t last_ping_nonce() const {
        auto* p = described();
        return p ? p->liveness.ping_nonce() : 0;
    }
    time_t ping_interval_sec() const { return m_ping_interval_sec; }
    time_t peer_timeout_sec() const { return m_peer_timeout_sec; }

    /// Same keepalive observability for ANY peer, by endpoint key. The pool
    /// KATs need to assert that peer A's pong did NOT close peer B's ping.
    const PeerSession* peer_session(const std::string& key) const
    {
        for (const auto& p : m_pool) if (p->key == key) return p.get();
        return nullptr;
    }

    /// TEST-ONLY: scale the keepalive cadence so the liveness policy can be
    /// driven in seconds of real time rather than minutes. Production never
    /// calls this — the defaults are PING_INTERVAL_SEC / PEER_TIMEOUT_SEC /
    /// POOL_TICK_SEC. The values are stored on the CLIENT and stamped onto
    /// every PeerSession at attach, so a peer that joins later gets the same
    /// scaled cadence; each peer still evaluates its OWN copy.
    void set_keepalive_for_test(time_t ping_interval_sec, time_t peer_timeout_sec,
                                time_t tick_sec)
    {
        if (ping_interval_sec > 0) m_ping_interval_sec = ping_interval_sec;
        if (peer_timeout_sec > 0)  m_peer_timeout_sec = peer_timeout_sec;
        if (tick_sec > 0) m_pool_tick_sec = tick_sec;
        for (auto& p : m_pool)
            p->liveness.configure(m_ping_interval_sec, m_peer_timeout_sec);
    }

    /// Override the time source every deadline is measured against (default:
    /// the steady clock).
    ///
    /// WHY THIS SEAM EXISTS. Every deadline here — handshake, ping interval,
    /// unanswered-ping drop, dial-slot reclamation — is a comparison against
    /// now_sec(). A test that instead measures ELAPSED REAL MILLISECONDS is
    /// racing the machine: under AddressSanitizer the binary runs 2-10x slower,
    /// and an assertion like `elapsed >= 3000` loses that race by a millisecond
    /// on a loaded runner. Worse, a test with slop widened to absorb that can no
    /// longer tell "the deadline logic regressed" from "the runner was busy" —
    /// it becomes a check that cannot fail.
    ///
    /// So the tests drive SIMULATED seconds through this seam and assert on the
    /// resulting DECISIONS (ping sent at exactly T+120, peer dropped at exactly
    /// T+1200), which is what the policy actually promises. That is
    /// deterministic under any sanitizer and any load, and it still fails for
    /// the right reason if the policy changes. It also lets the tests assert
    /// against the SHIPPED constants (120s/1200s) rather than scaled stand-ins,
    /// because simulated hours are free.
    void set_now_fn(std::function<int64_t()> fn)
    {
        if (fn) m_now_fn = std::move(fn);
    }

    /// TEST-ONLY: run ONE pool tick synchronously, exactly as the repeating
    /// pool timer would. Paired with set_now_fn this replaces the io_context
    /// entirely for policy tests — no real timer, no real waiting, no race.
    void tick_for_test() { on_pool_tick(); }
    /// Test-only: simulate the block handler having consumed every tracked
    /// tip body (the ONLY in-tree place m_pending_bodies is erased), so a KAT
    /// can drive the body-busy -> body-clear transition drain_tx_retry_busy
    /// keys on without constructing a hash-matched block body.
    void clear_pending_bodies_for_test() { m_pending_bodies.clear(); }

    /// TEST-ONLY: exercise the bulk/historical body peer SELECTION directly
    /// (announcer-less path), returning the chosen peer's key — the seam the
    /// CanServeBlocks/demotion KATs assert convergence on.
    std::string select_bulk_peer_key_for_test(const uint256& hash)
    { PeerSession* p = select_block_peer(hash); return p ? p->key : std::string{}; }
    /// TEST-ONLY: current non-server strike count for a peer address.
    int bulk_nonserver_strikes_for_test(const std::string& key) const
    { auto it = m_bulk_nonserver_strikes.find(key); return it == m_bulk_nonserver_strikes.end() ? 0 : it->second; }
    /// TEST-ONLY: is this peer currently demoted out of bulk selection?
    bool bulk_demoted_for_test(const std::string& key) const { return bulk_demoted(key); }
    /// TEST-ONLY: clear a peer's non-server strike (the forgiveness a real
    /// body delivery triggers on the ingest path).
    void forgive_bulk_nonserver_for_test(const std::string& key) { forgive_bulk_nonserver(key); }
    /// TEST-ONLY: record a non-server strike directly (stands in for the live
    /// NOTFOUND/stall path the archival-rotation KATs demote a peer through).
    void note_bulk_nonserver_for_test(const std::string& key) { note_bulk_nonserver(key); }
    /// TEST-ONLY: record `key` as the peer that announced block `hash`, as a
    /// block inv does.
    void record_block_announcer_for_test(const uint256& hash, const std::string& key)
    { record_block_announcer(hash, key); }
    // ── archival outbound-rotation pump — test seams ──────────────────────
    /// TEST-ONLY: master switch. Default ON; OFF restores the byte-identical
    /// pre-port frozen-full-pool behaviour (the RED arm of the acquisition KATs).
    void set_outbound_rotate_enabled_for_test(bool on) { m_outbound_rotate_enabled = on; }
    /// PR-3: arm the LOW-RATE proactive rotation (--embedded-proactive-rotate).
    /// Default OFF => byte-identical to master (stall-only rotation).
    void set_proactive_rotate_enabled(bool on) { m_proactive_rotate_enabled = on; }
    void set_proactive_rotate_enabled_for_test(bool on) { m_proactive_rotate_enabled = on; }
    uint64_t proactive_rotations_for_test() const { return m_proactive_rotations; }
    /// TEST-ONLY: the dashd GetExtraFullOutboundCount-raised effective target.
    std::size_t effective_max_peers_for_test() const { return effective_max_peers(); }
    /// TEST-ONLY: behind on archival coverage (a demoted non-server holds a slot)?
    bool outbound_behind_for_test() const { return outbound_behind(); }
    /// TEST-ONLY: how many demoted slot-holders have been rotated out for a
    /// fresh archival dial.
    uint64_t outbound_rotations_for_test() const { return m_outbound_rotations; }
    /// TEST-ONLY: exercise the STATEFUL (getmnlistd fold) carrier selection —
    /// the seam the rotate-on-timeout KAT asserts fans out on. Returns the
    /// chosen peer key and records it as the last stateful carrier, exactly as
    /// send_getmnlistd_rotating() does on the wire, so repeated calls rotate.
    std::string select_stateful_peer_key_for_test()
    { PeerSession* p = next_stateful_peer(); if (p) m_last_stateful_peer = p->key; return p ? p->key : std::string{}; }
    /// TEST-ONLY: head-of-line (dashd nStallingSince) seams. Tag a block as the
    /// front-of-window body, inspect its marker/carrier, bump the fastest-
    /// deliverer tally the live block handler maintains, and drive the pool-tick
    /// body service directly (no io_context) — the seams the HOL KAT asserts on.
    bool request_head_of_line_for_test(const uint256& h) { return request_head_of_line(h); }
    bool pending_body_is_hol_for_test(const uint256& h) const
    { for (const auto& pb : m_pending_bodies) if (pb.hash == h) return pb.hol; return false; }
    std::string pending_body_last_peer_for_test(const uint256& h) const
    { for (const auto& pb : m_pending_bodies) if (pb.hash == h) return pb.last_peer; return std::string{}; }
    void bump_peer_delivered_for_test(const std::string& key, uint64_t n)
    { m_peer_bodies_delivered[key] += n; }
    uint64_t peer_delivered_for_test(const std::string& key) const
    { auto it = m_peer_bodies_delivered.find(key); return it == m_peer_bodies_delivered.end() ? 0 : it->second; }
    void service_pending_bodies_for_test(int64_t now) { service_pending_bodies(now); }

    /// TEST-ONLY: stand a peer session up with a synthetic endpoint and NO
    /// socket, the way Factory does on a live connect. A null socket is legal
    /// for the Connection leaf (write() no-ops), so everything above the socket
    /// — demux, per-peer state, liveness, primary election — is the real code.
    /// The explicit address is what makes a MULTI-peer rig possible at all:
    /// without it every socketless peer would key to the same ":0".
    void attach_peer_for_test(const NetService& addr)
    {
        attach_peer(nullptr, addr);
    }
    /// TEST-ONLY: as attach_peer_for_test(), for a dial made for `dialed` (a
    /// plan entry, e.g. a HOST:PORT name) that landed on `addr`.
    void attach_dialed_peer_for_test(const NetService& addr, const NetService& dialed)
    {
        attach_peer(nullptr, addr, dialed);
    }

    // ── E2+ seams ────────────────────────────────────────────────────────
    /// addr-message peer discovery feed.
    void set_addr_callback(AddrCallback cb) { m_addr_callback = std::move(cb); }
    /// #154 k-inflight-live: wire the mn-checkpoint lane's pending-fold-target
    /// accessor (see m_active_fold_target_fn). Reward-safety seam only.
    void set_active_fold_target_fn(std::function<std::string()> fn)
    { m_active_fold_target_fn = std::move(fn); }
    /// Peer's reported chain height (from its version message).
    void set_on_peer_height(PeerHeightCallback cb) { m_on_peer_height = std::move(cb); }
    /// Fired once per session when the version/verack handshake completes —
    /// the hook E2 uses to kick the initial getheaders/mnlistdiff sync.
    void set_on_handshake_complete(HandshakeCallback cb) { m_on_handshake_complete = std::move(cb); }
    /// E-SUPERBLOCK R5 coverage reporting seam. Fired with the peer_key each
    /// time the verack handler primes a peer with govsync(nProp=0), so the
    /// maintainer that owns GovSyncStatus can record exactly that peer's
    /// coverage. Reporting only — see m_on_govsync_primed.
    void set_on_govsync_primed(std::function<void(const std::string&)> fn)
    { m_on_govsync_primed = std::move(fn); }
    /// #968a slice 3: the mempool cmpctblock short ids are matched against
    /// (build it with make_mempool_short_id_provider, compact_mempool_provider.hpp).
    /// Unset = every non-prefilled tx goes to getblocktxn. Call before the
    /// first dial or on the io thread; the provider's Mempool must outlive
    /// this client.
    void set_compact_mempool_provider(dash::coin::vendor::MempoolShortIdProvider p)
    { m_cmpct_rx.set_mempool_provider(std::move(p)); }
    bool has_compact_mempool_provider() const { return m_cmpct_rx.has_mempool_provider(); }
    /// Dash Core's extra-txn ring, matched after the mempool (build it with
    /// make_mempool_extra_txn, compact_mempool_provider.hpp). Same rule.
    void set_compact_extra_txn(dash::coin::CompactExtraTxn x)
    { m_cmpct_rx.set_extra_txn(std::move(x)); }
    bool has_compact_extra_txn() const { return m_cmpct_rx.has_extra_txn(); }
    /// #968a: the header chain the cmpctblock gate reads (build it with
    /// make_header_chain_compact_view, compact_mempool_provider.hpp; bind it
    /// with CompactChainViewBinding when the chain can die first). An empty
    /// view turns compact blocks OFF. Same thread rule as the provider.
    void set_compact_chain_view(dash::coin::CompactChainView v)
    { m_cmpct_view = std::move(v); }
    bool has_compact_chain_view() const { return static_cast<bool>(m_cmpct_view); }
    /// Compact blocks are ON when --embedded-compact-blocks is on (default)
    /// and both the header chain and the mempool are wired (dashcore: never
    /// request compact blocks in -blocksonly mode, our mempool would not help).
    bool compact_blocks_enabled() const
    {
        return dash::coin::embedded_compact_blocks_enabled()
            && static_cast<bool>(m_cmpct_view) && m_cmpct_rx.has_mempool_provider();
    }
    /// #968: blocks we find go out as cmpctblock too (to the peers that asked
    /// for high-bandwidth announcements) when --embedded-compact-blocks and
    /// --embedded-compact-announce are both on (both default ON). Also gates
    /// our sendcmpct(0, 1) at verack and the getblocktxn answer.
    bool compact_announce_enabled() const
    {
        return dash::coin::embedded_compact_blocks_enabled()
            && dash::coin::embedded_compact_announce_enabled();
    }
    /// Peers that misbehaving() and the version service check never
    /// disconnect: the operator's --coin-p2p-connect targets (the pinned local
    /// dashd among them). Peers on loopback / private-LAN addresses are
    /// protected as well.
    void set_protected_peer_keys(std::set<std::string> keys)
    { m_protected_peer_keys = std::move(keys); }
    /// One greppable line for the compact lane (logged with POOL-STATUS).
    std::string compact_status() const
    {
        return "[CMPCT] enabled=" + std::to_string(compact_blocks_enabled() ? 1 : 0)
             + " requested=" + std::to_string(m_cmpct_requests)
             + " reconstructed=" + std::to_string(m_cmpct_reconstructed)
             + " getblocktxn=" + std::to_string(m_cmpct_getblocktxn)
             + " fallbacks=" + std::to_string(m_cmpct_fallbacks)
             + " rejected=" + std::to_string(m_cmpct_rejected)
             + " unsolicited=" + std::to_string(m_cmpct_unsolicited)
             + " gate_dropped=" + std::to_string(m_cmpct_gate_dropped)
             + " unbound_bodies=" + std::to_string(m_bodies_unbound)
             + " undecodable_bodies=" + std::to_string(m_bodies_undecodable)
             + " self_bind_faults=" + std::to_string(m_self_bind_faults)
             + " self_bind_active=" + std::to_string(self_bind_faults_active())
             + " unbound_blamed=" + std::to_string(m_unbound_blamed)
             + " misbehavior_disconnects=" + std::to_string(m_misbehavior_disconnects)
             + " misbehavior_spared=" + std::to_string(m_misbehavior_spared)
             + " parked=" + std::to_string(m_cmpct_rx.parked_count())
             + " announce=" + std::to_string(compact_announce_enabled() ? 1 : 0)
             + " announced_blocks=" + std::to_string(m_cmpct_announced_blocks)
             + " announced=" + std::to_string(m_cmpct_announced)
             + " announce_skipped=" + std::to_string(m_cmpct_announce_skipped)
             + " txn_served=" + std::to_string(m_cmpct_txn_served);
    }
    uint64_t cmpct_requests() const        { return m_cmpct_requests; }
    uint64_t cmpct_reconstructed() const   { return m_cmpct_reconstructed; }
    uint64_t cmpct_getblocktxn() const     { return m_cmpct_getblocktxn; }
    uint64_t cmpct_fallbacks() const       { return m_cmpct_fallbacks; }
    uint64_t cmpct_rejected() const        { return m_cmpct_rejected; }
    uint64_t cmpct_unsolicited() const     { return m_cmpct_unsolicited; }
    uint64_t cmpct_gate_dropped() const    { return m_cmpct_gate_dropped; }
    uint64_t cmpct_announced_blocks() const { return m_cmpct_announced_blocks; }
    uint64_t cmpct_announced() const       { return m_cmpct_announced; }
    uint64_t cmpct_announce_skipped() const { return m_cmpct_announce_skipped; }
    uint64_t cmpct_txn_served() const      { return m_cmpct_txn_served; }
    uint64_t bodies_unbound() const        { return m_bodies_unbound; }
    uint64_t self_bind_faults() const      { return m_self_bind_faults; }
    uint64_t bodies_undecodable() const    { return m_bodies_undecodable; }
    uint64_t unbound_blamed() const        { return m_unbound_blamed; }
    /// Tracked bodies currently latched SELF-BIND-FAULT.
    size_t self_bind_faults_active() const
    {
        size_t n = 0;
        for (const auto& pb : m_pending_bodies) if (pb.self_bind_fault) ++n;
        return n;
    }
    bool self_bind_fault_for_test(const uint256& h) const
    {
        for (const auto& pb : m_pending_bodies)
            if (pb.hash == h) return pb.self_bind_fault;
        return false;
    }
    uint64_t misbehavior_disconnects() const { return m_misbehavior_disconnects; }
    uint64_t misbehavior_spared() const    { return m_misbehavior_spared; }
    /// Peers disconnected at their version for not offering the desirable
    /// services.
    uint64_t no_block_service_disconnects() const { return m_no_block_service_disconnects; }
    /// WARN lines logged because no reachable peer serves blocks
    /// (note_no_block_service_drop).
    uint64_t no_block_service_warnings() const { return m_no_block_service_warnings; }
    /// Dash Core SetServiceFlagsIBDCache (protocol.cpp:259-261). Fed the way
    /// PeerManagerImpl::UpdatedBlockTip feeds it (net_processing.cpp:2281,
    /// !fInitialDownload on every tip update): main_dash passes
    /// !HeaderChain::is_initial_block_download() on every header tip change.
    void set_initial_block_download_completed(bool state)
    { m_initial_block_download_completed.store(state); }
    bool initial_block_download_completed() const
    { return m_initial_block_download_completed.load(); }
    /// Dash Core GetDesirableServiceFlags (protocol.cpp:252-257): a peer that
    /// offers NODE_NETWORK_LIMITED needs only that once the initial block
    /// download is completed; every other peer needs NODE_NETWORK.
    uint64_t desirable_service_flags(uint64_t services) const
    {
        if ((services & NODE_NETWORK_LIMITED) && m_initial_block_download_completed.load())
            return NODE_NETWORK_LIMITED;
        return NODE_NETWORK;
    }
    /// Dash Core HasAllDesirableServiceFlags (protocol.h:383-386).
    bool has_all_desirable_service_flags(uint64_t services) const
    { return !(desirable_service_flags(services) & ~services); }
    /// Service flags as Dash Core logs them (%08x).
    static std::string services_hex(uint64_t v)
    {
        static constexpr char digits[] = "0123456789abcdef";
        std::string s;
        do { s.insert(s.begin(), digits[v & 0xf]); v >>= 4; } while (v != 0);
        if (s.size() < 8) s.insert(0, 8 - s.size(), '0');
        return s;
    }
    /// TEST-ONLY: is `key` held off the dial plan right now?
    bool rotation_cooled_for_test(const std::string& key) const
    { return is_rotation_cooled(key, now_sec()); }
    /// TEST-ONLY: observe every message written to any peer (key, message).
    /// Stamped onto sessions attached AFTER the call and onto live ones.
    void set_write_tap_for_test(std::function<void(const std::string&, const RawMessage&)> tap)
    {
        m_write_tap = std::move(tap);
        for (auto& p : m_pool) p->write_tap = m_write_tap;
    }
    /// TEST-ONLY compact-lane observability.
    bool cmpct_requested_from_for_test(const uint256& h, const std::string& key) const
    { auto it = m_cmpct_requested.find(h); return it != m_cmpct_requested.end() && it->second.key == key; }
    bool cmpct_parked_for_test(const std::string& key) const { return m_cmpct_rx.has_parked(key); }
    bool cmpct_parked_for_test(const std::string& key, const uint256& h) const
    { return m_cmpct_rx.has_parked(key, h); }
    size_t cmpct_parked_count_for_test() const { return m_cmpct_rx.parked_count(); }
    /// TEST-ONLY: the send half (nonce source, last announced block).
    dash::coin::CompactAnnouncer& cmpct_announcer_for_test() { return m_cmpct_tx; }
    bool have_body_for_test(const uint256& h) const { return have_body(h); }
    int misbehavior_for_test(const std::string& key) const
    { for (const auto& p : m_pool) if (p->key == key) return p->misbehavior; return 0; }
    bool flagged_for_disconnect_for_test(const std::string& key) const
    { for (const auto& p : m_pool) if (p->key == key) return !p->disconnect_reason.empty(); return false; }
    /// TEST-ONLY: send a getdata(MSG_CMPCT_BLOCK) for `h` to a named peer, as
    /// request_block_impl would (the L2 multi-park KAT asks one peer for two
    /// blocks).
    bool request_compact_from_for_test(const std::string& key, const uint256& h)
    { PeerSession* p = find_peer(key); if (!p) return false; send_block_getdata(p, h, true); return true; }
    /// TEST-ONLY: misbehaving() on a named peer (the protection KATs).
    void misbehaving_for_test(const std::string& key, int howmuch)
    { if (PeerSession* p = find_peer(key)) misbehaving(p, howmuch, "test"); }
    bool request_block_tracked_for_test(const uint256& h) { return request_block_tracked(h); }

    // ── tip-body fan-out: reporting seam + observability ────────────────
    /// The first template on the tip `prev_hash` was served at `served_ms`
    /// (monotonic ms, the arrival_now_ms() clock). Wired from the work
    /// source; io thread only. The latency line for that tip follows on the
    /// pool tick once the copies of its body have settled.
    void note_tip_template_served(const uint256& prev_hash, int64_t served_ms)
    {
        auto* e = m_tip_fanout.find(prev_hash);
        if (!e || e->template_seen) return;
        e->template_seen = true;
        e->template_ms = served_ms;
    }
    const TipBodyReport& last_tip_body_report() const { return m_last_tip_report; }
    uint64_t tip_fanout_started() const    { return m_tip_fanout_started; }
    uint64_t tip_fanout_requests() const   { return m_tip_fanout_requests; }
    uint64_t tip_fanout_wins() const       { return m_tip_fanout_wins; }
    uint64_t tip_fanout_duplicates() const { return m_tip_fanout_duplicates; }
    uint64_t tip_fanout_capped() const     { return m_tip_fanout_capped; }
    uint64_t tip_fanout_reports() const    { return m_tip_fanout_reports; }
    std::string tip_fanout_status() const
    {
        return "[TIP-FANOUT] k=" + std::to_string(dash::coin::tip_body_fanout_k())
             + " started=" + std::to_string(m_tip_fanout_started)
             + " requests=" + std::to_string(m_tip_fanout_requests)
             + " reasks=" + std::to_string(m_tip_fanout_reasks)
             + " won_by_fanout=" + std::to_string(m_tip_fanout_wins)
             + " duplicates=" + std::to_string(m_tip_fanout_duplicates)
             + " capped=" + std::to_string(m_tip_fanout_capped)
             + " tracked=" + std::to_string(m_tip_fanout.size());
    }
    /// TEST-ONLY: the global cap on outstanding fan-out requests.
    void set_tip_fanout_global_cap_for_test(int cap) { m_tip_fanout_global_cap = cap; }
    /// TEST-ONLY: the millisecond clock of the fan-out ledger.
    void set_now_ms_fn_for_test(std::function<int64_t()> fn) { if (fn) m_now_ms_fn = std::move(fn); }
    /// TEST-ONLY: fan-out peers asked for `h` (empty when the lane did not take it).
    std::vector<std::string> tip_fanout_peers_for_test(const uint256& h) const
    {
        std::vector<std::string> out;
        if (const auto* e = m_tip_fanout.find(h))
            for (const auto& a : e->fanout) out.push_back(a.key);
        return out;
    }
    uint64_t tip_fanout_reasks() const { return m_tip_fanout_reasks; }
    bool tip_fanout_tracks_for_test(const uint256& h) const { return m_tip_fanout.find(h) != nullptr; }
    /// TEST-ONLY: fan-out requests currently counted against the global cap.
    int tip_fanout_outstanding_for_test() const { return tip_fanout_outstanding(m_now_ms_fn()); }
    /// Register ONE historical-mnlistdiff consumer. Additive, not a slot: the
    /// Phase-L member source and the MN-checkpoint lane both source historical
    /// snapshots off this client and both must be offered every reply.
    void add_historical_mnlistdiff_filter(MnListDiffFilter f)
    {
        m_historical_mnlistdiff_demux.add_filter(std::move(f));
    }
    /// The context of the tip mnlistdiff being handled (peer + solicited).
    /// Outside the tip feed of the mnlistdiff handler: no peer, unsolicited.
    dash::coin::TipDiffContext current_tip_diff_context() const
    {
        return m_tip_diff_ctx.value_or(dash::coin::TipDiffContext{});
    }
    const dash::coin::TipMnlistAskBook& tip_ask_book() const { return m_tip_ask_book; }

    size_t historical_mnlistdiff_filter_count() const
    {
        return m_historical_mnlistdiff_demux.filter_count();
    }
    /// Register a DIP-24 qrinfo consumer (additive, same rationale as above).
    void add_qrinfo_consumer(QrInfoConsumer c)
    {
        m_qrinfo_consumers.push_back(std::move(c));
    }
    size_t qrinfo_consumer_count() const { return m_qrinfo_consumers.size(); }
    // ── W2 replay bulk-fetch seams (see the member-block rationale) ──────
    /// Register the backfill headers demux (single slot: exactly one bulk
    /// lane exists per client; --replay-bulk wiring only).
    void set_headers_filter(HeadersFilter f) { m_headers_filter = std::move(f); }
    /// Register the bulk block-body demux (single slot, same rationale).
    void set_block_body_filter(BlockBodyFilter f) { m_block_body_filter = std::move(f); }
    /// Register one more lane beside the bulk lane's slot (additive).
    void add_block_body_claim(BlockBodyFilter f) { m_block_body_claims.push_back(std::move(f)); }
    /// Fired for every notfound(block) inv AFTER the reply matchers complete
    /// (tip-lane semantics unchanged); the bulk lane requeues off this.
    void set_on_block_notfound(BlockNotFoundCallback cb) { m_on_block_notfound = std::move(cb); }

    /// Handshaked peer keys, pool order — the bulk scheduler's peer universe.
    std::vector<std::string> handshaked_peer_keys() const
    {
        std::vector<std::string> out;
        out.reserve(m_pool.size());
        for (const auto& p : m_pool)
            if (p->handshake.complete()) out.push_back(p->key);
        return out;
    }
    /// The PRIMARY's key ("" when none) — the peer the bulk lane must NOT
    /// load while any other handshaked peer exists (it carries every
    /// request/response leg).
    std::string primary_peer_key() const
    {
        return m_primary ? m_primary->key : std::string{};
    }

    /// The bulk lane's peer universe FILTERED through dashd CanServeBlocks
    /// (#1254 bulk_eligible: handshaked + advertises full-block service + not
    /// demoted). The replay BulkFetchLane wires this as its eligible_peers seam
    /// so a deep-history getdata is only ever handed to an archival deliverer —
    /// the reactive stall-demote + this proactive service-bit filter are dashd
    /// net_processing's two halves of the block-download peer policy. Liveness
    /// fallback: if the CanServeBlocks filter empties the set (a transient
    /// all-pruned/all-demoted pool), fall back to the raw handshaked set so the
    /// lane never freezes — the same Pass-0/Pass-1 shape as next_bulk_peer().
    /// A REMOTE primary is excluded unless it is the only survivor (priority
    /// invariant 1); a pinned PROTECTED-LOCAL primary is KEPT (see #154 below).
    std::vector<std::string> eligible_bulk_peer_keys() const
    {
        std::vector<std::string> serving, handshaked;
        for (const auto& up : m_pool)
        {
            const PeerSession* p = up.get();
            if (!p->handshake.complete()) continue;
            handshaked.push_back(p->key);
            if (bulk_eligible(p)) serving.push_back(p->key);
        }
        std::vector<std::string> keys =
            serving.empty() ? std::move(handshaked) : std::move(serving);
        // #154 LEVER 1: priority invariant 1 keeps the bulk lane off the PRIMARY
        // while any other handshaked peer exists — but that invariant exists only
        // to protect the live-tip request/response legs a REMOTE primary carries.
        // A pinned PROTECTED-LOCAL primary (a loopback / LAN archival dashd — the
        // "Protected local dashd node") carries no tip-lane pressure during a
        // historical replay and is the FASTEST bulk deliverer, so it stays
        // bulk-eligible. The pure decision lives in bulkpolicy so this shipped
        // path and the KAT exercise identical logic.
        return bulkpolicy::select_bulk_eligible_keys(
            std::move(keys), primary_peer_key(), primary_is_protected_local());
    }

    /// True when the PRIMARY is a pinned PROTECTED-LOCAL dashd node: its address
    /// classifies as loopback or private-LAN (AddrClass loopback / private_net —
    /// the same local/private class CoinPeerManager::set_local_node pins as the
    /// "Protected local dashd node"). #154: such a primary is kept bulk-eligible;
    /// a REMOTE primary (routable) is still excluded from the bulk lane. No
    /// primary ⇒ false (nothing to protect, nothing to keep).
    bool primary_is_protected_local() const
    {
        if (!m_primary) return false;
        const AddrClass c = classify_address(m_primary->addr.address());
        return c == AddrClass::loopback || c == AddrClass::private_net;
    }

    /// dashd FindNextBlocksToDownload per-(peer,height) coverage for the replay
    /// bulk lane's pump() assignment: the named peer serves blocks at all
    /// (CanServeBlocks), is not demoted, and its announced start_height covers
    /// `height` (peer_covers_height — the lever for a lagging peer that joined
    /// below the wanted band). Unknown/incomplete peer ⇒ false.
    bool bulk_peer_can_serve(const std::string& key, uint32_t height) const
    {
        for (const auto& up : m_pool)
        {
            const PeerSession* p = up.get();
            if (p->key != key) continue;
            return p->handshake.complete()
                   && can_serve_blocks(p)
                   && !bulk_demoted(key)
                   && peer_covers_height(p, height);
        }
        return false;
    }

    /// getheaders to a NAMED peer (bulk header backfill: the walker rotates
    /// its own peer cursor and must not disturb the primary-bound tip legs).
    /// Returns false when the peer is unknown/not handshaked.
    bool send_getheaders_to(const std::string& peer_key, uint32_t version,
                            const std::vector<uint256>& locator,
                            const uint256& stop)
    {
        PeerSession* p = find_peer(peer_key);
        if (!p || !p->handshake.complete()) return false;
        auto msg = message_getheaders::make_raw(version, locator, stop);
        p->write(msg);
        return true;
    }

    /// One getdata(MSG_BLOCK…) carrying `hashes` to a NAMED peer — the bulk
    /// lane's pipelined batch pull. UNTRACKED by the tip-body watchdog by
    /// design: bulk volume would defeat PENDING_BODY_CAP, and the bulk
    /// scheduler owns its own timeout/re-request loop. Returns false when
    /// the peer is unknown/not handshaked (the scheduler's service() pass
    /// then requeues the batch off the live-peer set).
    bool request_blocks_from(const std::string& peer_key,
                             const std::vector<uint256>& hashes)
    {
        if (hashes.empty()) return true;
        PeerSession* p = find_peer(peer_key);
        if (!p || !p->handshake.complete()) return false;
        std::vector<inventory_type> invs;
        invs.reserve(hashes.size());
        for (const auto& h : hashes)
        {
            invs.emplace_back(inventory_type::block, h);
            note_body_ask(h, p->key);
            tip_fanout_close_on_request(h);
        }
        auto msg = message_getdata::make_raw(invs);
        p->write(msg);
        return true;
    }

    /// dashd net_processing BLOCK_STALLING_TIMEOUT: force-drop a single named
    /// peer session and redial a replacement NOW. The pre-anchor header-backfill
    /// lane calls this on a peer that received a getheaders but never answered
    /// within the stalling window — dashd disconnects such a peer ('Peer is
    /// stalling block download, disconnecting') instead of leaving the zombie
    /// session occupying a pool slot at max RTO backoff. remove_peer() fires the
    /// disconnect seam + re-elects the primary if needed; refill_pool() redials
    /// from the scored dial plan immediately rather than waiting the 30 s
    /// reconnect tick (which is only the backstop). Returns true iff a session
    /// was actually dropped. A no-op (peer already gone) when the key is stale.
    bool stall_disconnect_and_redial(const std::string& peer_key,
                                     const std::string& reason)
    {
        PeerSession* p = find_peer(peer_key);
        if (!p) return false;
        remove_peer(p, reason);
        refill_pool();   // immediate redial; the 30 s loop is only the backstop
        return true;
    }

    /// Fired when a peer's handshake completes (its verack, after an accepted
    /// version) with the peer endpoint — the DashCoinPeerManager scores the
    /// connect, tracks anchors and marks the address good off this. A peer
    /// disconnected at its version never fires it.
    void set_on_peer_connected(PeerLifecycleCallback cb) { m_on_peer_connected = std::move(cb); }
    /// Fired on disconnect/error with the peer endpoint — the DashCoinPeerManager
    /// scores the drop + applies exponential backoff off this.
    void set_on_peer_disconnected(PeerLifecycleCallback cb) { m_on_peer_disconnected = std::move(cb); }
    /// #940: fired when an outbound dial fails before the socket comes up — the
    /// DashCoinPeerManager penalises the dead target so it stops being reselected.
    /// Also fired for a peer disconnected at its version for not offering the
    /// expected services: it is scored as a dial that failed.
    void set_on_dial_failed(PeerLifecycleCallback cb) { m_on_dial_failed = std::move(cb); }

    // ── request/response legs — PRIMARY-TARGETED ─────────────────────────
    //
    // ROUTING POLICY. Three classes of outbound ask, distinguished by how the
    // ANSWER relates to the peer, NOT by importance:
    //
    //   1. STATEFUL, CURSOR-MATCHED -> PRIMARY ONLY. Every leg below is a
    //      QUESTION whose answer must be matched to the peer that was asked: the
    //      ReplyMatcher deferral state lives on that peer's Connection
    //      (p2p_connection.hpp), and getmnlistd / getqrinfo carry a
    //      requester-supplied baseBlock->block cursor that the reply
    //      (mnlistdiff / qrinfo) is COMPUTED FROM and must be applied against on
    //      the asking session. Fanning these out would both mis-route the
    //      cursor-bound reply and multiply the stream by N. So getheaders /
    //      getmnlistd / getqrinfo / mempool go to the PRIMARY, and the reply
    //      arrives on the primary's socket, where handle() routes it back to
    //      that same session. Non-primary peers are witnesses here.
    //   2. REPEAT-SAFE COVERAGE BROADCAST -> ALL PEERS. getaddr (discovery
    //      breadth refills the pool) and won-block relay: the reply carries no
    //      per-peer matching state, repeats are a protocol non-event, and
    //      breadth/redundancy is the whole value. Fanned out deliberately.
    //   3. REPEAT-PUNISHED COVERAGE PRIME -> EACH PEER EXACTLY ONCE. govsync
    //      (nProp=0): its reply is a full object-inv dump with NO requester
    //      cursor — bodies merge into the ONE GovernanceStore regardless of
    //      which session delivered them, so multi-peer coverage is the defence
    //      against a single peer withholding the winning trigger (R5). But
    //      unlike getaddr, dashd PUNISHES a repeated full govsync from the same
    //      address inside the netfulfilledman window with Misbehaving(20)
    //      (CGovernanceManager::SyncObjects), so it cannot be a plain broadcast.
    //      the verack handler (below) primes each peer at its OWN handshake, once
    //      per expiry window (send_govsync_prime_to) — the requester-side mirror
    //      of dashcore's own CMasternodeSync + netfulfilledman once-per-peer gate.
    //
    // When the primary is lost, another handshaked peer is promoted and
    // m_on_handshake_complete re-fires — which is exactly the re-ask the
    // single-peer client already performed on every reconnect, so no class-1 leg
    // silently loses its driver. The class-3 govsync prime is NOT driven from
    // that callback (it is emitted per session in the verack handler): the
    // survivor was already primed at its own verack, so primary re-election
    // sends no govsync at all.

    /// Send a getheaders request (E2 sync driver seam; unused by E1 run_node).
    void send_getheaders(uint32_t version, const std::vector<uint256>& locator, const uint256& stop)
    {
        if (!m_primary) return;
        auto msg = message_getheaders::make_raw(version, locator, stop);
        m_primary->write(msg);
    }

    /// getheaders targeted at the peer that announced `block_hash`. The
    /// tip-follow header pull must reach the peer that HAS the new tip — the
    /// same #1082 announcer!=primary hazard as the body pull: routing it to an
    /// arbitrary (possibly behind/wedged) primary is exactly why the warm-node
    /// header tip could stall while a neighbour was announcing past it. Falls
    /// back to the primary via block_source().
    void send_getheaders_from_block_source(const uint256& block_hash,
                                           uint32_t version,
                                           const std::vector<uint256>& locator,
                                           const uint256& stop)
    {
        PeerSession* p = block_source(block_hash);
        if (!p) return;
        auto msg = message_getheaders::make_raw(version, locator, stop);
        p->write(msg);
    }

    /// Send getaddr to request peer addresses (feeds set_addr_callback).
    ///
    /// BROADCAST, deliberately: an addr reply carries no per-peer matching
    /// state, and address breadth is what refills the pool after a loss. Each
    /// peer answers with its own view, so asking all of them is strictly more
    /// discovery for one small message per peer. (Newly-handshaked non-primary
    /// peers are also asked once automatically — see the verack handler.)
    void send_getaddr()
    {
        for (auto& p : m_pool) {
            if (!p->handshake.complete()) continue;
            auto msg = message_getaddr::make_raw();
            p->write(msg);
        }
    }

    /// Request the PRIMARY's mempool inventory (E2a initial-sync seam). The
    /// peer replies with inv(MSG_TX,...) announcements and an ISDLOCK inv for
    /// each locked tx. main_dash sends it only while the MSG_TX pull is off,
    /// so those tx invs earn no getdata; with the pull on, the lock drain
    /// (set_lock_drain) sends `mempool` instead and takes only the isdlock
    /// invs of the reply.
    void send_mempool()
    {
        if (!m_primary) return;
        auto msg = message_mempool::make_raw();
        m_primary->write(msg);
    }

    /// Arm the MSG_TX pull (phase-1 mempool ingest). OFF by default: turning it
    /// on changes what this node asks its peers for, so it is an explicit
    /// operator decision (--embedded-mempool-ingest), not a side effect of
    /// running a newer build. `cap` bounds outstanding tx getdata.
    void set_tx_pull(bool on, size_t cap = 64)
    {
        m_tx_pull_enabled      = on;
        m_tx_pull_inflight_cap = cap ? cap : 1;
        if (!on) {
            m_tx_pull_inflight.clear();
            m_tx_pull_recent.clear();
        }
    }
    bool tx_pull_enabled() const { return m_tx_pull_enabled; }

    /// Ask peers for the tx of a VERIFIED lock we hold without it (the
    /// maintainer's on_locked_tx_missing sink). `source`: the peer that
    /// delivered the lock, asked first ("" = unknown). Queued only; the
    /// getdata goes out on the pool tick, and only while the tx pull is
    /// armed. False when it is already wanted, was given up on lately (unless
    /// `after_clear`: its lock's confirming block left the active chain), or
    /// the tx pull is off.
    bool request_locked_tx(const uint256& txid, const std::string& source,
                           bool after_clear = false)
    {
        if (!m_tx_pull_enabled) return false;
        return m_locked_tx_req.want(txid, source, now_sec(), after_clear);
    }
    /// Whether a queued locked tx is still wanted when its ask is due (the
    /// tx arrived or was mined meanwhile => dropped). Unset: always.
    void set_locked_tx_wanted_fn(std::function<bool(const uint256&)> fn)
    {
        m_locked_tx_wanted = std::move(fn);
    }
    const LockedTxRequester& locked_tx_requester() const { return m_locked_tx_req; }
    uint64_t locked_tx_getdata_count() const { return m_locked_tx_getdata; }

    /// Arm the BLS-verified isdlock lane (new_isdlock → maintainer BLS gate →
    /// G4 conflict-tx-lock adoption). OFF by default: an explicit operator
    /// decision (--embedded-ingest-isdlock), not a side effect of a newer
    /// build. The MSG_ISDLOCK getdata is NOT gated by this flag — the #1230
    /// fee-only-safe new_islock feed pulls unconditionally; OFF only means
    /// the handler never fires new_isdlock, so the verified adoption path
    /// stays dormant.
    void set_isdlock_pull(bool on) { m_isdlock_pull_enabled = on; }
    bool isdlock_pull_enabled() const { return m_isdlock_pull_enabled; }

    /// Arm the lock drain (see LOCK DRAIN above). OFF by default.
    void set_lock_drain(bool on) { m_lock_drain_enabled = on; }
    /// Whether the lock checker is ready (see LOCK DRAIN); called on the
    /// pool tick. Unset: ready.
    void set_lock_drain_ready_fn(std::function<bool()> fn) { m_lock_drain_ready_fn = std::move(fn); }
    bool lock_drain_enabled() const { return m_lock_drain_enabled; }
    size_t   lock_drains_done()          const { return m_lock_drains_done; }
    size_t   lock_drain_attempts()       const { return m_lock_drain_attempts; }
    uint64_t lock_drain_pulled_count()   const { return m_lock_drain_pulled; }
    uint64_t lock_drain_delivered_count() const { return m_lock_drain_delivered; }
    uint64_t lock_drain_tx_skipped_count() const { return m_lock_drain_tx_skipped; }
    /// tx/dstx invs a drain did not pull: later announced by another peer or
    /// received; neither within LOCK_DRAIN_WATCH_SEC; not watched (cap).
    uint64_t lock_drain_skipped_seen_count()      const { return m_lock_drain_skipped_seen; }
    uint64_t lock_drain_skipped_unseen_count()    const { return m_lock_drain_skipped_unseen; }
    uint64_t lock_drain_skipped_unwatched_count() const { return m_lock_drain_skipped_unwatched; }
    size_t   lock_drain_known_count()             const { return m_lock_drain_known.size(); }

    /// Arm the DSTX (CoinJoin broadcast tx) lane (--embedded-ingest-dstx).
    /// OFF by default: an explicit operator decision. Unlike isdlock this
    /// gates the GETDATA itself — no fee-only-safe unconditional consumer
    /// exists for a DSTX, so off-flag no inv(MSG_DSTX=16) ever earns a
    /// request and the wire is byte-identical to master.
    void set_dstx_pull(bool on) { m_dstx_pull_enabled = on; }
    bool dstx_pull_enabled() const { return m_dstx_pull_enabled; }

    /// Arm the E-SUPERBLOCK governance sourcing lane (--embedded-govsync
    /// observe-only OR --embedded-superblock). OFF by default: an explicit
    /// operator decision. Like DSTX this gates the GETDATA itself — a
    /// governance inv (MSG_GOVERNANCE_OBJECT=17 / _VOTE=18) has no fee-only-safe
    /// unconditional consumer, so off-flag no gov inv earns a request and the
    /// wire is byte-identical to master (the govsync request still goes out at
    /// handshake, but its inv answer is not pulled → the store stays empty →
    /// every superblock height falls back to dashd, the pre-fix behaviour).
    /// ON arms the batched getdata + per-object vote sync; SERVING is separately
    /// gated by --embedded-superblock, so --embedded-govsync alone proves the
    /// store populates on the live canary WITHOUT arming the serve path.
    void set_gov_pull(bool on) { m_gov_pull_enabled = on; }
    bool gov_pull_enabled() const { return m_gov_pull_enabled; }

    /// One greppable line for the observe-only soak: governance invs the peer
    /// announced, how many were admitted+pulled once armed. Zero offered =
    /// "peer is not serving governance"; offered>0 with getdata>0 and the store
    /// counters (maintainer EMBED-STATUS) still zero = a verify/weight gap.
    std::string gov_ingest_status() const
    {
        return "[GOVSYNC-INGEST] armed=" + std::string(m_gov_pull_enabled ? "1" : "0")
             + " gov_inv_offered=" + std::to_string(m_gov_inv_offered)
             + " gov_inv=" + std::to_string(m_gov_inv_seen)
             + " getdata=" + std::to_string(m_gov_pull_sent)
             + " inflight=" + std::to_string(m_gov_inflight.size())
             + " retried=" + std::to_string(m_gov_pull_retried)
             + " exhausted=" + std::to_string(m_gov_pull_exhausted)
             + " covered_peers=" + std::to_string(gov_covered_peer_count());
    }
    uint64_t gov_inv_offered_count() const { return m_gov_inv_offered; }
    uint64_t gov_inv_seen_count()    const { return m_gov_inv_seen; }
    uint64_t gov_pull_sent_count()   const { return m_gov_pull_sent; }
    uint64_t gov_pull_retried_count() const { return m_gov_pull_retried; }
    size_t   gov_inflight_count()    const { return m_gov_inflight.size(); }
    size_t gov_covered_peer_count() const {
        size_t n = 0;
        for (const auto& [k, st] : m_gov_peer) if (st.covered) ++n;
        return n;
    }
    bool gov_peer_covered(const std::string& key) const {
        auto it = m_gov_peer.find(key);
        return it != m_gov_peer.end() && it->second.covered;
    }
    /// R5 coverage seam: fires (peer_key, covered) whenever a peer's govsync
    /// coverage proof flips (see GovPeerSync). main_dash routes it into
    /// GovSyncStatus::note_govsync_answered / _unanswered.
    void set_on_govsync_coverage(std::function<void(const std::string&, bool)> fn)
    { m_on_govsync_coverage = std::move(fn); }
    /// TEST/DEPLOYMENT SEAM: governance getdata retry timing (seconds).
    void set_gov_pull_timing(int64_t timeout_secs, int64_t giveup_secs)
    { m_gov_pull_timeout_secs = timeout_secs; m_gov_pull_giveup_secs = giveup_secs; }

    /// One greppable line: what the ingest lane asked for and what it got.
    /// received < pull_sent is normal (notfound, races, peers that drop);
    /// received == 0 with pull_sent > 0 for a sustained period is the
    /// signature of a peer set that will not serve us transactions.
    std::string tx_ingest_status() const
    {
        return "[MEMPOOL-INGEST] tx_inv_offered=" + std::to_string(m_tx_inv_offered)
             + " tx_inv=" + std::to_string(m_tx_inv_seen)
             + " getdata=" + std::to_string(m_tx_pull_sent)
             + " received=" + std::to_string(m_tx_received)
             + " inflight=" + std::to_string(m_tx_pull_inflight.size())
             + "/" + std::to_string(m_tx_pull_inflight_cap)
             + " skipped(budget)=" + std::to_string(m_tx_pull_skipped_budget)
             + " skipped(tip-body-busy)=" + std::to_string(m_tx_pull_skipped_busy)
             + " expired=" + std::to_string(m_tx_pull_expired)
             + " retry(parked/drained)=" + std::to_string(m_tx_retry_requeued)
             + "/" + std::to_string(m_tx_retry_drained)
             + " dstx_inv=" + std::to_string(m_dstx_inv_seen)
             + " dstx_getdata=" + std::to_string(m_dstx_pull_sent)
             + " dstx_received=" + std::to_string(m_dstx_received)
             + " not_asked(tx/dstx)=" + std::to_string(m_tx_unsolicited)
             + "/" + std::to_string(m_dstx_unsolicited)
             + " late(tx/dstx)=" + std::to_string(m_tx_late)
             + "/" + std::to_string(m_dstx_late)
             + " drain_isdlock(asked/delivered)=" + std::to_string(m_lock_drain_pulled)
             + "/" + std::to_string(m_lock_drain_delivered)
             + " drain_tx_not_pulled=" + std::to_string(m_lock_drain_tx_skipped)
             + " (seen_elsewhere/unseen/unwatched)="
             + std::to_string(m_lock_drain_skipped_seen) + "/"
             + std::to_string(m_lock_drain_skipped_unseen) + "/"
             + std::to_string(m_lock_drain_skipped_unwatched);
    }
    uint64_t tx_received_count() const { return m_tx_received; }
    size_t   tx_pull_inflight()  const { return m_tx_pull_inflight.size(); }
    uint64_t tx_pull_sent_count()        const { return m_tx_pull_sent; }
    uint64_t tx_pull_skipped_busy_count()const { return m_tx_pull_skipped_busy; }
    size_t   tx_retry_busy_count()       const { return m_tx_retry_busy.size(); }
    uint64_t tx_retry_requeued_count()   const { return m_tx_retry_requeued; }
    uint64_t tx_retry_drained_count()    const { return m_tx_retry_drained; }
    uint64_t dstx_inv_seen_count()       const { return m_dstx_inv_seen; }
    uint64_t dstx_pull_sent_count()      const { return m_dstx_pull_sent; }
    uint64_t dstx_received_count()       const { return m_dstx_received; }
    uint64_t tx_unsolicited_count()      const { return m_tx_unsolicited; }
    uint64_t tx_late_count()             const { return m_tx_late; }
    uint64_t dstx_unsolicited_count()    const { return m_dstx_unsolicited; }
    uint64_t dstx_late_count()           const { return m_dstx_late; }
    size_t   tx_pull_recent_count()      const { return m_tx_pull_recent.size(); }
    /// At most this many late-answer records: per slot, one expired ask per
    /// timeout inside the window, less the slot's own ask in flight.
    size_t tx_pull_recent_cap() const
    {
        return m_tx_pull_inflight_cap
             * static_cast<size_t>(TX_PULL_LATE_WINDOW_SEC / TX_PULL_TIMEOUT_SEC - 1);
    }

    /// Request a full block via plain MSG_BLOCK getdata (E2 pull seam).
    /// Routed to the peer that ANNOUNCED this block (block_source), which holds
    /// it by definition; falls back to the primary when the announcer is
    /// unknown (bulk/historical legs) or has churned out.
    ///
    /// Returns TRUE when the getdata was written to a peer; FALSE when there
    /// is no route at all (announcer unknown/churned AND no primary) — the
    /// request then died locally and NO peer will ever answer it. #138: a
    /// caller that keeps a request ledger (MnCheckpointLane::request_window)
    /// must not count a false return as requested, or a dropped tip-body
    /// fetch is never re-asked and the reseed bridge wedges. Callers with
    /// their own re-request loops may keep ignoring the return value.
    bool request_block(const uint256& block_hash)
    {
        return request_block_impl(block_hash, /*allow_compact=*/false);
    }

    /// Request a full block AND arm the lost-body watchdog for it (tip-follow
    /// path — see the BODY_REREQUEST_* rationale above). Plain
    /// request_block() stays untracked for the bulk/historical legs (UTXO
    /// window refill, checkpoint-lane bulk windows), whose volume would defeat
    /// the bound and whose own re-request loops already exist.
    ///
    /// #138: returns request_block()'s truth — TRUE only when the initial
    /// getdata reached a peer — so a ledger-keeping caller
    /// (MnCheckpointLane::request_window) can refuse to count a dead send.
    /// The watchdog slot is armed EITHER WAY: the locally-dead request (no
    /// announcer, no primary) is precisely the one that needs the retry most,
    /// and service_pending_bodies() puts it on the wire against the WHOLE
    /// pool as soon as a handshaked peer exists. A dead send leaves last_req
    /// at 0 so that first watchdog attempt is immediate, not 10 s late; a
    /// dead RE-ask of an existing slot leaves last_req alone so a caller's
    /// pump cadence can never push the watchdog's own timer out.
    bool request_block_tracked(const uint256& block_hash)
    {
        // #968a: decided BEFORE the slot is armed, so "no other body in
        // flight" (dashcore mapBlocksInFlight.size() == 1) reads the state
        // without this request in it.
        const bool allow_compact = compact_fetch_ready(block_hash);
        const bool sent = request_block_impl(block_hash, allow_compact);
        const int64_t now = now_sec();
        for (auto& pb : m_pending_bodies)
            if (pb.hash == block_hash) {
                if (sent) pb.last_req = now;
                maybe_fanout_tip_body(block_hash);
                return sent;
            }
        if (m_pending_bodies.size() >= effective_pending_cap())
            drop_oldest_pending_body();
        PendingBody pb;
        pb.hash      = block_hash;
        pb.first_req = now;
        pb.last_req  = sent ? now : 0;
        // The peer request_block() just sent the initial getdata to (announcer
        // for a tip body, or the round-robin pool peer for a bulk/historical
        // body). Recorded so the watchdog rotates AWAY from it to a neighbour
        // if it does not answer in time.
        pb.last_peer = m_last_requested_peer;
        m_pending_bodies.push_back(std::move(pb));
        // A tip body whose header is already known: ask more peers now.
        maybe_fanout_tip_body(block_hash);
        return sent;
    }

    /// Is `block_hash` already on the lost-body watchdog (requested, body not
    /// yet landed)?
    bool body_tracked(const uint256& block_hash) const
    {
        for (const auto& pb : m_pending_bodies)
            if (pb.hash == block_hash) return true;
        return false;
    }

    /// Ask for a body by hash ONCE: if the watchdog already tracks it (the inv
    /// path, or another by-height feeder, asked first) leave the slot alone
    /// and report it in flight; otherwise request_block_tracked(). For callers
    /// that re-drive on their own clock (PayeeFoldFeeder): every
    /// request_block_tracked() re-ask refreshes the slot's last_req, and a
    /// caller re-asking faster than the watchdog's doubling stall window
    /// (2 s .. 64 s) would keep that window from ever expiring — the staller
    /// would never be struck. The watchdog owns re-asks of a tracked body;
    /// the caller's clock only re-creates a slot that no longer exists.
    bool request_block_if_untracked(const uint256& block_hash)
    {
        if (body_tracked(block_hash)) return true;
        return request_block_tracked(block_hash);
    }

    /// dashd nStallingSince: tag ONE block as the HEAD-OF-LINE (front-of-
    /// ordered-window) body and ensure it is tracked. Reuses
    /// request_block_tracked()'s slot + #138 ledger honesty; the ONLY addition
    /// is the privileged marker service_pending_bodies() reads to disconnect the
    /// carrier on the FIRST stall and re-home to the fastest deliverer. Exactly
    /// one HOL slot exists at a time — marking a new front clears the previous
    /// (dashd arms the stall timer against a SINGLE carrier). Idempotent: safe to
    /// call every service tick; when the slot already exists it only re-tags,
    /// issuing no extra getdata. Reward-safe: fetch routing only.
    /// Returns request_block_tracked()'s truth (TRUE when a getdata reached a
    /// peer) so a ledger-keeping caller can refuse to count a dead send.
    bool request_head_of_line(const uint256& block_hash)
    {
        m_hol_hash = block_hash;
        bool existed = false;
        for (auto& pb : m_pending_bodies)
        {
            if (pb.hash == block_hash) { pb.hol = true; existed = true; }
            else                       pb.hol = false;
        }
        if (existed) return true;   // already tracked — re-tagged, no new getdata
        // Not tracked yet: create the slot + issue the initial getdata exactly as
        // request_block_tracked does, then mark the (possibly newly created) slot
        // HOL and clear the marker on every other slot.
        const bool sent = request_block_tracked(block_hash);
        for (auto& pb : m_pending_bodies) pb.hol = (pb.hash == block_hash);
        return sent;
    }

    /// Watchdog observability (KATs + POOL-STATUS).
    std::size_t pending_body_count()    const { return m_pending_bodies.size(); }
    uint64_t body_rerequests_total()    const { return m_body_rerequests_total; }
    uint64_t body_stall_evictions()     const { return m_body_stall_evictions; }
    // dashd nStallingSince telemetry: how many front-of-window carriers were
    // disconnected, how many HOL bodies were re-homed, and to whom last.
    uint64_t hol_disconnects()          const { return m_hol_disconnects; }
    uint64_t hol_rehomes()              const { return m_hol_rehomes; }
    std::string hol_last_rehome_target() const { return m_hol_last_rehome_target; }

    /// Send a getmnlistd (SML diff request) — E2/E3 masternode-list sync seam.
    ///
    /// OBSERVABILITY (2026-08-06). This used to return SILENTLY when there was
    /// no primary peer, and logged nothing on the way out either. That made a
    /// whole class of stall undiagnosable: when the production node's SML sat behind
    /// the tip for 156 s there was no way to tell from the log whether the
    /// request had been sent and gone unanswered, or had never been sent at
    /// all. Those two have completely different fixes, and the absence of this
    /// one line is what made the question unanswerable.
    ///
    /// Full hashes, not a prefix: at mainnet difficulty the leading ~14 nibbles
    /// of a block hash are difficulty padding and carry no information, and
    /// this line fires about once per tip so it can afford the bytes.
    ///
    /// `purpose` says what the ask is for (tip_mnlist_ask_book.hpp): only a
    /// Tip ask is recorded in the tip ask book.
    void send_getmnlistd(const uint256& base_block_hash, const uint256& block_hash,
                         dash::coin::AskPurpose purpose)
    {
        if (!m_primary) {
            LOG_WARNING << "[COIN-P2P] getmnlistd DROPPED (no primary peer):"
                        << " base=" << base_block_hash.GetHex()
                        << " target=" << block_hash.GetHex()
                        << " — the SML cannot advance until a peer is up";
            return;
        }
        // #154 CAPABILITY FILTER on the initial ask (flag default-OFF). The
        // pinned m_primary can be a proto<70214 peer structurally incapable of
        // serving GETMNLISTDIFF (NODE_NETWORK proves nothing — the silent
        // carriers ARE NODE_NETWORK). When the tracker is armed, rotate the ask
        // onto a capable carrier instead of burning it on a peer that cannot
        // answer; if none is capable, drop with a named cause. OFF => carrier is
        // m_primary and every byte below is identical to master.
        PeerSession* carrier = m_primary;
        if (!dash::coin::getmnlistd_emit_eligible(m_primary->version)) {
            carrier = next_stateful_peer();   // capability-filtered when armed
            if (!carrier || !dash::coin::getmnlistd_emit_eligible(carrier->version)) {
                LOG_WARNING << "[COIN-P2P] getmnlistd DROPPED (no getmnlistd-"
                               "capable peer, proto>=70214):"
                            << " base=" << base_block_hash.GetHex()
                            << " target=" << block_hash.GetHex();
                return;
            }
        }
        LOG_INFO << "[COIN-P2P] getmnlistd -> base=" << base_block_hash.GetHex()
                 << " target=" << block_hash.GetHex();
        auto msg = message_getmnlistd::make_raw(base_block_hash, block_hash);
        carrier->write(msg);
        note_getmnlistd_ask(purpose, block_hash, carrier->key);
    }

    /// Fold-snapshot variant of send_getmnlistd that ROTATES its carrier across
    /// the eligible pool (next_stateful_peer) instead of pinning to m_primary.
    /// The mn-checkpoint anchor->tip fold's deep base->anchor snapshot is the
    /// stateful leg that froze a cold soak for 26 min behind a single slow
    /// primary (LANE-WATCHDOG waiting_for=fold-mnlist-reply, re-asking the SAME
    /// primary). The reply is matched by block hash and only one getmnlistd is
    /// ever outstanding, so a reply from ANY carrier satisfies the same await —
    /// rotating the carrier is safe, and is exactly dashd's rotate-on-stall
    /// sync-peer behaviour. Reward-safe: this changes WHICH peer is asked, never
    /// the served MN-payee/quorum-root bytes (those stay DIP-4 client-verified
    /// against the block's own cbTx commitment before they are believed).
    void send_getmnlistd_rotating(const uint256& base_block_hash,
                                  const uint256& block_hash,
                                  dash::coin::AskPurpose purpose)
    {
        PeerSession* p = purpose == dash::coin::AskPurpose::Tip
                             ? next_stateful_peer_not_asked(block_hash)
                             : next_stateful_peer();
        if (!p) {
            LOG_WARNING << "[COIN-P2P] getmnlistd(rotating) DROPPED (no peer):"
                        << " base=" << base_block_hash.GetHex()
                        << " target=" << block_hash.GetHex()
                        << " — the fold cannot advance until a peer is up";
            return;
        }
        m_last_stateful_peer = p->key;
        LOG_INFO << "[COIN-P2P] getmnlistd(rotating) -> peer=" << p->key
                 << " base=" << base_block_hash.GetHex()
                 << " target=" << block_hash.GetHex();
        auto msg = message_getmnlistd::make_raw(base_block_hash, block_hash);
        p->write(msg);
        note_getmnlistd_ask(purpose, block_hash, p->key);
        // PR-0 instrumentation (record-only): stamp the mnlistdiff ask on this
        // carrier so the matching reply can be timed. Pure telemetry.
        p->note_request_sent(DatumClass::MnListDiff, arrival_now_ms());
    }

    /// Tip-change SECOND carrier. send_getmnlistd() asks m_primary only, and a
    /// peer that does not have the block yet does not answer: Dash Core
    /// v24.0.5 sends nothing back for a diff it cannot build and scores the
    /// asking peer 1 point (src/net_processing.cpp:5629-5651). On mainnet
    /// 2026-12-07 the pinned primary left 7.6% of 829 tip asks unanswered for
    /// more than 4 s. Ask one more peer, not the primary, at the same moment.
    /// Both replies carry the same (base, target): the first is applied, the
    /// second is the maintainer's "diff target already held" no-op, and a
    /// reply that lands after a newer tip is the base-continuity reject that
    /// keeps the state. Every reply is still checked against the block's own
    /// cbTx before it is used.
    ///
    /// The peer that announced the block holds it, so it is asked first;
    /// otherwise the next peer in rotation. This ask does NOT become
    /// m_last_stateful_peer: that slot names the carrier a later re-ask
    /// strikes as a non-server (send_getmnlistd_reask), and it must stay the
    /// carrier of the rotating/fold ask, not this extra one.
    ///
    /// Incremental asks only: a ZERO base asks for the full list, too large to
    /// ask for twice. Returns the peer asked, or empty when none qualified.
    /// Always a tip ask (AskPurpose::Tip): it is recorded in the tip ask book.
    std::string send_getmnlistd_second(const uint256& base_block_hash,
                                       const uint256& block_hash)
    {
        if (base_block_hash.IsNull()) return {};
        PeerSession* p = nullptr;
        if (PeerSession* a = announced_source(block_hash);
            a && a != m_primary && dash::coin::getmnlistd_emit_eligible(a->version))
            p = a;
        // Else the same order as next_stateful_peer() (round-robin,
        // block-serving peers first, the same capability filter), minus the
        // primary. Not next_stateful_peer() itself: it skips the last carrier
        // first, so with one other peer it would keep returning the primary.
        const std::size_t n = m_pool.size();
        for (int pass = 0; pass < 2 && !p; ++pass) {
            for (std::size_t i = 0; i < n; ++i) {
                PeerSession* c = m_pool[(m_stateful_rr + i) % n].get();
                if (c == m_primary || !c->handshake.complete()) continue;
                if (pass == 0 && !bulk_eligible(c)) continue;
                if (!dash::coin::getmnlistd_emit_eligible(c->version)) continue;
                m_stateful_rr = (m_stateful_rr + i + 1) % n;
                p = c;
                break;
            }
        }
        if (!p) return {};
        LOG_INFO << "[COIN-P2P] getmnlistd(second) -> peer=" << p->key
                 << " base=" << base_block_hash.GetHex()
                 << " target=" << block_hash.GetHex();
        auto msg = message_getmnlistd::make_raw(base_block_hash, block_hash);
        p->write(msg);
        note_getmnlistd_ask(dash::coin::AskPurpose::Tip, block_hash, p->key);
        p->note_request_sent(DatumClass::MnListDiff, arrival_now_ms());
        return p->key;
    }

    /// TIMEOUT RE-ASK of the STATEFUL getmnlistd leg — the recovery half of
    /// dashd's rotate-on-stall sync-peer behaviour, fired when the carrier we
    /// last asked did not answer in time (the tip-follow SmlResyncWatchdog
    /// re-request, or the mn-checkpoint fold's tick_pending_fold re-ask). Two
    /// things happen, and the live A/B (wf w8cr3yepg) proved BOTH were missing
    /// on this leg — it pinned every ask AND every re-ask to one primary:
    ///
    ///   (B) ROTATE — send_getmnlistd_rotating() picks a DIFFERENT eligible
    ///       archival carrier (next_stateful_peer avoids m_last_stateful_peer
    ///       and prefers CanServeBlocks/NODE_NETWORK), so a slow/limited peer
    ///       cannot wedge the fold by being re-asked forever.
    ///
    ///   (A) DEMOTE — strike the carrier that just stalled us as a demonstrated
    ///       non-server, in the SAME bulk-demotion tally the block-body lane
    ///       feeds. This is what makes the acquisition pump SEE a getmnlistd
    ///       stall: outbound_behind() then reads a demoted slot-holder, the
    ///       effective dial target expands (GetExtraFullOutboundCount) and
    ///       refill/rotate pulls in MORE fresh archival peers to reach one that
    ///       actually serves. Without it "behind" was blind to everything but
    ///       block bodies, so a getmnlistd-dominated near-tip window kept the
    ///       pool frozen at its base size even while a slow primary starved the
    ///       SML — exactly the EXPANSION-never-engaged half of the finding.
    ///
    /// Reward-safe: this changes only WHICH peer is asked and HOW MANY we dial.
    /// Exactly one getmnlistd is outstanding, so a reply from ANY carrier
    /// satisfies the same await; the served MN-payee/quorum-root bytes are
    /// still DIP-4 client-verified against the block's own cbTx commitment
    /// before they are believed; and a peer that later delivers a body clears
    /// its strike (forgive_bulk_nonserver on the ingest path).
    // PR-2 FRESH-DATUM RACE (flag/K default-OFF). Project the live pool into
    // ranked RaceCandidates for a datum class: only CanServeBlocks + handshaked
    // + non-demoted carriers are eligible (the SAME gate the stateful/bulk
    // selectors apply), scored so a lower measured delivery-latency EWMA (PR-0)
    // ranks higher and an unmeasured peer sits neutral (so it still gets raced
    // and gathers a measurement). Pure projection — no socket is touched here.
    std::vector<dash::coin::RaceCandidate> race_candidates(DatumClass cls) const
    {
        std::vector<dash::coin::RaceCandidate> out;
        out.reserve(m_pool.size());
        for (const auto& up : m_pool) {
            const PeerSession* pp = up.get();
            dash::coin::RaceCandidate c;
            c.key       = pp->key;
            c.netgroup  = dash::coin::peer_network_group(pp->addr.address());
            c.can_serve = can_serve_blocks(pp);
            // #154 getmnlistd SLOT TRACKER capability gate (flag default-OFF).
            // When the tracker is armed AND we are ranking the MnListDiff class,
            // a peer whose advertised protocol version cannot serve GETMNLISTDIFF
            // is made INELIGIBLE so a raced slot never lands on a structurally-
            // incapable carrier (NODE_NETWORK proves nothing; the silent carriers
            // ARE NODE_NETWORK). OFF => the extra term is `true` and this line is
            // byte-identical to master. Only WHO is asked changes; admission stays
            // content-addressed (diff.blockHash == m_snapshot_hash), never peer.
            const bool mnlistd_capable =
                !(dash::coin::embedded_getmnlistd_tracker_enabled()
                  && cls == DatumClass::MnListDiff)
                || dash::coin::getmnlistd_capable(pp->version);
            c.eligible  = pp->handshake.complete() && !bulk_demoted(pp->key)
                          && mnlistd_capable;
            const int64_t e = pp->delivery.ewma_ms(cls);
            c.score     = (e < 0) ? 0
                        : (e > 1000000 ? -1000000 : static_cast<int>(1000000 - e));
            out.push_back(std::move(c));
        }
        return out;
    }

    // Fan the SAME idempotent getmnlistd out to the K fastest-scored
    // CanServeBlocks carriers in DISTINCT netgroups and let the first valid
    // self-checked reply win (the lane's on_historical_snapshot dedups the
    // rest). Returns the number of carriers actually asked (0 => caller must
    // fall back to its single-carrier send; racing never REMOVES a request).
    // Reward-safe: this only changes FROM-WHOM and HOW-MANY; every reply still
    // flows through the identical DIP-4/merkle/payee self-check before it is
    // believed, and exactly one fold is licensed.
    int race_getmnlistd(const uint256& base_block_hash, const uint256& block_hash,
                        dash::coin::AskPurpose purpose)
    {
        const int width = dash::coin::fresh_datum_race_width();
        if (width <= 1) return 0;   // flag OFF or K==1 -> single carrier (today)
        auto targets = dash::coin::select_race_targets(
            race_candidates(DatumClass::MnListDiff), width);
        if (targets.size() < 2) return 0;   // <2 distinct-group carriers -> today
        int sent = 0;
        for (const auto& key : targets) {
            PeerSession* p = nullptr;
            for (const auto& up : m_pool) if (up->key == key) { p = up.get(); break; }
            if (!p) continue;
            auto msg = message_getmnlistd::make_raw(base_block_hash, block_hash);
            p->write(msg);
            note_getmnlistd_ask(purpose, block_hash, p->key);
            // PR-0 instrumentation (record-only): time each carrier's leg.
            p->note_request_sent(DatumClass::MnListDiff, arrival_now_ms());
            ++sent;
        }
        if (sent > 0)
            LOG_INFO << "[COIN-P2P] getmnlistd(RACE x" << sent << ") -> "
                     << targets.size() << " distinct-netgroup carriers,"
                     << " base=" << base_block_hash.GetHex()
                     << " target=" << block_hash.GetHex()
                     << " — first valid self-checked reply wins, the rest are"
                        " deduped";
        return sent;
    }

    void send_getmnlistd_reask(const uint256& base_block_hash,
                               const uint256& block_hash,
                               dash::coin::AskPurpose purpose)
    {
        // (A) the carrier we last asked demonstrably did not answer in time —
        // strike it so the acquisition pump treats it as a slot-holding non-
        // server and expands/rotates the outbound set toward a real server.
        if (!m_last_stateful_peer.empty() && holds_key(m_last_stateful_peer))
            note_bulk_nonserver(m_last_stateful_peer);
        reask_getmnlistd(base_block_hash, block_hash, purpose);
    }

    /// The same tip re-ask without the strike: the first repeats of a full
    /// list ask for an empty list (CoinStateMaintainer::reask_empty_list). A
    /// carrier still sending a large list is not demoted for it; the re-ask
    /// still goes to a carrier not yet asked for that block.
    void send_getmnlistd_reask_no_strike(const uint256& base_block_hash,
                                         const uint256& block_hash)
    {
        reask_getmnlistd(base_block_hash, block_hash, dash::coin::AskPurpose::Tip);
    }

    /// The re-ask after the maintainer refused a solicited tip mnlistdiff
    /// (CoinStateMaintainer::refuse_tip_diff, at most
    /// kTipDiffRefusalsBeforeResync per header tip). The peer struck as a
    /// non-server is the one whose reply was refused (refused_peer, the
    /// TipDiffContext key), not m_last_stateful_peer: a refused reply usually
    /// comes from the primary or the second carrier, which never set that
    /// slot. An empty or no longer held key strikes nobody. The re-ask
    /// itself is the same as send_getmnlistd_reask's, always as a tip ask
    /// (AskPurpose::Tip).
    void send_getmnlistd_reask_refused(const uint256& base_block_hash,
                                       const uint256& block_hash,
                                       const std::string& refused_peer)
    {
        if (!refused_peer.empty() && holds_key(refused_peer))
            note_bulk_nonserver(refused_peer);
        reask_getmnlistd(base_block_hash, block_hash, dash::coin::AskPurpose::Tip);
    }

    /// The re-ask shared by send_getmnlistd_reask and
    /// send_getmnlistd_reask_refused (after their strike) and
    /// send_getmnlistd_reask_no_strike: the tracker, else
    /// K distinct-netgroup carriers at once, else one rotating carrier.
    void reask_getmnlistd(const uint256& base_block_hash,
                          const uint256& block_hash,
                          dash::coin::AskPurpose purpose)
    {
        // #154 TRACKER-GOVERNED re-ask (flag default-OFF). When armed, the slot
        // tracker OWNS this re-ask: it applies the proto>=70214 capability
        // filter, the <=K in-flight budget, the fixed 10s per-slot timer (no
        // backoff) and the 3 boolean tiers, and it decides WHICH capable
        // carriers get asked NOW. A slot still younger than 10s is left running
        // (no new ask) so the tracker — not a growing wall-clock ladder — bounds
        // the cadence; at 100s the oldest ask ESCALATES the outbound set. OFF =>
        // the tracker is never consulted and the race+rotating ladder below runs
        // verbatim (byte-identical to master).
        if (dash::coin::embedded_getmnlistd_tracker_enabled()) {
            reask_via_tracker(base_block_hash, block_hash, purpose);
            return;
        }
        // (B') PR-2: race the re-ask across K distinct-netgroup carriers so a
        // slow winner does not cost a whole wall-clock re-ask interval. Only
        // WHO/HOW-MANY changes; the reply is matched by the unchanged
        // m_snapshot_hash and DIP-4 self-checked before it is folded. Flag OFF
        // or K==1 or <2 carriers => race_getmnlistd() returns 0 and we take the
        // identical single rotating carrier below (byte-identical to master).
        if (race_getmnlistd(base_block_hash, block_hash, purpose) > 0) return;
        // (B) rotate to a fresh archival carrier and send (never drops: the
        // rotating send falls back to any handshaked peer, then m_primary).
        send_getmnlistd_rotating(base_block_hash, block_hash, purpose);
    }

    /// #154: project the live pool into the slot tracker and let it GOVERN the
    /// re-ask — capability filter (proto>=70214) + <=K slots + fixed 10s per-slot
    /// timers (no backoff) + 3 boolean tiers + 100s expiry->ESCALATE. Returns the
    /// number of getmnlistd messages actually written (0 => every slot is still
    /// younger than 10s, or no capable carrier exists; either way the tracker has
    /// decided no NEW ask is due). Reward-safe: only WHEN a slot retargets and
    /// FROM-WHOM changes; the reply is matched by the unchanged m_snapshot_hash
    /// and DIP-4 self-checked before it is folded, and no fold is rewound.
    int reask_via_tracker(const uint256& base_block_hash, const uint256& block_hash,
                          dash::coin::AskPurpose purpose)
    {
        m_getmnlistd_tracker.configure(dash::coin::fresh_datum_race_width());
        const int64_t now = arrival_now_ms();
        // 100s EXPIRY -> ESCALATE: the oldest outstanding ask has gone unanswered
        // ~10x past the fixed cadence. Raise the stateful-stall signal so the
        // acquisition pump expands the outbound set (dashd SetTryNewOutboundPeer)
        // toward a fresher capable carrier. This ESCALATES the peer set; it never
        // repeats an identical ask to the same set and never rewinds a fold.
        const int64_t oldest = m_getmnlistd_tracker.oldest_asked_at(now);
        if (dash::coin::classify_getmnlistd_expiry(now, oldest)
                == dash::coin::GetmnlistdExpiryAction::Escalate)
            m_stateful_stall = true;
        auto cands = getmnlistd_candidates();
        auto keys  = m_getmnlistd_tracker.plan(cands, now);
        int sent = 0;
        for (const auto& key : keys) {
            PeerSession* p = nullptr;
            for (const auto& up : m_pool) if (up->key == key) { p = up.get(); break; }
            if (!p) continue;
            m_last_stateful_peer = p->key;
            auto msg = message_getmnlistd::make_raw(base_block_hash, block_hash);
            p->write(msg);
            note_getmnlistd_ask(purpose, block_hash, p->key);
            p->note_request_sent(DatumClass::MnListDiff, now);
            ++sent;
        }
        if (sent > 0)
            LOG_INFO << "[COIN-P2P] getmnlistd(TRACKER x" << sent << ") -> "
                     << sent << " capable slot-tracked carrier(s)"
                        " (proto>=70214, fixed 10s per-slot, <=K in-flight),"
                     << " base=" << base_block_hash.GetHex()
                     << " target=" << block_hash.GetHex();
        return sent;
    }

    /// #154: project every handshaked, serve-eligible peer into a slot-tracker
    /// candidate. The tracker itself applies the capability filter (proto>=70214)
    /// and the tier/slot/netgroup discipline — this is a pure projection, no
    /// socket is touched. serve_eligible mirrors the race's own gate (handshaked,
    /// CanServeBlocks, not bulk-demoted).
    std::vector<dash::coin::GetmnlistdCandidate> getmnlistd_candidates() const
    {
        std::vector<dash::coin::GetmnlistdCandidate> out;
        out.reserve(m_pool.size());
        for (const auto& up : m_pool) {
            const PeerSession* pp = up.get();
            dash::coin::GetmnlistdCandidate c;
            c.key            = pp->key;
            c.netgroup       = dash::coin::peer_network_group(pp->addr.address());
            c.proto_version  = pp->version;
            c.serve_eligible = pp->handshake.complete()
                               && can_serve_blocks(pp)
                               && !bulk_demoted(pp->key);
            out.push_back(std::move(c));
        }
        return out;
    }

    /// dashd SetTryNewOutboundPeer for the STATEFUL leg. The mn-ckpt lane's
    /// wall-clock watchdog calls this TRUE while a bridging getmnlistd has been
    /// unanswered past its grace and FALSE once it is served, raising/clearing
    /// the outbound-behind expansion signal so the pool acquires a peer that
    /// will answer instead of pinning at its base target on a silent carrier.
    /// Reward-safe: dial-count only, the applied list is untouched.
    void note_stateful_stall(bool stalled) { m_stateful_stall = stalled; }

    /// Send a getqrinfo (DIP-24 quorum-rotation-info request) — the ROTATED
    /// counterpart of send_getmnlistd above. An EMPTY baseBlockHashes asks for
    /// FULL (base=ZERO) mnlistdiffs at every cycle height, which is what the
    /// member-set port needs: a full list is self-authenticating against its
    /// own cbTx.merkleRootMNList, an incremental one is not.
    void send_getqrinfo(const std::vector<uint256>& base_block_hashes,
                        const uint256& block_request_hash,
                        bool extra_share = false)
    {
        if (!m_primary) return;
        auto msg = message_getqrinfo::make_raw(base_block_hashes,
                                               block_request_hash, extra_share);
        m_primary->write(msg);
        // PR-0 instrumentation (record-only): stamp the qrinfo ask so the reply
        // can be timed. Pure telemetry.
        m_primary->note_request_sent(DatumClass::QrInfo, arrival_now_ms());
    }

    /// Send a govsync (MNGOVERNANCESYNC) PRIME — E-SUPERBLOCK governance-object
    /// sync seam. A zero nProp with an EMPTY bloom filter requests ALL governance
    /// objects + votes; the peer streams them back as govobj / govobjvote
    /// messages, which the handlers above forward into the GovernanceStore.
    ///
    /// COVERAGE-PRIME, EXACTLY ONCE PER PEER (routing class 3). dashcore answers a
    /// govsync(nProp=0) with OBJECT invs only (SyncObjects), and the R5
    /// completeness predicate (set_superblock_sync_complete_fn) needs
    /// >= min_peers (2) DISTINCT peers primed before it can flip TRUE — coverage
    /// is the defence against a single peer withholding the winning trigger.
    ///
    /// But a full govsync must be sent to each peer AT MOST ONCE per expiry
    /// window: dashd PUNISHES a repeat from the same address inside its
    /// per-request fulfilled window (Params().FulfilledRequestExpireTime(), 1h on
    /// mainnet) with Misbehaving(20) in CGovernanceManager::SyncObjects ("Asking
    /// for the whole list multiple times in a short period of time is no good") —
    /// five repeats = score 100 = ban. This is the requester-side mirror of
    /// dashcore's own CMasternodeSync + netfulfilledman
    /// HasFulfilledRequest("governance-sync") gate.
    ///
    /// PER-SESSION DRIVE: the prime is emitted from the VERACK HANDLER, per
    /// session, right beside the getsporks leg (routing-class-3, exactly-once):
    /// each peer is primed once at its own handshake, so both the future primary
    /// (first verack) and every witness peer (later veracks) get covered —
    /// mirroring how getsporks reaches every handshaked peer. That drive routes
    /// through send_govsync_prime_to() below (single source of the window
    /// discipline). This pool-wide walker is retained as the reprime-after-expiry
    /// / test seam and a future hourly re-ask primitive: it primes each handshaked
    /// peer whose key is not already in m_govsync_primed (within
    /// m_govsync_reprime_secs) and RETURNS the vector of NEWLY primed keys, so R5
    /// coverage accrues peer-by-peer without any single call fanning out.
    std::vector<std::string> send_govsync_prime()
    {
        std::vector<std::string> primed;
        for (auto& p : m_pool) {
            if (send_govsync_prime_to(p.get()))
                primed.push_back(p->key);
        }
        return primed;
    }

    /// Prime EXACTLY this peer with a full govsync(nProp=0), honouring the
    /// once-per-expiry-window discipline. Returns TRUE iff a govsync was actually
    /// written (peer handshaked AND not primed within m_govsync_reprime_secs);
    /// FALSE on a window-skip or an unhandshaked peer. SINGLE SOURCE OF TRUTH for
    /// the wire discipline: both the per-session verack driver and the pool-wide
    /// walker route their write through here, so the at-most-once-per-key-per-
    /// window guarantee holds regardless of caller — the requester-side mirror of
    /// dashd's netfulfilledman HasFulfilledRequest("governance-sync") gate (a
    /// repeat inside the window draws Misbehaving(20) in
    /// CGovernanceManager::SyncObjects). peer_key is addr:port, matching dashd's
    /// per-address fulfilled-request identity, so the window survives reconnects.
    bool send_govsync_prime_to(PeerSession* p)
    {
        if (!p || !p->handshake.complete()) return false;
        const int64_t now = now_sec();
        auto it = m_govsync_primed.find(p->key);
        if (it != m_govsync_primed.end() &&
            m_govsync_reprime_secs > 0 &&
            now - it->second < m_govsync_reprime_secs) {
            // already primed within the expiry window — a repeat here is exactly
            // the CGovernanceManager::SyncObjects Misbehaving(20) hazard, so skip
            // it (dashd's own netfulfilledman once-only gate).
            return false;
        }
        auto m = message_govsync::make_raw(
            uint256::ZERO,           // nProp = 0 => request all objects
            std::vector<uint8_t>{},  // empty filter vData
            /*nHashFuncs=*/0u, /*nTweak=*/0u, /*nFlags=*/uint8_t{0});
        p->write(m);
        m_govsync_primed[p->key] = now;
        // A fresh prime re-opens this peer's coverage proof: it must answer
        // THIS prime (a new ssc) before it counts again.
        auto& st = m_gov_peer[p->key];
        st.primed = true;
        st.ssc = false;
        st.ssc_count = -1;
        gov_set_covered(p->key, st, false);
        return true;
    }

    // ── E-SUPERBLOCK governance pull + coverage machinery ─────────────────

    void gov_set_covered(const std::string& key, GovPeerSync& st, bool covered)
    {
        if (st.covered == covered) return;
        st.covered = covered;
        LOG_INFO << "[" << m_chain_label << "] govsync coverage "
                 << (covered ? "PROVEN" : "revoked") << " for " << key
                 << " (ssc=" << st.ssc_count << " announced=" << st.announced.size()
                 << " pending=" << st.pending.size() << ")";
        if (m_on_govsync_coverage) m_on_govsync_coverage(key, covered);
    }

    void gov_eval_coverage(const std::string& key, GovPeerSync& st)
    {
        // A zero-object answer only counts while we have never seen a single
        // governance object from anyone: a peer that claims an empty set when
        // objects demonstrably exist is not proof of anything (LOW).
        const bool zero_ok = st.ssc_count > 0 || m_gov_objects_received_total == 0;
        const bool c = st.primed && st.ssc && st.ssc_count >= 0 && zero_ok &&
                       !st.overflow &&
                       st.announced.size() >= static_cast<size_t>(st.ssc_count) &&
                       st.pending.empty();
        gov_set_covered(key, st, c);
    }

    bool gov_received(uint32_t type, const uint256& h) const
    {
        return m_gov_received.count({type, h}) != 0;
    }

    void gov_inflight_erase(std::map<GovKey, GovInflight>::iterator it)
    {
        auto pit = m_gov_inflight_per_peer.find(it->second.peer);
        if (pit != m_gov_inflight_per_peer.end() && pit->second > 0 && --pit->second == 0)
            m_gov_inflight_per_peer.erase(pit);
        m_gov_inflight.erase(it);
    }

    /// (Re)assign an in-flight pull to `peer` at `now`.
    void gov_inflight_assign(const GovKey& k, GovInflight& f, const std::string& peer, int64_t now)
    {
        if (!f.peer.empty()) {
            auto pit = m_gov_inflight_per_peer.find(f.peer);
            if (pit != m_gov_inflight_per_peer.end() && pit->second > 0 && --pit->second == 0)
                m_gov_inflight_per_peer.erase(pit);
        }
        f.peer = peer;
        f.at = now;
        if (f.tried.size() < GOV_ANNOUNCERS_CAP) f.tried.insert(peer);
        ++m_gov_inflight_per_peer[peer];
        m_gov_inflight_order.emplace_back(now, k);
    }

    void gov_mark_received(uint32_t type, const uint256& h)
    {
        const auto k = std::make_pair(type, h);
        if (auto it = m_gov_inflight.find(k); it != m_gov_inflight.end()) gov_inflight_erase(it);
        if (type == static_cast<uint32_t>(inventory_type::govobject)) ++m_gov_objects_received_total;
        if (m_gov_received.insert(k).second) {
            m_gov_received_order.push_back(k);
            while (m_gov_received_order.size() > GOV_RECEIVED_CAP) {
                m_gov_received.erase(m_gov_received_order.front());
                m_gov_received_order.pop_front();
            }
        }
        if (type == static_cast<uint32_t>(inventory_type::govobject)) {
            for (auto& [key, st] : m_gov_peer) {
                if (st.pending.erase(h)) gov_eval_coverage(key, st);
            }
        }
    }

    void gov_on_announce(PeerSession* p, const inventory_type& inv, int64_t now,
                         std::vector<inventory_type>& batch)
    {
        const uint32_t type = static_cast<uint32_t>(inv.m_type);
        const auto k = std::make_pair(type, inv.m_hash);
        if (inv.base_type() == inventory_type::govobject) {
            auto& st = m_gov_peer[p->key];
            const bool have = gov_received(type, inv.m_hash);
            if (st.announced.size() >= GOV_ANNOUNCED_CAP ||
                (!have && st.pending.size() >= GOV_PENDING_CAP)) {
                // MED-B: more objects than any real network carries. Stop
                // tracking for this connection, which can never cover.
                st.overflow = true;
            } else {
                st.announced.insert(inv.m_hash);
                if (!have) st.pending.insert(inv.m_hash);
            }
            gov_eval_coverage(p->key, st);
        }
        if (gov_received(type, inv.m_hash)) return;            // already have it
        auto it = m_gov_inflight.find(k);
        if (it == m_gov_inflight.end()) {
            if (m_gov_inflight.size() >= GOV_INFLIGHT_CAP ||
                m_gov_inflight_per_peer[p->key] >= GOV_INFLIGHT_PER_PEER_CAP) {
                ++m_gov_pull_capped;                           // not asked at all
                return;
            }
            GovInflight f;
            f.created = now;
            f.announcers.insert(p->key);
            auto [nit, ok] = m_gov_inflight.emplace(k, std::move(f));
            gov_inflight_assign(k, nit->second, p->key, now);
            ++m_gov_inv_seen;
            batch.emplace_back(inv.m_type, inv.m_hash);
            return;
        }
        auto& f = it->second;
        if (f.announcers.size() < GOV_ANNOUNCERS_CAP) f.announcers.insert(p->key);
        if (!f.tried.count(p->key) && now - f.at >= m_gov_pull_timeout_secs &&
            m_gov_inflight_per_peer[p->key] < GOV_INFLIGHT_PER_PEER_CAP) {
            gov_inflight_assign(k, f, p->key, now);
            ++m_gov_pull_retried;
            batch.emplace_back(inv.m_type, inv.m_hash);
        }
    }

    /// Pool tick: re-ask every timed-out governance pull from an announcer
    /// that has not been tried; give an exhausted entry up after the give-up
    /// window so a later announcement starts afresh. Pops only expired
    /// deadlines (bounded per tick) — never walks the whole in-flight map.
    void gov_retry_tick(int64_t now)
    {
        std::map<std::string, std::vector<inventory_type>> asks;
        size_t budget = GOV_TICK_BUDGET;
        while (budget-- > 0 && !m_gov_inflight_order.empty() &&
               now - m_gov_inflight_order.front().first >= m_gov_pull_timeout_secs) {
            const auto [at, k] = m_gov_inflight_order.front();
            m_gov_inflight_order.pop_front();
            auto it = m_gov_inflight.find(k);
            if (it == m_gov_inflight.end() || it->second.at != at) continue;   // stale
            auto& f = it->second;
            std::string next;
            for (const auto& a : f.announcers) {
                if (f.tried.count(a)) continue;
                if (m_gov_inflight_per_peer[a] >= GOV_INFLIGHT_PER_PEER_CAP) continue;
                auto* s = find_session(a);
                if (s && s->handshake.complete()) { next = a; break; }
            }
            if (!next.empty()) {
                gov_inflight_assign(k, f, next, now);
                ++m_gov_pull_retried;
                asks[next].emplace_back(static_cast<inventory_type::inv_type>(k.first), k.second);
                continue;
            }
            if (now - f.created >= m_gov_pull_giveup_secs) {
                ++m_gov_pull_exhausted;
                gov_inflight_erase(it);
                continue;
            }
            f.at = now;                                  // check again later
            m_gov_inflight_order.emplace_back(now, k);
        }
        for (auto& [key, invs] : asks) {
            auto* s = find_session(key);
            if (!s) continue;
            // Dash Core MAX_INV_SZ: a getdata carries at most 50000 entries.
            for (size_t off = 0; off < invs.size(); off += m_gov_getdata_chunk) {
                const size_t n = std::min(m_gov_getdata_chunk, invs.size() - off);
                std::vector<inventory_type> chunk(invs.begin() + off, invs.begin() + off + n);
                m_gov_pull_sent += chunk.size();
                auto getdata_msg = message_getdata::make_raw(chunk);
                s->write(getdata_msg);
            }
        }
    }

    /// Mark an in-flight pull for immediate retry (front of the deadline queue).
    void gov_inflight_retry_now(const GovKey& k, GovInflight& f)
    {
        f.at = 0;
        m_gov_inflight_order.emplace_front(0, k);
    }

    /// TEST SEAM: getdata chunk size (Dash Core MAX_INV_SZ = 50000).
    void set_gov_getdata_chunk_for_test(size_t n) { m_gov_getdata_chunk = n ? n : 1; }
    int64_t govsync_reprime_secs() const { return m_govsync_reprime_secs; }
    uint64_t gov_pull_capped_count() const { return m_gov_pull_capped; }
    bool gov_peer_overflowed(const std::string& key) const {
        auto it = m_gov_peer.find(key);
        return it != m_gov_peer.end() && it->second.overflow;
    }

    void gov_forget_received(uint32_t type, const uint256& h)
    {
        if (m_gov_received.erase({type, h}) == 0) return;
        // The order deque keeps the stale key; eviction of an absent key is a
        // no-op erase, so the bound still holds.
    }
    void gov_forget_received_type(uint32_t type)
    {
        std::deque<GovKey> kept;
        for (const auto& k : m_gov_received_order) {
            if (k.first == type) m_gov_received.erase(k);
            else kept.push_back(k);
        }
        m_gov_received_order.swap(kept);
    }

    PeerSession* find_session(const std::string& key)
    {
        for (auto& up : m_pool)
            if (up->key == key) return up.get();
        return nullptr;
    }

    /// TEST/DEPLOYMENT SEAM: the govsync-prime re-ask TTL, seconds. Default 3600
    /// (dashd's mainnet nFulfilledRequestExpireTime). 0 disables the once-only
    /// guard so every call re-primes — used by the reprime-after-expiry KAT.
    void set_govsync_reprime_secs(int64_t secs) { m_govsync_reprime_secs = secs; }

    /// Per-object vote sync (E-SUPERBLOCK, routing class 2 for THIS leg): dashcore
    /// serves a governance object's VOTES only in reply to a govsync whose nProp
    /// is that object's hash. A govsync(nProp=0) invs OBJECTS only, never their
    /// votes, so a trigger's funding votes are unreachable until we ask for
    /// them by hash. Fired from the govobj handler the moment a TRIGGER object
    /// is accepted, and by the maintainer's C4 re-syncs at H - maturity window,
    /// H - late lead and H - 2, to every handshaked peer.
    ///
    /// THE FILTER MUST BE NON-EMPTY. Dash Core v24 net_governance.cpp:116-162:
    /// a nonzero nProp with an EMPTY bloom filter is an OBJECT FETCH (the peer
    /// answers with the object's inv, never its votes); and before v24 an
    /// empty filter made CBloomFilter::contains() return true for every vote
    /// (bloom.cpp:72-75), so GetSyncableVoteInvs skipped them all. Either way
    /// an empty filter yields ZERO votes. We send the smallest valid filter
    /// that matches nothing: one zero byte, one hash function — every vote
    /// hash misses it, so the peer streams the whole vote set.
    ///
    /// AT MOST ONCE PER (PEER, OBJECT) PER EXPIRY WINDOW: v24 records a vote
    /// sync as a fulfilled request and punishes a repeat inside
    /// nFulfilledRequestExpireTime with Misbehaving(20) (net_governance.cpp
    /// 120-133). Each peer is skipped while its window runs; the reply is
    /// bounded by one object's vote set. The vote-type inv dedup is forgotten
    /// first so votes pulled-and-dropped inside the 600 s dedup TTL are pulled
    /// again (a later trigger arrival must still get its votes).
    std::size_t send_govsync(const uint256& prop)
    {
        const int64_t now = now_sec();
        std::size_t sent = 0;
        bool forgot = false;
        for (auto& p : m_pool) {
            if (!p->handshake.complete()) continue;
            const auto key = std::make_pair(p->key, prop);
            auto it = m_govsync_votes_sent.find(key);
            if (it != m_govsync_votes_sent.end() && m_govsync_votes_resync_secs > 0 &&
                now - it->second < m_govsync_votes_resync_secs) {
                ++m_govsync_votes_skipped;
                continue;
            }
            if (!forgot) {
                // Gov invs bypass InvDedup; the "already received" set is what
                // would suppress the re-announced votes. An explicit vote
                // re-sync must be able to re-pull votes dropped earlier (e.g.
                // past the orphan budget) — the maintainer's verified-vote
                // memo keeps the re-pull from costing any BLS work.
                gov_forget_received_type(static_cast<uint32_t>(inventory_type::govobjectvote));
                forgot = true;
            }
            auto m = message_govsync::make_raw(
                prop, std::vector<uint8_t>{0x00}, /*nHashFuncs=*/1u, /*nTweak=*/0u,
                /*nFlags=*/uint8_t{0});
            p->write(m);
            m_govsync_votes_sent[key] = now;
            ++sent;
        }
        // Bound the bookkeeping: entries older than the window are dead.
        if (m_govsync_votes_sent.size() > 4096) {
            for (auto it = m_govsync_votes_sent.begin(); it != m_govsync_votes_sent.end();) {
                if (now - it->second >= m_govsync_votes_resync_secs) it = m_govsync_votes_sent.erase(it);
                else ++it;
            }
        }
        return sent;
    }

    /// Fetch a governance OBJECT we only know by hash (the parent of an orphan
    /// vote): MNGOVERNANCESYNC nProp=hash with an EMPTY filter — exactly
    /// dashd's own orphan-parent request (net_governance.cpp:47-61, 258-265).
    /// v24 answers with the object's inv (not tracked as a fulfilled request,
    /// net_governance.cpp:113-118 — no penalty); a pre-v24 peer treats it as a
    /// vote sync whose empty filter matches every vote, i.e. sends nothing.
    std::size_t send_govobject_fetch(const uint256& prop)
    {
        // MED-C: an explicit fetch must be able to pull an object we received
        // before (and could not keep, e.g. its signer was not resolvable yet):
        // forget the "already received" marker so the answering inv is pulled.
        gov_forget_received(static_cast<uint32_t>(inventory_type::govobject), prop);
        std::size_t sent = 0;
        for (auto& p : m_pool) {
            if (!p->handshake.complete()) continue;
            auto m = message_govsync::make_raw(
                prop, std::vector<uint8_t>{}, 0u, 0u, uint8_t{0});
            p->write(m);
            ++sent;
        }
        return sent;
    }

    /// DEPLOYMENT SEAM: the per-(peer, object) vote re-sync window, seconds.
    /// Must be >= the network's nFulfilledRequestExpireTime (mainnet 3600,
    /// testnet 300). 0 disables the guard (KATs).
    void set_govsync_votes_resync_secs(int64_t secs) { m_govsync_votes_resync_secs = secs; }
    uint64_t govsync_votes_skipped() const { return m_govsync_votes_skipped; }

    /// Relay a pre-serialized won block as a `block` P2P message (the embedded
    /// P2P-relay arm of the dual-path broadcaster).
    ///
    /// ── RELAY POLICY: BROADCAST TO EVERY HANDSHAKED PEER. ────────────────
    ///
    /// This is the money path, so the policy is stated here and not inferred.
    /// With one peer there was no decision to make. With a pool there is, and
    /// the two failure modes are not symmetric:
    ///
    ///   * relaying the same found block to N peers costs N block-sized sends
    ///     and is, protocol-wise, a NON-EVENT — every node we reach already
    ///     forwards it to its own peers, and a node that already has it simply
    ///     ignores the duplicate. Duplicate submission IS success.
    ///   * relaying to ONE peer that happens to be a slow, forked, or
    ///     half-open link loses the block outright. There is no retry: the
    ///     share is already spent.
    ///
    /// So we deliberately buy redundancy with bandwidth we do not care about,
    /// on the one message per day where it matters. No peer selection, no
    /// "best" peer heuristic, no primary-only shortcut — every peer that has
    /// finished its handshake gets the block.
    ///
    /// Returns the number of peers written to; 0 means the block reached NO
    /// coin-P2P peer and the caller must fall back to the submitblock-RPC arm.
    /// The dual-path broadcaster's NEVER-SILENT-DROP contract depends on that
    /// count being honest, so it is logged either way.
    ///
    /// #968 BIP 152: a peer that asked us for high-bandwidth announcements
    /// (sendcmpct(1, 1), dashcore m_requested_hb_cmpctblocks) gets the block
    /// as cmpctblock FIRST and then the full block as well (dashcore
    /// NewPoWValidBlock; compact_announce.hpp). Those peers go in a second
    /// pass, so building the cmpctblock never delays any other peer's block.
    /// Every handshaked peer still gets exactly one `block`.
    std::size_t submit_block_p2p_raw(const std::vector<unsigned char>& raw_block)
    {
        const bool announce = compact_announce_enabled();
        std::size_t sent = 0;
        std::string targets;
        std::vector<std::string> hb_keys;
        auto send_block = [&](PeerSession* p) {
            auto rmsg = std::make_unique<RawMessage>("block", PackStream(raw_block));
            p->write(rmsg);
            if (!targets.empty()) targets += ",";
            targets += p->key;
            ++sent;
        };
        for (auto& p : m_pool)
        {
            if (!p->handshake.complete()) continue;
            if (announce && m_cmpct_neg.prefers_compact_announce(p->key))
            {
                hb_keys.push_back(p->key);
                continue;
            }
            send_block(p.get());
        }
        std::size_t compact_sent = 0;
        if (!hb_keys.empty())
        {
            // Anything thrown while the cmpctblock is built means no
            // cmpctblock; the loop below still writes the full block to every
            // marked peer.
            std::string why;
            std::shared_ptr<const dash::coin::vendor::CBlockHeaderAndShortTxIDs> cmpct;
            std::vector<unsigned char> cmpct_bytes;
            try
            {
                cmpct = prepare_compact_announce(raw_block, why);
                if (cmpct)
                {
                    auto ps = pack(*cmpct);
                    auto sp = ps.get_span();
                    const auto* b = reinterpret_cast<const unsigned char*>(sp.data());
                    cmpct_bytes.assign(b, b + sp.size());
                }
            } catch (const std::exception& e)
            {
                cmpct.reset();
                cmpct_bytes.clear();
                why = std::string("cmpctblock build threw: ") + e.what();
            } catch (...)
            {
                cmpct.reset();
                cmpct_bytes.clear();
                why = "cmpctblock build threw";
            }
            if (cmpct)
            {
                ++m_cmpct_announced_blocks;
            }
            else
            {
                ++m_cmpct_announce_skipped;
                LOG_INFO << "[" << m_chain_label << "] won-block cmpctblock NOT sent ("
                         << why << "); " << hb_keys.size()
                         << " high-bandwidth peer[s] get the full block only";
            }
            for (const auto& k : hb_keys)
            {
                PeerSession* p = find_peer(k);
                if (!p || !p->handshake.complete()) continue;
                if (cmpct)
                {
                    auto cmsg = std::make_unique<RawMessage>("cmpctblock", PackStream(cmpct_bytes));
                    p->write(cmsg);
                    m_cmpct_tx.note_pushed(p->key);
                    ++m_cmpct_announced;
                    ++compact_sent;
                }
                send_block(p);
            }
        }
        if (sent == 0)
        {
            LOG_ERROR << "[" << m_chain_label << "] no handshaked coin-network peer; "
                         "cannot relay won block over embedded P2P";
            return 0;
        }
        LOG_INFO << "[" << m_chain_label << "] won-block BROADCAST over embedded P2P ("
                 << raw_block.size() << " bytes) to " << sent
                 << " peer[s]: " << targets
                 << (compact_sent ? " (cmpctblock first to " + std::to_string(compact_sent)
                                        + " high-bandwidth peer[s])"
                                  : std::string());
        return sent;
    }

    /// #968: the cmpctblock for a block we found, or null with `why` set.
    /// dashcore raises NewPoWValidBlock only for a block on top of its active
    /// tip (validation.cpp:4845); ours is the best body we hold (m_body_tip,
    /// the same tip the cmpctblock receive gate uses). No best body (compact
    /// receive not wired, or cold) = no cmpctblock.
    std::shared_ptr<const dash::coin::vendor::CBlockHeaderAndShortTxIDs>
    prepare_compact_announce(const std::vector<unsigned char>& raw_block, std::string& why)
    {
        BlockType block;
        try
        {
            PackStream ps(raw_block);
            ps >> block;
        } catch (const std::exception& e)
        {
            why = std::string("block does not decode: ") + e.what();
            return nullptr;
        }
        {
            auto re = pack(block);
            auto sp = re.get_span();
            const auto* b = reinterpret_cast<const unsigned char*>(sp.data());
            if (sp.size() != raw_block.size() || !std::equal(b, b + sp.size(), raw_block.begin()))
            {
                why = "re-encoded block differs from the submitted bytes";
                return nullptr;
            }
        }
        auto hp = pack(static_cast<const BlockHeaderType&>(block));
        const uint256 hash = dash::crypto::hash_x11(hp.get_span());
        const bool on_tip = m_body_tip.has_value()
                            && block.m_previous_block == m_body_tip->hash;
        const uint32_t height = on_tip ? m_body_tip->height + 1 : 0;
        return m_cmpct_tx.announce(block, hash, on_tip, height, why);
    }

    // ICommunicator
    void error(const message_error_type& err, const NetService& service, const std::source_location where = std::source_location::current()) override
    {
        // Copy — the NetService reference may dangle once the socket is freed.
        NetService svc_copy = service;
        // DEMUX: an error names the socket it came from (core/socket.cpp passes
        // its own m_addr on every error path), so it removes exactly THAT peer.
        // One peer erroring out must never disturb the other seven.
        PeerSession* p = find_peer(svc_copy.to_string());
        if (!p)
        {
            // Already removed (double-fire race), or an error for a socket we
            // never attached. Safe to ignore — but say so, because silently
            // swallowing it is how a leaked pool slot would hide.
            LOG_DEBUG_COIND << "[" << m_chain_label << "] error for unknown peer "
                            << svc_copy.to_string() << ": " << err
                            << " (already removed?)";
            return;
        }
        remove_peer(p, err);
    }

    void error(const boost::system::error_code& ec, const NetService& service, const std::source_location where = std::source_location::current()) override
    {
        error(parse_net_error(ec), service, where);
    }

    void handle(std::unique_ptr<RawMessage> rmsg, const NetService& service) override
    {
        // ── INBOUND DEMUX ────────────────────────────────────────────────
        // core/socket.cpp:321 delivers every message tagged with its own
        // socket's m_addr, so the peer this message came from is known exactly.
        // m_active is that peer for the duration of the dispatch: every handler
        // that WRITES (verack, pong, getdata-for-inv) writes back to the peer
        // that spoke, and every handler that completes a ReplyMatcher completes
        // it on the Connection that was asked. A message from a socket we do
        // not hold is dropped rather than misattributed.
        PeerSession* peer = find_peer(service.to_string());
        if (!peer)
        {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] message from unattached peer "
                            << service.to_string() << " — dropped";
            return;
        }
        // The command as both gates below compare and log it. A command off
        // the wire is the header's 12 bytes, NUL padded (core::Packet::
        // to_message() keeps the padding; MessageHandler::parse() strips it
        // later), so it is taken without the padding: "version\0\0\0\0\0" is
        // "version".
        const std::string wire_cmd = rmsg ? std::string(core::obs::trim_command(rmsg->m_command))
                                          : std::string("<null>");
        // dashcore fDisconnect: a peer flagged by Misbehaving() is not
        // processed any further; the pool tick removes it.
        if (!peer->disconnect_reason.empty())
        {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] dropping '" << wire_cmd
                            << "' from " << peer->key << " (flagged for disconnect)";
            return;
        }
        // Like Dash Core (net_processing.cpp:4186-4190), until the peer's
        // version is accepted every other message is logged and ignored: a
        // verack does not advance the handshake, and the message does not
        // extend the pre-handshake deadline.
        if (rmsg && wire_cmd != "version" && !peer->handshake.version_received())
        {
            LOG_DEBUG_COIND << "[" << m_chain_label
                            << "] non-version message before version handshake. Message \""
                            << wire_cmd << "\" from peer=" << peer->key;
            return;
        }
        m_active = peer;
        // Scope guard: the dispatch below can remove this peer (a handler that
        // errors the socket), and it can throw. m_active must be cleared either
        // way or the next handle() could route through a dangling cursor.
        struct ActiveGuard {
            PeerSession** slot;
            ~ActiveGuard() { *slot = nullptr; }
        } active_guard{&m_active};

        on_activity(*peer);

        // Copy the command BEFORE parse: parse() consumes rmsg, and the guard
        // below has to be able to name what threw. A command off the wire is
        // the header's 12 bytes, NUL padded (core::Packet::to_message() keeps
        // the padding; MessageHandler::parse() strips it later), so compare
        // and log it without the padding: "block\0\0\0\0\0\0\0" is "block".
        const std::string cmd = rmsg ? std::string(core::obs::trim_command(rmsg->m_command))
                                     : std::string("<null>");

        // N1 (F3): a `block` our codec cannot decode is still that peer's
        // ANSWER (the codec may be what is wrong). Its 80-byte header names the
        // block; keep it before parse() consumes the payload.
        std::array<unsigned char, 80> block_hdr{};
        bool have_block_hdr = false;
        if (cmd == "block" && rmsg && rmsg->m_data.size() >= block_hdr.size())
        {
            std::memcpy(block_hdr.data(), rmsg->m_data.data(), block_hdr.size());
            have_block_hdr = true;
        }

        p2p::Handler::result_t result;
        try
        {
            result = m_handler.parse(rmsg);
        } catch (const std::runtime_error& ec)
        {
            LOG_ERROR << "[" << m_chain_label << "] handle(" << core::log_text(cmd)
                      << ") from " << peer->key << ": " << core::log_text(ec.what(), 512);
            if (have_block_hdr) note_undecodable_block(peer, block_hdr);
            return;
        } catch (const std::out_of_range&)
        {
            // Command outside our Handler set — dashd peers push CoinJoin/
            // quorum traffic (senddsq, qsendrecsigs, ...) unsolicited;
            // ignoring them is protocol-legal for a light client.
            // A DROPPED REPLY TO A REQUEST WE SENT is not benign, and this path
            // used to be indistinguishable from it: the DIP-24 rotated lane sent
            // getqrinfo, dashd answered, and the qrinfo landed here because the
            // type was missing from p2p::Handler. At DEBUG nobody ever saw it and
            // the whole lane looked like "nothing happened". So the FIRST drop of
            // each command is a WARNING naming it and its size.
            //
            // PER-PEER, not shared: with a pool the interesting signal is "THIS
            // peer speaks something we do not", and one shared set would let the
            // first peer's vocabulary mask every later peer's — re-hiding exactly
            // what this warning exists to surface. Bounded by (peers x distinct
            // commands), so it still cannot flood; repeats stay at DEBUG.
            if (peer->unhandled_seen.insert(cmd).second) {
                LOG_WARNING << "[" << m_chain_label << "] peer " << peer->key
                            << " DROPPED unhandled p2p command '" << core::log_text(cmd)
                            << "' cause=not_in_handler_set value="
                            << (rmsg ? rmsg->m_data.size() : 0) << "B (first occurrence "
                               "for this peer; further drops log at debug). If this is a "
                               "REPLY to something we requested, the requesting lane "
                               "is silently dead — add the type to p2p::Handler.";
            } else {
                LOG_DEBUG_COIND << "[" << m_chain_label << "] ignoring unhandled command '"
                                << core::log_text(cmd) << "' from " << peer->key << " ("
                                << (rmsg ? rmsg->m_data.size() : 0) << " bytes)";
            }
            return;
        } catch (const std::exception& ec)
        {
            // Anything else out of the codec (std::length_error / bad_alloc /
            // ios_base::failure variants) — see the dispatch guard below for
            // why NOTHING may escape this function.
            LOG_ERROR << "[" << m_chain_label << "] parse('" << core::log_text(cmd)
                      << "') threw: " << core::log_text(ec.what(), 512) << " — message dropped";
            // R2: an allocation failure is ours, not a property of the bytes.
            if (have_block_hdr && !dynamic_cast<const std::bad_alloc*>(&ec))
                note_undecodable_block(peer, block_hdr);
            return;
        }

        // ── READ-LOOP PRESERVATION GUARD ─────────────────────────────────
        //
        // This function is called from core::Socket::message_processing, and
        // the socket's read loop is re-armed by the line AFTER that call
        // (core/socket.cpp Socket::read_payload: `message_processing(packet);
        // read();`). An exception escaping here therefore unwinds straight
        // past `read()` and out of the asio completion handler — the socket
        // stays OPEN, no error() callback ever fires, and the connection
        // becomes permanently deaf while still looking connected. main_dash's
        // #755 io-handler guard catches the throw at ioc.run() and resumes the
        // loop, so the process survives and the damage is invisible: the ONLY
        // subsequent symptom is this client's own liveness timer firing later
        // on a peer that has actually been silenced by us.
        //
        // Handlers below fan out into subscriber code (new_block /
        // new_mnlistdiff / new_qfcommit / new_chainlock ...) that we do not
        // own, so a throw from any of them must be contained here. A bad
        // message costs that message, never the peer.
        try
        {
            std::visit([&](auto& msg){ handle(std::move(msg)); }, result);
        } catch (const std::exception& ec)
        {
            LOG_ERROR << "[" << m_chain_label << "] handler for '" << cmd
                      << "' threw: " << ec.what()
                      << " — message dropped, peer kept (read loop preserved)";
        } catch (...)
        {
            LOG_ERROR << "[" << m_chain_label << "] handler for '" << cmd
                      << "' threw a non-std exception"
                      << " — message dropped, peer kept (read loop preserved)";
        }
    }

    const std::vector<std::byte>& get_prefix() const override
    {
        return m_config->coin()->m_p2p.prefix;
    }

private:
    // ── pool membership ──────────────────────────────────────────────────

    PeerSession* find_peer(const std::string& key)
    {
        for (auto& p : m_pool) if (p->key == key) return p.get();
        return nullptr;
    }

    /// Record which peer announced a block, so its body/headers pull can be
    /// routed back to it. Bounded FIFO (block invs arrive ~1 / 2.5 min).
    void record_block_announcer(const uint256& hash, const std::string& key)
    {
        for (auto& a : m_block_announcers)
            if (a.hash == hash) { a.key = key; return; }
        if (m_block_announcers.size() >= ANNOUNCER_CAP)
            m_block_announcers.erase(m_block_announcers.begin());
        m_block_announcers.push_back(BlockAnnouncer{hash, key});
    }

    /// The peer that ANNOUNCED this block (it holds it by definition and its
    /// reply routes back to its own session), or nullptr when no live
    /// handshaked announcer is known — the deep-historical / bulk-fold case,
    /// where the block was buried long before this node connected and was
    /// never inv'd to us. Never returns a stale pointer — resolved live.
    PeerSession* announced_source(const uint256& hash)
    {
        for (auto& a : m_block_announcers)
            if (a.hash == hash)
            {
                PeerSession* p = find_peer(a.key);
                if (p && p->handshake.complete()) return p;
                break;
            }
        return nullptr;
    }

    /// The peer to fetch a block from for the ORDERED, non-bulk legs
    /// (getheaders-before-connect): the announcer, else the primary. Unchanged
    /// from the pre-rotation behaviour so the header/tip legs keep their stable
    /// carrier.
    PeerSession* block_source(const uint256& hash)
    {
        if (PeerSession* a = announced_source(hash)) return a;
        return m_primary;
    }

    /// Round-robin the next handshaked peer for a bulk/historical block-body
    /// getdata. dashd's FindNextBlocksToDownload assigns each needed block to a
    /// peer whose tip covers it and keeps MAX_BLOCKS_IN_TRANSIT_PER_PEER in
    /// flight PER PEER, in parallel across the whole peer set — it never
    /// funnels a deep IBD window at a single peer. For a buried block every
    /// handshaked peer's tip covers it, so we spread the window across them: a
    /// slow / rate-limiting peer then serialises only its 1/N share instead of
    /// wedging the entire anchor->tip fold behind one primary. Falls back to
    /// the primary only when the pool holds no handshaked peer at all.
    // ── dashd CanServeBlocks service-flag classification ─────────────────
    /// A peer advertises full-block (archival) service — dashd NODE_NETWORK.
    static bool advertises_full_blocks(const PeerSession* p)
    { return p && (p->services & NODE_NETWORK); }
    /// dashd IsLimitedPeer: pruned — serves only the last ~288 blocks.
    static bool advertises_limited_only(const PeerSession* p)
    { return p && !(p->services & NODE_NETWORK) && (p->services & NODE_NETWORK_LIMITED); }
    /// dashd CanServeBlocks: serves blocks AT ALL (full or limited).
    static bool can_serve_blocks(const PeerSession* p)
    { return p && (p->services & (NODE_NETWORK | NODE_NETWORK_LIMITED)); }
    /// dashd pindexBestKnownBlock coverage: the peer's announced tip is at or
    /// above the wanted height, so it can be expected to hold that block.
    static bool peer_covers_height(const PeerSession* p, uint32_t height)
    { return p && p->start_height >= height; }

    /// Has this peer been demoted as a demonstrated non-server of deep history?
    bool bulk_demoted(const std::string& key) const
    {
        auto it = m_bulk_nonserver_strikes.find(key);
        return it != m_bulk_nonserver_strikes.end()
               && it->second >= BULK_NONSERVER_STRIKE_MAX;
    }
    void note_bulk_nonserver(const std::string& key)
    { if (!key.empty()) ++m_bulk_nonserver_strikes[key]; }
    void forgive_bulk_nonserver(const std::string& key)
    { if (!key.empty()) m_bulk_nonserver_strikes.erase(key); }

    /// dashd FindNextBlocksToDownload eligibility for a DEEP-historical bulk
    /// body: the peer must have handshaked, advertise full-block service (a
    /// limited/pruned peer cannot serve ~9.5k-deep history), and not be a
    /// demoted non-server. Height coverage is not gated here because the fold
    /// requests span the whole anchor->tip window and every peer's start_height
    /// (its own tip) covers every buried block; peer_covers_height() is the
    /// available lever should a lagging peer ever join.
    bool bulk_eligible(const PeerSession* p) const
    {
        return p && p->handshake.complete()
               && advertises_full_blocks(p)
               && !advertises_limited_only(p)
               && !bulk_demoted(p->key);
    }

    PeerSession* next_bulk_peer()
    {
        const std::size_t n = m_pool.size();
        if (n == 0) return m_primary;
        // Pass 0: dashd CanServeBlocks + per-peer failure demotion — only peers
        // that advertise full-block service AND have not been demoted for
        // chronic non-service. This makes the round-robin CONVERGE onto
        // archival deliverers instead of blindly re-asking pruned/dead peers.
        // Pass 1: any handshaked peer (non-regression — when the reachable set
        // holds no eligible peer we still spread across the pool exactly as
        // #1253 did, rather than wedge on an empty selection; this is the real
        // historical-body-scarcity case where every reachable peer is
        // limited/demoted).
        for (int pass = 0; pass < 2; ++pass)
        {
            for (std::size_t i = 0; i < n; ++i)
            {
                PeerSession* p = m_pool[(m_bulk_rr + i) % n].get();
                if (!p->handshake.complete()) continue;
                if (pass == 0 && !bulk_eligible(p)) continue;
                m_bulk_rr = (m_bulk_rr + i + 1) % n;
                return p;
            }
        }
        return m_primary;
    }

    /// dashd FindNextBlocksToDownload reassignment, ranked by the fastest
    /// DELIVERER (PeerTally.blocks): the handshaked, bulk-eligible (CanServeBlocks
    /// + non-demoted) peer that has delivered the most bodies, skipping `avoid`
    /// (the just-blamed head-of-line carrier). Before any delivery history exists
    /// (cold start) it degrades to next_bulk_peer()'s round-robin spread — still
    /// skipping the blamed carrier when a neighbour exists — so a HOL re-home
    /// never wedges on an empty ranking.
    PeerSession* fastest_bulk_peer(const std::string& avoid)
    {
        PeerSession* best = nullptr;
        uint64_t best_n = 0;
        for (auto& up : m_pool)
        {
            PeerSession* p = up.get();
            if (!p->handshake.complete()) continue;
            if (!bulk_eligible(p))         continue;
            if (p->key == avoid)           continue;
            auto it = m_peer_bodies_delivered.find(p->key);
            const uint64_t n = it == m_peer_bodies_delivered.end() ? 0 : it->second;
            if (!best || n > best_n) { best = p; best_n = n; }
        }
        if (best && best_n > 0) return best;   // a demonstrated fast deliverer
        // No delivery history to rank on — fall back to the round-robin spread.
        PeerSession* rr = next_bulk_peer();
        if (rr && rr->key == avoid)
        {
            PeerSession* alt = next_bulk_peer();   // one nudge past the staller
            if (alt && alt->key != avoid) return alt;
        }
        return best ? best : rr;
    }

    /// dashd sync-peer selection for the STATEFUL request legs (the
    /// mn-checkpoint fold's getmnlistd snapshot). Round-robin across the
    /// eligible (CanServeBlocks + handshaked + non-demoted) pool, PREFERRING a
    /// peer other than the one the last stateful request went to so a re-ask
    /// actually fans out instead of re-hammering one slow peer (the 26-min
    /// single-primary freeze). Falls back — like next_bulk_peer — to any
    /// eligible peer (first ask / pool of one), then any handshaked peer
    /// (historical-scarcity), then m_primary.
    PeerSession* next_stateful_peer()
    {
        const std::size_t n = m_pool.size();
        if (n == 0) return getmnlistd_capable_fallback(m_primary);
        for (int pass = 0; pass < 3; ++pass)
        {
            for (std::size_t i = 0; i < n; ++i)
            {
                PeerSession* p = m_pool[(m_stateful_rr + i) % n].get();
                if (!p->handshake.complete()) continue;
                if (pass < 2 && !bulk_eligible(p)) continue;
                // #154 CAPABILITY FILTER (flag default-OFF): a getmnlistd slot
                // must never land on a peer whose advertised proto cannot serve
                // GETMNLISTDIFF (>=70214). getmnlistd_emit_eligible() is the SAME
                // predicate the initial send_getmnlistd() and the KAT drive. OFF
                // => it is always true, this continue is never taken, and the
                // selection is byte-identical to master.
                if (!dash::coin::getmnlistd_emit_eligible(p->version)) continue;
                if (pass == 0 && p->key == m_last_stateful_peer) continue;
                m_stateful_rr = (m_stateful_rr + i + 1) % n;
                return p;
            }
        }
        return getmnlistd_capable_fallback(m_primary);
    }

    /// The carrier of a tip ask sent again (the timeout re-ask): the next
    /// round-robin carrier not yet asked for `target` (tip ask book), so a
    /// repeat does not go back to a peer that left the ask unanswered. When
    /// every carrier was asked, the first round-robin pick.
    PeerSession* next_stateful_peer_not_asked(const uint256& target)
    {
        PeerSession* first = nullptr;
        const std::size_t tries = m_pool.size() ? m_pool.size() : 1;
        for (std::size_t k = 0; k < tries; ++k) {
            PeerSession* p = next_stateful_peer();
            if (!p) break;
            if (!first) first = p;
            if (!m_tip_ask_book.has_ask(target, p->key)) return p;
        }
        return first;
    }

    /// #154: the final m_primary fallback of the stateful selectors must itself
    /// respect the capability filter when the tracker is armed — otherwise the
    /// "no eligible peer" fallback would re-introduce the very incapable carrier
    /// the filter just excluded. OFF (or a capable primary) => returns the
    /// pointer unchanged, byte-identical to master.
    PeerSession* getmnlistd_capable_fallback(PeerSession* p) const
    {
        if (p && !dash::coin::getmnlistd_emit_eligible(p->version))
            return nullptr;
        return p;
    }

    /// dashd mapBlocksInFlight bound: MAX_BLOCKS_IN_TRANSIT_PER_PEER across
    /// every handshaked peer, floored at PENDING_BODY_CAP so a momentarily
    /// empty pool still keeps the tip-follow slots.
    std::size_t effective_pending_cap() const
    {
        const std::size_t hs = handshaked_peer_count();
        const std::size_t cap = MAX_BLOCKS_IN_TRANSIT_PER_PEER * (hs ? hs : 1);
        return cap > PENDING_BODY_CAP ? cap : PENDING_BODY_CAP;
    }

    /// The peer a plain block-body getdata is sent to: the announcer when one
    /// is live (tip-follow), else round-robin across the pool (bulk/historical
    /// IBD). Records the chosen peer (m_last_requested_peer) so
    /// request_block_tracked() arms the watchdog slot against the peer that was
    /// ACTUALLY asked.
    PeerSession* select_block_peer(const uint256& hash)
    {
        PeerSession* p = announced_source(hash);
        if (!p) p = next_bulk_peer();
        m_last_requested_peer = p ? p->key : std::string{};
        return p;
    }

    // ── #968a BIP 152 compact blocks: request side ───────────────────────

    /// One body getdata to `p`: MSG_CMPCT_BLOCK (Dash 20) when `cmpct`, else
    /// MSG_BLOCK. Every block-body getdata goes through here (or through
    /// request_blocks_from's batch), so the ask ledger that decides delivery
    /// credit sees all of them.
    void send_block_getdata(PeerSession* p, const uint256& hash, bool cmpct)
    {
        const auto type = cmpct ? DASH_MSG_CMPCT_BLOCK : inventory_type::block;
        auto msg = message_getdata::make_raw({inventory_type(type, hash)});
        p->write(msg);
        note_body_ask(hash, p->key);
        if (cmpct)
        {
            m_cmpct_requested[hash] = CmpctAsk{p->key, now_sec()};
            ++m_cmpct_requests;
            // Bounded: normally one entry (compact is only asked with nothing
            // else in flight); drop the oldest if stale entries pile up.
            while (m_cmpct_requested.size() > MAX_BLOCKS_IN_TRANSIT_PER_PEER)
            {
                auto oldest = m_cmpct_requested.begin();
                for (auto it = m_cmpct_requested.begin(); it != m_cmpct_requested.end(); ++it)
                    if (it->second.at < oldest->second.at) oldest = it;
                m_cmpct_requested.erase(oldest);
            }
        }
    }

    bool request_block_impl(const uint256& block_hash, bool allow_compact)
    {
        tip_fanout_close_on_request(block_hash);
        // Announcer for a tip body; round-robin across the handshaked pool for
        // a bulk/historical body (dashd IBD spread). select_block_peer records
        // the chosen peer for the watchdog.
        PeerSession* p = select_block_peer(block_hash);
        if (!p) return false;
        // dashcore HeadersDirectFetchBlocks: MSG_CMPCT_BLOCK only from a peer
        // that told us it provides compact blocks (m_provides_cmpctblocks).
        const bool cmpct = allow_compact && m_cmpct_neg.supports_compact(p->key);
        send_block_getdata(p, block_hash, cmpct);
        // PR-0 instrumentation (record-only): stamp the tip/body getdata on the
        // chosen carrier so the block reply can be timed. Pure telemetry.
        p->note_request_sent(DatumClass::TipBody, arrival_now_ms());
        return true;
    }

    /// dashcore HeadersDirectFetchBlocks asks for a block as MSG_CMPCT_BLOCK
    /// when: we are not -blocksonly (our mempool can fill it), the peer
    /// provides compact blocks (checked per peer in request_block_impl), it is
    /// the ONE block to fetch and the only block in flight
    /// (mapBlocksInFlight.size() == 1), and its parent's body is connected
    /// (pprev->IsValid(BLOCK_VALID_CHAIN)). Ours: compact enabled, no tracked
    /// body in flight, and the parent is our best delivered body. When the
    /// header is not known yet (the inv path asks for the body together with
    /// its getheaders), "parent connected" reads as "our bodies are caught up
    /// with our headers", so the announced block is the next tip.
    bool compact_fetch_ready(const uint256& hash) const
    {
        if (!compact_blocks_enabled()) return false;
        if (!m_pending_bodies.empty()) return false;
        if (!m_body_tip) return false;
        if (have_body(hash)) return false;
        if (auto e = m_cmpct_view.lookup(hash))
            return e->prev_hash == m_body_tip->hash;
        return m_cmpct_view.tip_hash() == m_body_tip->hash;
    }

    void note_body_ask(const uint256& h, const std::string& key)
    {
        auto& v = m_body_asks[h];
        if (v.empty()) m_body_ask_order.push_back(h);
        if (std::find(v.begin(), v.end(), key) == v.end()) v.push_back(key);
        while (m_body_ask_order.size() > BODY_ASK_CAP)
        {
            m_body_asks.erase(m_body_ask_order.front());
            m_body_ask_order.pop_front();
        }
    }

    /// The body for `h` landed from `key`: was that peer asked for it? Only
    /// THAT peer's ask is consumed. A delivery from a peer we did not ask
    /// leaves every other peer's ask (and its credit) where it was.
    bool take_body_ask(const uint256& h, const std::string& key)
    {
        auto it = m_body_asks.find(h);
        if (it == m_body_asks.end()) return false;
        auto k = std::find(it->second.begin(), it->second.end(), key);
        if (k == it->second.end()) return false;
        it->second.erase(k);
        if (it->second.empty()) m_body_asks.erase(it);
        return true;
    }

    /// Did we ask `key` for the body of `h`? Leaves the ask in place.
    bool has_body_ask(const uint256& h, const std::string& key) const
    {
        auto it = m_body_asks.find(h);
        return it != m_body_asks.end()
            && std::find(it->second.begin(), it->second.end(), key) != it->second.end();
    }

    static bool answered_unbound(const PendingBody& pb, const std::string& key)
    {
        return std::find(pb.unbound_from.begin(), pb.unbound_from.end(), key)
               != pb.unbound_from.end();
    }

    /// N1: a peer to ask for `pb`'s body that has NOT already answered it with
    /// a non-binding body, and is not `avoid`. A tip slot prefers the
    /// announcer; a head-of-line slot only takes bulk-eligible peers. Either
    /// then prefers the best demonstrated deliverer. nullptr when every usable
    /// peer has answered: only then do the re-asks fall back to answered peers
    /// and back off.
    PeerSession* fresh_body_peer(const PendingBody& pb, const std::string& avoid)
    {
        auto usable = [&](PeerSession* q) {
            return q && q->handshake.complete() && q->disconnect_reason.empty()
                   && q->key != avoid && !answered_unbound(pb, q->key)
                   && (!pb.hol || bulk_eligible(q));
        };
        if (!pb.hol)
            if (PeerSession* a = announced_source(pb.hash); usable(a)) return a;
        PeerSession* best = nullptr;
        uint64_t best_n = 0;
        for (auto& up : m_pool)
        {
            PeerSession* q = up.get();
            if (!usable(q)) continue;
            auto it = m_peer_bodies_delivered.find(q->key);
            const uint64_t n = it == m_peer_bodies_delivered.end() ? 0 : it->second;
            if (!best || n > best_n) { best = q; best_n = n; }
        }
        return best;
    }

    /// N1 (F3): a `block` from `p` that our codec could not decode. Its header
    /// (the first 80 bytes, kept before parse) names the block; to the
    /// watchdog this is an answer like a body that does not bind, not a stall.
    void note_undecodable_block(PeerSession* p, const std::array<unsigned char, 80>& hdr)
    {
        const uint256 h = dash::crypto::hash_x11(
            std::span<const unsigned char>(hdr.data(), hdr.size()));
        ++m_bodies_undecodable;
        note_unbound_answer(p, h);
    }

    /// N1: the full body for `h` that `p` sent does not bind to its header, or
    /// could not be decoded at all (note_undecodable_block).
    ///
    /// dashcore punishes that (BLOCK_MUTATED, Misbehaving 100), because its
    /// own txids are right by definition. Ours may not be: a tx type or
    /// version we hash or decode unlike Dash Core makes EVERY honest peer's
    /// body fail, and blaming the carrier as a staller would evict the honest
    /// pool one peer at a time. So a non-binding answer to OUR ask is an
    /// answer, not a stall:
    ///  - the peer is remembered on the slot, never counted as a staller and
    ///    never re-asked while a peer that has not answered remains
    ///    (fresh_body_peer); a peer that stays SILENT is still a staller;
    ///  - each such answer re-asks a fresh peer at once;
    ///  - SELF_BIND_FAULT_PEERS distinct answerers (or every handshaked peer,
    ///    in a smaller pool) latch SELF-BIND-FAULT: a loud alert. The body
    ///    never reaches the ingest legs, so the embedded arm stays fail-closed
    ///    on it; once every peer has answered, re-asks back off to
    ///    BODY_STALL_TIMEOUT_MAX;
    ///  - when a body for `h` does bind, the others were not the block, and
    ///    blame_unbound_answerers() applies dashcore's penalty, unless the
    ///    slot latched (then our own codec was in doubt: no penalty).
    /// A body nobody asked `p` for is only dropped, as before.
    void note_unbound_answer(PeerSession* p, const uint256& h)
    {
        if (!p || !has_body_ask(h, p->key)) return;
        PendingBody* pb = nullptr;
        for (auto& s : m_pending_bodies)
            if (s.hash == h) { pb = &s; break; }
        if (!pb)
        {
            // Tip-body fan-out: a body for this header already bound and was
            // folded, so this answer to our own request is not that block
            // (dashcore BLOCK_MUTATED). The penalty is this peer's alone.
            // Unless N1 rule F4 holds: the slot had latched SELF-BIND-FAULT
            // before the fold, or SELF_BIND_FAULT_PEERS distinct peers (the
            // slot's own answerers included) have answered so: our own codec
            // is in doubt, and nobody is penalised.
            auto* e = m_tip_fanout.find(h);
            if (!e || !e->won || e->closed || !take_body_ask(h, p->key)) return;
            if (e->unbound_peers.size() < UNBOUND_FROM_CAP
                && std::find(e->unbound_peers.begin(), e->unbound_peers.end(), p->key)
                       == e->unbound_peers.end())
                e->unbound_peers.push_back(p->key);
            const size_t latch_at = std::max<size_t>(
                1, std::min<size_t>(SELF_BIND_FAULT_PEERS, handshaked_peer_count()));
            if (!e->latched && e->unbound_peers.size() >= latch_at)
            {
                e->latched = true;
                ++m_self_bind_faults;
                LOG_ERROR << "[" << m_chain_label << "] SELF-BIND-FAULT body "
                          << h.GetHex().substr(0, 16) << "... after it was folded: "
                          << e->unbound_peers.size()
                          << " distinct peers answered with a body that does not bind or"
                             " does not decode. Suspect our own txid/codec; nobody is"
                             " penalised for this body.";
            }
            if (e->latched) return;
            ++m_unbound_blamed;
            misbehaving(p, 100, "block body " + h.GetHex().substr(0, 16)
                                + "... did not bind to its header; " + e->won_peer
                                + "'s did");
            return;
        }
        if (!answered_unbound(*pb, p->key))
        {
            if (pb->unbound_from.size() >= UNBOUND_FROM_CAP)
                pb->unbound_from.erase(
                    std::remove_if(pb->unbound_from.begin(), pb->unbound_from.end(),
                                   [this](const std::string& k) { return !holds_key(k); }),
                    pb->unbound_from.end());
            if (pb->unbound_from.size() < UNBOUND_FROM_CAP)
                pb->unbound_from.push_back(p->key);
            else
                pb->answers_overflow = true;
        }
        const bool was_carrier = pb->last_peer == p->key;
        // It answered: the stall window that follows has nobody to blame.
        if (was_carrier) { pb->last_peer.clear(); pb->carrier_answered = true; }

        const size_t latch_at = std::max<size_t>(
            1, std::min<size_t>(SELF_BIND_FAULT_PEERS, handshaked_peer_count()));
        if (!pb->self_bind_fault && pb->unbound_from.size() >= latch_at)
        {
            pb->self_bind_fault = true;
            ++m_self_bind_faults;
            std::string from;
            for (const auto& k : pb->unbound_from) from += (from.empty() ? "" : ",") + k;
            LOG_ERROR << "[" << m_chain_label << "] SELF-BIND-FAULT body "
                      << h.GetHex() << ": " << pb->unbound_from.size()
                      << " distinct peers answered with a body that does not bind to"
                         " its header merkle root or does not decode (" << from
                      << "). Suspect our own txid/codec (or forging peers). No"
                         " answering peer is evicted for this body; the block is not"
                         " ingested (embedded arm fail-closed on it) until a body binds.";
        }
        if (!was_carrier) return;
        if (pb->answers_overflow) { pb->last_req = now_sec(); return; }   // R1: back off only

        // Tip-body fan-out in flight: a peer it asked while that peer was a
        // known holder, at most kTipBodyFanoutAwaitMs ago, is about to
        // deliver; it becomes the carrier the watchdog times and nothing is
        // sent again. Any other fan-out request may have been dropped (dashd
        // ignores a getdata for a block it does not hold yet), so the next
        // peer is asked at once: a peer not asked yet (a known holder first),
        // and only then the usual choice, which may repeat a fan-out request.
        TipFanoutEntry* fan = open_tip_fanout(h);
        if (fan)
            if (const TipFanoutAsk* a = recent_holder_ask(*fan, *pb, p->key, m_now_ms_fn()))
            {
                // Its stall window runs from when it was asked, not from now.
                PeerSession* q = find_peer(a->key);
                pb->last_req = std::min(now_sec(), a->sent_sec);
                pb->last_peer = q->key;
                pb->carrier_answered = false;
                if (!pb->hol) pb->stall_timeout = BODY_STALL_TIMEOUT_INIT;
                LOG_INFO << "[" << m_chain_label << "] cause=body-unbound-await peer="
                         << q->key << " hash=" << h.GetHex().substr(0, 16)
                         << "... after a non-binding answer from " << p->key
                         << " (a holder the tip-body fan-out asked just now)";
                return;
            }

        // Ask a peer that has not answered yet for the full body now, instead
        // of waiting out a stall window. None left: the watchdog re-asks an
        // answered peer when due, with a doubling window, blaming nobody.
        PeerSession* target = fan ? unasked_body_peer(*pb, p->key, /*holders_only=*/false) : nullptr;
        if (!target) target = fresh_body_peer(*pb, p->key);
        if (!target) { pb->last_req = now_sec(); return; }
        send_block_getdata(target, h, /*cmpct=*/false);
        ++pb->rerequests;
        ++m_body_rerequests_total;
        pb->last_req = now_sec();
        pb->last_peer = target->key;
        pb->carrier_answered = false;
        // A tip slot gives the fresh peer the full fast window. A head-of-line
        // slot keeps its adaptive window (F6): resetting it on every answer
        // would keep a SILENT carrier below the disconnect mark for ever.
        if (!pb->hol) pb->stall_timeout = BODY_STALL_TIMEOUT_INIT;
        LOG_INFO << "[" << m_chain_label << "] cause=body-unbound-reask attempt="
                 << pb->rerequests << " peer=" << target->key << " hash="
                 << h.GetHex().substr(0, 16) << "... after a non-binding answer from "
                 << p->key;
    }

    /// N1: a body for `pb.hash` bound, delivered by `deliverer`. Every OTHER
    /// peer that answered with a non-binding body sent something that is not
    /// this block, so dashcore's BLOCK_MUTATED penalty now applies to it.
    void blame_unbound_answerers(const PendingBody& pb, const std::string& deliverer)
    {
        // F4: a latched slot means our own txid/codec was in doubt. A body that
        // binds under that same codec does not prove the others forged, so a
        // latched slot clears without any penalty.
        if (pb.self_bind_fault)
        {
            LOG_WARNING << "[" << m_chain_label << "] SELF-BIND-FAULT cleared: body "
                        << pb.hash.GetHex().substr(0, 16) << "... bound from "
                        << deliverer << " after " << pb.unbound_from.size()
                        << " non-binding answers; no penalty (the slot latched)";
            return;
        }
        for (const auto& k : pb.unbound_from)
        {
            if (k == deliverer) continue;
            PeerSession* q = find_peer(k);
            if (!q) continue;
            ++m_unbound_blamed;
            misbehaving(q, 100, "block body " + pb.hash.GetHex().substr(0, 16)
                                + "... did not bind to its header; " + deliverer
                                + "'s did");
        }
    }

    bool have_body(const uint256& h) const { return m_recent_bodies.count(h) != 0; }

    void note_body_delivered(const uint256& h)
    {
        if (m_recent_bodies.insert(h).second)
        {
            m_recent_body_order.push_back(h);
            while (m_recent_body_order.size() > RECENT_BODIES_CAP)
            {
                m_recent_bodies.erase(m_recent_body_order.front());
                m_recent_body_order.pop_front();
            }
        }
        if (!m_cmpct_view) return;
        if (auto e = m_cmpct_view.lookup(h))
            if (!m_body_tip || e->chain_work > m_body_tip->work)
                m_body_tip = BodyTip{h, e->height, e->chain_work};
    }

    // ── tip-body fan-out (tip_body_fanout.hpp) ───────────────────────────

    using TipFanoutEntry = dash::coin::TipBodyFanoutLedger<uint256>::Entry;
    using TipFanoutAsk   = dash::coin::TipBodyFanoutLedger<uint256>::Ask;

    /// `key` holds block `h`: it announced it, or sent it as its newest header.
    void note_block_holder(const uint256& h, const std::string& key)
    {
        if (h.IsNull() || key.empty()) return;
        for (auto& bh : m_block_holders)
            if (bh.hash == h)
            {
                if (bh.keys.size() < UNBOUND_FROM_CAP
                    && std::find(bh.keys.begin(), bh.keys.end(), key) == bh.keys.end())
                    bh.keys.push_back(key);
                return;
            }
        if (m_block_holders.size() >= BLOCK_HOLDERS_CAP) m_block_holders.pop_front();
        m_block_holders.push_back(BlockHolders{h, {key}});
    }

    bool is_block_holder(const uint256& h, const std::string& key) const
    {
        for (const auto& bh : m_block_holders)
            if (bh.hash == h)
                return std::find(bh.keys.begin(), bh.keys.end(), key) != bh.keys.end();
        return false;
    }

    PendingBody* pending_slot(const uint256& h)
    {
        for (auto& pb : m_pending_bodies) if (pb.hash == h) return &pb;
        return nullptr;
    }

    /// Fan-out requests counted against the global cap: sent for a body
    /// still wanted (entry not won, not closed), less than
    /// kTipBodyFanoutActiveMs ago, to a peer we still hold that has not
    /// delivered a body for it. `except`, when given, is left out.
    int tip_fanout_outstanding(int64_t now_ms, const TipFanoutAsk* except = nullptr) const
    {
        int n = 0;
        m_tip_fanout.for_each_open([&](const TipFanoutEntry& e) {
            for (const auto& a : e.fanout)
                if (&a != except && now_ms - a.sent_ms < dash::coin::kTipBodyFanoutActiveMs
                    && holds_key(a.key) && has_body_ask(e.hash, a.key))
                    ++n;
        });
        return n;
    }

    /// The entry for `h` while it still waits for its first body.
    TipFanoutEntry* open_tip_fanout(const uint256& h)
    {
        auto* e = m_tip_fanout.find(h);
        return (e && !e->won && !e->closed) ? e : nullptr;
    }

    /// Take on `hash` as a tip body and ask up to K more peers for it, when it
    /// is the tip body (tip_fanout_eligible). Idempotent per hash: called when
    /// a header batch moves the best header and when a tip body is tracked.
    void maybe_fanout_tip_body(const uint256& hash)
    {
        const int k = dash::coin::tip_body_fanout_k();
        if (k <= 0 || hash.IsNull() || !m_cmpct_view) return;
        if (m_tip_fanout.find(hash)) return;
        dash::coin::TipFanoutFacts f;
        const auto entry = m_cmpct_view.lookup(hash);
        const auto best  = m_cmpct_view.lookup(m_cmpct_view.tip_hash());
        f.header_known = entry.has_value() && best.has_value();
        if (f.header_known)
        {
            f.height = entry->height;
            f.best_header_height = best->height;
        }
        f.have_body_tip   = m_body_tip.has_value();
        f.body_tip_height = m_body_tip ? m_body_tip->height : 0;
        f.have_body       = have_body(hash);
        const PendingBody* pb = pending_slot(hash);
        f.tracked         = pb != nullptr;
        f.head_of_line    = (pb && pb->hol) || (!m_hol_hash.IsNull() && m_hol_hash == hash);
        const auto skip = dash::coin::tip_fanout_eligible(f, k);
        if (skip != dash::coin::TipFanoutSkip::None)
        {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] tip-body fan-out skipped for "
                            << hash.GetHex().substr(0, 16) << "...: "
                            << dash::coin::tip_fanout_skip_name(skip);
            return;
        }
        const int64_t now_ms = m_now_ms_fn();
        auto& e = m_tip_fanout.begin(hash, f.height, now_ms,
            [this](TipFanoutEntry& old) { if (!old.reported) tip_fanout_report(old); });
        ++m_tip_fanout_started;
        tip_fanout_send(e, k, now_ms, nullptr);
    }

    /// getdata(MSG_BLOCK) for `e` to the best peers not asked yet, within the
    /// per-hash and global caps. With `only`, that peer alone is considered
    /// (it just announced the block).
    void tip_fanout_send(TipFanoutEntry& e, int k, int64_t now_ms, PeerSession* only)
    {
        const int sent = static_cast<int>(e.fanout.size());
        const int budget = dash::coin::tip_fanout_budget(
            k, sent, tip_fanout_outstanding(now_ms), m_tip_fanout_global_cap);
        if (budget < k - sent) ++m_tip_fanout_capped;   // the global cap held some back
        if (budget <= 0) return;
        const PeerSession* announcer = announced_source(e.hash);
        std::vector<dash::coin::TipFanoutCandidate> cands;
        cands.reserve(m_pool.size());
        for (auto& up : m_pool)
        {
            PeerSession* q = up.get();
            if (only && q != only) continue;
            dash::coin::TipFanoutCandidate c;
            c.key    = q->key;
            c.usable = q->handshake.complete() && q->disconnect_reason.empty()
                       && can_serve_blocks(q) && q != announcer;
            c.asked  = has_body_ask(e.hash, q->key)
                       || dash::coin::TipBodyFanoutLedger<uint256>::find_ask(e, q->key) != nullptr;
            c.holds  = is_block_holder(e.hash, q->key);
            const auto& lat = q->delivery.get(DatumClass::TipBody);
            c.has_latency = lat.has_sample();
            c.latency_ms  = lat.ewma_ms();
            auto it = m_peer_bodies_delivered.find(q->key);
            c.delivered = it == m_peer_bodies_delivered.end() ? 0 : it->second;
            cands.push_back(std::move(c));
        }
        const auto keys = dash::coin::select_tip_fanout_peers(std::move(cands), budget);
        for (const auto& key : keys)
        {
            PeerSession* q = find_peer(key);
            if (!q) continue;
            const bool holder = is_block_holder(e.hash, key);
            send_block_getdata(q, e.hash, /*cmpct=*/false);
            q->note_request_sent(DatumClass::TipBody, arrival_now_ms());
            TipFanoutAsk a;
            a.key = key;
            a.sent_ms = now_ms;
            a.sent_sec = now_sec();
            a.holder = holder;
            e.fanout.push_back(std::move(a));
            ++m_tip_fanout_requests;
        }
        if (!keys.empty())
        {
            std::string to;
            for (const auto& key : keys) to += (to.empty() ? "" : ",") + key;
            LOG_DEBUG_COIND << "[" << m_chain_label << "] tip-body fan-out h=" << e.height
                            << " " << e.hash.GetHex().substr(0, 16) << "... getdata(block) to "
                            << to << " (" << e.fanout.size() << "/" << k << ")";
        }
    }

    /// `p` shows it holds block `h` (a block inv, the newest header of a
    /// batch, a cmpctblock). While the tip body is still wanted:
    ///  * asked by the fan-out before it was known to hold the block: dashd
    ///    drops a getdata for a block it does not hold yet, so it is asked
    ///    once more (same place among the K; the global cap still applies);
    ///  * not asked yet: asked, within the per-hash and global caps.
    void tip_fanout_on_holder(const uint256& h, PeerSession* p)
    {
        if (dash::coin::tip_body_fanout_k() <= 0 || !p) return;
        note_block_holder(h, p->key);
        TipFanoutEntry* e = open_tip_fanout(h);
        if (!e) return;
        const int64_t now_ms = m_now_ms_fn();
        if (TipFanoutAsk* a = dash::coin::TipBodyFanoutLedger<uint256>::find_ask(*e, p->key))
        {
            if (a->holder || a->reasked || !has_body_ask(h, p->key)) return;
            // It already answered (with a body that does not bind): N1 never
            // re-asks an answerer while the watchdog has others to ask.
            if (const PendingBody* pb = pending_slot(h); pb && answered_unbound(*pb, p->key))
                return;
            if (!p->handshake.complete() || !p->disconnect_reason.empty()) return;
            if (tip_fanout_outstanding(now_ms, a) >= m_tip_fanout_global_cap)
            {
                ++m_tip_fanout_capped;
                return;
            }
            send_block_getdata(p, h, /*cmpct=*/false);
            p->note_request_sent(DatumClass::TipBody, arrival_now_ms());
            a->holder = true;
            a->reasked = true;
            a->sent_ms = now_ms;
            a->sent_sec = now_sec();
            ++m_tip_fanout_requests;
            ++m_tip_fanout_reasks;
            LOG_DEBUG_COIND << "[" << m_chain_label << "] tip-body fan-out: " << p->key
                            << " now holds " << h.GetHex().substr(0, 16)
                            << "... and was asked before it did: asked once more";
            return;
        }
        tip_fanout_send(*e, dash::coin::tip_body_fanout_k(), now_ms, p);
    }

    /// A copy of a body whose first copy the fan-out already handed to the
    /// ingest legs. It is an answer to our own request: counted as a
    /// duplicate and dropped, never as unsolicited and never held against the
    /// peer. Returns false when `h` is not such a body.
    bool tip_fanout_drop_copy(const uint256& h, PeerSession* p, bool via_compact,
                              bool consume_ask)
    {
        auto* e = m_tip_fanout.find(h);
        if (!e || !e->won || e->closed) return false;
        if (consume_ask) take_body_ask(h, p->key);
        ++e->duplicates;
        ++m_tip_fanout_duplicates;
        LOG_DEBUG_COIND << "[" << m_chain_label << "] tip body " << h.GetHex().substr(0, 16)
                        << "... copy from " << p->key << (via_compact ? " (compact)" : "")
                        << " dropped: the first copy was already folded";
        return true;
    }

    /// The body for `h` is being handed to the ingest legs.
    void tip_fanout_note_win(const uint256& h, const std::string& key, bool via_compact)
    {
        auto* e = m_tip_fanout.find(h);
        if (!e || e->won || e->closed) return;
        e->won = true;
        e->won_ms = m_now_ms_fn();
        e->won_compact = via_compact;
        e->won_peer = key;
        e->won_by_fanout =
            dash::coin::TipBodyFanoutLedger<uint256>::find_ask(*e, key) != nullptr;
        if (e->won_by_fanout) ++m_tip_fanout_wins;
    }

    /// An explicit request for a body after its first copy was folded: the
    /// caller wants it delivered again, so later copies are no longer dropped.
    void tip_fanout_close_on_request(const uint256& h)
    {
        auto* e = m_tip_fanout.find(h);
        if (e && e->won) e->closed = true;
    }

    /// A peer the fan-out asked for `pb`'s body that is worth waiting for: it
    /// was a known holder of the block when asked, was asked at most
    /// kTipBodyFanoutAwaitMs ago, has not answered, and is not `avoid`. The
    /// best deliverer first. nullptr: ask another peer at once.
    const TipFanoutAsk* recent_holder_ask(const TipFanoutEntry& e, const PendingBody& pb,
                                          const std::string& avoid, int64_t now_ms)
    {
        const TipFanoutAsk* best = nullptr;
        uint64_t best_n = 0;
        for (const auto& a : e.fanout)
        {
            if (!a.holder || now_ms - a.sent_ms > dash::coin::kTipBodyFanoutAwaitMs) continue;
            if (a.key == avoid || answered_unbound(pb, a.key) || !has_body_ask(pb.hash, a.key))
                continue;
            PeerSession* q = find_peer(a.key);
            if (!q || !q->handshake.complete() || !q->disconnect_reason.empty()) continue;
            auto it = m_peer_bodies_delivered.find(q->key);
            const uint64_t n = it == m_peer_bodies_delivered.end() ? 0 : it->second;
            if (!best || n > best_n) { best = &a; best_n = n; }
        }
        return best;
    }

    /// A peer not asked for `pb`'s body yet that serves blocks, has not
    /// answered it, and is not `avoid`: the announcer first, then the peers
    /// known to hold the block, then the rest in pool order. With
    /// `holders_only`, only the announcer and known holders qualify.
    PeerSession* unasked_body_peer(const PendingBody& pb, const std::string& avoid,
                                   bool holders_only)
    {
        auto usable = [&](PeerSession* q) {
            return q && q->handshake.complete() && q->disconnect_reason.empty()
                   && can_serve_blocks(q) && q->key != avoid
                   && !has_body_ask(pb.hash, q->key) && !answered_unbound(pb, q->key);
        };
        if (PeerSession* a = announced_source(pb.hash); usable(a)) return a;
        for (auto& up : m_pool)
            if (usable(up.get()) && is_block_holder(pb.hash, up->key)) return up.get();
        if (holders_only) return nullptr;
        for (auto& up : m_pool)
            if (usable(up.get())) return up.get();
        return nullptr;
    }

    /// Any peer we still hold has an unanswered body request for `h`.
    bool body_copies_pending(const uint256& h) const
    {
        auto it = m_body_asks.find(h);
        if (it == m_body_asks.end()) return false;
        for (const auto& k : it->second) if (holds_key(k)) return true;
        return false;
    }

    /// One INFO line per tip body: header -> first body -> first template,
    /// which path and peer delivered the first body, and how many copies
    /// followed it.
    void tip_fanout_report(TipFanoutEntry& e)
    {
        e.reported = true;
        TipBodyReport r;
        r.hash = e.hash;
        r.height = e.height;
        r.won = e.won;
        r.won_compact = e.won_compact;
        r.won_peer = e.won_peer;
        r.won_by_fanout = e.won_by_fanout;
        r.fanout_sent = static_cast<int>(e.fanout.size());
        r.duplicates = e.duplicates;
        if (e.won) r.header_to_body_ms = std::max<int64_t>(0, e.won_ms - e.started_ms);
        if (e.won && e.template_seen)
        {
            r.body_to_template_ms   = std::max<int64_t>(0, e.template_ms - e.won_ms);
            r.header_to_template_ms = std::max<int64_t>(0, e.template_ms - e.started_ms);
        }
        m_last_tip_report = r;
        ++m_tip_fanout_reports;
        auto ms = [](int64_t v) { return v < 0 ? std::string("none") : std::to_string(v); };
        LOG_INFO << "[" << m_chain_label << "] tip-body h=" << r.height << " "
                 << r.hash.GetHex().substr(0, 16) << "..."
                 << " header_to_body_ms=" << ms(r.header_to_body_ms)
                 << " body_to_template_ms=" << ms(r.body_to_template_ms)
                 << " header_to_template_ms=" << ms(r.header_to_template_ms)
                 << " first_body=" << (r.won ? (r.won_compact ? "cmpct" : "full") : "none")
                 << " peer=" << (r.won ? r.won_peer : std::string("none"))
                 << " fanout_peer=" << (r.won_by_fanout ? 1 : 0)
                 << " fanout_sent=" << r.fanout_sent << "/" << dash::coin::tip_body_fanout_k()
                 << " duplicates=" << r.duplicates;
    }

    /// Pool tick: write the latency line once the first template was seen
    /// and the copies settled (or after the report window), then retire old
    /// entries.
    void tip_fanout_tick(int64_t now_ms)
    {
        if (m_tip_fanout.size() == 0) return;
        m_tip_fanout.for_each([&](TipFanoutEntry& e) {
            if (e.reported) return;
            const bool settled = e.won
                && (now_ms - e.won_ms >= dash::coin::kTipBodyFanoutSettleMs
                    || !body_copies_pending(e.hash));
            if ((e.template_seen && settled)
                || (e.won && now_ms - e.won_ms >= dash::coin::kTipBodyFanoutReportAfterMs)
                || (!e.won && now_ms - e.started_ms >= dash::coin::kTipBodyFanoutGiveUpMs))
                tip_fanout_report(e);
        });
        m_tip_fanout.retire_if([&](const TipFanoutEntry& e) {
            return e.reported && now_ms - e.started_ms >= dash::coin::kTipBodyFanoutRetainMs;
        });
    }

    /// The lost-body watchdog owns every compact fetch's timeout: a tracked
    /// slot for `hash` (created here if the cmpctblock was pushed unasked) is
    /// what turns a stalled getblocktxn into a full-block getdata from another
    /// peer. An existing slot keeps its own clock.
    void ensure_pending_body(const uint256& hash, const std::string& peer_key)
    {
        for (auto& pb : m_pending_bodies)
            if (pb.hash == hash) return;
        if (m_pending_bodies.size() >= effective_pending_cap())
            drop_oldest_pending_body();
        PendingBody pb;
        pb.hash = hash;
        pb.first_req = pb.last_req = now_sec();
        pb.last_peer = peer_key;
        m_pending_bodies.push_back(std::move(pb));
    }

    /// The tracked-slot cap drops the oldest slot. N1: a SELF-BIND-FAULT slot
    /// is not dropped silently.
    void drop_oldest_pending_body()
    {
        if (m_pending_bodies.empty()) return;
        const PendingBody& old = m_pending_bodies.front();
        if (old.self_bind_fault)
            LOG_WARNING << "[" << m_chain_label << "] SELF-BIND-FAULT body "
                        << old.hash.GetHex().substr(0, 16)
                        << "... dropped by the tracked-slot cap, still unbound";
        m_pending_bodies.erase(m_pending_bodies.begin());
    }

    /// Forget every compact fetch of `hash` (parked blocks, our MSG_CMPCT_BLOCK
    /// ask). Returns true when there was something to forget.
    bool compact_drop_state(const uint256& hash)
    {
        const size_t parked = m_cmpct_rx.drop_block(hash);
        const size_t asked = m_cmpct_requested.erase(hash);
        return parked + asked > 0;
    }

    /// A peer other than `avoid` to fetch `hash` from as a full block: the
    /// announcer, else the best-delivering block server, else any handshaked
    /// peer. nullptr when `avoid` is the only one.
    PeerSession* other_block_peer(const uint256& hash, const std::string& avoid)
    {
        auto usable = [&](PeerSession* q) {
            return q && q->handshake.complete() && q->key != avoid
                   && q->disconnect_reason.empty();
        };
        if (PeerSession* a = announced_source(hash); usable(a)) return a;
        if (PeerSession* f = fastest_bulk_peer(avoid); usable(f)) return f;
        for (auto& up : m_pool)
            if (usable(up.get())) return up.get();
        return nullptr;
    }

    /// dashcore's answer to a compact fetch that cannot complete: getdata
    /// MSG_BLOCK. `same_peer` follows dashcore READ_STATUS_FAILED (a short-id
    /// collision or a body that does not bind: the peer is honest, ask it for
    /// the full block); otherwise the block goes to another peer. The tracked
    /// slot follows the new carrier so the watchdog keeps rotating if it stalls.
    void compact_fetch_full(PeerSession* from, const uint256& hash, bool same_peer,
                            const char* why)
    {
        compact_drop_state(hash);
        ++m_cmpct_fallbacks;
        PeerSession* target = same_peer ? from : other_block_peer(hash, from ? from->key : std::string{});
        if (target && !target->disconnect_reason.empty()) target = nullptr;
        ensure_pending_body(hash, target ? target->key : std::string{});
        if (cmpct_warn_allowed())
            LOG_WARNING << "[" << m_chain_label << "] compact block "
                        << hash.GetHex().substr(0, 16) << "... from "
                        << (from ? from->key : std::string("?")) << ": " << why
                        << " -> full block from "
                        << (target ? target->key : std::string("(next free peer, watchdog)"))
                        << cmpct_warn_suffix();
        if (!target) {
            // No other peer right now: let the watchdog put it on the wire as
            // soon as one handshakes (last_req 0 = due immediately).
            for (auto& pb : m_pending_bodies)
                if (pb.hash == hash) { pb.last_req = 0; pb.last_peer = from ? from->key : std::string{}; }
            return;
        }
        send_block_getdata(target, hash, /*cmpct=*/false);
        for (auto& pb : m_pending_bodies)
            if (pb.hash == hash)
            {
                pb.last_req = now_sec();
                pb.last_peer = target->key;
                pb.stall_timeout = BODY_STALL_TIMEOUT_INIT;
            }
    }

    bool cmpct_warn_allowed()
    {
        const int64_t now = now_sec();
        if (now - m_cmpct_warn_window >= CMPCT_WARN_WINDOW_SEC)
        {
            m_cmpct_warn_window = now;
            m_cmpct_warn_count = 0;
        }
        if (m_cmpct_warn_count >= CMPCT_WARN_BURST)
        {
            ++m_cmpct_warn_suppressed;
            return false;
        }
        ++m_cmpct_warn_count;
        return true;
    }
    std::string cmpct_warn_suffix()
    {
        if (m_cmpct_warn_suppressed == 0) return {};
        std::string s = " (" + std::to_string(m_cmpct_warn_suppressed)
                      + " similar lines suppressed)";
        m_cmpct_warn_suppressed = 0;
        return s;
    }

    /// A peer misbehaving() never disconnects: an operator-pinned target
    /// (--coin-p2p-connect, set_protected_peer_keys) or one on a loopback /
    /// private-LAN address (the local dashd). A pinned target is matched by
    /// its key or by the dial target it was dialed for (PeerSession::pinned),
    /// so a HOST:PORT pin is protected at whatever address it resolved to. The
    /// version handler's service check treats it as Dash Core treats a manual
    /// connection: exempt (ExpectServicesFromConn, net.h:939-949).
    bool is_protected_peer(const PeerSession* p) const
    {
        if (!p) return false;
        if (p->pinned) return true;
        if (m_protected_peer_keys.count(p->key)) return true;
        const AddrClass c = classify_address(p->addr.address());
        return c == AddrClass::loopback || c == AddrClass::private_net;
    }

    /// dashcore Misbehaving(): add to the peer's score. Crossing
    /// DISCOURAGEMENT_THRESHOLD flags it for disconnect (handle() stops
    /// processing its messages, the next pool tick removes it) and keeps its
    /// address off the dial plan for MISBEHAVE_BACKOFF_SEC. Never for a
    /// protected peer, and never for our only handshaked peer: those are
    /// logged and counted (misbehavior_spared), the bad message is still
    /// dropped by the caller.
    void misbehaving(PeerSession* p, int howmuch, const std::string& reason)
    {
        if (!p || howmuch <= 0) return;
        const int before = p->misbehavior;
        p->misbehavior += howmuch;
        // At or over the threshold and not yet flagged. A peer spared earlier
        // (last peer) is cut on its next offence once another peer is up.
        bool cross = p->misbehavior >= DISCOURAGEMENT_THRESHOLD
                     && p->disconnect_reason.empty();
        // An alternative is another handshaked peer that is not itself on its
        // way out.
        size_t others = 0;
        for (const auto& up : m_pool)
            if (up.get() != p && up->handshake.complete() && up->disconnect_reason.empty())
                ++others;
        const char* spared = nullptr;
        if (cross && is_protected_peer(p)) spared = "protected peer";
        else if (cross && others == 0)     spared = "no other peer";
        if (spared) { ++m_misbehavior_spared; cross = false; }
        if (cmpct_warn_allowed())
            LOG_WARNING << "[" << m_chain_label << "] Misbehaving: peer=" << p->key
                        << " (" << before << " -> " << p->misbehavior << ")"
                        << (cross ? " disconnecting, backoff "
                                    + std::to_string(MISBEHAVE_BACKOFF_SEC) + "s"
                                  : std::string())
                        << (spared ? std::string(" NOT disconnected: ") + spared
                                   : std::string())
                        << ": " << reason << cmpct_warn_suffix();
        if (!cross) return;
        p->disconnect_reason = "misbehaving: " + reason;
        auto& until = m_rotation_cooldown[p->key];
        until = std::max<int64_t>(until, now_sec() + MISBEHAVE_BACKOFF_SEC);
        ++m_misbehavior_disconnects;
        m_cmpct_rx.on_disconnect(p->key);
    }

    /// One peer was disconnected at its version for not offering the expected
    /// services. While no peer is handshaked, count it; once max_peers() such
    /// drops come in a row, every peer this node reaches lacks block service
    /// and nothing can move the header tip (nor, in the initial block
    /// download, the flag that lets NODE_NETWORK_LIMITED peers in). Dash Core
    /// is stuck the same way. Say so in one WARN, at most one per
    /// NO_BLOCK_SERVICE_WARN_INTERVAL_SEC, with the remedy.
    void note_no_block_service_drop()
    {
        if (handshaked_peer_count() != 0) return;
        ++m_unserved_no_block_service_drops;
        if (m_unserved_no_block_service_drops < m_max_peers) return;
        const int64_t now = now_sec();
        if (m_no_block_service_warnings != 0
            && now - m_last_no_block_service_warn < NO_BLOCK_SERVICE_WARN_INTERVAL_SEC)
            return;
        m_last_no_block_service_warn = now;
        ++m_no_block_service_warnings;
        LOG_WARNING << "[" << m_chain_label << "] no coin peer serves blocks: "
                    << m_unserved_no_block_service_drops
                    << " peers in a row were disconnected at their version for not offering "
                    << (initial_block_download_completed()
                            ? "NODE_NETWORK or NODE_NETWORK_LIMITED"
                            : "NODE_NETWORK (required during the initial block download)")
                    << ", and no peer is handshaked, so the header tip cannot move."
                       " Add a coin peer that offers NODE_NETWORK, or pin one with"
                       " --coin-p2p-connect.";
    }

    bool holds_key(const std::string& key) const
    {
        for (const auto& p : m_pool) if (p->key == key) return true;
        return false;
    }

    bool owns(const PeerSession* p) const
    {
        for (const auto& up : m_pool) if (up.get() == p) return true;
        return false;
    }

    /// Stand a peer session up: own Connection, own handshake tracker, own
    /// liveness policy (stamped with this client's thresholds), own
    /// pre-handshake deadline, own unhandled-command set. Then send OUR version.
    /// `dialed` is the plan entry the socket was dialed for, when known.
    void attach_peer(std::shared_ptr<core::Socket> socket, const NetService& addr,
                     const std::optional<NetService>& dialed = std::nullopt)
    {
        const std::string key = addr.to_string();
        // Never hold two sockets to the same endpoint: it would burn a pool
        // slot for zero extra evidence (the same node cannot witness an
        // announcement twice) and would make the demux ambiguous.
        if (holds_key(key))
        {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] already connected to "
                            << key << " — dropping duplicate socket";
            m_dialing.erase(key);
            return;
        }
        if (m_pool.size() >= m_max_peers)
        {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] pool full ("
                            << m_pool.size() << "/" << m_max_peers
                            << ") — dropping late socket from " << key;
            m_dialing.erase(key);
            return;
        }

        auto session = std::make_unique<PeerSession>();
        session->conn = std::make_unique<Connection>(m_context, socket);
        session->addr = addr;
        session->key = key;
        // A --coin-p2p-connect target given as a HOST:PORT name lands on an
        // address that is not in the protected set: the pin is read from the
        // dial target (Dash Core marks -connect/-addnode by connection type,
        // ConnectionType::MANUAL, whatever the name; net.h:939-949).
        session->pinned = dialed && m_protected_peer_keys.count(dialed->to_string()) != 0;
        session->liveness.configure(m_ping_interval_sec, m_peer_timeout_sec);
        session->write_tap = m_write_tap;
        session->handshake.on_connected();
        // Require version/verack progress soon after connect. Checked on the
        // pool tick against this peer's OWN deadline.
        session->handshake_deadline = now_sec() + CONNECT_TIMEOUT_SEC;
        session->connected_at = std::chrono::steady_clock::now();

        PeerSession* p = session.get();
        m_pool.push_back(std::move(session));
        m_dialing.erase(key);
        ++m_sessions_started;
        m_last_dial_ok_unix = wall_unix_now();   // #940: last successful dial

        LOG_INFO << "[" << m_chain_label << "] connected to " << key
                 << " — sending version (proto " << PROTOCOL_VERSION
                 << "); pool " << m_pool.size() << "/" << m_max_peers
                 << (p->pinned ? " [pinned " + dialed->to_string() + "]" : std::string());

        ensure_pool_timer();

        auto msg_version = message_version::make_raw(
            PROTOCOL_VERSION,
            NODE_NETWORK,
            core::timestamp(),
            addr_t{NODE_NETWORK, addr},
            addr_t{NODE_NETWORK, NetService{"0.0.0.0", MAINNET_P2P_PORT}},
            core::random::random_nonce(),
            "c2pool-dash",
            0
        );
        p->write(msg_version);
    }

    /// Remove ONE peer. Fires the disconnect seam, re-elects the primary if the
    /// peer being removed was it, and leaves every other session untouched.
    void remove_peer(PeerSession* p, const std::string& reason)
    {
        if (!p) return;
        const std::string key = p->key;
        const NetService addr = p->addr;
        const bool was_primary = (p == m_primary);
        const int64_t age = p->age_sec();

        LOG_WARNING << "[" << m_chain_label << "] peer " << key
                    << " disconnected after " << age << "s: " << reason
                    << (was_primary ? " [PRIMARY]" : "")
                    << " — pool " << (m_pool.size() - 1) << "/" << m_max_peers
                    << (m_reconnect_enabled ? " (refill armed)" : "");

        m_retired_pings_sent += p->liveness.pings_sent();
        m_retired_pongs_matched += p->liveness.pongs_matched();
        m_locked_tx_req.on_peer_gone(key);
        // A drain open on it ends without counting; either way its isdlocks
        // not delivered yet may be asked for by the next drain.
        if (p->lock_drain.active) close_lock_drain(*p, now_sec(), /*completed=*/false);
        else for (const auto& h : p->lock_drain.pending) m_lock_drain_known.erase(h);

        if (m_active == p) m_active = nullptr;
        if (was_primary) m_primary = nullptr;
        // #154: a disconnect erases the peer's session-local tier state and
        // frees any getmnlistd slot it held (the T1 "answered" boolean resets on
        // disconnect, exactly as the spec requires). No-op unless the tracker was
        // ever consulted; harmless when the flag is OFF.
        m_getmnlistd_tracker.on_disconnect(key);
        // #968a: its parked compact blocks, its sendcmpct state, and our
        // MSG_CMPCT_BLOCK asks to it. A body still wanted stays on the
        // watchdog, which re-asks another peer.
        m_cmpct_rx.on_disconnect(key);
        m_cmpct_neg.on_disconnect(key);
        m_cmpct_tx.on_disconnect(key);
        for (auto cit = m_cmpct_requested.begin(); cit != m_cmpct_requested.end();)
            if (cit->second.key == key) cit = m_cmpct_requested.erase(cit);
            else ++cit;
        // E-SUPERBLOCK: a gone peer no longer covers the governance view; its
        // in-flight governance pulls fall to the retry tick (other announcers).
        {
            auto git = m_gov_peer.find(key);
            if (git != m_gov_peer.end()) {
                gov_set_covered(key, git->second, false);
                m_gov_peer.erase(git);
            }
            for (auto& [gk, f] : m_gov_inflight)
                if (f.peer == key) gov_inflight_retry_now(gk, f);
            // MED-A: dashd keys fulfilled requests by the CService it sees —
            // our address INCLUDING the ephemeral source port — so a new
            // connection is a new requester: re-prime (and re-sync votes) on
            // reconnect instead of staying uncovered until leg B.
            m_govsync_primed.erase(key);
            for (auto vit = m_govsync_votes_sent.begin(); vit != m_govsync_votes_sent.end();) {
                if (vit->first.first == key) vit = m_govsync_votes_sent.erase(vit);
                else ++vit;
            }
        }

        // Erase LAST: the unique_ptr destructor tears the Connection (and its
        // socket) down, so nothing may hold p afterwards.
        for (auto it = m_pool.begin(); it != m_pool.end(); ++it)
        {
            if (it->get() == p) { m_pool.erase(it); break; }
        }
        ++m_sessions_lost;

        if (m_on_peer_disconnected)
            m_on_peer_disconnected(addr);

        // GRACEFUL DEGRADATION: losing a peer — even the primary — never stops
        // the node. The survivors keep delivering, and a survivor takes over
        // the request/response legs.
        if (was_primary)
            elect_primary();
    }

    /// Pick a primary from the handshaked survivors, oldest-first (longest-held
    /// connection is the most proven one), and re-fire the handshake-complete
    /// seam so the sync legs re-ask on their new carrier — the same re-ask the
    /// single-peer client performed on every reconnect. The oldest peer that
    /// can serve blocks (dashd CanServeBlocks) is preferred; the oldest
    /// handshaked peer is taken only when none can. The version check drops
    /// every other peer without block service, so that fallback is a protected
    /// peer that advertises none.
    void elect_primary()
    {
        if (m_primary) return;
        PeerSession* best = nullptr;
        for (const bool need_blocks : {true, false})
        {
            for (auto& up : m_pool)
            {
                if (!up->handshake.complete()) continue;
                if (need_blocks && !can_serve_blocks(up.get())) continue;
                if (!best || up->age_sec() > best->age_sec()) best = up.get();
            }
            if (best) break;
        }
        if (!best) return;
        promote_primary(best);
    }

    void promote_primary(PeerSession* p)
    {
        m_primary = p;
        p->primary = true;
        LOG_INFO << "[" << m_chain_label << "] PRIMARY peer = " << p->key
                 << " (request/response legs bound here)";
        if (m_on_handshake_complete)
            m_on_handshake_complete();
    }

    // ── dialing / refill ─────────────────────────────────────────────────

    /// Arm the 30s refill loop. The empty-plan guard makes it safe to arm
    /// before any target exists (--coin-p2p-discover cold start): the tick
    /// no-ops until update_dial_targets() supplies seed-discovered peers.
    void arm_reconnect_timer()
    {
        m_reconnect_timer = std::make_unique<core::Timer>(m_context, /*repeat=*/true);
        m_reconnect_timer->start(RECONNECT_INTERVAL_SEC, [this]() {
            refill_pool();
        });
    }

    /// Bring the pool back up to m_max_peers from the scored dial plan.
    ///
    /// The plan itself is produced by CoinPeerManager (score + /16 group
    /// diversity + backoff); this does NOT re-implement selection, it only
    /// decides HOW MANY slots are open and skips targets we already hold or
    /// are already dialing. Rotating with advance() means a dead head of the
    /// plan cannot wedge the refill.
    void refill_pool()
    {
        if (!m_reconnect_enabled || m_dial_plan.empty()) return;
        const int64_t now = now_sec();
        prune_stale_dials(now);
        prune_rotation_cooldown(now);

        // dashd GetExtraFullOutboundCount: while we are behind on archival
        // coverage the effective target is raised, so a full-at-base pool still
        // dials MORE fresh candidates to reach archival servers.
        const std::size_t target = effective_max_peers();
        const std::size_t held = m_pool.size() + m_dialing.size();
        if (held >= target) return;
        std::size_t slots = target - held;

        // One pass over the plan at most: every target is considered exactly
        // once per refill, so a plan shorter than the slot count simply fills
        // fewer slots rather than dialing the same address repeatedly.
        //
        // The pass starts at the CURRENT cursor and rotates from there, so a
        // freshly-set plan is consumed from its FIRST entry — which is the
        // pinned local dashd in the discover posture. (Rotating first would
        // reach the pinned node only after a full lap.) The cursor is left
        // rotated so a later refill does not re-try the same dead head.
        const std::size_t n = m_dial_plan.size();
        std::size_t dialed = 0;
        for (std::size_t i = 0; i < n && slots > 0; ++i)
        {
            const NetService target_addr = m_dial_plan.current();
            m_dial_plan.advance();
            const std::string key = target_addr.to_string();
            if (holds_key(key) || m_dialing.count(key)) continue;
            // Skip an address we just rotated OUT — the addrman-backoff analog
            // that forces refill onto a genuinely fresh candidate.
            if (is_rotation_cooled(key, now)) continue;
            m_dialing[key] = now;
            LOG_INFO << "[" << m_chain_label << "] dialing " << key
                     << " (pool " << m_pool.size() << "/" << m_max_peers
                     << ", " << m_dialing.size() << " in flight)";
            core::Factory<core::Client>::connect(target_addr);
            --slots;
            ++dialed;
        }
        if (dialed == 0 && m_pool.size() < target)
        {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] pool below target ("
                            << m_pool.size() << "/" << target
                            << ") but no fresh dial target in a "
                            << n << "-entry plan";
        }
    }

    // ── archival outbound-rotation pump (dashd acquisition parity) ─────────
    /// Live strike count for an address (0 when unknown). The demotion state
    /// the notfound/stall handlers already feed (note_bulk_nonserver).
    int bulk_strikes(const std::string& key) const
    {
        auto it = m_bulk_nonserver_strikes.find(key);
        return it == m_bulk_nonserver_strikes.end() ? 0 : it->second;
    }

    /// Pool peers that are demonstrated deep-body NON-servers (bulk-demoted for
    /// chronic NOTFOUND / stall). Each holds a download slot dashd would have
    /// freed; while any exist we are "behind" on archival coverage.
    std::size_t pool_demoted_count() const
    {
        std::size_t n = 0;
        for (const auto& up : m_pool)
            if (up->handshake.complete() && bulk_demoted(up->key)) ++n;
        return n;
    }

    /// Behind on archival coverage ⇒ a demonstrated non-server occupies a slot,
    /// OR a bridging getmnlistd (fold / ondemand-mnlist) is stalled unanswered
    /// (dashd opens an extra outbound in BOTH cases). The stall arm is what
    /// makes a frozen ondemand-mnlist expand the pool without waiting for the
    /// carrier to accumulate block-body strikes.
    bool outbound_behind() const
    { return m_outbound_rotate_enabled
             && (pool_demoted_count() > 0 || m_stateful_stall); }

    /// dashd GetExtraFullOutboundCount analog: the dial target, RAISED while we
    /// are behind so refill dials MORE fresh candidates to reach archival
    /// servers (clamped to the hard cap). Base target when not behind, so a
    /// healthy pool is byte-identical to before this port.
    std::size_t effective_max_peers() const
    {
        if (!outbound_behind()) return m_max_peers;
        return std::min<std::size_t>(m_max_peers + OUTBOUND_BEHIND_EXTRA,
                                     POOL_PEERS_HARD_CAP);
    }

    bool is_rotation_cooled(const std::string& key, int64_t now) const
    {
        auto it = m_rotation_cooldown.find(key);
        if (it != m_rotation_cooldown.end() && it->second > now) return true;
        // A peer disconnected at its version only because the initial block
        // download wanted NODE_NETWORK is held off only while the flag is
        // false: once it is set, NODE_NETWORK_LIMITED passes the check. Dash
        // Core has no backoff here; it skips such an address only while the
        // flag is false (net.cpp:3255, protocol.cpp:252-257).
        auto ibd = m_ibd_service_cooldown.find(key);
        return ibd != m_ibd_service_cooldown.end() && ibd->second > now
            && !m_initial_block_download_completed.load();
    }
    void prune_rotation_cooldown(int64_t now)
    {
        for (auto it = m_rotation_cooldown.begin(); it != m_rotation_cooldown.end(); )
            if (it->second <= now) it = m_rotation_cooldown.erase(it);
            else ++it;
        const bool ibd_done = m_initial_block_download_completed.load();
        for (auto it = m_ibd_service_cooldown.begin(); it != m_ibd_service_cooldown.end(); )
            if (ibd_done || it->second <= now) it = m_ibd_service_cooldown.erase(it);
            else ++it;
    }

    /// Is there a plan entry we could dial RIGHT NOW that we do not already
    /// hold, have in flight, or just rotated out? Without a fresh candidate an
    /// eviction would only re-dial the same non-server, so the pump holds.
    bool has_fresh_dial_candidate(int64_t now) const
    {
        for (const auto& t : m_dial_plan.targets())
        {
            const std::string key = t.to_string();
            if (holds_key(key) || m_dialing.count(key)) continue;
            if (is_rotation_cooled(key, now)) continue;
            return true;
        }
        return false;
    }

    /// The worst demoted slot-holder to rotate out: most strikes first, then
    /// the oldest (longest-latched) session. Skips one still in its own
    /// post-rotation cooldown. nullptr ⇒ nothing eligible to evict.
    PeerSession* worst_demoted_pool_peer(int64_t now) const
    {
        PeerSession* worst = nullptr;
        int worst_strikes = 0;
        for (const auto& up : m_pool)
        {
            PeerSession* p = up.get();
            if (!p->handshake.complete()) continue;
            if (!bulk_demoted(p->key)) continue;
            if (is_rotation_cooled(p->key, now)) continue;
            const int s = bulk_strikes(p->key);
            if (!worst || s > worst_strikes ||
                (s == worst_strikes && p->age_sec() > worst->age_sec()))
            { worst = p; worst_strikes = s; }
        }
        return worst;
    }

    /// dashd's acquisition loop, once per pool tick: keep cycling fresh peers
    /// until the block-download window can fill.
    ///   (1) EXTRA OUTBOUND while behind — refill_pool() already honours the
    ///       raised effective target, so a call here dials more the moment a
    ///       slot is notionally open (GetExtraFullOutboundCount).
    ///   (2) EVICT-THEN-REFILL when the (expanded) pool is FULL yet still holds
    ///       a demoted non-server AND a fresh candidate exists: drop the worst
    ///       non-server (BLOCK_STALLING_TIMEOUT disconnect) and refill from the
    ///       addrman-fed plan (ThreadOpenConnections). Rate-limited so a
    ///       transiently-quiet peer is never churned.
    /// Reward-safe: this changes only WHICH / HOW-MANY peers we fetch from — the
    /// per-block merkleRoot fold self-check, payee cross-check, and poison
    /// fail-closed are all untouched, and no block is ever skipped.
    void maybe_rotate_outbound(int64_t now)
    {
        if (!m_outbound_rotate_enabled) return;
        prune_rotation_cooldown(now);
        if (!outbound_behind()) return;

        // (1) Room under the raised target ⇒ dial more fresh candidates.
        if (m_pool.size() + m_dialing.size() < effective_max_peers())
        {
            refill_pool();
            return;
        }

        // (2) Saturated even at the expanded target: rotate the worst
        // non-server out for a fresh dial — but only when it buys a genuinely
        // new candidate, and no more often than the stall cadence.
        if (now - m_last_outbound_rotate < OUTBOUND_ROTATE_INTERVAL_SEC) return;
        if (!has_fresh_dial_candidate(now)) return;
        PeerSession* victim = worst_demoted_pool_peer(now);
        if (!victim) return;

        const std::string vkey = victim->key;
        LOG_INFO << "[" << m_chain_label << "] archival rotation: evicting "
                    "demonstrated deep-body non-server " << vkey
                 << " (strikes=" << bulk_strikes(vkey)
                 << ") for a fresh archival dial (dashd BLOCK_STALLING_TIMEOUT "
                    "+ ThreadOpenConnections refill)";
        m_rotation_cooldown[vkey] = now + OUTBOUND_ROTATE_COOLDOWN_SEC;
        forgive_bulk_nonserver(vkey);   // a reconnect starts with a clean slate
        m_last_outbound_rotate = now;
        ++m_outbound_rotations;
        remove_peer(victim, "archival rotation: deep-body non-server rotated out "
                            "for a fresh addrman candidate");
        refill_pool();                  // immediate redial; 30s loop is backstop
    }

    /// PR-3: dial EXACTLY ONE fresh plan candidate (the proactive probe).
    /// Unlike refill_pool() this ignores the effective target and dials a single
    /// fresh address the pool does not already hold / dial / just rotated out,
    /// so a HEALTHY pool can add one probe peer without a stall having raised the
    /// target. Returns true iff a dial was issued. Reward-safe: a connection
    /// only — the probe's replies flow through the identical fold self-checks.
    bool dial_one_fresh_candidate(int64_t now)
    {
        if (!m_reconnect_enabled || m_dial_plan.empty()) return false;
        prune_stale_dials(now);
        const std::size_t n = m_dial_plan.size();
        for (std::size_t i = 0; i < n; ++i)
        {
            const NetService target_addr = m_dial_plan.current();
            m_dial_plan.advance();
            const std::string key = target_addr.to_string();
            if (holds_key(key) || m_dialing.count(key)) continue;
            if (is_rotation_cooled(key, now)) continue;
            m_dialing[key] = now;
            LOG_INFO << "[" << m_chain_label << "] proactive probe dial " << key
                     << " (pool " << m_pool.size() << "/" << m_max_peers
                     << ", " << m_dialing.size() << " in flight)";
            core::Factory<core::Client>::connect(target_addr);
            return true;
        }
        return false;
    }

    // ── PR-3 proactive rotation (LOW-RATE, default OFF) ────────────────────
    /// The proactive half of the acquisition loop, gated behind
    /// --embedded-proactive-rotate. Even when NOT behind (no demoted slot-holder
    /// and no stateful stall, so maybe_rotate_outbound() is a no-op), a healthy
    /// pool that has latched on its frozen first-come set never discovers a
    /// faster peer. Once per PROACTIVE_ROTATE_INTERVAL_SEC this:
    ///   (1) PROBES — dials ONE fresh candidate if there is head-room under the
    ///       hard cap, so its TipBody delivery-latency EWMA (PR-0 feed) starts
    ///       filling on the next tip it answers; and
    ///   (2) RETIRES — sheds the SLOWEST measured non-primary CanServeBlocks
    ///       server, but ONLY when a genuine surplus remains afterwards (pool
    ///       above the base target) and a fresh candidate exists to replace it.
    /// m_primary and any protected-local peer (#147) are the latency reference
    /// and are NEVER retired; selection operates ONLY among CanServeBlocks peers
    /// (#148) and never promotes a non-server. Bounded by the cadence + the hard
    /// cap. Default OFF => this whole method returns immediately, so
    /// on_pool_tick() is byte-identical to master.
    ///
    /// Reward-safe (same class as #1329): only WHICH / HOW-MANY peers we fetch
    /// from and WHEN we probe changes — never WHAT is fetched or derived. Every
    /// reply still passes the identical merkle/payee/DIP-4/BLS self-checks;
    /// worst case is one extra probe connection + one reconnect.
    void maybe_proactive_rotate(int64_t now)
    {
        if (!proactivepolicy::proactive_due(m_proactive_rotate_enabled, now,
                                            m_last_proactive_rotate,
                                            PROACTIVE_ROTATE_INTERVAL_SEC))
            return;

        prune_rotation_cooldown(now);
        bool acted = false;

        // (1) PROBE one fresh candidate while there is head-room under the cap.
        if (m_pool.size() + m_dialing.size() < POOL_PEERS_HARD_CAP
            && has_fresh_dial_candidate(now))
        {
            acted = dial_one_fresh_candidate(now);
        }

        // (2) RETIRE the slowest measured non-primary server — only with a
        // surplus over the base target AND a fresh candidate to replace it, so
        // proactive rotation can never drop the pool below its healthy count.
        if (m_pool.size() > m_max_peers && has_fresh_dial_candidate(now))
        {
            std::vector<proactivepolicy::PeerLatencyView> views;
            views.reserve(m_pool.size());
            for (const auto& up : m_pool)
            {
                PeerSession* p = up.get();
                if (!p->handshake.complete()) continue;
                if (is_rotation_cooled(p->key, now)) continue;
                const AddrClass ac = classify_address(p->addr.address());
                const auto& e = p->delivery.get(DatumClass::TipBody);
                proactivepolicy::PeerLatencyView v;
                v.key = p->key;
                v.is_primary = (p == m_primary);
                v.is_protected_local =
                    (ac == AddrClass::loopback || ac == AddrClass::private_net);
                v.can_serve_blocks = can_serve_blocks(p);
                v.has_latency = e.has_sample();
                v.ewma_ms = e.ewma_ms();
                views.push_back(std::move(v));
            }
            const int idx = proactivepolicy::slowest_retirement_victim(views);
            if (idx >= 0)
            {
                const std::string vkey = views[static_cast<std::size_t>(idx)].key;
                PeerSession* victim = find_peer(vkey);
                // Belt-and-suspenders: the primary is exempt in the selector,
                // but never remove it here even if identity somehow shifted.
                if (victim && victim != m_primary)
                {
                    LOG_INFO << "[" << m_chain_label << "] proactive rotation: "
                                "retiring slowest server " << vkey
                             << " (tip_body_ewma_ms="
                             << views[static_cast<std::size_t>(idx)].ewma_ms
                             << ") for a fresh archival probe (PR-3, reward-safe: "
                                "connection-management only)";
                    m_rotation_cooldown[vkey] = now + OUTBOUND_ROTATE_COOLDOWN_SEC;
                    forgive_bulk_nonserver(vkey);
                    remove_peer(victim, "proactive rotation: slowest measured "
                                        "server shed for a fresh probe");
                    refill_pool();   // immediate redial; 30s loop is backstop
                    acted = true;
                }
            }
        }

        // Advance the cadence clock only when we actually acted, so a quiet
        // interval (no fresh candidate, pool already at cap) re-checks next tick
        // rather than silently burning the interval.
        if (acted)
        {
            m_last_proactive_rotate = now;
            ++m_proactive_rotations;
        }
    }

    /// Reclaim dial slots whose callback never came. Without this a Factory
    /// dial that neither connects nor fails (a black-holed SYN) would hold a
    /// pool slot for the life of the process and silently cap the pool.
    void prune_stale_dials(int64_t now)
    {
        for (auto it = m_dialing.begin(); it != m_dialing.end(); )
        {
            if (now - it->second >= DIAL_SLOT_TIMEOUT_SEC)
            {
                LOG_DEBUG_COIND << "[" << m_chain_label << "] dial slot for "
                                << it->first << " reclaimed after "
                                << DIAL_SLOT_TIMEOUT_SEC << "s with no callback";
                it = m_dialing.erase(it);
            }
            else ++it;
        }
    }

    // ── pool tick ────────────────────────────────────────────────────────

    void ensure_pool_timer()
    {
        if (m_pool_timer) return;
        m_pool_timer = std::make_unique<core::Timer>(m_context, /*repeat=*/true);
        m_pool_timer->start(m_pool_tick_sec, [this]() { on_pool_tick(); });
    }

    /// The ONE time source every deadline in this client is measured against.
    /// Injectable (set_now_fn) so the liveness policy can be driven by
    /// simulated seconds instead of wall-clock ones — see the seam's rationale
    /// on set_now_fn below.
    int64_t now_sec() const { return m_now_fn(); }

    /// Inbound traffic observed FROM THIS PEER. This is the ONLY liveness input
    /// — nothing we SEND may push the deadline out (see PeerLiveness's
    /// invariant) and nothing ANOTHER peer sends may push THIS peer's deadline
    /// out, which is the whole reason the policy object is per-session.
    void on_activity(PeerSession& p)
    {
        p.liveness.on_inbound(now_sec());
        if (!p.handshake.complete())
        {
            // Pre-handshake the deadline is still the short CONNECT one: a
            // peer that opens a socket and then stalls mid-version must not
            // hold a pool slot for the full liveness window.
            p.handshake_deadline = now_sec() + CONNECT_TIMEOUT_SEC;
        }
    }

    void send_ping(PeerSession& p)
    {
        if (!p.handshake.complete()) return;
        const uint64_t nonce = core::random::random_nonce();
        auto msg_ping = message_ping::make_raw(nonce);
        p.write(msg_ping);
        p.liveness.note_ping_sent(nonce, now_sec());
        LOG_DEBUG_COIND << "[" << m_chain_label << "] ping sent to " << p.key
                        << " (nonce=" << nonce << ", quiet for "
                        << (now_sec() - p.liveness.last_recv()) << "s)";
    }

    /// One tick for the WHOLE pool. Every peer is evaluated against its OWN
    /// PeerLiveness — a silent peer matures its own unanswered-ping deadline
    /// and is dropped while its neighbours, whose deadlines were pushed out by
    /// their own inbound traffic, keep delivering.
    void on_pool_tick()
    {
        const int64_t now = now_sec();
        if (m_gov_pull_enabled) gov_retry_tick(now);

        // Collect first, act after: remove_peer() erases from m_pool, which
        // would invalidate the iteration.
        std::vector<std::pair<PeerSession*, std::string>> drops;
        for (auto& up : m_pool)
        {
            PeerSession* p = up.get();
            if (!p->disconnect_reason.empty())
            {
                drops.emplace_back(p, p->disconnect_reason);
                continue;
            }
            if (!p->handshake.complete())
            {
                if (p->handshake_deadline > 0 && now >= p->handshake_deadline)
                    drops.emplace_back(p, std::string("peer timeout: handshake timeout"));
                continue;
            }
            switch (p->liveness.tick(now))
            {
            case PeerLiveness::Action::SendPing:
                send_ping(*p);
                break;
            case PeerLiveness::Action::DropPingTimeout:
                LOG_WARNING << "[" << m_chain_label << "] ping (nonce="
                            << p->liveness.ping_nonce() << ") to " << p->key
                            << " unanswered for " << p->liveness.peer_timeout_sec() << "s";
                drops.emplace_back(p, "peer timeout: ping unanswered for "
                        + std::to_string(p->liveness.peer_timeout_sec()) + "s");
                break;
            case PeerLiveness::Action::DropIdle:
                drops.emplace_back(p, "peer timeout: no message received in "
                        + std::to_string(p->liveness.peer_timeout_sec()) + "s");
                break;
            case PeerLiveness::Action::None:
                break;
            }
        }
        for (auto& [p, why] : drops)
        {
            // Re-validate: remove_peer() fires user callbacks (the peer-manager
            // scoring feed, the promotion sync-kick). Nothing in-tree removes a
            // second peer from inside them, but a stale pointer here would be a
            // use-after-free, so the membership check is not optional.
            if (!owns(p)) continue;
            remove_peer(p, why);
        }

        service_pending_bodies(now);
        tip_fanout_tick(m_now_ms_fn());
        drain_tx_retry_busy(now);
        service_locked_tx_requests(now);
        service_lock_drain(now);
        prune_stale_dials(now);
        // dashd acquisition parity: while behind on archival coverage, dial
        // more and rotate the frozen full pool's worst non-server out for a
        // fresh archival candidate (connection-management only, reward-safe).
        maybe_rotate_outbound(now);
        // PR-3: LOW-RATE proactive rotation — even a HEALTHY (not-behind) pool
        // periodically probes a fresh candidate and sheds its slowest measured
        // server. Default OFF => no-op (byte-identical to master).
        maybe_proactive_rotate(now);
        maybe_log_pool_status(now);
    }

    // ── Lock drain service (one pass per pool tick) ──────────────────────
    static uint64_t compact_size_bytes(uint64_t n)
    {
        return n < 253 ? 1 : n <= 0xffff ? 3 : n <= 0xffffffffull ? 5 : 9;
    }
    /// Wire bytes of an inv or getdata message with `n` entries: the 24-byte
    /// message header, CompactSize(n), 36 bytes per entry.
    static uint64_t inv_wire_bytes(uint64_t n) { return 24 + compact_size_bytes(n) + 36 * n; }

    /// Whether the drain on `s` is open at `now` (see LOCK DRAIN): started,
    /// under LOCK_DRAIN_CAP_SEC old, and its reply not yet seen and ended.
    bool lock_drain_open(const PeerSession& s, int64_t now) const
    {
        const auto& d = s.lock_drain;
        if (!d.active) return false;
        if (now >= d.started + LOCK_DRAIN_CAP_SEC) return false;
        if (d.reply_at != 0 && now >= d.reply_at + LOCK_DRAIN_TAIL_SEC
            && now >= d.last_burst_at + LOCK_DRAIN_QUIET_SEC)
            return false;
        return true;
    }

    /// Close the drains that are no longer open and expire the watch on the
    /// tx invs they did not pull; then, with none open, start the next drain
    /// on the best peer the drain may ask.
    void service_lock_drain(int64_t now)
    {
        bool open = false;
        for (auto& up : m_pool) {
            PeerSession& s = *up;
            if (!s.lock_drain.active) continue;
            if (!lock_drain_open(s, now)) close_lock_drain(s, now, /*completed=*/true);
            else open = true;
        }
        while (!m_lock_drain_watch.empty()
               && now - m_lock_drain_watch.front().first >= LOCK_DRAIN_WATCH_SEC) {
            if (m_lock_drain_watched.erase(m_lock_drain_watch.front().second))
                ++m_lock_drain_skipped_unseen;
            m_lock_drain_watch.pop_front();
        }
        if (open) return;
        const bool finished = !m_lock_drain_enabled || m_lock_drains_done >= LOCK_DRAIN_PEERS
                              || m_lock_drain_attempts >= LOCK_DRAIN_MAX_ATTEMPTS;
        if (finished) {
            m_lock_drain_known.clear();   // no drain will ask again
            return;
        }
        if (m_first_handshake_at == 0) return;
        if (handshaked_peer_count() < LOCK_DRAIN_SETTLE_PEERS
            && now - m_first_handshake_at < LOCK_DRAIN_SETTLE_SEC)
            return;
        if (m_lock_drain_ready_fn && now - m_first_handshake_at < LOCK_DRAIN_READY_WAIT_SEC
            && !m_lock_drain_ready_fn())
            return;
        PeerSession* best = nullptr;
        int best_rank = -1;
        for (auto& up : m_pool) {
            const int r = lock_drain_rank(*up);
            if (r < 0) continue;
            if (r > best_rank || (r == best_rank && up->start_height > best->start_height)) {
                best = up.get();
                best_rank = r;
            }
        }
        if (best) start_lock_drain(*best, now);
    }

    /// The drain's preference for `p`, higher first; -1 = never asked: not
    /// handshaked, flagged for disconnect, asked already, or not offering
    /// NODE_BLOOM. Then, by weight: a start height within
    /// LOCK_DRAIN_SYNC_SLACK of the best peer height (its pool is current),
    /// a Dash Core subversion, a full (NODE_NETWORK) node.
    int lock_drain_rank(const PeerSession& p) const
    {
        if (!p.handshake.complete() || !p.disconnect_reason.empty()) return -1;
        if (!(p.services & NODE_BLOOM)) return -1;
        if (m_lock_drain_asked.count(p.key)) return -1;
        int r = 0;
        if (static_cast<uint64_t>(p.start_height) + LOCK_DRAIN_SYNC_SLACK >= m_best_peer_height) r += 4;
        if (p.subver.rfind("/Dash Core:", 0) == 0) r += 2;
        if (p.services & NODE_NETWORK) r += 1;
        return r;
    }

    void start_lock_drain(PeerSession& p, int64_t now)
    {
        p.lock_drain = PeerSession::LockDrain{};
        p.lock_drain.active = true;
        p.lock_drain.started = now;
        m_lock_drain_asked.insert(p.key);
        ++m_lock_drain_attempts;
        auto msg = message_mempool::make_raw();
        p.write(msg);
        p.lock_drain.ping_nonce = core::random::random_nonce() | 1u;
        auto ping = message_ping::make_raw(p.lock_drain.ping_nonce);
        p.write(ping);
        LOG_INFO << "[" << m_chain_label << "] lock drain: mempool + ping -> " << p.key
                 << " (" << core::log_text(p.subver) << " height=" << p.start_height << " services=0x"
                 << std::hex << p.services << std::dec << "); its isdlock invs are asked"
                    " for and its tx invs are not pulled until its reply has ended (at"
                    " most " << LOCK_DRAIN_CAP_SEC << "s)";
    }

    /// End the drain on `s`: `completed` when it closed with the peer
    /// connected (counts toward LOCK_DRAIN_PEERS), else the peer left. Its
    /// isdlocks not delivered yet may be asked for by the next drain; they
    /// stay pending on the session, so one that still arrives is known as
    /// drained. One line with what the drain saw; the counters stay.
    void close_lock_drain(PeerSession& s, int64_t now, bool completed)
    {
        auto& d = s.lock_drain;
        if (completed) ++m_lock_drains_done;
        for (const auto& h : d.pending) m_lock_drain_known.erase(h);
        LOG_INFO << "[" << m_chain_label << "] lock drain "
                 << (completed ? "closed" : "ended, peer left") << ": " << s.key
                 << " after " << (now - d.started) << "s (reply "
                 << (d.reply_at ? "at +" + std::to_string(d.reply_at - d.started) + "s"
                                : std::string("not seen"))
                 << "): isdlock invs=" << d.isdlock_invs << " (asked=" << d.isdlock_pulled
                 << " delivered=" << d.isdlock_delivered << " already-asked=" << d.isdlock_known
                 << " past-bound=" << d.isdlock_over << ") tx invs not pulled=" << d.tx_invs
                 << " dstx=" << d.dstx_invs << " other=" << d.other_invs
                 << " inv msgs=" << d.inv_msgs << " inv bytes=" << d.inv_bytes
                 << " getdata bytes=" << d.getdata_bytes << " isdlocks received="
                 << d.locks_received << " bytes=" << d.lock_bytes << "; drains done "
                 << m_lock_drains_done << "/" << LOCK_DRAIN_PEERS;
        d.active = false;
    }

    /// One inv under an open drain on `p`. True when consumed here: a tx or
    /// dstx inv (not pulled, no dedup slot; watched, LOCK_DRAIN_WATCH_SEC)
    /// or an isdlock inv (put in `batch`, or skipped: asked for already by a
    /// drain or by relay, or past the count bound). False: any other type,
    /// which the inv handler handles as always. The drain's asks are kept in
    /// the drain (pending, m_lock_drain_known), not in the relay dedup.
    bool lock_drain_take(PeerSession& p, const inventory_type& inv, int64_t now,
                         std::vector<inventory_type>& batch)
    {
        auto& d = p.lock_drain;
        const bool tx = inv.base_type() == inventory_type::tx;
        if (tx || inv.m_type == inventory_type::dstx) {
            ++(tx ? d.tx_invs : d.dstx_invs);
            ++m_lock_drain_tx_skipped;
            if (m_lock_drain_watched.size() >= LOCK_DRAIN_WATCH_CAP) {
                ++m_lock_drain_skipped_unwatched;
            } else if (m_lock_drain_watched.insert(inv.m_hash).second) {
                m_lock_drain_watch.emplace_back(now, inv.m_hash);
            }
            return true;
        }
        if (inv.m_type != inventory_type::isdlock) {
            ++d.other_invs;
            return false;
        }
        ++d.isdlock_invs;
        if (m_lock_drain_known.count(inv.m_hash)
            || m_inv_dedup.contains(static_cast<uint32_t>(inv.m_type), inv.m_hash)) {
            ++d.isdlock_known;
            return true;
        }
        if (d.isdlock_pulled >= LOCK_DRAIN_MAX_LOCKS) {
            ++d.isdlock_over;
            return true;
        }
        d.pending.insert(inv.m_hash);
        m_lock_drain_known.insert(inv.m_hash);
        ++d.isdlock_pulled;
        ++m_lock_drain_pulled;
        batch.push_back(inventory_type(inv.m_type, inv.m_hash));
        return true;
    }

    /// A tx with this hash was announced by a peer without an open drain, or
    /// received: it leaves the watch on the tx invs a drain did not pull.
    void lock_drain_watch_seen(const uint256& h)
    {
        if (!m_lock_drain_watched.empty() && m_lock_drain_watched.erase(h))
            ++m_lock_drain_skipped_seen;
    }

    /// Lost-body watchdog service (one pass per pool tick). A tracked
    /// getdata(block) unanswered for its per-slot stall window is re-issued — from a
    /// DIFFERENT handshaked peer when the pool holds one (the announcing peer
    /// may be slow/wedged; its neighbours demonstrably hold the block they
    /// all announced), rotating through the pool on successive attempts —
    /// bounded at BODY_REREQUEST_MAX, every re-request named in the log.
    void service_pending_bodies(int64_t now)
    {
        for (auto it = m_pending_bodies.begin(); it != m_pending_bodies.end();)
        {
            PendingBody& pb = *it;
            // dashd BLOCK_STALLING_TIMEOUT: the per-slot window doubles on each
            // consecutive stall (fast first retry; a chronically-missing block
            // backs off). Not yet due — leave it.
            if (now - pb.last_req < pb.stall_timeout) { ++it; continue; }

            // The peer we last leaned on did not deliver within the window.
            // A slot is NEVER erased here: dashd keeps a needed block in
            // mapBlocksInFlight until the body actually lands (that removal
            // lives in the block handler). Abandoning it is the wedge this
            // replaces (height 967736: connected=8/8, slot dropped, lane frozen).
            // N1: when the last asked peer ANSWERED (with a body that did not
            // bind or did not decode), this window has no staller to count
            // against the set. A peer that has answered this body is never
            // evicted for it (the !answered_unbound guards below); a SILENT one
            // still is, as on master.
            // R3: a recorded answerer that stays silent on a re-ask is never
            // evicted for this body, so its window does not count either:
            // otherwise the count would sit at the mark and the next
            // never-answered peer would be cut on its first stall.
            const std::string staller = pb.last_peer;
            if (!pb.carrier_answered && !(!staller.empty() && answered_unbound(pb, staller)))
                ++pb.stalls_since_evict;
            pb.carrier_answered = false;

            // #968a: a compact fetch of this body (our MSG_CMPCT_BLOCK ask, or
            // a block parked waiting for blocktxn) ran out the same stall
            // window. Drop it: the re-request below is a plain MSG_BLOCK to a
            // rotated peer (dashcore: a stalled compact download falls back to
            // the normal block download from another peer).
            if (compact_drop_state(pb.hash))
            {
                ++m_cmpct_fallbacks;
                if (cmpct_warn_allowed())
                    LOG_WARNING << "[" << m_chain_label << "] compact block "
                                << pb.hash.GetHex().substr(0, 16) << "... from "
                                << staller << " not completed in " << pb.stall_timeout
                                << "s -> full block from another peer" << cmpct_warn_suffix();
            }

            // ── dashd nStallingSince: the FRONT-OF-WINDOW block gates the whole
            // ordered fold, so it does NOT wait for BODY_REREQUEST_MAX rotations.
            // On its FIRST stall, re-home JUST this block to the FASTEST-delivering
            // peer (not a blind round-robin pick) and disconnect the slow carrier
            // immediately (fDisconnect parity). Guarded so one missing block can
            // never drain the pool to zero. Reward-safe: getdata routing + a peer
            // disconnect, no served bytes.
            if (pb.hol)
            {
                // N1 (F1): never re-home to a peer that already answered this
                // body with one that does not bind while a fresh peer remains.
                PeerSession* target =
                    pb.unbound_from.empty() ? nullptr : fresh_body_peer(pb, staller);
                if (!target) target = fastest_bulk_peer(staller);
                if (!target) { ++it; continue; }   // retry when the pool refills
                send_block_getdata(target, pb.hash, /*cmpct=*/false);
                ++pb.rerequests;
                ++m_body_rerequests_total;
                ++m_hol_rehomes;
                m_hol_last_rehome_target = target->key;
                pb.last_req = now;
                // dashd nStallingSince ADAPTIVE DOUBLING: a front that keeps
                // stalling backs its window off 2->4->...->64s so a
                // genuinely-slow-deep front does not spin-disconnect one peer
                // every 2s and thrash the pool. A NEW front is a FRESH slot
                // (request_head_of_line -> request_block_tracked) that starts at
                // BODY_STALL_TIMEOUT_INIT, so only a persistently-stuck cursor
                // block backs off — exactly dashd's per-node stalling-timeout
                // doubling, scoped to the one privileged slot.
                pb.stall_timeout =
                    std::min<int64_t>(pb.stall_timeout * 2, BODY_STALL_TIMEOUT_MAX);
                pb.last_peer = target->key;
                LOG_INFO << "[" << m_chain_label
                         << "] cause=hol-rehome attempt=" << pb.rerequests
                         << " target=" << target->key << " hash="
                         << pb.hash.GetHex().substr(0, 16) << "... unanswered_for="
                         << (now - pb.first_req) << "s (front-of-window; fastest"
                            " deliverer, dashd nStallingSince)";
                // Disconnect the blamed carrier ONLY once it is a CHRONIC
                // front-of-window staller — the adaptive window has climbed to
                // >=16s (a front stuck across ~3 stalls), not merely momentarily
                // behind. On a network where every archival peer serves deep
                // history at a similar rate (no dramatically-faster peer), the
                // earlier stalls just RACE the front to the fastest deliverer
                // WITHOUT dropping a willing-but-slow peer, so the pool keeps its
                // parallelism (dashd only arms nStallingSince when the window is
                // genuinely starved, and its stalling-timeout has doubled by the
                // time it disconnects). Still guarded by a survivor/refill so the
                // pool can never be drained by one missing block.
                if (!staller.empty() && staller != target->key
                    && pb.stall_timeout >= 16 && !answered_unbound(pb, staller))
                {
                    PeerSession* bad = find_peer(staller);
                    const bool have_alternative =
                        handshaked_peer_count() > 1 || m_reconnect_enabled;
                    if (bad && owns(bad) && have_alternative)
                    {
                        ++pb.evictions;
                        ++m_body_stall_evictions;
                        ++m_hol_disconnects;
                        pb.stalls_since_evict = 0;
                        note_bulk_nonserver(staller);
                        remove_peer(bad,
                            "block-stall(head-of-line): body "
                            + pb.hash.GetHex().substr(0, 16)
                            + "... unanswered over "
                            + std::to_string(now - pb.first_req)
                            + "s — disconnecting the FRONT-OF-WINDOW staller so the"
                              " fold cursor re-homes to a fast peer (dashd"
                              " nStallingSince disconnect-on-stall)");
                    }
                }
                ++it;
                continue;
            }

            // Rotate through the handshaked peers, preferring one we did not
            // just ask; a single-peer pool re-asks the same peer (still
            // strictly better than the 600 s inv-TTL wait). The ANNOUNCER goes
            // first — it holds the block by definition.
            // N1 (F1/F2): a peer that has not answered this body yet goes
            // before the rotation once anyone has answered with a non-binding
            // body, so forgers cost one round trip each, not stall windows.
            PeerSession* target =
                pb.unbound_from.empty() ? nullptr : fresh_body_peer(pb, staller);
            if (!target)
            {
                std::vector<PeerSession*> cands;
                if (PeerSession* src = block_source(pb.hash))
                    if (src->handshake.complete()) cands.push_back(src);
                for (auto& up : m_pool)
                    if (up->handshake.complete() &&
                        (cands.empty() || up.get() != cands.front()))
                        cands.push_back(up.get());
                if (cands.empty()) { ++it; continue; }   // retry when the pool refills
                target = cands[static_cast<size_t>(pb.rerequests) % cands.size()];
                if (target->key == pb.last_peer && cands.size() > 1)
                    target = cands[(static_cast<size_t>(pb.rerequests) + 1)
                                   % cands.size()];
            }
            // Tip-body fan-out still waiting: every peer it asked stayed
            // silent for the stall window, so prefer a peer not asked yet
            // (announcer, then known holders, then the rest).
            if (open_tip_fanout(pb.hash) && has_body_ask(pb.hash, target->key))
                if (PeerSession* q = unasked_body_peer(pb, std::string{}, /*holders_only=*/false))
                    target = q;
            send_block_getdata(target, pb.hash, /*cmpct=*/false);
            ++pb.rerequests;
            ++m_body_rerequests_total;
            pb.last_req = now;
            // A freshly-assigned peer gets the full fast window (dashd resets
            // the stall clock on (re)assignment); doubling, capped, only when
            // the pool leaves us re-asking the same staller. N1: also when
            // re-asking a peer that already answered this body with one that
            // does not bind (every peer has, or fresh_body_peer would have
            // picked another), so a body our codec cannot bind backs off by
            // doubling up to BODY_STALL_TIMEOUT_MAX instead of a request loop.
            if (target->key != staller && !answered_unbound(pb, target->key)
                && !pb.answers_overflow)
                pb.stall_timeout = BODY_STALL_TIMEOUT_INIT;
            else
                pb.stall_timeout =
                    std::min<int64_t>(pb.stall_timeout * 2, BODY_STALL_TIMEOUT_MAX);
            pb.last_peer = target->key;
            LOG_INFO << "[" << m_chain_label << "] cause=body-rerequest attempt="
                     << pb.rerequests << " peer=" << target->key << " hash="
                     << pb.hash.GetHex().substr(0, 16) << "... unanswered_for="
                     << (now - pb.first_req) << "s next_stall_window="
                     << pb.stall_timeout << "s"
                     << (pb.self_bind_fault ? " self_bind_fault=1" : "");

            // dashd disconnect-on-stall + FindNextBlocksToDownload: with 8/8
            // connected but none serving THIS body, rotation alone spins. Once
            // the current peer set has stalled the slot BODY_REREQUEST_MAX times,
            // DISCONNECT the blamed peer — this fires the peer-manager scorer,
            // frees the in-flight slot, and arms a refill of a DIFFERENT address
            // so the pool churns toward a peer that actually holds the body.
            // Guarded: only when a real staller is still held AND a survivor (or
            // an armed refill) can replace it, so one missing block can never
            // drain the pool to zero.
            if (pb.stalls_since_evict >= BODY_REREQUEST_MAX && !staller.empty()
                && !answered_unbound(pb, staller))
            {
                PeerSession* bad = find_peer(staller);
                const bool have_alternative =
                    handshaked_peer_count() > 1 || m_reconnect_enabled;
                if (bad && owns(bad) && have_alternative)
                {
                    ++pb.evictions;
                    ++m_body_stall_evictions;
                    pb.stalls_since_evict = 0;
                    // The disconnected staller demonstrably did not serve this
                    // deep body: demote its address so a refill/reconnect to it
                    // is skipped by next_bulk_peer() (dashd failure demotion).
                    note_bulk_nonserver(staller);
                    pb.stall_timeout = BODY_STALL_TIMEOUT_INIT;
                    remove_peer(bad,
                        "block-stall: body " + pb.hash.GetHex().substr(0, 16)
                        + "... unanswered over "
                        + std::to_string(now - pb.first_req)
                        + "s — disconnecting the staller to re-request from"
                          " another peer (dashd disconnect-on-stall)");
                }
            }
            ++it;
        }
    }

    /// THE MEASUREMENT. One line, every POOL_STATUS_INTERVAL_SEC, naming the
    /// pool state a soak has to be able to read directly: how many peers we
    /// hold, how many are answerable, how many DISTINCT addresses they are (the
    /// number that was silently 3-over-9-hours before this change), and how old
    /// each connection is — because durability, not count, is what determines
    /// whether we were connected AT THE MOMENT an announcement went out.
    ///
    /// The dedup counters ride along: `suppressed` is the direct count of
    /// duplicate announcements the pool gave us, i.e. how much redundancy we
    /// actually bought, and the eviction counters make the bound observable
    /// instead of asserted.
    void maybe_log_pool_status(int64_t now)
    {
        if (m_last_status_log != 0 &&
            (now - m_last_status_log) < POOL_STATUS_INTERVAL_SEC)
            return;
        m_last_status_log = now;

        std::string ages;
        for (const auto& p : m_pool)
        {
            if (!ages.empty()) ages += " ";
            ages += p->key + "=" + std::to_string(p->age_sec()) + "s"
                  + (p->handshake.complete() ? "" : "(hs)")
                  + (p.get() == m_primary ? "*" : "");
        }
        const auto& st = m_inv_dedup.stats();
        LOG_INFO << "[" << m_chain_label << "] POOL-STATUS connected="
                 << m_pool.size() << "/" << m_max_peers
                 << " handshaked=" << handshaked_peer_count()
                 << " distinct_addrs=" << distinct_peer_addresses()
                 << " dialing=" << m_dialing.size()
                 << " primary=" << (m_primary ? m_primary->key : std::string("none"))
                 << " sessions(started/lost)=" << m_sessions_started << "/" << m_sessions_lost
                 << " ages=[" << ages << "]"
                 << " inv_dedup(size/cap)=" << m_inv_dedup.size() << "/"
                 << m_inv_dedup.capacity()
                 << " admitted=" << st.admitted
                 << " suppressed=" << st.suppressed
                 << " evicted(cap/ttl)=" << st.evicted_capacity << "/" << st.evicted_ttl
                 << " pending_bodies=" << m_pending_bodies.size()
                 << " body_rerequests=" << m_body_rerequests_total
                 << " body_stall_evictions=" << m_body_stall_evictions;
        if (compact_blocks_enabled())
            LOG_INFO << "[" << m_chain_label << "] " << compact_status();
        if (dash::coin::tip_body_fanout_k() > 0)
            LOG_INFO << "[" << m_chain_label << "] " << tip_fanout_status();
    }

    // ── PR-0 ARRIVAL INSTRUMENTATION (record-only) ────────────────────────
    // Close the delivery-latency clock for `cls` on the peer that answered
    // (m_active during dispatch), update its per-class EWMA, and — only when the
    // default-OFF flag is armed — emit the per-peer latency on [COIN-P2P]. When
    // the flag is OFF this still records into the peer's EWMA (invisible) and
    // emits nothing, so the log is byte-identical to master. Never gates the
    // handler; a reply with no matching outstanding request is a silent no-op.
    void record_delivery_latency(DatumClass cls)
    {
        if (!m_active) return;
        const int64_t lat = m_active->note_reply_received(cls, arrival_now_ms());
        if (lat < 0 || !arrival_instr_enabled()) return;
        LOG_INFO << "[COIN-P2P] delivery peer=" << m_active->key
                 << " datum=" << datum_class_name(cls)
                 << " delivery_latency_ms=" << lat
                 << " ewma_ms=" << m_active->delivery.ewma_ms(cls)
                 << " samples=" << m_active->delivery.get(cls).samples();
    }

    // ── handshake ────────────────────────────────────────────────────────

    ADD_P2P_HANDLER(version)
    {
        PeerSession* p = m_active;
        if (!p) return;
        // Like Dash Core (net_processing.cpp:3944-3948), a version after the
        // accepted one is logged and ignored: no misbehaviour, and nothing
        // about the peer changes (services, version, subver, start height).
        if (p->handshake.version_received())
        {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] redundant version message from peer="
                            << p->key;
            return;
        }
        p->services = msg->m_services;
        p->version = msg->m_version;
        p->subver = msg->m_subversion;
        p->start_height = msg->m_start_height;
        LOG_INFO << "[" << m_chain_label << "] peer " << p->key
                 << " version: proto=" << msg->m_version
                 << " start_height=" << msg->m_start_height
                 << " services=0x" << std::hex << msg->m_services << std::dec
                 << " subver=" << core::log_text(msg->m_subversion);
        // Like Dash Core (net_processing.cpp:3972-3977), a peer we expect
        // services from that does not offer the desirable ones is disconnected:
        // pfrom.ExpectServicesFromConn() && !HasAllDesirableServiceFlags.
        // ExpectServicesFromConn (net.h:939-949) is false for inbound, manual
        // and feeler connections. Every coin peer here is outbound; a protected
        // peer (is_protected_peer) is our manual connection and is exempt.
        // Until the initial block download is completed NODE_NETWORK is
        // required; after it NODE_NETWORK_LIMITED is enough
        // (desirable_service_flags). The peer is flagged like misbehaving()
        // flags one: handle() drops its later messages and the pool tick
        // removes it. It gets no verack, its height is not used, and its
        // address stays off the dial plan for NO_BLOCK_SERVICE_BACKOFF_SEC;
        // a peer that offers NODE_NETWORK_LIMITED was dropped only because of
        // the initial block download, and its hold ends when the flag is set
        // (is_rotation_cooled). The scorer counts it as a dial that failed
        // (m_on_dial_failed): it never completed a handshake, so it earns no
        // connect credit, no anchor and no addrman good().
        if (!is_protected_peer(p) && !has_all_desirable_service_flags(p->services))
        {
            LOG_INFO << "[" << m_chain_label << "] peer=" << p->key
                     << " does not offer the expected services ("
                     << services_hex(p->services) << " offered, "
                     << services_hex(desirable_service_flags(p->services))
                     << " expected); disconnecting";
            p->disconnect_reason = "does not offer the expected services";
            const bool ibd_only = (p->services & NODE_NETWORK_LIMITED) != 0;
            auto& until = (ibd_only ? m_ibd_service_cooldown : m_rotation_cooldown)[p->key];
            until = std::max<int64_t>(until, now_sec() + NO_BLOCK_SERVICE_BACKOFF_SEC);
            ++m_no_block_service_disconnects;
            if (m_on_dial_failed)
                m_on_dial_failed(p->addr);
            note_no_block_service_drop();
            return;
        }
        // MONOTONE across the pool: the height callback drives a sync-progress
        // gauge, and with N peers a lagging member would otherwise walk the
        // target backwards every time it (re)connected. Only a NEW best is
        // published.
        if (msg->m_start_height > m_best_peer_height)
        {
            m_best_peer_height = msg->m_start_height;
            if (m_on_peer_height)
                m_on_peer_height(msg->m_start_height);
        }
        if (!p->handshake.on_version())
            return;   // duplicate / stray version — do not re-ack
        auto verack_msg = message_verack::make_raw();
        p->write(verack_msg);
    }

    ADD_P2P_HANDLER(verack)
    {
        PeerSession* p = m_active;
        if (!p) return;
        // Like Dash Core (net_processing.cpp:4194-4199), a verack after the
        // handshake is ignored. A verack before the version never gets here
        // (handle()).
        if (!p->handshake.on_verack())
        {
            LOG_DEBUG_COIND << "[" << m_chain_label
                            << "] ignoring redundant verack message from peer=" << p->key;
            return;
        }

        // Arm THIS peer's request matchers. The lambdas capture the session
        // pointer, not `this`+m_peer: a deferred request must be re-issued to
        // the peer it belongs to, never to whichever peer happens to be current.
        // The session owns the Connection that owns these matchers, so they
        // cannot outlive it.
        p->conn->init_requests(
            [this, p](uint256 hash)
            {
                send_block_getdata(p, hash, /*cmpct=*/false);
            },
            [p](uint256 hash)
            {
                auto getheaders_msg = message_getheaders::make_raw(1, {}, hash);
                p->write(getheaders_msg);
            }
        );

        LOG_INFO << "[" << m_chain_label << "] handshake complete with " << p->key
                 << " (peer proto=" << p->version
                 << " height=" << p->start_height << "); handshaked "
                 << handshaked_peer_count() << "/" << m_pool.size();

        // The scorer hears of a connect only now (CoinPeerManager
        // notify_connected: score, backoff reset, anchor, addrman good()), so a
        // peer disconnected at its version is never credited. Dash Core calls
        // AddrMan::Good() only after the version check (net_processing.cpp:3972-3977
        // returns before 4158) and AddrMan::Connected() only for a peer that
        // completed the handshake (net_processing.cpp:1853-1858).
        if (m_on_peer_connected)
            m_on_peer_connected(p->addr);
        m_unserved_no_block_service_drops = 0;   // a peer is handshaked

        // The handshake deadline has been met — retire it. From here liveness
        // is the ping/pong policy, NOT a bare "peer went quiet" stopwatch.
        p->handshake_deadline = 0;
        p->liveness.start(now_sec());
        if (m_first_handshake_at == 0) m_first_handshake_at = now_sec();   // lock drain settle
        ensure_pool_timer();

        // SPORK SYNC: ask THIS peer for its full spork set (dashd answers
        // "getsporks" with every spork it holds, and relays new ones
        // unsolicited from here on). Per-peer and idempotent — a duplicate
        // spork is verified, found stale, and dropped by the state machine, so
        // asking every handshaked peer costs one tiny message each and buys
        // N-witness refinement of the assume-active seed.
        auto msg_getsporks = message_getsporks::make_raw();
        p->write(msg_getsporks);

        // #968: sendcmpct(0, 1), as dashcore sends it at VERACK
        // (net_processing.cpp:4224-4231): we provide version 1 compact
        // blocks, and we do not ask this peer to push cmpctblock to us
        // (receiving by getdata(MSG_CMPCT_BLOCK) needs nothing from us). We
        // provide them for the blocks we find (submit_block_p2p_raw): a peer
        // that picks us as a high-bandwidth announcer says so with
        // sendcmpct(1, 1) (compact_announce.hpp).
        if (compact_announce_enabled())
        {
            auto msg_sendcmpct = message_sendcmpct::make_raw(
                false, dash::coin::CMPCTBLOCKS_VERSION);
            p->write(msg_sendcmpct);
        }

        // E-SUPERBLOCK GOVSYNC PRIME (routing class 3), mirroring getsporks:
        // ask THIS peer for the full governance object set exactly once, so a
        // superblock height can be sourced daemonlessly. Like getsporks it is
        // per-peer — the coverage defence (R5) is that the winning trigger
        // reaches us even if one peer withholds it, so both the future primary
        // (this first verack) and every witness peer (later veracks) must be
        // primed, not just whoever wins primary election below. Only armed under
        // --embedded-govsync/--embedded-superblock (m_gov_pull_enabled); OFF, the
        // reply would be unanswered, so the default wire stays byte-identical to
        // the pre-feature node. send_govsync_prime_to() enforces the at-most-
        // once-per-peer-per-window discipline (dashd punishes a repeat full
        // govsync with Misbehaving(20)); the reporting seam fires only when it
        // actually wrote, so a window-skip never re-arms R5 quiescence.
        if (m_gov_pull_enabled && send_govsync_prime_to(p) && m_on_govsync_primed)
            m_on_govsync_primed(p->key);

        if (!m_primary)
        {
            // First peer to become answerable carries the request/response legs
            // and fires the sync kick — identical to the single-peer behaviour.
            // No other peer is handshaked here, so this is elect_primary()'s
            // pick. A verack is processed only after an accepted version
            // (handle()), so after the version check only a protected peer
            // reaches this point without block service; it may still be
            // promoted.
            promote_primary(p);
        }
        else if (m_addr_callback)
        {
            // A witness peer joining the pool. It is never asked a stateful
            // question, but it IS asked for addresses once: address breadth is
            // what refills the pool after a loss, and each peer has its own
            // view. Only when a discovery consumer is registered — otherwise
            // the reply would be parsed and thrown away.
            auto msg_getaddr = message_getaddr::make_raw();
            p->write(msg_getaddr);
        }
    }

    // ── keep-alive ───────────────────────────────────────────────────────

    ADD_P2P_HANDLER(ping)
    {
        PeerSession* p = m_active;
        if (!p) return;
        auto msg_pong = message_pong::make_raw(msg->m_nonce);
        p->write(msg_pong);
    }

    ADD_P2P_HANDLER(pong)
    {
        PeerSession* p = m_active;
        if (!p) return;
        // on_activity() already refreshed THIS peer's last-recv for any inbound
        // message; this additionally CLOSES that peer's outstanding ping, which
        // is what stops its ping-unanswered deadline from ever maturing while
        // it is alive. A nonce that does not match ITS outstanding ping is still
        // liveness evidence but answers nothing — and because the nonce lives on
        // the session, a pong from this peer can NEVER answer another peer's
        // ping. That isolation is the difference between a pool and a pool that
        // holds dead sockets open forever.
        const bool matched = p->liveness.on_pong(msg->m_nonce, now_sec());
        // The lock drain's ping: the peer has read the `mempool` before it.
        if (p->lock_drain.active && p->lock_drain.ping_nonce != 0
            && msg->m_nonce == p->lock_drain.ping_nonce)
            p->lock_drain.pong_seen = true;
        LOG_DEBUG_COIND << "[" << m_chain_label << "] pong from " << p->key
                        << " (nonce=" << msg->m_nonce
                        << (matched ? ") — ping answered" : ") — unsolicited/stale");
    }

    // ── E1 seam handlers: parse + fire interfaces::Node events, NO ingest ─

    ADD_P2P_HANDLER(inv)
    {
        PeerSession* p = m_active;
        if (!p) return;
        const int64_t now = now_sec();
        // ── FAN-IN COLLAPSE ──────────────────────────────────────────────
        // With N peers the SAME announcement arrives N times within a few
        // hundred milliseconds. Witnessing it N times is the point; ACTING on
        // it N times is waste — N getdata for one object, N full-block
        // downloads, N new_block events fanned into every downstream ingest
        // leg. InvDedup admits the first (type, hash) and suppresses the rest
        // out of a bounded, expiring set (see the class comment for both
        // bounds and the trade-off we are accepting).
        //
        // Block invs fire new_block (the E2 ingest seam, which pulls headers
        // then the block). Object invs in the pull policy get an immediate
        // getdata; everything else is ignored.
        //
        // E-SUPERBLOCK: governance invs (MSG_GOVERNANCE_OBJECT=17,
        // MSG_GOVERNANCE_OBJECT_VOTE=18) are collected across THIS inv message
        // and pulled with ONE batched getdata after the loop. A mainnet govsync
        // answers with thousands of vote invs in a single inv message (the
        // oracle currently holds ~5400 votes); emitting one getdata per inv
        // would be a self-inflicted flood. InvDedup still collapses the N-peer
        // fan-in to one pull per (type, hash) before an inv reaches the batch.
        //
        // LOCK DRAIN: while a drain is open on THIS peer (see LOCK DRAIN),
        // its tx and dstx invs are not pulled and its isdlock invs are asked
        // for in one getdata after the loop (lock_drain_take); the message
        // also tells when the drain's reply starts and ends. Every other
        // peer, and this one once its drain closes, is handled as below.
        std::vector<inventory_type> gov_pull_batch;
        const bool drain = lock_drain_open(*p, now);
        std::vector<inventory_type> drain_lock_batch;
        if (drain) {
            auto& d = p->lock_drain;
            ++d.inv_msgs;
            d.inv_bytes += inv_wire_bytes(msg->m_invs.size());
            bool has_tx = false, has_clsig = false;
            for (const auto& inv : msg->m_invs) {
                if (inv.base_type() == inventory_type::tx || inv.m_type == inventory_type::dstx)
                    has_tx = true;
                else if (inv.m_type == inventory_type::clsig)
                    has_clsig = true;
            }
            if (d.reply_at == 0 && d.pong_seen && (has_tx || has_clsig)) d.reply_at = now;
            if (d.reply_at != 0 && has_tx) d.last_burst_at = now;
        }
        for (auto& inv : msg->m_invs)
        {
            if (drain && lock_drain_take(*p, inv, now, drain_lock_batch))
                continue;
            if (!drain && (inv.base_type() == inventory_type::tx
                           || inv.m_type == inventory_type::dstx))
                lock_drain_watch_seen(inv.m_hash);   // counter only
            // inv_type_is_pulled is the TYPE predicate. isdlock is pulled
            // UNCONDITIONALLY (#1230): the fee-only-safe new_islock lane
            // (G4 guard + IS mining-safety hold) rides every received
            // isdlock. The runtime opt-in (--embedded-ingest-isdlock) gates
            // only the BLS-verified new_isdlock lane at the handler, not
            // the getdata.
            //
            // Governance invs are pull-eligible BY TYPE (inv_type_is_pulled)
            // but RUNTIME-GATED (m_gov_pull_enabled) and BATCHED, so they are
            // pulled through the gov branch below, not the unconditional
            // `pulled` path — is_gov_type factors them out of `pulled` exactly
            // as the is_dstx precedent factors DSTX out of the tx path.
            const bool is_gov_type = (inv.base_type() == inventory_type::govobject
                                   || inv.base_type() == inventory_type::govobjectvote);
            const bool is_gov = is_gov_type && m_gov_pull_enabled;
            const bool pulled = inv_type_is_pulled(inv.m_type) && !is_gov_type;
            const bool is_block = (inv.base_type() == inventory_type::block);
            const bool is_tx = (inv.base_type() == inventory_type::tx)
                            && m_tx_pull_enabled;
            // W5-B: MSG_DSTX rides the tx-pull budget path (same strict
            // tip-body priority, same inflight cap and txid-keyed dedup —
            // the DSTX inv hash IS the plain txid). Gated on its OWN flag:
            // no fee-only-safe unconditional consumer exists for a DSTX.
            const bool is_dstx = (inv.m_type == inventory_type::dstx)
                              && m_dstx_pull_enabled;
            // Offered-vs-admitted (diagnosis, not policy): counted BEFORE the
            // dedup so "peers are not announcing" can be told apart from "we
            // are filtering". Same announcement from N peers = N offered, 1
            // admitted — that gap is the fan-in the pool exists to produce.
            if (inv.base_type() == inventory_type::tx) ++m_tx_inv_offered;
            // Offered-vs-admitted for governance: count gov invs the peer
            // announces even when the arm is OFF, so the observe-only soak can
            // tell "peer is not announcing governance" from "we are not pulling".
            if (is_gov_type) ++m_gov_inv_offered;
            if (!pulled && !is_block && !is_tx && !is_dstx && !is_gov)
                continue;   // not actionable — do not spend a dedup slot on it
            if (is_gov)
            {
                // E-SUPERBLOCK: governance invs bypass the global InvDedup. The
                // dedup admits ONE announcer and never re-asks, so a silent
                // first announcer would starve the object/vote for good. Here
                // every announcer is remembered, ONE getdata is in flight per
                // (type, hash), and a timed-out request is retried from a
                // DIFFERENT announcer (gov_retry_tick). Object announcements
                // also feed this peer's govsync coverage proof.
                gov_on_announce(p, inv, now, gov_pull_batch);
                continue;
            }
            // Every peer that announces a block holds it: remembered before
            // the collapse below keeps only the first announcement, so the
            // tip-body fan-out can prefer peers known to have the block.
            if (is_block) tip_fanout_on_holder(inv.m_hash, p);
            if (!m_inv_dedup.admit(static_cast<uint32_t>(inv.m_type), inv.m_hash, now))
            {
                // Already answered from an earlier peer's announcement. This
                // is the redundancy the pool exists to produce, counted.
                LOG_DEBUG_COIND << "[" << m_chain_label << "] duplicate inv type="
                                << static_cast<uint32_t>(inv.m_type) << " "
                                << inv.m_hash.GetHex().substr(0, 16)
                                << "... from " << p->key << " — already requested";
                continue;
            }
            // Sourcing legs: pull the announced object for every inv type in
            // the pull policy (inv_type_is_pulled, p2p_messages.hpp) —
            // MSG_QUORUM_FINAL_COMMITMENT = 21 feeding the Phase-L
            // MineableCommitmentCache, and MSG_CLSIG = 29 feeding the
            // ChainLock lane. Dash announces both by inv and serves them only
            // on getdata; without this the clsig handler below can never fire,
            // which is exactly why on_new_chainlock had never been reached.
            //
            // NOTE the ChainLock inv hash is SerializeHash(clsig) — SHA256d
            // over the whole 132-byte ChainLockSig — NOT the locked block's
            // hash, so it is only ever echoed straight back in the getdata; we
            // cannot derive it and must not try. dashd also serves ONLY its
            // current best ChainLock (GetChainLockByHash refuses anything
            // else), so a getdata for a superseded announcement legitimately
            // comes back notfound; that is benign and self-correcting — the
            // next ChainLock is announced ~2.5 min later.
            if (pulled)
            {
                // Ask the peer that ANNOUNCED it — it demonstrably holds the
                // object, and its reply routes back to this same session.
                auto getdata_msg = message_getdata::make_raw(
                    {inventory_type(inv.m_type, inv.m_hash)});
                p->write(getdata_msg);
                continue;
            }
            if (is_tx || is_dstx)
            {
                if (is_tx) ++m_tx_inv_seen; else ++m_dstx_inv_seen;
                expire_tx_pulls(now);
                // STRICT PRIORITY: the tip body always wins. A transaction is
                // worth a fraction of a block's fees; a late tip body is a
                // stale template on every attached rig.
                if (!m_pending_bodies.empty()) {
                    ++m_tx_pull_skipped_busy;
                    // Do NOT let the 600 s InvDedup TTL strand it: park the
                    // announcement and re-issue the getdata the moment the
                    // tip body clears (drain_tx_retry_busy on the pool tick).
                    if (m_tx_retry_busy.size() >= m_tx_retry_busy_cap)
                        m_tx_retry_busy.pop_front();
                    m_tx_retry_busy.push_back(
                        TxRetry{static_cast<uint32_t>(inv.m_type), inv.m_hash});
                    ++m_tx_retry_requeued;
                    continue;
                }
                if (m_tx_pull_inflight.size() >= m_tx_pull_inflight_cap) {
                    ++m_tx_pull_skipped_budget;
                    continue;
                }
                // Budget slots are keyed by TXID — correct for BOTH lanes
                // because the DSTX inv hash IS the plain txid (dashd
                // net_processing.cpp:2567); a type-1 and a type-16
                // announcement of the same tx share one slot here even
                // though InvDedup (keyed on type+hash) admitted both.
                if (m_tx_pull_inflight.count(inv.m_hash)) continue;
                m_tx_pull_inflight.emplace(inv.m_hash, now);
                if (is_tx) ++m_tx_pull_sent; else ++m_dstx_pull_sent;
                // Echo the ANNOUNCED type back: a getdata(MSG_TX) for a
                // DSTX-only tx would get notfound from dashd until it leaves
                // the DSTX relay window.
                auto getdata_msg = message_getdata::make_raw(
                    {inventory_type(inv.m_type, inv.m_hash)});
                p->write(getdata_msg);
                continue;
            }
            LOG_INFO << "[" << m_chain_label << "] block inv "
                     << inv.m_hash.GetHex().substr(0, 16) << "... from " << p->key;
            // Remember WHO announced it: the body/headers pull the new_block
            // subscriber fires next must be routed back to this peer, which
            // holds the block, not to an arbitrary primary (block_source).
            record_block_announcer(inv.m_hash, p->key);
            m_coin->new_block.happened(inv.m_hash);
        }
        // LOCK DRAIN: ONE getdata for the isdlock invs this message carried
        // under the drain, to the peer that announced them.
        if (!drain_lock_batch.empty())
        {
            p->lock_drain.getdata_bytes += inv_wire_bytes(drain_lock_batch.size());
            auto getdata_msg = message_getdata::make_raw(drain_lock_batch);
            p->write(getdata_msg);
        }
        // E-SUPERBLOCK: ONE batched getdata for every admitted governance inv
        // in this inv message (objects on the initial govsync, per-object vote
        // invs on a govsync(nProp=hash) — see send_govsync). Asking the peer
        // that ANNOUNCED them routes every govobj/govobjvote reply back to this
        // same session, where the handlers below forward them into the store.
        if (!gov_pull_batch.empty())
        {
            m_gov_pull_sent += gov_pull_batch.size();
            auto getdata_msg = message_getdata::make_raw(gov_pull_batch);
            p->write(getdata_msg);
        }
    }

    ADD_P2P_HANDLER(tx)
    {
        ++m_tx_received;
        // The txid is the SHA256d of the serialized body; computing it here
        // (rather than trusting the announcement we asked for) means an
        // unsolicited or substituted body cannot free a slot it never occupied.
        // A version-2 asset unlock is announced by its STABLE txid to peers
        // below protocol 70242 (ours), by instance hash (MSG_ASSET_UNLOCK) to
        // newer ones (Dash Core v24 GetTxAnnouncement): either slot matches.
        const uint256 txid = dash_txid(msg->m_tx);
        const bool v2_unlock = is_asset_unlock_with_stable_txid(msg->m_tx);
        const uint256 instance = v2_unlock ? dash_instance_hash(msg->m_tx) : uint256();
        // Only bodies this node asked for go on. With the pull off nothing
        // was asked. No score and no disconnect: Dash Core does not treat an
        // unasked tx as misbehaviour.
        const TxBodyAsk ask = m_tx_pull_enabled
            ? classify_tx_body(txid, v2_unlock ? &instance : nullptr, now_sec())
            : TxBodyAsk::unsolicited;
        if (ask == TxBodyAsk::unsolicited) {
            ++m_tx_unsolicited;
            LOG_DEBUG_COIND << "[" << m_chain_label << "] tx txid="
                            << txid.GetHex().substr(0, 16) << " not asked for: dropped";
            return;
        }
        if (ask == TxBodyAsk::late) ++m_tx_late;
        m_tx_pull_inflight.erase(txid);
        if (v2_unlock) m_tx_pull_inflight.erase(instance);
        m_locked_tx_req.on_tx(txid);
        lock_drain_watch_seen(txid);   // counter only
        m_coin->new_tx.happened(Transaction(msg->m_tx));
    }

    ADD_P2P_HANDLER(block)
    {
        deliver_block_body(msg->m_block, /*via_compact=*/false);
    }

    // The full-block delivery path, shared by `block` and by a compact block
    // that #968a reassembled (cmpctblock / blocktxn). Both end here so the
    // matcher, watchdog, bulk demux and full_block event treat a reassembled
    // body exactly like a downloaded one.
    void deliver_block_body(const BlockType& block, bool via_compact)
    {
        // E2a: BlockType now deserializes the full body (header + tx set), so
        // block carries the transactions the ingest legs consume
        // (MnStateMachine::apply_block special txs, UTXO connect_block). The
        // full_block event below feeds the E2a live-feed bridge, which derives
        // the block height off the header chain and fires block_connected.
        PeerSession* p = m_active;
        if (!p) return;
        auto header = static_cast<BlockHeaderType>(block);
        auto packed_header = pack(header);
        auto blockhash = dash::crypto::hash_x11(packed_header.get_span());
        // #968a: the body must bind to its own header (merkle root over the
        // txs, with the CVE-2012-2459 duplicate guard) BEFORE it touches
        // anything: the watchdog slot, the ask ledger, the matcher, the
        // compact state, the held-body record, the bulk lane or the ingest
        // legs. A body that does not bind is somebody else's txs under this
        // header; it is dropped here and the watchdog keeps asking for the
        // real one. A reassembled compact body was already bound by the
        // receiver, so it is not hashed twice. N1: if we asked this peer for
        // it, it answered (note_unbound_answer): it is not a staller.
        if (!via_compact && !block_body_binds_to_header(block))
        {
            ++m_bodies_unbound;
            if (cmpct_warn_allowed())
                LOG_WARNING << "[" << m_chain_label << "] block body "
                            << blockhash.GetHex().substr(0, 16) << "... from " << p->key
                            << " does not bind to its header merkle root, dropped"
                            << cmpct_warn_suffix();
            note_unbound_answer(p, blockhash);
            return;
        }
        // #968a: a peer is credited for a body only when we ASKED it for that
        // body (any getdata MSG_BLOCK / MSG_CMPCT_BLOCK, the ask ledger). A
        // body we did not ask that peer for earns no bulk forgiveness, no
        // delivered tally and no TipBody latency sample, and leaves the ask we
        // made to another peer in place.
        const bool asked = take_body_ask(blockhash, p->key);
        // PR-0 instrumentation (record-only): time the tip/body delivery on the
        // peer that answered. Pure telemetry; the block is verified identically
        // downstream. The emit is gated on the default-OFF flag.
        if (asked) record_delivery_latency(DatumClass::TipBody);
        // Complete the matcher on the peer that was ASKED — this reply arrived
        // on its socket, and its deferral state is the one waiting.
        try { p->conn->get_block(blockhash, block); } catch (...) {}
        try { p->conn->get_header(blockhash, header); } catch (...) {}
        // Lost-body watchdog: the body has arrived (from whichever peer
        // answered first) — disarm its slot.
        for (auto it = m_pending_bodies.begin();
             it != m_pending_bodies.end(); ++it)
            if (it->hash == blockhash) {
                // The head-of-line block landed — clear the privileged marker so
                // the next fold cursor becomes the new front (dashd nStallingSince
                // re-targets the new first in-flight block).
                if (!m_hol_hash.IsNull() && m_hol_hash == blockhash)
                    m_hol_hash.SetNull();
                // N1: this body binds, so the non-binding answers were not it.
                if (!it->unbound_from.empty()) blame_unbound_answerers(*it, p->key);
                // The tip-body fan-out keeps the slot's N1 state for the
                // copies that land after the fold.
                if (auto* fe = m_tip_fanout.find(blockhash))
                {
                    fe->unbound_peers = it->unbound_from;
                    fe->latched = it->self_bind_fault;
                }
                m_pending_bodies.erase(it);
                break;
            }
        // #968a: any other compact fetch of this body is moot now.
        compact_drop_state(blockhash);
        if (asked)
        {
            // This peer just DELIVERED a body we asked it for — it
            // demonstrably serves blocks, so clear any non-server strike so it
            // re-enters bulk selection (dashd forgives a peer the moment it
            // satisfies a download).
            forgive_bulk_nonserver(p->key);
            // dashd PeerTally.blocks: record the delivery so the head-of-line
            // re-home can rank this address as a demonstrated fast deliverer.
            ++m_peer_bodies_delivered[p->key];
        }
        // Tip-body fan-out: the first copy of this body already went to the
        // ingest legs. This one is an answer to our own request (credited
        // above when asked): dropped here so the block is folded once.
        if (tip_fanout_drop_copy(blockhash, p, via_compact, /*consume_ask=*/false))
            return;
        // W2 bulk demux: a body the replay bulk lane has in flight is consumed
        // HERE (verified + folded + pruned by the lane) and never fires
        // full_block — the live ingest legs are tip-rate consumers and must
        // not see 1.49M historical bodies. The filter claims ONLY hashes the
        // bulk scheduler itself requested, so a tip body can never be
        // swallowed. DEBUG, not INFO: bulk arrival rate would flood the
        // journal (the [BULK] telemetry line is the throughput surface).
        bool claimed = false;
        for (const auto& claim : m_block_body_claims)
            if (claim(blockhash, block)) claimed = true;
        if (m_block_body_filter && m_block_body_filter(blockhash, block)) claimed = true;
        if (claimed)
        {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] bulk body from "
                            << p->key << ": "
                            << blockhash.GetHex().substr(0, 16)
                            << "... (consumed by replay bulk lane)";
            return;
        }
        // #968a: the tip body is now held (dashcore BLOCK_HAVE_DATA) and may
        // be our new best body.
        note_body_delivered(blockhash);
        if (via_compact) ++m_cmpct_reconstructed;
        LOG_INFO << "[" << m_chain_label << "] block received from " << p->key
                 << ": " << blockhash.GetHex().substr(0, 16) << "..."
                 << (via_compact ? " (compact)" : "");
        tip_fanout_note_win(blockhash, p->key, via_compact);
        m_coin->full_block.happened(block);
    }

    ADD_P2P_HANDLER(headers)
    {
        // CP1 parse: a complete `headers` message was framed and parsed — log
        // the batch count + wire payload size. Fires only per successfully
        // parsed message, so a stall upstream of parse stays silent here.
        LOG_INFO << "[" << m_chain_label << "] CP1 parse headers: batch="
                 << msg->m_headers.size()
                 << " payload_bytes=" << pack(msg->m_headers).size();
        // E2a: BlockType now round-trips the wire `headers` layout (each entry
        // is an 80-byte header + CompactSize(0) tx-count), so multi-entry
        // getheaders-driven batches deserialize correctly. The new_headers event
        // feeds the E2a live-feed bridge -> HeaderChain::add_headers, which is
        // the tip authority driving the embedded template's next-work/MTP.
        PeerSession* p = m_active;
        if (!p) return;
        // W2 bulk demux: a batch extending the genesis→anchor backfill walk
        // is consumed here — the main HeaderChain fast-starts at the anchor
        // and would orphan-reject every pre-anchor header (CP2 accepted==0
        // noise), and the tip-lane matchers below have nothing waiting on
        // 2012-era headers. Unclaimed batches (the tip sync) fall through
        // unchanged.
        if (m_headers_filter && m_headers_filter(p->key, msg->m_headers))
        {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] headers batch ("
                            << msg->m_headers.size()
                            << ") consumed by replay backfill";
            return;
        }
        std::vector<BlockHeaderType> vheaders;
        uint256 last_hash;
        for (auto& block : msg->m_headers)
        {
            auto header = static_cast<BlockHeaderType>(block);
            auto packed_header = pack(header);
            auto blockhash = dash::crypto::hash_x11(packed_header.get_span());
            try { p->conn->get_header(blockhash, header); } catch (...) {}
            vheaders.push_back(header);
            last_hash = blockhash;
        }
        if (vheaders.empty()) return;
        // The newest header of a batch is in the sender's active chain, so the
        // sender holds that block's body.
        const std::string sender = p->key;
        if (dash::coin::tip_body_fanout_k() > 0) note_block_holder(last_hash, sender);
        m_coin->new_headers.happened(vheaders);
        // The header chain has taken the batch: when it moved the best header
        // to a block whose body is wanted, ask more peers for that body now.
        if (dash::coin::tip_body_fanout_k() > 0 && m_cmpct_view)
        {
            const uint256 tip = m_cmpct_view.tip_hash();
            maybe_fanout_tip_body(tip);
            if (last_hash != tip) maybe_fanout_tip_body(last_hash);
            tip_fanout_on_holder(last_hash, find_peer(sender));
        }
    }

    ADD_P2P_HANDLER(addr)
    {
        if (m_addr_callback && !msg->m_addrs.empty()) {
            std::vector<NetService> addrs;
            addrs.reserve(msg->m_addrs.size());
            for (auto& rec : msg->m_addrs)
                addrs.push_back(rec.m_endpoint);
            m_addr_callback(addrs);
        }
    }

    ADD_P2P_HANDLER(addrv2)
    {
        LOG_DEBUG_COIND << "[" << m_chain_label << "] addrv2: "
                        << msg->m_addrs.size() << " record(s) (discovery seam is E2)";
    }

    ADD_P2P_HANDLER(clsig)
    {
        // ChainLock announcement — finalization signal. Fire the event seam
        // only; nothing per message is stored (the signature is unverified
        // here — the maintainer adopts the best one after it verifies).
        LOG_INFO << "[" << m_chain_label << "] chainlock from "
                 << (m_active ? m_active->key : std::string("?"))
                 << ": height=" << msg->m_height
                 << " block=" << msg->m_block_hash.GetHex().substr(0, 16) << "...";
        m_coin->new_chainlock.happened({msg->m_block_hash, msg->m_height});
        // Daemonless CCbTx path: forward the recovered 96-byte threshold sig so
        // the maintainer can adopt this ChainLock as the coinbase bestCLSignature.
        // m_sig is decoded as a fixed 96-byte array (p2p_messages.hpp clsig);
        // guard the copy defensively in case a peer sent a short blob.
        if (msg->m_sig.size() == 96) {
            ::dash::interfaces::Node::ChainLockSigEvent ev;
            ev.height     = msg->m_height;
            ev.block_hash = msg->m_block_hash;
            std::copy(msg->m_sig.begin(), msg->m_sig.end(), ev.sig.begin());
            m_coin->new_chainlock_sig.happened(ev);
        }
    }

    ADD_P2P_HANDLER(isdlock)
    {
        // DIP-0010/0022 deterministic InstantSend lock. TWO consumer lanes,
        // deliberately layered (rebase composite of #1230 + the isdlock-intake
        // branch):
        //
        //   Lane 1 (ALWAYS, #1230): IslockSeen → new_islock — the G4
        //   conflict-tx-lock guard's feed and the IS mining-safety hold's
        //   IsLocked short-circuit. The BLS sig is NOT verified on this lane;
        //   consumers are restricted to the fee-only-safe directions — see the
        //   trust-posture note on message_isdlock (p2p_messages.hpp).
        //
        //   Lane 2 (OPT-IN, --embedded-ingest-isdlock): IsdLockEvent →
        //   new_isdlock — NO trust decision here; the maintainer-side BLS gate
        //   (CoinStateMaintainer::on_new_isdlock, fail-closed) decides whether
        //   the verified adoption path ever runs.
        //
        // Lock drain: an isdlock this peer's drain asked for (its inv hash,
        // SerializeHash of the payload, is pending there) is a drained lock:
        // it is marked so (IsdLockEvent::from_drain) and leaves the pending
        // set. One from a peer whose drain is open is counted with its wire
        // bytes (header, version, inputs, txid, cycleHash, signature).
        bool from_drain = false;
        std::optional<uint256> inv_hash;
        if (m_active && !m_active->lock_drain.pending.empty()) {
            auto ps = ::pack(*msg);
            inv_hash = ::Hash(ps.get_span());
            if (m_active->lock_drain.pending.erase(*inv_hash) > 0) {
                from_drain = true;
                ++m_active->lock_drain.isdlock_delivered;
                ++m_lock_drain_delivered;
            }
        }
        if (m_active && lock_drain_open(*m_active, now_sec())) {
            ++m_active->lock_drain.locks_received;
            m_active->lock_drain.lock_bytes += 24 + 1 + compact_size_bytes(msg->m_inputs.size())
                                             + 36 * msg->m_inputs.size() + 32 + 32 + msg->m_sig.size();
        }
        // Version-gate defensively for BOTH lanes: dashd CURRENT_VERSION==1
        // (deterministic islock); anything else is a layout we have not
        // pinned, so drop it rather than mis-map outpoints.
        if (msg->m_version != 1) {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] isdlock DROPPED"
                            << " cause=unknown-version v="
                            << static_cast<int>(msg->m_version);
            return;
        }
        // Structural refusals dashd makes in TriviallyValid + version check
        // (instantsend/lock.cpp): empty inputs, null txid, non-96-byte sig
        // (version==1 already gated above). Checked BEFORE either lane: a
        // malformed lock never reaches the BLS lane, so if the relay lane
        // applied it there would be nothing to undo it. Local drop + log; no
        // ban.
        if (msg->m_inputs.empty()
            || msg->m_txid.IsNull() || msg->m_sig.size() != 96) {
            LOG_INFO << "[" << m_chain_label << "] isdlock from "
                     << (m_active ? m_active->key : std::string("?"))
                     << " REFUSED (version=" << static_cast<int>(msg->m_version)
                     << " inputs=" << msg->m_inputs.size()
                     << " sig_bytes=" << msg->m_sig.size() << ")";
            return;
        }
        {
            ::dash::interfaces::Node::IslockSeen ev;
            ev.txid = msg->m_txid;
            ev.inputs.reserve(msg->m_inputs.size());
            for (const auto& in : msg->m_inputs)
                ev.inputs.emplace_back(in.hash, in.index);
            // DEBUG, not INFO: mainnet forms an islock for most transactions,
            // so this is tx-relay-cadence traffic (the mempool's own counters
            // are the observability surface).
            LOG_DEBUG_COIND << "[" << m_chain_label << "] isdlock from "
                            << (m_active ? m_active->key : std::string("?"))
                            << ": txid=" << msg->m_txid.GetHex().substr(0, 16)
                            << " inputs=" << msg->m_inputs.size();
            m_coin->new_islock.happened(ev);
        }
        // ── Lane 2: BLS-verified G4 adoption feed (opt-in) ─────────────────
        if (!m_isdlock_pull_enabled) {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] isdlock from "
                            << (m_active ? m_active->key : std::string("?"))
                            << " not forwarded to the BLS-verified lane"
                            << " (--embedded-ingest-isdlock off)";
            return;
        }
        // (Structural refusals: checked above, before either lane.)
        ::dash::interfaces::Node::IsdLockEvent ev;
        ev.version    = msg->m_version;
        ev.txid       = msg->m_txid;
        ev.cycle_hash = msg->m_cycle_hash;
        ev.inputs.reserve(msg->m_inputs.size());
        for (const auto& in : msg->m_inputs)
            ev.inputs.emplace_back(in.hash, in.index);
        std::copy(msg->m_sig.begin(), msg->m_sig.end(), ev.sig.begin());
        // The inv hash is SerializeHash(payload) — SHA256d over the whole
        // message — same shape as clsig's. Diagnostic only (names the object
        // in logs); the getdata echoed the announcing peer's hash back.
        if (inv_hash) {
            ev.inv_hash = *inv_hash;
        } else {
            auto ps = ::pack(*msg);
            ev.inv_hash = ::Hash(ps.get_span());
        }
        ev.peer = m_active ? m_active->key : std::string{};
        ev.from_drain = from_drain;
        LOG_INFO << "[" << m_chain_label << "] isdlock from "
                 << (m_active ? m_active->key : std::string("?"))
                 << ": txid=" << msg->m_txid.GetHex().substr(0, 16)
                 << "... inputs=" << msg->m_inputs.size()
                 << " cycle=" << msg->m_cycle_hash.GetHex().substr(0, 16)
                 << "...";
        m_coin->new_isdlock.happened(ev);
    }

    ADD_P2P_HANDLER(dstx)
    {
        // W5-B: CoinJoin broadcast tx (dashd CCoinJoinBroadcastTx). NO trust
        // decision here — the maintainer-side BLS gate
        // (CoinStateMaintainer::on_new_dstx, fail-closed without a verifier)
        // decides whether the zero-fee admission path ever runs. This
        // handler: (1) passes on only a body this node asked for, as the tx
        // handler does (classify_tx_body; a getdata of either type may be
        // answered with a dstx); (2) releases the shared tx-pull budget slot
        // by the COMPUTED txid (never the announcement's — an unsolicited or
        // substituted body cannot free a slot it never occupied); (3) applies
        // dashd's STRUCTURAL refusals (CCoinJoinBroadcastTx::IsValidStructure,
        // coinjoin.cpp:83-102 — local drop + log, no ban); (4) fires new_dstx
        // when the lane is armed.
        ++m_dstx_received;
        const uint256 txid = dash_txid(msg->m_tx);

        if (!m_dstx_pull_enabled) {
            // Off-flag no dstx getdata was ever sent: the body is discarded.
            // If it answers a tx getdata, that slot is freed by the computed
            // txid (only a body with that txid can free it).
            m_tx_pull_inflight.erase(txid);
            ++m_dstx_unsolicited;
            LOG_DEBUG_COIND << "[" << m_chain_label << "] dstx from "
                            << (m_active ? m_active->key : std::string("?"))
                            << " DISCARDED (--embedded-ingest-dstx off)";
            return;
        }
        const TxBodyAsk ask = classify_tx_body(txid, nullptr, now_sec());
        if (ask == TxBodyAsk::unsolicited) {
            ++m_dstx_unsolicited;
            LOG_DEBUG_COIND << "[" << m_chain_label << "] dstx txid="
                            << txid.GetHex().substr(0, 16) << " not asked for: dropped";
            return;
        }
        if (ask == TxBodyAsk::late) ++m_dstx_late;
        m_tx_pull_inflight.erase(txid);

        // dashd IsValidStructure, KAT-pinned free predicate
        // (p2p_messages.hpp dstx_is_valid_structure).
        if (!dstx_is_valid_structure(msg->m_tx, msg->m_protx_hash,
                                     msg->m_sig.size())) {
            LOG_INFO << "[" << m_chain_label << "] dstx from "
                     << (m_active ? m_active->key : std::string("?"))
                     << " REFUSED structure (txid="
                     << txid.GetHex().substr(0, 16)
                     << " vin=" << msg->m_tx.vin.size()
                     << " vout=" << msg->m_tx.vout.size()
                     << " sig_bytes=" << msg->m_sig.size()
                     << " protx_null=" << (msg->m_protx_hash.IsNull() ? 1 : 0)
                     << ")";
            return;
        }

        ::dash::interfaces::Node::DstxEvent ev;
        ev.tx         = msg->m_tx;
        ev.txid       = txid;
        ev.protx_hash = msg->m_protx_hash;
        ev.sig_time   = msg->m_sig_time;
        std::copy(msg->m_sig.begin(), msg->m_sig.end(), ev.sig.begin());
        LOG_INFO << "[" << m_chain_label << "] dstx from "
                 << (m_active ? m_active->key : std::string("?"))
                 << ": txid=" << txid.GetHex().substr(0, 16)
                 << "... vin=" << msg->m_tx.vin.size()
                 << " protx=" << msg->m_protx_hash.GetHex().substr(0, 16)
                 << "... sig_time=" << msg->m_sig_time;
        m_coin->new_dstx.happened(ev);
    }

    ADD_P2P_HANDLER(qfcommit)
    {
        // E1 Phase-L sourcing leg: a peer-relayed DKG final commitment — the
        // same stream dashd's own miner mines type-6 txs from. Fire the event
        // seam; main_dash feeds the MineableCommitmentCache (structural
        // admission there; BLS verification is the Phase-L gate before any
        // template inclusion). No subscriber => no-op, zero behavior change.
        // Name the DELIVERING peer: the acceptance evidence for the pool is
        // "which peer did this arrive from", and over a soak the distribution
        // of that field is what shows the pool is doing its job rather than
        // eight sockets all shadowing one.
        LOG_INFO << "[" << m_chain_label << "] qfcommit from "
                 << (m_active ? m_active->key : std::string("?")) << ": type="
                 << static_cast<int>(msg->m_commitment.llmqType)
                 << " quorum=" << msg->m_commitment.quorumHash.GetHex().substr(0, 16)
                 << "... signers=" << msg->m_commitment.CountSigners();
        m_coin->new_qfcommit.happened(msg->m_commitment);
    }

    ADD_P2P_HANDLER(mnlistdiff)
    {
        // PR-0 instrumentation (record-only): time the mnlistdiff delivery on
        // the peer that answered. Pure telemetry; the diff is authenticated
        // identically downstream. The emit is gated on the default-OFF flag.
        record_delivery_latency(DatumClass::MnListDiff);
        // SML/quorum snapshot. message_mnlistdiff already fully deserialized the
        // wire form into msg->m_diff (a vendor::CSimplifiedMNListDiff, see
        // p2p_messages.hpp) — apply_diff + the QuorumTail parser + the CCbTx
        // seed all consume it downstream. Fire the reception event so the
        // subscribed CoinStateMaintainer::on_mnlistdiff advances the local SML
        // (merkleRootMNList), the QuorumManager (merkleRootQuorums), and seeds
        // bestCL*/creditPool from the diff's embedded cbTx. With no subscriber
        // (E1 posture / coin-P2P off) this is a no-op and the node keeps taking
        // the retained dashd-RPC fallback — zero behavior change on that path.
        LOG_INFO << "[" << m_chain_label << "] mnlistdiff: base="
                 << msg->m_diff.baseBlockHash.GetHex().substr(0, 16)
                 << " tip=" << msg->m_diff.blockHash.GetHex().substr(0, 16)
                 << " +" << msg->m_diff.mnList.size() << "mn -"
                 << msg->m_diff.deletedMNs.size() << "del qtail="
                 << msg->m_diff.quorum_tail.size() << "B";
        // DEMUX: a HISTORICAL reply (member sourcing, or the MN-checkpoint
        // lane's per-height PoSe fold) is consumed here and must NOT reach the
        // tip-SML maintainer — base=ZERO would overwrite the LIVE tip SML to
        // the old block. Only tip-sync diffs fall through. The tip feed is
        // passed IN so it is structurally impossible to fire it on a consumed
        // reply (see HistoricalMnListDiffDemux::dispatch).
        //
        // #154 k-inflight-live: stamp the slot tracker's ACTIVE fold target from
        // the mn-checkpoint lane's CURRENTLY PENDING snapshot hash BEFORE
        // dispatch — dispatch runs on_historical_snapshot(), which clears the
        // lane's pending flag, so a read AFTER would always be "". This is the
        // reward-safety term the tracker bookkeeping is gated on below. OFF =>
        // never read.
        if (dash::coin::embedded_getmnlistd_tracker_enabled())
            m_getmnlistd_tracker.set_active_target(
                m_active_fold_target_fn ? m_active_fold_target_fn()
                                        : std::string());
        const bool consumed = m_historical_mnlistdiff_demux.dispatch(
            msg->m_diff,
            [this](const vendor::CSimplifiedMNListDiff& d) {
                // Tip diff only (the demux did not consume it): name the peer
                // that sent it and whether we asked that peer for this target
                // (consumes the ask: one ask covers one reply). The context is
                // valid only while the tip feed runs, for the maintainer's
                // CoinStateMaintainer::set_tip_diff_context_fn.
                const std::string key = m_active ? m_active->key : std::string();
                m_tip_diff_ctx = dash::coin::TipDiffContext{
                    key, !key.empty()
                             && m_tip_ask_book.consume(d.blockHash, key, tip_ask_now_sec())};
                struct ResetCtx {
                    std::optional<dash::coin::TipDiffContext>& c;
                    ~ResetCtx() { c.reset(); }
                } reset_ctx{m_tip_diff_ctx};
                m_coin->new_mnlistdiff.happened(d);
            });
        if (consumed) {
            LOG_INFO << "[" << m_chain_label << "] mnlistdiff consumed as "
                        "HISTORICAL (tip SML untouched)";
        }
        // #154: a HISTORICAL mnlistdiff is the stateful getmnlistd leg the slot
        // tracker governs. When armed, mark the answering carrier T1 (answered,
        // session-local) and free the whole race — a sibling that was genuinely
        // asked this session and lost the race draws NO strike (late/duplicate
        // copies are dropped, not penalised). OFF => the tracker is untouched.
        //
        // k-inflight-live GATE: `consumed` is the non-short-circuiting OR of
        // ALL historical demux filters, so it is true even when only the
        // QuorumMemberSource filter (which sourced its OWN getmnlistd for a
        // DIFFERENT target) claimed the reply. Firing on `consumed` alone would
        // clear all K mn-ckpt slots and mis-mark that member-sourcing peer T1,
        // leaving the K real asks outstanding for the still-unanswered target
        // (the next tick then refills up to K MORE — up to 2K on the wire, and a
        // repeat inside the fixed-10s guarantee). So we additionally require the
        // reply to ACTUALLY answer the tracker's active fold target: a full
        // snapshot (base==ZERO) whose blockHash equals the pending target
        // captured above. A member-sourcing reply for a different target can
        // never satisfy this; a genuine answer to the tracked target always
        // does (liveness: win_race still fires, slots clear, the fold proceeds).
        if (dash::coin::embedded_getmnlistd_tracker_enabled() && consumed && m_active
            && m_getmnlistd_tracker.reply_answers_active_target(
                   msg->m_diff.baseBlockHash.IsNull(),
                   msg->m_diff.blockHash.GetHex())) {
            m_getmnlistd_tracker.note_answered(m_active->key);
            m_getmnlistd_tracker.win_race();
        }
    }

    ADD_P2P_HANDLER(qrinfo)
    {
        // PR-0 instrumentation (record-only): time the qrinfo delivery on the
        // peer that answered. Pure telemetry; the reply is verified identically
        // downstream. The emit is gated on the default-OFF flag.
        record_delivery_latency(DatumClass::QrInfo);
        // DIP-24 quorum rotation info. Decoded HERE (not in the codec) so a
        // malformed reply is a local, logged refusal rather than a stream
        // exception on the coin connection — see p2p_messages.hpp.
        vendor::CQuorumRotationInfo info;
        if (!vendor::decode_quorum_rotation_info(msg->m_raw, info)) {
            LOG_WARNING << "[" << m_chain_label << "] qrinfo REJECTED cause=undecodable"
                        << " value=" << msg->m_raw.size()
                        << "B — dropped, rotated sourcing stays fail-closed";
            return;
        }
        // RECEIVED is its own named event: before this existed, "no reply came"
        // and "a reply came and was dropped" were indistinguishable from a log.
        LOG_INFO << "[" << m_chain_label << "] qrinfo RECEIVED tip="
                 << info.mnListDiffTip.blockHash.GetHex().substr(0, 16)
                 << " H=" << info.mnListDiffH.blockHash.GetHex().substr(0, 16)
                 << " snapshots(active)="
                 << info.quorumSnapshotAtHMinusC.activeQuorumMembers.size() << "/"
                 << info.quorumSnapshotAtHMinus2C.activeQuorumMembers.size() << "/"
                 << info.quorumSnapshotAtHMinus3C.activeQuorumMembers.size()
                 << " lastCommitmentPerIndex=" << info.lastCommitmentPerIndex.size()
                 << " extraShare=" << (info.extraShare ? 1 : 0)
                 << " consumers=" << m_qrinfo_consumers.size();
        if (m_qrinfo_consumers.empty()) {
            // Reachable posture, not a bug: coin-P2P on but the rotated lane
            // unwired. Say so rather than letting the reply vanish.
            LOG_WARNING << "[" << m_chain_label << "] qrinfo DISCARDED cause=no_consumer"
                        << " — rotated member sourcing is not wired, every rotated "
                           "quorum stays null-serve";
            return;
        }
        for (auto& c : m_qrinfo_consumers) c(info);
    }

    // ── E-SUPERBLOCK: governance objects + votes (daemonless superblock) ──

    ADD_P2P_HANDLER(govobj)
    {
        // MNGOVERNANCEOBJECT. Compute the dashcore object identity hash via
        // govobject_hash — the EXACT Governance::Object::GetHash() preimage
        // (governance/common.cpp), which dashcore itself notes "doesn't match
        // serialization": it EXCLUDES nCollateralHash and nObjectType,
        // hex-string-encodes vchData, and inserts legacy dummy bytes after
        // the outpoint. This hash is what votes carry as nParentHash, so a
        // wrong preimage silently detaches every vote from its trigger.
        // Pinned byte-exact against from-wire testnet objects in
        // test_dash_superblock.
        ::dash::interfaces::Node::GovObjectRecord rec;
        rec.object_hash = ::dash::coin::govobject_hash(
            msg->m_hash_parent, msg->m_revision, msg->m_time, msg->m_vch_data,
            msg->m_masternode_outpoint.hash, msg->m_masternode_outpoint.index,
            msg->m_vch_sig);
        rec.object_type = msg->m_object_type;
        rec.vch_data    = msg->m_vch_data;
        rec.time        = msg->m_time;
        rec.peer_key    = m_active ? m_active->key : std::string();
        gov_mark_received(static_cast<uint32_t>(inventory_type::govobject), rec.object_hash);
        // C3: the signer + its signature over CGovernanceObject::
        // GetSignatureHash (Governance::Object serialized WITHOUT vchSig).
        rec.mn_outpoint_hash  = msg->m_masternode_outpoint.hash;
        rec.mn_outpoint_index = msg->m_masternode_outpoint.index;
        rec.vch_sig           = msg->m_vch_sig;
        rec.sig_hash = ::dash::coin::govobject_signature_hash(
            msg->m_hash_parent, msg->m_revision, msg->m_time,
            msg->m_collateral_hash, msg->m_vch_data, msg->m_object_type,
            msg->m_masternode_outpoint.hash, msg->m_masternode_outpoint.index);
        LOG_INFO << "[" << m_chain_label << "] govobj: hash="
                 << rec.object_hash.GetHex().substr(0, 16) << " type="
                 << rec.object_type << " data=" << rec.vch_data.size() << "B";
        m_coin->new_govobject.happened(rec);
        // E-SUPERBLOCK per-object vote sync: a govsync(nProp=0) invs OBJECTS
        // only — a TRIGGER's funding votes are served only in reply to a
        // govsync(nProp=objectHash) (dashcore SyncSingleObjVotes). Fire it now
        // for every accepted TRIGGER (GOVERNANCE_OBJECT_TRIGGER == 2) so the
        // funding tally can reach the threshold. Gated on the arm so an
        // unarmed node stays wire-identical; the reply's vote invs ride the
        // same gated batched-getdata path as the objects.
        if (m_gov_pull_enabled &&
            rec.object_type == ::dash::coin::GOVERNANCE_OBJECT_TRIGGER)
        {
            const std::size_t primed = send_govsync(rec.object_hash);
            LOG_INFO << "[" << m_chain_label << "] govobj TRIGGER "
                     << rec.object_hash.GetHex().substr(0, 16)
                     << " -> per-object vote sync to " << primed << " peer[s]";
        }
    }

    ADD_P2P_HANDLER(govobjvote)
    {
        // MNGOVERNANCEOBJECTVOTE. Forward the vote for the maintainer to
        // VERIFY + TALLY. For TRIGGER funding votes — the only votes the
        // superblock tally consults — verification is BLS by the voting MN's
        // OPERATOR key (dashcore CGovernanceVote::IsValid with
        // useVotingKey=false -> CheckSignature(pubKeyOperator); the
        // ECDSA/keyIDVoting path applies ONLY to PROPOSAL funding votes).
        // vote_hash is govvote_signature_hash — the exact dashcore
        // GetSignatureHash preimage (outpoint, parent, outcome, signal, time;
        // vchSig excluded), i.e. the digest the operator key signed.
        ::dash::interfaces::Node::GovVoteRecord rec;
        rec.parent_hash      = msg->m_parent_hash;
        rec.mn_outpoint_hash = msg->m_masternode_outpoint.hash;
        rec.mn_outpoint_index= msg->m_masternode_outpoint.index;
        rec.mn_outpoint_key  = msg->m_masternode_outpoint.to_key();
        rec.outcome          = msg->m_vote_outcome;
        rec.signal           = msg->m_vote_signal;
        rec.time             = msg->m_time;
        rec.vch_sig          = msg->m_vch_sig;
        rec.vote_hash        = ::dash::coin::govvote_signature_hash(
            msg->m_masternode_outpoint.hash, msg->m_masternode_outpoint.index,
            msg->m_parent_hash, msg->m_vote_outcome, msg->m_vote_signal,
            msg->m_time);
        // Identity hash == the inv hash: keys the pull state and the
        // maintainer's verified-vote memo (a known vote is never re-verified).
        rec.vote_id          = ::dash::coin::govvote_identity_hash(
            msg->m_masternode_outpoint.hash, msg->m_masternode_outpoint.index,
            msg->m_parent_hash, msg->m_vote_outcome, msg->m_vote_signal,
            msg->m_time);
        rec.peer_key         = m_active ? m_active->key : std::string();
        gov_mark_received(static_cast<uint32_t>(inventory_type::govobjectvote), rec.vote_id);
        // DEBUG, not INFO: a mainnet governance sync streams tens of
        // thousands of votes (per-vote INFO would flood the journal).
        LOG_DEBUG_COIND << "[" << m_chain_label << "] govobjvote: parent="
                        << rec.parent_hash.GetHex().substr(0, 16) << " mn="
                        << rec.mn_outpoint_key.substr(0, 20) << " outcome="
                        << rec.outcome << " signal=" << rec.signal;
        m_coin->new_govvote.happened(rec);
    }

    ADD_P2P_HANDLER(govsync)   { /* inbound sync request — we don't serve governance */ }

    ADD_P2P_HANDLER(ssc)
    {
        // SYNCSTATUSCOUNT (Dash Core masternode/sync.h): the peer's answer to
        // our govsync — MASTERNODE_SYNC_GOVOBJ (10) = the number of object invs
        // it is relaying for the nProp=0 prime; _VOTE (11) for a per-object
        // vote sync (informational here). Only an answer to a prime WE sent on
        // this connection counts toward coverage.
        PeerSession* p = m_active;
        if (!p) return;
        LOG_INFO << "[" << m_chain_label << "] ssc from " << p->key << ": item="
                 << msg->m_item_id << " count=" << msg->m_count;
        if (msg->m_item_id != DASH_MASTERNODE_SYNC_GOVOBJ) return;
        auto it = m_gov_peer.find(p->key);
        if (it == m_gov_peer.end() || !it->second.primed) return;
        it->second.ssc = true;
        it->second.ssc_count = msg->m_count;
        gov_eval_coverage(p->key, it->second);
    }

    // ── SPORK listener (state + telemetry only; NO serve-gate consults this) ─

    ADD_P2P_HANDLER(spork)
    {
        // A spork is operator policy, so it is only evidence once the 65-byte
        // compact signature recovers to the chainparams spork key. Verification
        // FIRST, state second: an unverifiable spork is counted + WARNed and
        // never touches the map — the assume-active mainnet seed (7/7 active)
        // stays authoritative, which is the posture that is RIGHT today even if
        // this listener never hears a single valid message.
        PeerSession* p = m_active;
        const int32_t id = msg->m_spork_id;
        const bool sig_ok = verify_spork_signature(
            id, msg->m_value, msg->m_time_signed, msg->m_sig, m_spork_pubkey_id);
        const SporkIngest outcome =
            m_spork_state.on_spork(id, msg->m_value, msg->m_time_signed, sig_ok);
        const std::string peer_key = p ? p->key : std::string("?");
        switch (outcome)
        {
        case SporkIngest::Applied:
            LOG_INFO << "[SPORK] " << spork_name(id) << " id=" << id
                     << " value=" << msg->m_value
                     << " signed=" << msg->m_time_signed
                     << " from " << peer_key << " — applied (verified); active "
                     << m_spork_state.active_count(now_sec()) << "/"
                     << m_spork_state.known_count() << ", listener-refined "
                     << m_spork_state.listener_refined_count();
            // A spork actually CHANGED state: let the IS mining-safety hold
            // re-derive its spork2+spork3 arm-bit (same thread as the map).
            if (m_spork_change_cb) m_spork_change_cb();
            break;
        case SporkIngest::Stale:
            LOG_DEBUG_COIND << "[SPORK] " << spork_name(id) << " id=" << id
                            << " value=" << msg->m_value
                            << " signed=" << msg->m_time_signed
                            << " from " << peer_key
                            << " — stale (not newer than held entry), kept ours";
            break;
        case SporkIngest::BadSignature:
            LOG_WARNING << "[SPORK] REJECTED cause=bad-signature id=" << id
                        << " (" << spork_name(id) << ") value=" << msg->m_value
                        << " signed=" << msg->m_time_signed
                        << " sig=" << msg->m_sig.size() << "B from " << peer_key
                        << " — state untouched (assume-active seed stands)";
            break;
        }
    }

    ADD_P2P_HANDLER(getsporks) { /* we don't serve sporks */ }

    // ── tolerated / ignored peer traffic ─────────────────────────────────

    ADD_P2P_HANDLER(alert)
    {
        LOG_WARNING << "[" << m_chain_label << "] alert: " << core::log_text(msg->m_signature);
    }

    ADD_P2P_HANDLER(reject)
    {
        LOG_WARNING << "[" << m_chain_label << "] peer rejected " << core::log_text(msg->m_message)
                    << " (code=" << static_cast<int>(msg->m_ccode)
                    << "): " << core::log_text(msg->m_reason)
                    << " hash=" << msg->m_data.GetHex();
    }

    ADD_P2P_HANDLER(notfound)
    {
        PeerSession* p = m_active;
        if (!p) return;
        for (auto& inv : msg->m_invs)
        {
            if (inv.base_type() == inventory_type::block)
            {
                // Complete the ReplyMatcher with an empty response so pending
                // requests don't wait out the 15s deferral timeout. On the peer
                // that was asked — a notfound from a different peer must not
                // cancel this peer's still-pending request.
                try { p->conn->get_block(inv.m_hash, BlockType{}); } catch (...) {}
                try { p->conn->get_header(inv.m_hash, BlockHeaderType{}); } catch (...) {}
                // W2 bulk lane: an archival gap answered notfound is requeued
                // on a DIFFERENT peer immediately instead of waiting out the
                // scheduler timeout. No-op unless --replay-bulk registered it.
                if (m_on_block_notfound) m_on_block_notfound(inv.m_hash);
                // dashd per-peer download-failure demotion: this peer just
                // declared it does NOT hold a block we asked for. Strike it so
                // next_bulk_peer() converges away from non-servers of deep
                // history onto archival peers that actually deliver.
                note_bulk_nonserver(p->key);
            }
            else if (inv.base_type() == inventory_type::tx)
            {
                // A locked tx we asked this peer for: that ask is over; the
                // next one goes to another peer after the retry interval.
                m_locked_tx_req.on_notfound(p->key, inv.m_hash);
            }
            else if (inv.base_type() == inventory_type::govobject ||
                     inv.base_type() == inventory_type::govobjectvote)
            {
                // E-SUPERBLOCK: the peer does not hold what it announced (or no
                // longer does): re-ask another announcer on the next tick, and
                // the peer no longer vouches for that object.
                auto it = m_gov_inflight.find({static_cast<uint32_t>(inv.m_type), inv.m_hash});
                if (it != m_gov_inflight.end() && it->second.peer == p->key)
                    gov_inflight_retry_now(it->first, it->second);
                if (inv.base_type() == inventory_type::govobject) {
                    auto git = m_gov_peer.find(p->key);
                    if (git != m_gov_peer.end() && git->second.pending.erase(inv.m_hash)) {
                        git->second.announced.erase(inv.m_hash);
                        gov_eval_coverage(p->key, git->second);
                    }
                }
            }
        }
    }

    ADD_P2P_HANDLER(sendcmpct)
    {
        PeerSession* p = m_active;
        if (!p) return;
        const bool ok = m_cmpct_neg.on_sendcmpct(p->key, msg->m_announce, msg->m_version);
        LOG_DEBUG_COIND << "[" << m_chain_label << "] peer " << p->key << " sendcmpct v"
                        << msg->m_version << " announce=" << msg->m_announce
                        << (ok ? "" : " (ignored: only version 1 is understood)");
    }

    ADD_P2P_HANDLER(feefilter)
    {
        LOG_DEBUG_COIND << "[" << m_chain_label << "] peer feefilter: "
                        << msg->m_feerate << " duff/kB (fee pricing is a later slice)";
    }

    ADD_P2P_HANDLER(sendheaders)   { /* peer preference noted; we don't announce */ }
    ADD_P2P_HANDLER(sendaddrv2)    { /* acknowledged */ }
    ADD_P2P_HANDLER(mempool)       { /* we don't serve mempool */ }
    ADD_P2P_HANDLER(getaddr)       { /* we don't serve addresses */ }
    ADD_P2P_HANDLER(getdata)       { /* we don't serve blocks/txs */ }
    ADD_P2P_HANDLER(getblocks)     { /* we don't serve blocks */ }
    ADD_P2P_HANDLER(getheaders)    { /* we don't serve headers */ }
    ADD_P2P_HANDLER(getmnlistd)    { /* we don't serve SML diffs */ }
    ADD_P2P_HANDLER(getqrinfo)     { /* we don't serve rotation info either */ }

    // #968: dashcore GETBLOCKTXN, the m_most_recent_block branch
    // (net_processing.cpp:4722-4737), and SendBlockTransactions (3118-3129).
    // Served only for the last block we found and pushed as cmpctblock, only
    // to a peer it was pushed to, at most once per peer and block; anything
    // else gets nothing. An index past that block is Misbehaving(100) and
    // gets no answer.
    ADD_P2P_HANDLER(getblocktxn)
    {
        PeerSession* p = m_active;
        if (!p) return;
        const auto& req = msg->m_req;
        const auto tag = req.blockhash.GetHex().substr(0, 16);
        if (!compact_announce_enabled())
        {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] getblocktxn " << tag << "... from "
                            << p->key << " ignored (compact announce off)";
            return;
        }
        using TK = dash::coin::CompactAnnouncer::TxnKind;
        auto a = m_cmpct_tx.on_getblocktxn(p->key, req);
        switch (a.kind)
        {
        case TK::Answer:
        {
            auto out = message_blocktxn::make_raw(a.resp);
            p->write(out);
            ++m_cmpct_txn_served;
            LOG_DEBUG_COIND << "[" << m_chain_label << "] blocktxn " << tag << "... to "
                            << p->key << ": " << req.indexes.size() << " tx";
            break;
        }
        case TK::NotOurs:
            LOG_DEBUG_COIND << "[" << m_chain_label << "] getblocktxn " << tag << "... from "
                            << p->key << ": not the block we last announced, nothing sent";
            break;
        case TK::NotPushed:
            LOG_DEBUG_COIND << "[" << m_chain_label << "] getblocktxn " << tag << "... from "
                            << p->key << ": its cmpctblock did not go to this peer, nothing sent";
            break;
        case TK::Repeat:
            LOG_DEBUG_COIND << "[" << m_chain_label << "] getblocktxn " << tag << "... from "
                            << p->key << ": already answered once, nothing sent";
            break;
        case TK::OutOfBounds:
            misbehaving(p, 100, "getblocktxn with out-of-bounds tx indices");
            break;
        }
    }

    // #968a: BIP 152 receive (dashcore ProcessMessage CMPCTBLOCK, the
    // requested_block_from_this_peer path only). A cmpctblock is processed
    // ONLY as the answer to our own getdata(MSG_CMPCT_BLOCK) to this peer
    // (request_block_impl), for a header that is already in our header chain
    // (it came in through getheaders like every other header). Anything else
    // is dropped unprocessed: we never asked anyone to push cmpctblock, and a
    // push would be a block that has passed only the header and PoW checks
    // (dashcore NewPoWValidBlock). Nothing from a cmpctblock is ever fed to
    // the header chain. compact_gate() then decides from the chain position
    // and our best body; the reassembled body goes through deliver_block_body
    // like a downloaded one.
    ADD_P2P_HANDLER(cmpctblock)
    {
        PeerSession* p = m_active;
        if (!p) return;
        on_cmpctblock(p, msg->m_cmpct);
    }

    void on_cmpctblock(PeerSession* p, const dash::coin::vendor::CBlockHeaderAndShortTxIDs& cmpct)
    {
        using dash::coin::CompactGate;
        auto packed_header = pack(cmpct.header);
        const uint256 blockhash = dash::crypto::hash_x11(packed_header.get_span());
        const auto tag = blockhash.GetHex().substr(0, 16);
        // A cmpctblock shows its sender holds the block (tip-body fan-out).
        tip_fanout_on_holder(blockhash, p);

        dash::coin::CompactGateFacts f;
        {
            auto it = m_cmpct_requested.find(blockhash);
            f.requested = compact_blocks_enabled()
                          && it != m_cmpct_requested.end() && it->second.key == p->key;
        }
        if (!f.requested)
        {
            // The answer to our own compact request, landing after a fan-out
            // copy of the same body was folded (which ended the compact fetch):
            // a duplicate of a body we asked this peer for, not unsolicited.
            if (has_body_ask(blockhash, p->key)
                && tip_fanout_drop_copy(blockhash, p, /*via_compact=*/true, /*consume_ask=*/true))
                return;
            ++m_cmpct_unsolicited;
            LOG_DEBUG_COIND << "[" << m_chain_label << "] cmpctblock " << tag << "... from "
                            << p->key << " dropped: not an answer to our getdata"
                            << (compact_blocks_enabled() ? "" : " (compact blocks off)");
            return;
        }
        if (auto entry = m_cmpct_view.lookup(blockhash))
        {
            f.header_known = true;
            f.have_body = have_body(blockhash);
            f.more_work = !m_body_tip || entry->chain_work > m_body_tip->work;
            f.near_tip = m_body_tip.has_value()
                         && entry->height <= m_body_tip->height + 2;
        }

        switch (dash::coin::compact_gate(f))
        {
        case CompactGate::Ignore:
            return;   // not reached: unsolicited returned above
        case CompactGate::Drop:
            ++m_cmpct_gate_dropped;
            compact_drop_state(blockhash);
            LOG_DEBUG_COIND << "[" << m_chain_label << "] cmpctblock " << tag << "... from "
                            << p->key << " dropped: body already held";
            return;
        case CompactGate::FetchFull:
            // dashcore: we asked for it, but the header is not in our chain
            // yet, or it is not the next tip, so our mempool will not help:
            // getdata MSG_BLOCK from the same peer.
            ++m_cmpct_gate_dropped;
            compact_fetch_full(p, blockhash, /*same_peer=*/true,
                               !f.header_known ? "header not in our header chain"
                               : !f.more_work  ? "not more work than our best body"
                                               : "more than two past our best body");
            return;
        case CompactGate::Reconstruct:
            break;
        }

        // dashcore: "Peer sent us compact block we were already syncing!"
        if (m_cmpct_rx.has_parked(p->key, blockhash))
        {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] cmpctblock " << tag << "... from "
                            << p->key << ": already reconstructing it";
            return;
        }
        ensure_pending_body(blockhash, p->key);
        apply_cmpct_verdict(p, m_cmpct_rx.on_cmpctblock(p->key, cmpct, blockhash));
    }

    ADD_P2P_HANDLER(blocktxn)
    {
        PeerSession* p = m_active;
        if (!p) return;
        apply_cmpct_verdict(p, m_cmpct_rx.on_blocktxn(p->key, msg->m_txs));
    }

    void apply_cmpct_verdict(PeerSession* p, dash::coin::CompactReceiveVerdict v)
    {
        using K = dash::coin::CompactReceiveVerdict::Kind;
        const auto tag = v.blockhash.GetHex().substr(0, 16);
        switch (v.kind) {
        case K::Complete:
            if (have_body(v.blockhash))
            {
                // A copy of a body the fan-out already folded: counted, dropped.
                tip_fanout_drop_copy(v.blockhash, p, /*via_compact=*/true, /*consume_ask=*/true);
                LOG_DEBUG_COIND << "[" << m_chain_label << "] compact block " << tag
                                << "... from " << p->key << ": body already held";
                return;
            }
            // The header came in through getheaders (the gate requires it);
            // deliver only while it is still in the header chain
            // (wire_full_block_ingest needs its height).
            if (!m_cmpct_view || !m_cmpct_view.lookup(v.blockhash))
            {
                compact_fetch_full(p, v.blockhash, /*same_peer=*/true,
                                   "header no longer in the header chain");
                return;
            }
            LOG_INFO << "[" << m_chain_label << "] compact block reassembled from "
                     << p->key << ": " << tag << "...";
            deliver_block_body(v.block, /*via_compact=*/true);
            break;
        case K::NeedTxn:
            LOG_DEBUG_COIND << "[" << m_chain_label << "] cmpctblock " << tag
                            << "... from " << p->key << ": getblocktxn for "
                            << v.request.indexes.size() << " tx";
            ensure_pending_body(v.blockhash, p->key);
            {
                auto req_msg = message_getblocktxn::make_raw(v.request);
                p->write(req_msg);
            }
            ++m_cmpct_getblocktxn;
            break;
        case K::FallbackFull:
            // dashcore READ_STATUS_FAILED (short-id collision, or a body that
            // does not bind): the peer is not at fault, ask it for the block.
            compact_fetch_full(p, v.blockhash, /*same_peer=*/true, v.reason);
            break;
        case K::Reject:
            // dashcore READ_STATUS_INVALID: Misbehaving(100), and the block
            // (which we still want) comes from another peer.
            ++m_cmpct_rejected;
            misbehaving(p, 100, std::string("invalid compact block: ") + v.reason);
            compact_fetch_full(p, v.blockhash, /*same_peer=*/false, v.reason);
            break;
        case K::Ignore:
            LOG_DEBUG_COIND << "[" << m_chain_label << "] " << v.reason
                            << " from " << p->key;
            break;
        }
    }

    #undef ADD_P2P_HANDLER
};

} // namespace p2p
} // namespace coin
} // namespace dash
