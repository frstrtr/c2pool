// SPDX-License-Identifier: AGPL-3.0-or-later
#include "node.hpp"
#include <future>
#include <span>
#include <thread>

#include "share_tx_refs.hpp"
#include "persisted_reload.hpp"
#include "think_gate.hpp"
#include "clean_drop_tails.hpp"
#include "network_plan.hpp"     // ltc::named_outbound_candidates (--offline)

#include <core/reloaded_block_flag.hpp>   // core::restore_block_flag (a reloaded share keeps its block flag)
#include <core/common.hpp>
#include <core/log_text.hpp>
#include <core/hash.hpp>
#include <core/known_txs_backing.hpp>
#include <core/random.hpp>
#include <core/target_utils.hpp>
#include <sharechain/prepared_list.hpp>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <random>
#include <unordered_map>
#include <utility>
#include <ctime>
#ifndef _WIN32
#include <execinfo.h>  // backtrace() for think() watchdog stack dump (glibc-only)
#endif

// Static members for DensePPLNSWindow precomputed decay table
std::vector<uint64_t> ltc::DensePPLNSWindow::s_decay_table;
uint64_t ltc::DensePPLNSWindow::s_decay_per = 0;
bool ltc::DensePPLNSWindow::s_table_initialized = false;

// Helper: read current RSS from /proc/self/status (Linux only)
static long get_rss_mb() {
    std::ifstream f("/proc/self/status");
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            long kb = 0;
            sscanf(line.c_str(), "VmRSS: %ld", &kb);
            return kb / 1024;
        }
    }
    return 0;
}

static long g_rss_limit_mb = 4000;  // abort if RSS exceeds this (configurable)

// p2pool-style hashrate formatting: auto-scale to H/s, kH/s, MH/s, GH/s, TH/s
static std::string format_hashrate(double hs) {
    std::ostringstream os;
    os << std::fixed;
    if (hs >= 1e12)      os << std::setprecision(2) << hs / 1e12 << "TH/s";
    else if (hs >= 1e9)  os << std::setprecision(2) << hs / 1e9  << "GH/s";
    else if (hs >= 1e6)  os << std::setprecision(2) << hs / 1e6  << "MH/s";
    else if (hs >= 1e3)  os << std::setprecision(1) << hs / 1e3  << "kH/s";
    else                 os << std::setprecision(0) << hs         << "H/s";
    return os.str();
}

// p2pool-style duration formatting: auto-scale to seconds, hours, days, years
static std::string format_duration(double secs) {
    if (secs <= 0 || !std::isfinite(secs)) return "???";
    std::ostringstream os;
    os << std::fixed;
    if (secs >= 86400.0 * 365.25)
        os << std::setprecision(1) << secs / (86400.0 * 365.25) << " years";
    else if (secs >= 86400.0)
        os << std::setprecision(1) << secs / 86400.0 << " days";
    else if (secs >= 3600.0)
        os << std::setprecision(1) << secs / 3600.0 << " hours";
    else if (secs >= 60.0)
        os << std::setprecision(1) << secs / 60.0 << " minutes";
    else
        os << std::setprecision(1) << secs << " seconds";
    return os.str();
}

// p2pool-style Wilson score confidence interval (util/math.py:133-152)
// Returns "~X.Y% (lo-hi%)" string for binomial proportion x/n at 95% confidence.
static std::string format_binomial_conf(int x, int n, double conf = 0.95) {
    if (n == 0) return "???";
    // z for 95% ≈ 1.96 (inverse error function approximation)
    double z = 1.96;
    double p = static_cast<double>(x) / n;
    double topa = p + z * z / (2.0 * n);
    double topb = z * std::sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n));
    double bottom = 1.0 + z * z / n;
    double lo = std::max(0.0, (topa - topb) / bottom);
    double hi = std::min(1.0, (topa + topb) / bottom);
    std::ostringstream os;
    os << "~" << std::fixed << std::setprecision(1) << (100.0 * p) << "% ("
       << static_cast<int>(std::floor(100.0 * lo)) << "-"
       << static_cast<int>(std::ceil(100.0 * hi)) << "%)";
    return os.str();
}

// Wilson score confidence interval for efficiency: 1 - stale_rate, scaled
static std::string format_binomial_conf_efficiency(int stale, int n, double stale_prop) {
    if (n == 0) return "???";
    double z = 1.96;
    double p = static_cast<double>(stale) / n;
    double topa = p + z * z / (2.0 * n);
    double topb = z * std::sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n));
    double bottom = 1.0 + z * z / n;
    double lo_stale = std::max(0.0, (topa - topb) / bottom);
    double hi_stale = std::min(1.0, (topa + topb) / bottom);
    // Efficiency = (1 - stale_rate) / (1 - stale_prop)
    double denom = (stale_prop < 0.999) ? (1.0 - stale_prop) : 1.0;
    double eff = (1.0 - p) / denom;
    double eff_lo = (1.0 - hi_stale) / denom;
    double eff_hi = (1.0 - lo_stale) / denom;
    eff_lo = std::max(0.0, eff_lo);
    eff_hi = std::min(1.0, eff_hi);
    std::ostringstream os;
    os << "~" << std::fixed << std::setprecision(1) << (100.0 * eff) << "% ("
       << static_cast<int>(std::floor(100.0 * eff_lo)) << "-"
       << static_cast<int>(std::ceil(100.0 * eff_hi)) << "%)";
    return os.str();
}

namespace ltc
{

static uint64_t make_random_nonce()
{
    std::mt19937_64 rng(std::random_device{}());
    return rng();
}

// A share WE minted: it never arrived from a peer. Same test as the local-fork
// log in processing_shares and auto_ratchet.hpp. Shares reloaded from LevelDB
// carry peer_addr ltc::restored_share_origin() and so do not count.
static bool share_locally_minted(ShareType& share)
{
    bool local = false;
    share.invoke([&](auto* obj) {
        local = (obj->peer_addr == NetService{"0.0.0.0", 0} || obj->peer_addr == NetService{});
    });
    return local;
}

// The subset of `sent` that is in `own`, in `sent` order.
static std::vector<uint256> own_subset(const std::vector<uint256>& sent, const std::set<uint256>& own)
{
    std::vector<uint256> out;
    for (const auto& h : sent)
        if (own.count(h))
            out.push_back(h);
    return out;
}

void NodeImpl::send_ping(peer_ptr peer)
{
        auto rmsg = ltc::message_ping::make_raw();
        peer->write(std::move(rmsg));
};

void NodeImpl::connected(std::shared_ptr<core::Socket> socket)
{
    auto addr = socket->get_addr();
    // Our dial is pending under the address it was made for: for a HOST:PORT
    // name that is the name (the socket's dial target, core/factory.hpp), not
    // the endpoint it landed on. Only that entry is this link's: an entry
    // under the endpoint belongs to another dial to it, still in flight.
    const NetService dialed = socket->dial_target().value_or(addr);
    bool is_outbound = m_pending_outbound.erase(dialed) > 0;

    // Reject banned peers
    if (is_banned(addr))
    {
        // A name we dialed that landed on a banned endpoint takes its ban.
        if (is_outbound)
            ban_name_with(dialed, addr);
        LOG_INFO << "[Pool] Rejecting connection from banned peer " << addr.to_string();
        socket->close();
        return;
    }

    // Our dial that landed on an endpoint which already has a link keeps that
    // link (pool/peer_link_rule.hpp landed_on_live_link).
    if (is_outbound && ::pool::link::landed_on_live_link(m_link_records, m_connections, m_peers, addr, dialed))
    {
        LOG_INFO << "[Pool] Dial " << dialed.to_string() << " landed on " << addr.to_string()
                 << ", which already has a link: closed";
        socket->close();
        return;
    }

    // Let BaseNode create the peer and set up the timeout timer
    base_t::connected(socket);

    if (is_outbound)
        m_outbound_addrs.insert(addr);

    auto peer = m_connections[addr];
    // Links from some IPs get our version once they are kept
    // (pool/peer_link_rule.hpp version_waits).
    peer->m_version_waits = !is_outbound && m_link_records.version_waits(addr.address());
    if (!peer->m_version_waits)
        send_version(peer);
}

void NodeImpl::note_disconnect_for_reject_marks(const NetService& service, const std::string& reason,
                                                bool ec_peer_abort)
{
    using Marks = decltype(m_own_share_rejects);
    const bool peer_abort = ec_peer_abort || ltc::disconnect_is_peer_abort(reason);
    const auto out = m_own_share_rejects.on_disconnect(
        service, peer_abort ? Marks::DropKind::PeerAbort : Marks::DropKind::Other, reject_mark_now());
    if (out.verdict == Marks::Verdict::Marked && !out.newly_marked.empty()) {
        // Our own share(s), and the peer ABORTED (RST) right after the push:
        // the canonical bad-share drop. Rare by construction, still capped.
        static uint64_t mark_log = 0;
        const bool loud = mark_log < 20 || mark_log % 100 == 0;
        ++mark_log;
        const std::string line = "[Pool] Peer " + service.to_string()
            + " aborted the connection (" + reason + ") "
            + std::to_string(out.since_push.count()) + "ms after we pushed "
            + std::to_string(out.newly_marked.size()) + " of our own share(s), first "
            + out.newly_marked.front().GetHex().substr(0, 16)
            + ": holding them off re-broadcast for "
            + std::to_string(std::chrono::duration_cast<std::chrono::seconds>(Marks::MARK_TTL).count())
            + "s (still served to any peer that asks)";
        if (loud)
            LOG_WARNING << line;
        else
            LOG_DEBUG_POOL << line;
    } else if (out.verdict == Marks::Verdict::NotARejection) {
        // A timeout / EOF / other drop shortly after a push of our own shares.
        // Not a rejection (dba0be63d treated it as one; see
        // own_share_reject_marks.hpp). Debug-level, sampled.
        static uint64_t skip_log = 0;
        if (skip_log++ % 50 == 0)
            LOG_DEBUG_POOL << "[Pool] Peer " << service.to_string() << " dropped ("
                           << reason << ") " << out.since_push.count()
                           << "ms after a push of " << out.own_in_push
                           << " own share(s): not a rejection, nothing held off";
    }
}

void NodeImpl::error(const boost::system::error_code& ec, const NetService& service, const std::source_location where)
{
    // Classify on the code: WSAECONNRESET's text is localized on Windows.
    // base_t renders the code (parse_net_error) and calls error(string) below,
    // synchronously on this thread, which consumes the flag.
    m_drop_ec_is_peer_abort = ltc::disconnect_is_peer_abort(ec);
    base_t::error(ec, service, where);
    m_drop_ec_is_peer_abort = false;
}

void NodeImpl::error(const message_error_type& err, const NetService& service, const std::source_location where)
{
    // One-link records (pool/peer_link_rule.hpp): an early end of our dial,
    // or a python link that ended unanswered.
    const auto link_nonce = ::pool::link::nonce_at(m_peers, service);
    ::pool::link::on_link_error(m_link_records, m_connections, m_peers, m_outbound_addrs, service,
                                err, std::time(nullptr));

    // A peer-initiated drop right after we pushed OUR OWN shares may be the
    // canonical bad-share abort. Only that case holds those shares off
    // RE-broadcast, for a TTL. Nothing here ever affects serving them.
    note_disconnect_for_reject_marks(service, err, std::exchange(m_drop_ec_is_peer_abort, false));

    // Drop stale nonce->peer entries for this endpoint before base cleanup.
    // Without this, reconnects can be rejected as false duplicates because
    // m_peers still contains the old nonce mapping.
    for (auto it = m_peers.begin(); it != m_peers.end(); )
    {
        if (it->second && it->second->addr() == service)
            it = m_peers.erase(it);
        else
            ++it;
    }
    m_peer_count.store(m_peers.size(), std::memory_order_relaxed);

    // Clean outbound tracking before base removes the peer
    // m_pending_outbound stays: connected() took this link's own entry, and
    // one still under this address is another dial in flight to it.
    m_outbound_addrs.erase(service);
    publish_peer_info_snapshot();   // IO thread: refresh after peer removal

    // p2pool p2p.py:595: self.get_shares.respond_all(reason)
    // Cancel pending share requests for this peer — invokes callbacks with
    // empty response so m_downloading_shares entries are cleaned up immediately
    // instead of waiting for the 5s ReplyMatcher timeout.
    {
        std::vector<uint256> to_cancel;
        for (auto& [req_id, peer_addr] : m_pending_share_reqs) {
            if (peer_addr == service)
                to_cancel.push_back(req_id);
        }
        for (auto& req_id : to_cancel) {
            m_pending_share_reqs.erase(req_id);
            m_share_getter.cancel(req_id);
        }
    }
    m_share_record.left(service);

    ::pool::link::after_link_removed(m_link_records, m_peers, link_nonce, std::time(nullptr));
    base_t::error(err, service, where);
}

// A dial that ended without a socket never reaches connected(), error() or
// close_connection(). Its address (the HOST:PORT name for a name dial) leaves
// m_pending_outbound here, and backs off as an early end does (30 s doubling
// to 30 min, 120 s at most for a bootstrap / --sharechain-addnode address), so
// the dial loop dials it again once that runs out, an addnode peer that was
// down at start included. m_outbound_addrs is cleared only when no connection
// to the address is live. IO thread, as error().
void NodeImpl::connect_failed(const NetService& addr)
{
    m_link_records.early_end(addr, std::time(nullptr));
    const bool was_pending = m_pending_outbound.erase(addr) > 0;
    const bool was_outbound = !m_connections.contains(addr) && m_outbound_addrs.erase(addr) > 0;
    if (was_outbound)
        publish_peer_info_snapshot();
    if (was_pending)
        LOG_DEBUG_POOL << "[Pool] Outbound dial to " << addr.to_string()
                       << " failed; it is dialed again once its backoff runs out";
}

void NodeImpl::close_connection(const NetService& service)
{
    const auto link_nonce = ::pool::link::nonce_at(m_peers, service);
    // Every caller of close_connection is a close WE decided on (ban,
    // duplicate/self swap, misfit or pre-3601 sender, remembered-tx cap, admin
    // drop). The peer rejected nothing, so nothing we pushed it is marked.
    // (dba0be63d marked here too.)
    m_own_share_rejects.forget_peer(service);

    // m_pending_outbound stays: connected() took this link's own entry, and
    // one still under this address is another dial in flight to it.
    m_outbound_addrs.erase(service);

    // Drop stale nonce->peer entries for this endpoint (parity with error()).
    // close_connection is a peer-removal path too — without this a graceful
    // close (e.g. the REPLACE-OLD duplicate swap) could leave a dangling
    // m_peers[nonce] entry that makes later reconnects look like false
    // duplicates.
    for (auto it = m_peers.begin(); it != m_peers.end(); )
    {
        if (it->second && it->second->addr() == service)
            it = m_peers.erase(it);
        else
            ++it;
    }
    m_peer_count.store(m_peers.size(), std::memory_order_relaxed);

    // Cancel pending share requests for this peer (same as in error())
    {
        std::vector<uint256> to_cancel;
        for (auto& [req_id, peer_addr] : m_pending_share_reqs) {
            if (peer_addr == service)
                to_cancel.push_back(req_id);
        }
        for (auto& req_id : to_cancel) {
            m_pending_share_reqs.erase(req_id);
            m_share_getter.cancel(req_id);
        }
    }
    m_share_record.left(service);

    base_t::close_connection(service);
    ::pool::link::after_link_removed(m_link_records, m_peers, link_nonce, std::time(nullptr));
    publish_peer_info_snapshot();   // IO thread: refresh after close
}

NodeImpl::TrackerSnapshot NodeImpl::get_tracker_snapshot() const {
    std::lock_guard<std::mutex> lock(m_snapshot_mutex);
    return m_snapshot;
}

int NodeImpl::get_chain_count() const { return get_tracker_snapshot().chain_count; }
int NodeImpl::get_verified_count() const { return get_tracker_snapshot().verified_count; }

void NodeImpl::send_version(peer_ptr peer)
{
    auto rmsg = ltc::message_version::make_raw(
        m_tracker.m_params->advertised_protocol_version,  // advertise our V36 capability, NOT the accept-floor (handle_version:328 keeps floor)
        ::pool::link::OUR_SERVICES,         // services: c2pool + one-link rule (pool/peer_link_rule.hpp)
        addr_t{1, peer->addr()},              // addr_to (the remote)
        addr_t{1, NetService{"0.0.0.0", m_tracker.m_params->p2p_port}}, // addr_from (us)
        m_nonce,
        m_software_version,
        1,                                    // mode (always 1 for legacy compat)
        advertised_best_share()               // verified head, or raw head pre-sync (ROOT-2)
    );
    peer->write(std::move(rmsg));
}

std::optional<pool::PeerConnectionType> NodeImpl::handle_version(std::unique_ptr<RawMessage> rmsg, peer_ptr peer)
{
    LOG_DEBUG_POOL << "handle message_version";
        std::unique_ptr<ltc::message_version> msg;
        msg = ltc::message_version::make(rmsg->m_data);

        LOG_INFO << "[Pool] Peer "
                 << msg->m_addr_from.m_endpoint.to_string()
                 << " says protocol version is "
                 << msg->m_version
                 << ", client version "
                 << core::log_text(msg->m_subversion);

        if (peer->m_other_version.has_value())
        {
            LOG_DEBUG_POOL << "more than one version message";
            throw std::runtime_error("more than one version message");
        }

        peer->m_other_version = msg->m_version;
        peer->m_other_subversion = msg->m_subversion;
        peer->m_other_services = msg->m_services;

        if (m_nonce == msg->m_nonce)
        {
                LOG_WARNING << "[Pool] was connected to self";
                ban_self_connection(peer->addr());
                // A name we dialed resolves to this node: it is held with the host.
                ::pool::link::ban_self_name(*this, peer);
                return std::nullopt;
        }

        // Reject peers running too-old protocol BEFORE we touch m_peers, so a
        // rejected handshake never inserts (and then has to unwind) a nonce entry.
        // A refusal is pre-insert, with a logged reason + a thrown disconnect that
        // the bridge turns into a clean error()+cleanup — never a silent
        // accept-then-drop.
        if (msg->m_version < m_tracker.m_params->minimum_protocol_version)
        {
            LOG_WARNING << "Peer " << msg->m_addr_from.m_endpoint.to_string()
                        << " protocol " << msg->m_version
                        << " < minimum " << m_tracker.m_params->minimum_protocol_version
                        << ", disconnecting";
            throw std::runtime_error("peer protocol too old");
        }
        // From the share version 3601 flag day on, a peer that cannot load a
        // 3601 share is refused the same clean way (no ban).
        if (!peer_takes_3601(msg->m_version)
            && v3601_flag_day_passed(static_cast<uint32_t>(std::time(nullptr))))
        {
            drop_pre_3601_peer(peer->addr(), pre_3601_peer_line(msg->m_addr_from.m_endpoint.to_string(),
                                                                msg->m_version, msg->m_subversion));
            throw std::runtime_error("peer protocol too old");
        }

        // A node whose links to us end unacknowledged: we dial it instead
        // (pool/peer_link_rule.hpp take_over).
        if (::pool::link::take_over(m_link_records, m_peers, peer, msg->m_nonce, std::time(nullptr),
                                    [this](const NetService& a) { return m_connections.contains(a) || m_pending_outbound.contains(a); },
                                    [this](const NetService& a) { return !is_banned(a); },
                                    [this](const NetService& a) { m_pending_outbound.insert(a); core::Client::connect(a); }))
            return std::nullopt;

        // One link per peer node (pool/peer_link_rule.hpp). A python peer keeps
        // the old link, as p2pool p2p.py handle_version does; a c2pool peer with
        // the rule keeps the link dialed by the lower nonce (the new one when both
        // links run the same way); a c2pool peer without it keeps the new one.
        if (::pool::link::refuse_duplicate(m_link_records, m_peers, m_outbound_addrs, peer,
                                           m_nonce, msg->m_nonce, msg->m_services,
                                           [this](const NetService& a) { close_connection(a); }))
            return std::nullopt;
        m_peer_count.store(m_peers.size(), std::memory_order_relaxed);

        if (std::exchange(peer->m_version_waits, false))
            send_version(peer);

        peer->m_nonce = msg->m_nonce;
        m_peers[peer->m_nonce] = peer;
        ::pool::link::on_handshake(m_link_records, m_outbound_addrs, peer, peer->m_nonce);
        m_peer_count.store(m_peers.size(), std::memory_order_relaxed);
        publish_peer_info_snapshot();   // IO thread: refresh the display snapshot
        // A new peer has been asked for none of the parents we are missing.
        note_fetch_peer_connected(peer->addr());

        // Request peers from the newly established connection
        {
            auto getaddrs_msg = ltc::message_getaddrs::make_raw(8);
            peer->write(std::move(getaddrs_msg));
        }

        if (!msg->m_best_share.IsNull())
        {
            LOG_INFO << "Best share hash for " << msg->m_addr_from.m_endpoint.to_string()
                     << " = " << msg->m_best_share.ToString();

            if (!peer_best_share_held(msg->m_best_share)) {
                // Start downloading shares we don't have (or cannot read now)
                peer->m_named_best = msg->m_best_share;
                m_share_record.named(peer->addr(), msg->m_best_share);
                download_shares(peer, msg->m_best_share);
            } else {
                // p2pool: handle_share_hashes → handle_shares → set_best_share()
                // Even when the share is known, re-run think() to re-evaluate
                // best chain with the peer's perspective. Critical after restart:
                // shares loaded from LevelDB may have stale best_share selection.
                run_think();
            }
        }

        // Advertise ourselves to the peer. Canonical p2pool-merged-v36
        // p2p.py:127 sendAdvertisement: `if self.node.serverfactory.listen_port
        // is not None`. A node whose
        // listen() bind failed (main_ltc.cpp:3892 logs and carries on) has a
        // closed acceptor, and the bare core::Server::listen_port() throws
        // bad_descriptor out of this handler, dropping every peer (#925).
        // No listener means nothing to advertise: skip the addrme.
        if (auto our_listen_port = core::Server::listen_port_or_none())
        {
            auto addrme_msg = ltc::message_addrme::make_raw(*our_listen_port);
            peer->write(std::move(addrme_msg));
        }

        // Canonical p2p.py:276 — one FULL have_tx as soon as the handshake
        // completes, so the peer's view of our tx pool starts correct (and its
        // dashboard stops showing us as txpool = 0). Subsequent sweeps send
        // deltas only. Advert-only; no consensus/mint state touched.
        //
        // ORDERING IS LOAD-BEARING: this is the LARGEST write the handshake
        // issues (up to TX_ADVERT_MAX_HASHES_PER_MESSAGE hashes, ~32 KB) and it
        // goes LAST, after the tiny getaddrs/addrme (and any sharereq) above.
        // core::Socket::write starts a composed async_write with no outbound
        // queue (core/socket.cpp:110-137), so initiating another write while one
        // is still draining interleaves bytes mid-message and gets us dropped on
        // a bad checksum. Going last means NOTHING follows it in this handler;
        // the ~32 KB advert may well take several write_some rounds, which is
        // harmless precisely because nothing else is queued behind it, and the
        // per-peer min-emit interval keeps the next timer sweep from landing on
        // top of it. See core/tx_advertiser.hpp.
        advertise_known_txs(peer);

        return pool::PeerConnectionType::legacy;
}

// Take the ingest reservation for one inbound batch, EXCHANGING it for the
// oldest deferred batches when — and only when — those can actually cover it.
//
// WHY THIS EXISTS (convergence, not memory). The admission budget is a second,
// tighter bound sitting UPSTREAM of MAX_PENDING_ADDS, and on its own it makes
// the pre-existing drop-OLDEST liveness policy unreachable. Under the wedged
// think() shape drop-oldest was written for, a handful of large deferred
// batches is enough to consume the whole MAX_INFLIGHT_SHARES budget: eight
// sharereplies of 1000 shares reserve 8000 of 8192 while m_pending_adds is at
// 8 of 256. m_pending_adds therefore never reaches its cap, the drop-OLDEST
// branch in processing_shares_phase2 never runs, and from that point every NEW
// batch is refused at admission while the STALE ones keep their reservation
// until think() finally drains the queue.
//
// That is precisely the starvation drop-oldest was added to end. The newest
// batches carry the tip-extending shares (the incumbent-extending and
// challenger-backfill shares) that a wedged node needs to converge; the oldest
// queued batch is the most stale thing in the process.
//
// So: when the budget refuses, hand back the reservation of the OLDEST deferred
// batches and retry. ~HandleSharesData frees those batches' shares AND returns
// their reservation, which is what makes the retry able to succeed.
//
// AN EVICTION IS AN EXCHANGE, NEVER A SACRIFICE. The first cut of this function
// erased first and asked afterwards: it evicted one batch at a time, retried,
// and gave up only after MAX_ADMIT_EVICTIONS tries. That is wrong whenever the
// budget is held by something OTHER than the deferred queue — which is exactly
// the storm shape the budget was introduced for, because the phase-1 scrypt
// verify backlog is the biggest holder of the reservation under an ingest
// storm. In that shape the queue can never free enough, so the loop destroyed
// up to 64 already-verified batches and then refused ANYWAY: strictly worse
// than both predecessors (budget-only admission lost just the newest batch;
// drop-OLDEST was one-for-one and always admitted). It was also weaponisable at
// 64:1, because proof-of-work is only established in phase 1, i.e. AFTER
// admission: a peer feeding well-formed but PoW-invalid shares through
// Actual::HANDLER(shares) pins the budget with its own junk and then destroys
// up to 64 honest, already-verified batches per subsequent message.
//
// So the reservation held by the queue is now SUMMED FIRST, over at most
// MAX_ADMIT_EVICTIONS entries, and the eviction happens only if free headroom
// plus that sum covers the deficit. If it does not, we refuse WITHOUT
// destroying anything: finished work is never spent on a reservation that
// cannot be granted. And when it does cover, only the MINIMUM number of
// batches goes — the scan stops at the first entry that closes the deficit, so
// a small shortfall costs one batch, not the whole bound.
//
// BOUNDED, and it cannot spin: the scan visits at most
// min(MAX_ADMIT_EVICTIONS, m_pending_adds.size()) entries, the erase is a
// single contiguous range of exactly that many or fewer, and there is at most
// one retry. A batch too large to fit even an empty budget is refused up front.
// If neither path yields room we still refuse, exactly as before: the memory
// bound is never exceeded.
//
// ONE summary line per admission attempt, not one per eviction. The degraded
// mode has to stay visible in the log, the way the pending_adds cap line is,
// but this runs on the single io thread and the per-eviction line it replaces
// could emit 64 records — each one formatting a NetService — for a single
// inbound message.
//
// REWARD-SAFE: this only changes WHICH batch is dropped when the node cannot
// hold both, never whether any share is accepted. Both the evicted batch and a
// refused batch are re-offered: peers re-advertise their best share, think()
// recomputes `desired` every cycle, and the ancestor walk re-requests a parent
// it still lacks. No acceptance decision, PPLNS input, payout value or
// sharechain semantic depends on this choice.
//
// THREAD MODEL: io thread only. processing_shares is reached from the protocol
// handlers and from the download_shares reply callback, both io-thread, and
// m_pending_adds is only ever mutated on that same thread (the phase-2 defer
// and the think() IO-phase drain). No lock is taken here and none is needed.
// The budget counters are atomic because release() may run on a verify-pool
// worker, but release only ever LOWERS them, so a concurrent release between
// the sum below and the retry can only make the retry more likely to succeed.
bool NodeImpl::admit_or_evict_oldest(std::size_t n, std::size_t admit_bytes, const NetService& addr)
{
    // #1600: per-peer fair-share admission. Admitted => done. PeerCapped => THIS
    // peer ALREADY holds its fair-share slice of the global budget (its first
    // batch always gets in, so a legitimate single large message is never
    // throttled; it is frozen out only once it has reached its slice), while
    // other peers may still have work queued — evicting their already-verified
    // batches to subsidise one peer's monopoly is exactly the 64:1 weaponisation
    // the eviction path warns about, so we refuse WITHOUT destroying anything.
    // GlobalFull => the shared ceiling is the
    // binding constraint (this peer is under its slice); fall through to the
    // OLDEST-share eviction path, which is peer-blind by design because the
    // shared ceiling is a whole-node memory bound. The peer's per-peer counters
    // were rolled back on a GlobalFull, so the retry after eviction still admits.
    const std::string peer_key = addr.to_string();
    switch (m_ingest_budget.try_admit_for_peer(n, admit_bytes, peer_key))
    {
        case IngestBudget::AdmitResult::Admitted:
            return true;
        case IngestBudget::AdmitResult::PeerCapped:
            LOG_WARNING << "[INGEST] PER-PEER CAP: refusing " << n << " shares / "
                        << admit_bytes << " B from " << addr.to_string()
                        << " — peer already holds its fair-share slice ("
                        << m_ingest_budget.peer_shares(peer_key) << "/"
                        << m_ingest_budget.per_peer_max_shares() << " shares, "
                        << m_ingest_budget.peer_bytes(peer_key) << "/"
                        << m_ingest_budget.per_peer_max_bytes()
                        << " B); NOT evicting other peers' work for one peer; "
                           "global inflight=" << m_ingest_budget.shares() << "/"
                        << m_ingest_budget.max_shares() << " shares; peer will re-offer";
            return false;
        case IngestBudget::AdmitResult::GlobalFull:
            break;   // fall through to the OLDEST-share eviction path below
    }

    // Unsatisfiable at any queue depth: evicting for it would only destroy work
    // that another peer can still use.
    const bool unsatisfiable = (n > m_ingest_budget.max_shares())
                            || (admit_bytes > m_ingest_budget.max_bytes());

    const std::size_t pending_before = m_pending_adds.size();
    std::size_t need_shares      = 0;   // how much the reservation is short by
    std::size_t need_bytes       = 0;
    std::size_t freed_shares     = 0;   // what the scanned queue head would return
    std::size_t freed_bytes      = 0;
    std::size_t evicted          = 0;   // OLDEST shares evicted (per-share, #1599)
    std::size_t full_batches     = 0;   // leading batches consumed WHOLE
    std::size_t partial_take     = 0;   // oldest shares trimmed off the boundary batch
    bool admitted                = false;

    if (!unsatisfiable)
    {
        const std::size_t used_shares = m_ingest_budget.shares();
        const std::size_t used_bytes  = m_ingest_budget.bytes();
        need_shares = (used_shares + n > m_ingest_budget.max_shares())
                    ? (used_shares + n - m_ingest_budget.max_shares()) : 0;
        need_bytes  = (used_bytes + admit_bytes > m_ingest_budget.max_bytes())
                    ? (used_bytes + admit_bytes - m_ingest_budget.max_bytes()) : 0;

        // PRE-CHECK (no mutation). PER-SHARE granularity (#1599): walk the
        // OLDEST shares one at a time, across deferred batches from the front,
        // summing the reservation they hold and stopping at the FIRST share that
        // closes BOTH deficits. That frees the true MINIMUM instead of rounding
        // a small shortfall up to a whole batch. The batch scan is still bounded
        // to MAX_ADMIT_EVICTIONS entries, so one admission attempt can never
        // walk more of the queue than that.
        std::size_t partial_bytes = 0;   // reservation the trimmed prefix returns
        const std::size_t horizon = std::min(MAX_ADMIT_EVICTIONS, m_pending_adds.size());
        bool covered = false;
        for (std::size_t b = 0; b < horizon && !covered; ++b)
        {
            const auto& batch = *m_pending_adds[b].data;
            const std::size_t items = batch.m_items.size();
            std::size_t batch_bytes = 0;   // bytes freed so far WITHIN this batch
            // This inner walk is bounded by TOTAL inflight shares
            // (<= MAX_INFLIGHT_SHARES = 8192): every queued share holds a
            // reservation, so all deferred batches together hold at most that
            // many. The scan is therefore O(shares scanned), not O(n^2), even as
            // it crosses batch boundaries — MAX_ADMIT_EVICTIONS bounds the batch
            // count, this bounds the shares.
            for (std::size_t i = 0; i < items; ++i)
            {
                // Per-share admission byte-cost, computed exactly as
                // processing_shares() computed it, so the reservation released
                // here matches what was reserved.
                const std::size_t raw = (i < batch.m_raw_items.size())
                    ? batch.m_raw_items[i].contents.m_data.size() : 0;
                const std::size_t sb = raw ? raw : INGEST_BYTES_FALLBACK_PER_SHARE;
                freed_shares += 1;
                freed_bytes  += sb;
                batch_bytes  += sb;
                if (freed_shares >= need_shares && freed_bytes >= need_bytes)
                {
                    if (i + 1 == items) { full_batches = b + 1; partial_take = 0; }
                    else                { full_batches  = b;
                                          partial_take  = i + 1;
                                          partial_bytes = batch_bytes; }
                    covered = true;
                    break;
                }
            }
            if (!covered)
                full_batches = b + 1;   // this whole batch is needed; keep walking
        }

        if (covered)
        {
            // EXCHANGE, NEVER SACRIFICE. The oldest-share prefix summed above
            // covers the shortfall in BOTH dimensions, so committing it and
            // retrying is guaranteed to admit; on every other path nothing is
            // touched. Erase the leading WHOLE batches (each ~HandleSharesData
            // releases that batch's full reservation), then trim only the oldest
            // `partial_take` shares off the new front batch — the boundary batch
            // survives with the rest of its shares and its remaining reservation.
            // Total released == freed_shares / freed_bytes >= the shortfall, and
            // never more than the incoming admission is about to consume.
            if (full_batches > 0)
                m_pending_adds.erase(m_pending_adds.begin(),
                                     m_pending_adds.begin() + static_cast<std::ptrdiff_t>(full_batches));
            if (partial_take > 0)
                m_pending_adds.front().data->evict_oldest(partial_take, partial_bytes);
            evicted  = freed_shares;
            admitted = (m_ingest_budget.try_admit_for_peer(n, admit_bytes, peer_key)
                        == IngestBudget::AdmitResult::Admitted);
        }
    }

    if (admitted)
    {
        if (evicted != 0)
            LOG_WARNING << "[INGEST] BACKPRESSURE: admitted " << n << " shares / "
                        << admit_bytes << " B from " << addr.to_string()
                        << " by evicting the " << evicted << " OLDEST shares ("
                        << full_batches << " whole batch(es)"
                        << (partial_take ? " + partial trim" : "") << ") of "
                        << pending_before << " deferred batches (returned "
                        << freed_shares << " shares / " << freed_bytes
                        << " B, needed " << need_shares << " / " << need_bytes
                        << "); inflight=" << m_ingest_budget.shares() << "/"
                        << m_ingest_budget.max_shares() << " shares, "
                        << m_ingest_budget.bytes() << "/" << m_ingest_budget.max_bytes()
                        << " B; think() is behind";
        return true;
    }

    LOG_WARNING << "[INGEST] BACKPRESSURE: refusing " << n << " shares / "
                << admit_bytes << " B from " << addr.to_string()
                << " (inflight=" << m_ingest_budget.shares() << "/"
                << m_ingest_budget.max_shares() << " shares, "
                << m_ingest_budget.bytes() << "/" << m_ingest_budget.max_bytes()
                << " B, pending=" << m_pending_adds.size()
                << "); evicted " << evicted << " — "
                << (unsatisfiable
                        ? "batch larger than the whole budget"
                        : "the deferred queue cannot cover the shortfall, so nothing "
                          "was destroyed for it")
                << "; verify pool is behind, peer will re-offer";
    return false;
}

// The ltc canonical is p2pool-merged-v36. p2p.py:188 raises PeerMisbehavingError
// on our own nonce. packetReceived (:106-108) turns that into badPeerHappened
// (:110-119), which bans the HOST, never 127.0.0.1, for 3600 * banscore^2
// seconds. The ban is host-keyed (m_ip_ban_list), so the dial loop and
// connected() both refuse it through is_banned() on any port. Without it the
// endpoint stayed in the AddrStore and was redialled every think tick.
//
// The score is kept apart from the #1601 PoW scorer, which decays on its own
// half-life. Canonical forgives on a fixed hourly pass instead (see
// forgive_transgressions below).
void NodeImpl::ban_self_connection(const NetService& addr)
{
    const std::string host = addr.address();
    if (host == "127.0.0.1")
        return;

    const auto now = std::chrono::steady_clock::now();
    run_forgiveness(now);
    const long long score = ++m_banscores[host];
    const auto duration = std::chrono::seconds(3600LL * score * score);
    m_ip_ban_list[host] = now + duration;
    LOG_WARNING << "[Pool] Self-connection via " << addr.to_string()
                << ": banning host " << host << " for " << duration.count()
                << "s (banscore " << score << ")";
}

// One canonical pass, p2pool-merged-v36 p2p.py:787-791: every scored host loses
// one point and is dropped at zero. Only the score is forgiven. A ban already
// written to m_ip_ban_list runs to its expiry, as canonical's self.bans does.
// jtoomim's copy reads self.banscore here and dies on its first pass, so btc
// never forgives. That is a lane difference, not a defect in this port.
void NodeImpl::forgive_transgressions()
{
    for (auto it = m_banscores.begin(); it != m_banscores.end();)
    {
        if (--it->second <= 0)
            it = m_banscores.erase(it);
        else
            ++it;
    }
}

// Canonical runs the pass from a LoopingCall started with the node (:783-784,
// every 3600 s). Here the passes that fell due since the node started are
// applied on the next think cycle, or before a new offence is scored.
void NodeImpl::run_forgiveness(std::chrono::steady_clock::time_point now)
{
    if (now <= m_forgiveness_epoch)
        return;
    const auto due = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(now - m_forgiveness_epoch).count()
        / FORGIVENESS_INTERVAL.count());
    for (; m_forgiveness_passes < due; ++m_forgiveness_passes)
        forgive_transgressions();
}

// #1601: charge one genuine invalid-PoW share against `addr`. Runs on the io
// thread (the verify-pool worker posts here), the same discipline m_ban_list
// follows. Whitelisted peers are exempt (parity with is_banned's bypass): a
// permanent dial target must never be disconnected by scoring. Only a SUSTAINED
// flood that outruns the score's time-decay reaches BAN_THRESHOLD.
//
// KEYED BY IP, BANNED BY IP: the score is accumulated per source IP (not
// IP:ephemeral-port) so a flooder cannot reset it by redialing from a new port,
// and the ban is written to m_ip_ban_list (IP-only) so is_banned() rejects the
// reconnect regardless of its new source port. (The pre-existing run_think
// auto-ban path, which bans specific IP:port peers, is left unchanged.) A
// residual evasion via IPv6 /64 source rotation remains — shared with that
// existing auto-ban and out of scope here — but prune() keeps the scorer map
// bounded even under identity cycling, so it is not a memory-DoS vector.
void NodeImpl::note_invalid_pow_share(NetService addr)
{
    if (is_whitelisted(addr))
        return;
    const std::string ip = addr.address();   // IP only — survives a reconnect
    const double now_s = std::chrono::duration<double>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    if (!m_pow_misbehavior.note_invalid_pow(ip, now_s))
        return;   // still below threshold — no action; the score keeps decaying
    LOG_WARNING << "[MISBEHAVIOR] peer IP " << ip
                << " crossed the invalid-PoW misbehavior threshold ("
                << ltc::PeerMisbehaviorScorer<std::string>::BAN_THRESHOLD
                << " invalid-PoW shares within a "
                << ltc::PeerMisbehaviorScorer<std::string>::HALFLIFE_SECONDS
                << "s half-life) — IP-banning for " << m_ban_duration.count()
                << "s and disconnecting";
    m_ip_ban_list[ip] = std::chrono::steady_clock::now() + m_ban_duration;
    m_pow_misbehavior.clear(ip);
    close_connection(addr);
}

// #1601: drop scorer entries that have decayed to ~0 so the map cannot grow one
// permanent entry per distinct offending IP (identity-cycling memory DoS). Runs
// on the io thread each think cycle, alongside the other periodic prunes, and
// MUST use the same steady_clock timebase as note_invalid_pow_share() so the
// decay math is consistent (std::time() would be a different epoch).
bool NodeImpl::peer_takes_3601_at(const NetService& addr) const
{
    for (const auto& [nonce, peer] : m_peers)
        if (peer && peer->addr() == addr)
            return peer_takes_3601(peer->m_other_version);
    return false;
}

void NodeImpl::drop_pre_3601_peer(const NetService& addr, const std::string& line)
{
    const auto now = std::chrono::steady_clock::now();
    if (m_pre_3601_warn.should_warn(addr.address(), now))
        LOG_WARNING << "[Pool] " << line;   // once an hour per IP
    else
        LOG_DEBUG_POOL << "[Pool] " << line;
    m_pre_3601_until[addr] = now + std::chrono::hours(1);   // the dialer skips this ip:port
    // A deliberate close: what we sent it is not "rejected by the peer".
    m_own_share_rejects.forget_peer(addr);
    if (m_pre_3601_until.size() > 4096)
        for (auto it = m_pre_3601_until.begin(); it != m_pre_3601_until.end(); )
            it = it->second <= now ? m_pre_3601_until.erase(it) : std::next(it);
}

bool NodeImpl::drop_misfit_share(ShareType& share, std::string& drop_peer)
{
    const auto why = received_share_flag_day_problem(share);
    if (why.empty())
        return false;
    if (drop_peer.empty())
        drop_peer = why;
    share.destroy();
    return true;
}

void NodeImpl::drop_misfit_sender(const peer_ptr& peer, const std::string& why)
{
    if (!peer || why.empty())
        return;
    if (!peer_takes_3601(peer->m_other_version) || why.find("peer too old") != std::string::npos) {
        drop_pre_3601_peer(peer->addr(), pre_3601_peer_line(peer->addr().to_string(), peer->m_other_version,
                                                            peer->m_other_subversion));
    } else {
        // A 3601-capable peer sending a share under the wrong type number:
        // broken or hostile. Disconnected (rate-limited line), not banned.
        const auto now = std::chrono::steady_clock::now();
        const std::string line = "peer " + peer->addr().to_string() + " sent a share whose type number does not fit "
                                 "its timestamp (" + why + "): dropped, disconnecting";
        if (m_pre_3601_warn.should_warn("misfit:" + peer->addr().address(), now))
            LOG_WARNING << "[Pool] " << line;
        else
            LOG_DEBUG_POOL << "[Pool] " << line;
        m_own_share_rejects.forget_peer(peer->addr());
    }
    close_connection(peer->addr());
}

void NodeImpl::disconnect_pre_3601_peers()
{
    if (!v3601_flag_day_passed(static_cast<uint32_t>(std::time(nullptr))))
        return;
    std::vector<std::pair<NetService, std::string>> old;
    for (const auto& [nonce, peer] : m_peers)
        if (peer && !peer_takes_3601(peer->m_other_version))
            old.emplace_back(peer->addr(), pre_3601_peer_line(peer->addr().to_string(), peer->m_other_version,
                                                              peer->m_other_subversion));
    for (const auto& [addr, line] : old) {
        drop_pre_3601_peer(addr, line);
        close_connection(addr);
    }
}

void NodeImpl::prune_pow_misbehavior()
{
    const double now_s = std::chrono::duration<double>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    m_pow_misbehavior.prune(now_s);
}

bool NodeImpl::processing_shares(HandleSharesData& data_ref, NetService addr)
{
    // Take ownership immediately so the caller can return/free its local.
    auto data = std::make_shared<HandleSharesData>(std::move(data_ref));
    size_t n = data->m_items.size();
    if (n == 0) return false;

    // ── ADMISSION (RSS self-abort fix) ────────────────────────────────────
    // Bound the ingest pipeline BEFORE a single scrypt job is posted. The only
    // pre-existing bound, MAX_PENDING_ADDS, counts deferred BATCHES and sits
    // downstream of this point: the phase-1 verify backlog below had no bound at
    // all, so a peer that replies faster than ~200 shares/s (4 threads * ~20 ms
    // scrypt) grew resident memory without limit while the batches were still
    // waiting their turn. The reservation is held by `data` and given back by
    // ~HandleSharesData, so it spans phase 1, the m_pending_adds queue and
    // phase 2 — the whole life of the batch.
    //
    // A posted scrypt job cannot be un-posted, so the budget is consulted here,
    // before anything is posted. When it refuses, admit_or_evict_oldest() first
    // tries to make room by evicting the OLDEST deferred batch, so this bound
    // keeps the pre-existing drop-OLDEST liveness policy instead of defeating
    // it; see the comment on that function.
    //
    // REWARD-SAFE: refusing a batch is indistinguishable from the peer never
    // having sent it. Peers re-advertise their best share, think() recomputes
    // `desired` every cycle, and the ancestor walk re-requests a parent it still
    // lacks — so nothing refused here is lost accounting state, and no share
    // acceptance decision, PPLNS input or payout is touched.
    std::size_t admit_bytes = 0;
    for (size_t i = 0; i < n; i++)
    {
        const std::size_t raw = (i < data->m_raw_items.size())
            ? data->m_raw_items[i].contents.m_data.size() : 0;
        admit_bytes += raw ? raw : INGEST_BYTES_FALLBACK_PER_SHARE;
    }
    if (!admit_or_evict_oldest(n, admit_bytes, addr))
        return false;   // `data` dies here: ~HandleSharesData frees every share
    data->attach_budget(&m_ingest_budget, n, admit_bytes, addr.to_string());

    // Phase 1 (thread pool, parallel): run share_init_verify() for each share.
    // share_init_verify() does scrypt-1024 (~20ms each) — must NOT block io_context.
    // Each share's hash computation is independent, so we can fully parallelize.
    auto remaining = std::make_shared<std::atomic<int>>(static_cast<int>(n));
    for (size_t i = 0; i < n; i++)
    {
        boost::asio::post(m_verify_pool,
            [i, data, remaining, this, addr]()
            {
                auto& share = data->m_items[i];
                if (share.hash().IsNull())
                {
                    try
                    {
                        share.ACTION({
                            obj->m_hash = share_init_verify(*obj, *m_tracker.m_params, true);
                            // Carry the PoW result WITH the share: the
                            // thread_local scratch set here (verify pool)
                            // is invisible to the compute thread that runs
                            // attempt_verify() later. Without this, peer
                            // shares meeting the block target were never
                            // reported (block-found + merged callbacks).
                            obj->m_pow_hash = g_last_pow_hash;
                        });
                    }
                    catch (const std::exception& ex)
                    {
                        // Verify failure: leave hash null (phase 2 skips this
                        // share), exactly as before. #1601: score the sending
                        // peer ONLY when this is a genuine cryptographic PoW
                        // target miss, as classified by the single shared
                        // predicate ltc::is_scorable_invalid_pow() (which the
                        // classification KAT pins). Structural rejects (bad
                        // coinbase, over-long merkle, zero/too-easy target) and
                        // every honest later drop (stale/duplicate/orphan/losing,
                        // which never throw here at all) are NOT scored. Marshal
                        // the note to the io thread (m_pow_misbehavior/ban lists
                        // are io-thread-only); skip the db-load pseudo-peer
                        // (port 0), which is never a network peer.
                        if (addr.port() != 0 && ltc::is_scorable_invalid_pow(ex))
                            boost::asio::post(*m_context, [this, addr]() {
                                note_invalid_pow_share(addr);
                            });
                    }
                }
                // When all verifications are done, schedule phase 2 on io_context
                if (--(*remaining) == 0)
                {
                    boost::asio::post(*m_context,
                        [data, this, addr]()
                        {
                            processing_shares_phase2(*data, addr);
                        });
                }
            });
    }
    return true;
}

// The LevelDB row of a share: its type number (8 bytes LE) and its bytes (the
// received ones when `raw` holds them under the same type number, else packed).
c2pool::storage::SharechainStorage::ShareBatchEntry NodeImpl::share_db_entry(ShareType& share,
                                                                             const chain::RawShare* raw)
{
    std::vector<uint8_t> bytes;
    if (raw && raw->type == static_cast<uint64_t>(share.version()) && !raw->contents.m_data.empty())
    {
        bytes.assign(raw->contents.m_data.begin(), raw->contents.m_data.end());
    }
    else
    {
        PackStream ps = pack(share);
        auto span = ps.get_span();
        bytes.assign(reinterpret_cast<const uint8_t*>(span.data()),
                     reinterpret_cast<const uint8_t*>(span.data()) + span.size());
    }
    uint64_t ver = share.version();
    std::vector<uint8_t> versioned;
    versioned.resize(8 + bytes.size());
    std::memcpy(versioned.data(), &ver, 8);
    std::memcpy(versioned.data() + 8, bytes.data(), bytes.size());

    c2pool::storage::SharechainStorage::ShareBatchEntry entry;
    share.ACTION({
        uint256 target = chain::bits_to_target(obj->m_bits);
        uint256 abswork_256;
        std::copy(obj->m_abswork.begin(), obj->m_abswork.end(), abswork_256.begin());
        entry.hash = obj->m_hash;
        entry.serialized_data = std::move(versioned);
        entry.prev_hash = obj->m_prev_hash;
        entry.height = obj->m_absheight;
        entry.timestamp = obj->m_timestamp;
        entry.work = abswork_256;
        entry.target = target;
    });
    return entry;
}

// A share this node made (create_local_share) into LevelDB, as a received
// one is in processing_shares_phase2: without it a restart reloads the
// network's shares but not ours, and the chain has holes (many heads, "chain
// too short") until peers send our own shares back. Caller holds the
// tracker lock.
bool NodeImpl::persist_local_share(const uint256& hash)
{
    if (!m_storage || !m_storage->is_available() || !m_chain || !m_chain->contains(hash))
        return false;
    auto& share = m_chain->get_share(hash);
    std::vector<c2pool::storage::SharechainStorage::ShareBatchEntry> one;
    one.push_back(share_db_entry(share, nullptr));
    return m_storage->store_shares_batch(one);
}

void NodeImpl::processing_shares_phase2(HandleSharesData& data, NetService addr)
{
    // Phase 2 (io_context thread): topological sort + chain insertion + LevelDB store.
    // All shared state (m_tracker, m_chain, m_raw_share_cache, m_storage) touched here.
    //
    // Non-blocking mutex: if think() holds the exclusive lock on the compute
    // thread, queue this batch for processing after think() releases. The IO
    // thread never blocks — keepalive timers and network I/O continue.
    //
    // HOLD this lock across the entire mutation body below (mirrors LTC f445db8e).
    // try_to_lock keeps the IO thread non-blocking — busy => queue + return. Once
    // acquired we must NOT release until all m_tracker.chain mutations are done:
    // the prior code released here and ran the body lock-free, letting the
    // compute-thread clean_tracker() exclusive prune (drop_tails) free chain nodes
    // mid-mutation -> SIGSEGV (kr1z1s LTC/DGB). Released just before run_think().
    std::unique_lock lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        // ── Backpressure (V36 livelock defense-in-depth) ──────────────
        // If think() is wedged/slow the deferred queue could grow without
        // bound and blow memory. Cap it: over MAX_PENDING_ADDS we DROP the
        // new batch (peers re-advertise their best share, so dropped shares
        // are re-requested later) and warn instead of growing unbounded.
        if (m_pending_adds.size() >= MAX_PENDING_ADDS) {
            // Drop the OLDEST queued batch, not the incoming one. The newest
            // batches carry the shares that extend the current live tip (incl.
            // the incumbent-extending and challenger-backfill shares that a
            // wedged think() needs to converge); the oldest queued batch is the
            // most stale. Dropping newest — the pre-fix behaviour — starved the
            // node of exactly the inputs that would advance/unfreeze its tip.
            LOG_WARNING << "[ASYNC-DEFER] BACKPRESSURE: pending_adds at cap ("
                        << m_pending_adds.size() << "/" << MAX_PENDING_ADDS
                        << "), dropping OLDEST queued batch to admit "
                        << data.m_items.size() << " newer shares from " << addr.to_string()
                        << " — think() may be slow";
            m_pending_adds.erase(m_pending_adds.begin());
            // fall through and queue the incoming (newest) batch below
        }
        LOG_INFO << "[ASYNC-DEFER] processing_shares_phase2: mutex busy, queuing "
                 << data.m_items.size() << " shares from " << addr.to_string()
                 << " (pending=" << m_pending_adds.size() + 1 << ")";
        m_pending_adds.push_back(PendingShareBatch{
            std::make_unique<HandleSharesData>(std::move(data)), addr});
        return;
    }
    // Lock acquired and HELD across the mutation body below; released just before
    // the async run_think() trigger so the compute thread can take the exclusive
    // lock. ASIO single-thread still guarantees no overlapping IO handler.

    // Step 1: collect verified shares (skip any that failed verification, hash still null)
    // and keep each one's original raw bytes, by share OBJECT: the relay cache
    // gets them only for the object the tracker adopts (step 3), never for a
    // duplicate by hash (a copy under another type number would otherwise
    // replace the bytes relayed for the share the tracker holds).
    std::vector<ShareType> valid_shares;
    valid_shares.reserve(data.m_items.size());
    std::unordered_map<const void*, chain::RawShare> raw_by_object;
    for (size_t idx = 0; idx < data.m_items.size(); ++idx)
    {
        auto& share = data.m_items[idx];
        if (share.hash().IsNull())
            continue; // verification failed in phase 1

        if (idx < data.m_raw_items.size() && !data.m_raw_items[idx].contents.m_data.empty()
            && data.m_raw_items[idx].type == static_cast<uint64_t>(share.version()))
            raw_by_object.emplace(ltc::share_ptr_id(share), std::move(data.m_raw_items[idx]));
        valid_shares.push_back(share);
    }

    // Step 2: Topologically sort valid shares by hash/prev_hash linkage
    chain::PreparedList<uint256, ShareType> prepare_shares(valid_shares);
    std::vector<ShareType> shares = prepare_shares.build_list();

    // Step 3: Process sorted shares
    //
    // OWNERSHIP (RSS self-abort fix): `data` OWNS every ShareType in m_items
    // until the sharechain adopts it, and ~HandleSharesData frees whatever is
    // still held — the verify failures, the duplicates, anything the topological
    // build above dropped, and (via the pending_adds cap) whole dropped batches.
    // Before this those objects were simply lost: nothing else referenced them
    // and no erase path existed.
    //
    // The hand-over below is keyed by POINTER IDENTITY, never by hash: the
    // duplicate branch a few lines down carries the same hash as an object the
    // chain already owns but is a DIFFERENT allocation, so releasing by hash
    // would hand the chain's own share to the batch destructor.
    //
    // The release happens AT the hand-over, not in a sweep after the loop: a
    // throw further down (pack(share) can throw) would skip a post-loop sweep
    // and the destructor would then free memory the sharechain owns.
    std::unordered_map<const void*, std::size_t> batch_slot;
    batch_slot.reserve(data.m_items.size());
    for (std::size_t bi = 0; bi < data.m_items.size(); ++bi)
        batch_slot.emplace(ltc::share_ptr_id(data.m_items[bi]), bi);
    int32_t new_count = 0;
    int32_t dup_count = 0;
    std::map<uint256, coin::MutableTransaction> all_new_txs;
    std::vector<c2pool::storage::SharechainStorage::ShareBatchEntry> db_batch;
    for (int i = 0; i < (int)shares.size(); ++i)
    {
        auto& share = shares[i];

        // Safety: abort if RSS exceeds limit
        if (i % 100 == 0) {
            long rss_now = get_rss_mb();
            if (rss_now > g_rss_limit_mb) {
                LOG_ERROR << "RSS LIMIT EXCEEDED (" << rss_now << "MB > " << g_rss_limit_mb << "MB) — aborting!";
                std::abort();
            }
        }

        auto& new_txs = data.m_txs[share.hash()];
        if (!new_txs.empty())
        {
            for (auto& new_tx : new_txs)
            {
                PackStream packed_tx = pack(coin::TX_WITH_WITNESS(new_tx));
                all_new_txs[Hash(packed_tx.get_span())] = new_tx;
            }
        }

        if (m_chain->contains(share.hash()))
        {
            ++dup_count;
            continue;
        }

        ++new_count;

        // Log received share — p2pool format: "Received share diff=X hash=Y miner=Z"
        share.invoke([](auto* obj) {
            auto target = chain::bits_to_target(obj->m_bits);
            double diff = chain::target_to_difficulty(target);
            // Extract miner identity (pubkey_hash for v17/v33/v36, address script for v34/v35)
            std::string miner_hex;
            if constexpr (requires { obj->m_pubkey_hash; })
                miner_hex = obj->m_pubkey_hash.GetHex().substr(0, 16);
            else if constexpr (requires { obj->m_address; })
                miner_hex = "script";
            LOG_INFO << "Received share: diff=" << std::scientific << std::setprecision(2) << diff
                     << " hash=" << obj->m_hash.GetHex().substr(0, 16)
                     << " miner=" << miner_hex;
        });

        m_tracker.add(share);
        // Adopted iff the chain now holds THIS allocation under that hash: null
        // the batch's slot so ~HandleSharesData cannot double-free what
        // ShareChain::remove()/~ShareChain will free.
        {
            const void* adopted_id = ltc::share_ptr_id(share);
            if (m_chain->contains(share.hash()) &&
                ltc::share_ptr_id(m_chain->get_share(share.hash())) == adopted_id)
            {
                auto slot = batch_slot.find(adopted_id);
                if (slot != batch_slot.end())
                    ltc::share_release(data.m_items[slot->second]);
                // The relay bytes of the adopted object (keyed by its hash).
                if (auto raw = raw_by_object.find(adopted_id); raw != raw_by_object.end())
                    m_raw_share_cache[share.hash()] = std::move(raw->second);
            }
        }

        // Log fork detection: if this share's prev_hash has other children, it forks
        {
            uint256 prev;
            bool is_local = false;
            share.invoke([&](auto* obj) {
                prev = obj->m_prev_hash;
                is_local = (obj->peer_addr == NetService{"0.0.0.0", 0} ||
                            obj->peer_addr == NetService{});
            });
            if (is_local && !prev.IsNull()) {
                auto& rev = m_tracker.chain.get_reverse();
                auto it = rev.find(prev);
                if (it != rev.end() && it->second.size() > 1) {
                    static int fork_log = 0;
                    if (fork_log++ < 50)
                        LOG_WARNING << "[FORK] Local share forks! prev=" << prev.GetHex().substr(0,16)
                                    << " siblings=" << it->second.size()
                                    << " verified_best=" << m_best_share_hash.GetHex().substr(0,16);
                }
            }
        }

        // Verification is deferred to think() Phase 1 (called after this batch).
        // p2pool: handle_shares() only adds, set_best_share()→think() verifies.
        // Inline verification was redundant and caused double-verify CPU waste.

        // NOTE: Do NOT trim inside the processing loop. The trim in run_think()
        // handles pruning between batches. Trimming here is unsafe because
        // shares added at the tail can be freed while the loop still holds
        // dangling raw pointers to them (use-after-free).

        // Collect for batch LevelDB persist (committed atomically after loop)
        if (m_storage && m_storage->is_available())
        {
            auto raw_it = m_raw_share_cache.find(share.hash());
            db_batch.push_back(share_db_entry(share, raw_it != m_raw_share_cache.end() ? &raw_it->second : nullptr));
        }
    }

    // Commit all shares to LevelDB atomically (one WriteBatch for entire batch).
    // Crash-safe: either ALL shares persisted or NONE.
    if (!db_batch.empty() && m_storage && m_storage->is_available()) {
        m_storage->store_shares_batch(db_batch);
    }

    if (new_count > 0) {
        auto as2 = addr.to_string();
        std::string source = (addr.port() == 0) ? as2.substr(0, as2.rfind(':')) : as2;
        LOG_INFO << "Processing " << new_count << " shares from "
                 << source << "... (dup=" << dup_count
                 << " chain=" << m_tracker.chain.size() << ")";
    }

    // The share gate's record: what came in, and a reply without the share
    // that was asked for (or with one that failed its checks).
    {
        const auto in_store = [this](const uint256& hash) { return m_chain->contains(hash); };
        if (new_count > 0)
            m_share_record.delivered(addr, in_store);
        if (data.m_ask && data.m_ask->counts && !in_store(data.m_ask->hash))
            m_share_record.request_failed(data.m_ask->peer, data.m_ask->hash);
    }

    // Release the tracker lock before triggering think(): run_think() posts the
    // think+prune job to the compute thread, which needs the exclusive lock. All
    // chain mutations above are complete at this point.
    lock.unlock();

    // Trigger think() after every share batch (p2pool: set_best_share after handle_shares).
    // p2pool calls set_best_share() after EVERY batch with new_count > 0 — no size gate.
    // think() scores heads and updates best_share + desired set for download_shares.
    if (new_count > 0) {
        run_think();
    }
}

std::vector<ltc::ShareType> NodeImpl::handle_get_share(std::vector<uint256> hashes, uint64_t parents, std::vector<uint256> stops, NetService peer_addr, bool* busy)
{
    // An empty hash list would divide by zero in the parents cap below (UB;
    // SIGFPE on x86). Answer it empty, as BTC and DASH do (dash/node.cpp
    // handle_get_share). Rate-limited: the peer controls how often this fires.
    if (hashes.empty())
    {
        static uint64_t empty_log = 0;
        if (empty_log++ % 50 == 0)
            LOG_WARNING << "[handle_get_share] EMPTY hashes from " << peer_addr.to_string()
                        << " (malformed sharereq) — answering empty";
        return {};
    }

    // try_to_lock per the architectural rule (node.hpp:67) — IO thread MUST
    // never block on m_tracker_mutex. With a blocking shared_lock here, a
    // compute thread holding the exclusive lock for a long think+clean
    // cycle on a wedged chain (~30+ s) blocks an incoming SHAREREQ on the
    // IO thread; the watchdog fires after 30 s of an unresponsive
    // io_context and systemd restarts the node.
    //
    // Empty reply does NOT cause peer disconnect — p2pool's downloader
    // (node.py:120) picks a random peer per request and retries; an empty
    // hit just shifts to a different peer next iteration.
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock())
    {
        if (busy) {   // the caller lets the request wait (defer_sharereq)
            *busy = true;
            return {};
        }
        static int defer_log = 0;
        if (defer_log++ % 50 == 0)
            LOG_INFO << "[handle_get_share] tracker busy — returning empty to "
                     << peer_addr.to_string()
                     << " (peer will retry against another peer)";
        return {};
    }

    parents = std::min(parents, (uint64_t)1000/hashes.size());
    // No 3601 share to a peer that cannot load one.
    const bool takes_3601 = peer_takes_3601_at(peer_addr);
	std::vector<ltc::ShareType> shares;
	for (const auto& handle_hash : hashes)
	{
		if (!m_chain->contains(handle_hash))
		{
			static int miss_log = 0;
			if (miss_log++ < 5)
				LOG_WARNING << "[handle_get_share] hash NOT in chain: "
				            << handle_hash.ToString().substr(0, 16)
				            << " chain_size=" << m_chain->size()
				            << " tracker_chain_size=" << m_tracker.chain.size();
			continue;
		}
		uint64_t n = std::min(parents+1, (uint64_t) m_chain->get_height(handle_hash));
		for (auto [hash, data] : m_chain->get_chain(handle_hash, n))
        {
			if (std::find(stops.begin(), stops.end(), hash) != stops.end())
				break;
			// Serve every share we hold, contiguously, as canonical
			// handle_get_shares does (p2pool-merged-v36 p2pool/node.py:141-152).
			// The own-share reject marks never filter a reply: a hole here
			// makes every syncing peer fail over (own_share_reject_marks.hpp).
			if (!takes_3601 && data.share.version() >= FLAG_DAY_SHARE_VERSION)
				continue;
			shares.push_back(data.share);
		}
	}

	if (!shares.empty())
	{
		LOG_INFO << "[Pool] Sending " << shares.size() << " shares to " << peer_addr.to_string();
	}
	// #1130: hand back OWNED copies. Until here `shares` aliased raw
	// pointers the sharechain owns and frees under m_tracker_mutex; the
	// sharereq handler (protocol_actual/legacy) serializes them AFTER this
	// lock is released, so a concurrent think()/prune would free the share
	// mid-pack — a use-after-free / double-free. clone() gives the caller
	// independent memory it destroy()s. Same borrow-vs-own rule as #1131/#1163.
	for (auto& s : shares) s = s.clone();
	return shares;
}

void NodeImpl::write_sharereply(const peer_ptr& peer, const uint256& id, std::vector<ltc::ShareType>& shares)
{
    {
        static int dbg_rep = 0;
        if (dbg_rep < 20)
        {
            ++dbg_rep;
            LOG_WARNING << "SHAREREPLY (after wait) #" << dbg_rep << " returning " << shares.size() << " shares to "
                        << peer->addr().to_string();
        }
    }
    std::vector<chain::RawShare> rshares;
    try
    {
        for (auto& share : shares)
            rshares.emplace_back(share.version(), pack(share));
        peer->write(ltc::message_sharereply::make_raw(id, ltc::ShareReplyResult::good, rshares));
    }
    catch (const std::invalid_argument& e)
    {
        // Serialization overflow: the packed shares exceeded the P2P message
        // size limit (32 MB). Reply with too_long so the peer requests a
        // smaller batch. This is the correct behavior per Python p2pool.
        LOG_WARNING << "Share reply too large, sending too_long: " << e.what();
        peer->write(ltc::message_sharereply::make_raw(id, ltc::ShareReplyResult::too_long, {}));
    }
    // #1130: free the OWNED copies handle_get_share cloned. Each variant owns
    // independent heap from clone(), so this never touches the pointers the
    // sharechain still owns.
    for (auto& share : shares)
        share.destroy();
    shares.clear();
}

bool NodeImpl::defer_sharereq(const peer_ptr& peer, const uint256& id, std::vector<uint256> hashes,
                              uint64_t parents, std::vector<uint256> stops)
{
    const NetService addr = peer->addr();
    const auto of_peer = static_cast<std::size_t>(std::count_if(
        m_deferred_sharereqs.begin(), m_deferred_sharereqs.end(),
        [&](const DeferredShareReq& d) { return d.addr == addr; }));
    if (m_context && m_deferred_sharereqs.size() < SHAREREQ_DEFERRED_MAX
        && of_peer < SHAREREQ_DEFERRED_PER_PEER)
    {
        ++m_sharereq_defer_stats.deferred;
        m_deferred_sharereqs.push_back(DeferredShareReq{
            peer, addr, id, std::move(hashes), parents, std::move(stops),
            std::chrono::steady_clock::now() + m_sharereq_busy_budget});
        arm_sharereq_retry();
        return true;
    }
    ++m_sharereq_defer_stats.not_deferred;
    static int busy_log = 0;
    if (busy_log++ % 50 == 0)
        LOG_INFO << "[handle_get_share] tracker busy — returning empty to "
                 << peer->addr().to_string() << " (" << m_deferred_sharereqs.size()
                 << " requests already waiting)";
    return false;
}

void NodeImpl::arm_sharereq_retry(std::chrono::milliseconds after)
{
    if (m_sharereq_retry_armed || !m_context)
        return;
    if (!m_sharereq_retry_timer)
        m_sharereq_retry_timer = std::make_unique<boost::asio::steady_timer>(*m_context);
    m_sharereq_retry_armed = true;
    m_sharereq_retry_timer->expires_after(after);
    m_sharereq_retry_timer->async_wait([this](const boost::system::error_code& ec) {
        if (ec)   // cancelled: the timer (and its node) is going away
            return;
        m_sharereq_retry_armed = false;
        retry_deferred_sharereqs();
    });
}

void NodeImpl::retry_deferred_sharereqs()
{
    // IO thread. Every waiting request gets one more non-blocking try; one past
    // its deadline is answered with what that try got (empty while still busy).
    // At most SHAREREQ_SERVED_PER_PASS are answered from the tracker per pass;
    // the rest keep their place for the next pass.
    auto waiting = std::move(m_deferred_sharereqs);
    m_deferred_sharereqs.clear();
    const auto now = std::chrono::steady_clock::now();
    std::size_t served = 0;
    for (auto& req : waiting)
    {
        if (served >= SHAREREQ_SERVED_PER_PASS)
        {
            m_deferred_sharereqs.push_back(std::move(req));
            continue;
        }
        auto peer = req.peer.lock();
        const bool connected = peer && std::any_of(m_peers.begin(), m_peers.end(),
            [&](const auto& kv) { return kv.second == peer; });
        if (!connected)
        {
            ++m_sharereq_defer_stats.peer_gone;
            continue;
        }
        bool busy = false;
        auto shares = handle_get_share(req.hashes, req.parents, req.stops, peer->addr(), &busy);
        if (busy && now < req.deadline)
        {
            m_deferred_sharereqs.push_back(std::move(req));
            continue;
        }
        if (busy)
        {
            ++m_sharereq_defer_stats.empty_after_wait;
            static int expired_log = 0;
            if (expired_log++ % 50 == 0)
                LOG_INFO << "[handle_get_share] tracker still busy after "
                         << m_sharereq_busy_budget.count() << " ms — returning empty to "
                         << peer->addr().to_string();
        }
        else
        {
            ++m_sharereq_defer_stats.served_after_wait;
            ++served;
        }
        m_sharereq_defer_stats.last_reply_shares = shares.size();
        write_sharereply(peer, req.id, shares);
    }
    if (!m_deferred_sharereqs.empty())
        arm_sharereq_retry(served >= SHAREREQ_SERVED_PER_PASS ? SHAREREQ_CONTINUE_INTERVAL
                                                              : SHAREREQ_RETRY_INTERVAL);
}

std::vector<uint256> NodeImpl::send_shares(peer_ptr peer, const std::vector<uint256>& share_hashes,
                                           const std::shared_lock<std::shared_mutex>& held)
{
    // F2: the return value is the set of share hashes that ACTUALLY reached this
    // peer's write path. Every early return below abandons the whole batch, and
    // the caller must not mark an abandoned batch as broadcast — see
    // broadcast_share() and core/known_txs_backing.hpp.

    // Runs under the caller's shared tracker lock: broadcast_share and
    // readvertise_best_share take it without blocking (try_to_lock, see
    // tracker_mutex() in node.hpp) and pass it here. A thread must not lock a std::shared_mutex twice, so this takes
    // no lock of its own. Without the caller's lock on m_tracker_mutex nothing
    // is sent: the shares stay un-marked and the next broadcast re-offers them.
    if (!held.owns_lock() || held.mutex() != &m_tracker_mutex)
    {
        static std::atomic<int> missing_log{0};
        if (missing_log.fetch_add(1, std::memory_order_relaxed) % 50 == 0)
            LOG_WARNING << "[send_shares] called without the tracker lock — nothing sent to "
                        << peer->addr().to_string();
        return {};
    }

    // Collect shares that exist in our chain (no 3601 share to a peer that
    // cannot load one). The own-share reject marks are NOT consulted here: the
    // broadcast / re-advertise walks that build share_hashes apply them, and
    // this function must send whatever its caller asked for.
    const bool takes_3601 = peer_takes_3601(peer->m_other_version);
    std::vector<ShareType> shares;
    for (const auto& hash : share_hashes)
    {
        if (!m_chain->contains(hash))
            continue;
        // Retrieve the share via get_chain(hash, 1) — first element is the share itself
        for (auto [h, data] : m_chain->get_chain(hash, 1))
        {
            if (takes_3601 || data.share.version() < FLAG_DAY_SHARE_VERSION)
                shares.push_back(data.share);
            break;
        }
    }

    if (shares.empty())
        return {};

    // F3 tx-completeness gate. A share may go on the wire only when we HOLD the
    // bytes of every new tx it references, because remember_tx below is the only
    // way the peer can obtain them. Hand a canonical p2pool node a share
    // referencing a tx it does not have and it drops the connection
    // ("referenced unknown transaction", p2p.py:404) — that is sharechain
    // isolation, orphaned shares, and direct PPLNS loss.
    //
    // Gating on the peer's have_tx advert (m_remote_txs) instead would be weaker
    // than canonical: the advert can be stale, and sending hash-only for a tx the
    // peer already dropped is exactly the disconnect. m_remote_txs is used ONLY
    // below, to choose hash-vs-bytes encoding.
    //
    // What gets skipped costs no propagation. m_known_txs in this lane is fed
    // solely by inbound peer remember_tx (there is no template-set registration
    // here — see core/known_txs_eviction.hpp), so an unbackable share is by
    // construction one we downloaded from the network, which therefore already
    // has it.
    //
    // ⚠ TRIPWIRE — READ BEFORE CHANGING THE MINTED SHARE VERSION.
    // This gate is safe for LOCALLY MINTED shares only because the versions this
    // lane mints (v34/v35/v36) carry no new-transaction-hash list at all: the
    // Formatter serialises m_tx_info only for version < 34, and the v34+ structs
    // have no such member. Every locally minted share is therefore trivially
    // backable and this gate is a strict no-op for it.
    //
    // If this lane ever starts minting a version that DOES carry a new-tx list,
    // this gate will withhold EVERY LOCALLY MINTED SHARE — total broadcast
    // suppression of our own work and total PPLNS loss — because m_known_txs in
    // this lane never contains our own TEMPLATE txs. It only ever holds txs a
    // peer pushed us via remember_tx, and our freshly minted share references
    // txs straight out of the block template that no peer has sent us.
    //
    // The prerequisite before such a version change is to port the DASH pair:
    // register_template_txs() (impl/dash/known_txs_retention.hpp — retain the
    // rolling window of recent template tx sets in m_known_txs) AND the
    // mint-time decline of a solve whose template txs are no longer retained
    // (dash/node.cpp add_local_share). Those two together are what make
    // "every share we mint is backable" true by construction. Neither exists
    // here. This is pinned by the LocallyMintedV36SharesAreNeverWithheld and
    // NestedSpellingIsWhereTheListActuallyLives cases in
    // impl/ltc/test/broadcast_tx_completeness_test.cpp — if those ever need
    // changing, this whole gate needs re-deriving first.
    {
        const size_t skipped_incomplete = core::retain_backable_shares(
            shares,
            [](ShareType& s) {
                const std::vector<uint256>* out = nullptr;
                s.invoke([&](auto* obj) { out = ltc::new_tx_hashes(obj); });
                return out;
            },
            m_known_txs);
        if (skipped_incomplete > 0)
        {
            static int skip_log = 0;
            if (skip_log++ % 20 == 0)
                LOG_INFO << "[send_shares] skipped " << skipped_incomplete
                         << " share(s) whose new-tx bytes we do not hold to "
                         << peer->addr().to_string()
                         << " — avoids canonical 'unknown transaction' disconnect";
        }
        if (shares.empty())
            return {};
    }

    // Per-peer remembered-tx cap, send side (ltc::remember_send_plan): the
    // remember_tx below stays strictly under Peer::MAX_REMEMBER_TX_SEND, each
    // tx charged as the receiver charges it. Only the longest prefix of
    // `shares` that fits is sent. `shares` runs child first (broadcast_share,
    // readvertise), so the prefix keeps the newest shares; the shares past it
    // are not pushed, and a peer fetches them with sharereq.
    //
    // The prefix counts only this call's txs. The remember_tx, the shares and
    // the forget_tx below go out in order on one io thread, so nothing this
    // node sent stays remembered at the peer between calls. A remember_tx kept
    // standing at the peer (DASH send_standing_remember is one) is not counted
    // here, and with one in place a receiver capped at 2,500,000 bytes could be
    // exceeded.
    std::vector<std::span<const uint256>> per_share_refs;
    per_share_refs.reserve(shares.size());
    for (auto& share : shares)
    {
        std::span<const uint256> refs;
        share.invoke([&](auto* obj) {
            if (const auto* new_txs = ltc::new_tx_hashes(obj))
                refs = *new_txs;
        });
        per_share_refs.push_back(refs);
    }
    const auto plan = ltc::remember_send_plan(*peer, m_known_txs, per_share_refs);
    if (plan.fits < shares.size())
    {
        static int cap_log = 0;
        if (cap_log++ % 20 == 0)
            LOG_WARNING << "[send_shares] withholding " << (shares.size() - plan.fits)
                        << " share(s) from " << peer->addr().to_string()
                        << " this round: their txs would reach "
                        << ltc::Peer::MAX_REMEMBER_TX_SEND
                        << " remembered bytes at the peer";
        shares.erase(shares.begin() + static_cast<std::ptrdiff_t>(plan.fits), shares.end());
        if (shares.empty())
            return {};
    }

    // The txs of the shares sent that the peer needs (ltc::remember_send_plan;
    // the list is nested in m_tx_info on v17/v33 and absent on v34+, see
    // impl/ltc/share_tx_refs.hpp).
    const std::set<uint256>& needed_txs = plan.needed;

    // Send remember_tx for txs the peer needs
    if (!needed_txs.empty())
    {
        std::vector<uint256> known_hashes;   // hashes in peer's remote set
        std::vector<coin::MutableTransaction> full_txs;  // full txs otherwise
        size_t missing = 0;

        for (const auto& th : needed_txs)
        {
            if (peer->m_remote_txs.count(th))
            {
                known_hashes.push_back(th);
            }
            else
            {
                auto it = m_known_txs.find(th);
                if (it != m_known_txs.end())
                    full_txs.emplace_back(it->second);
                else
                    ++missing;
            }
        }

        // Post-gate this should be unreachable: the F3 gate above already
        // dropped every share whose new txs we cannot back. It is kept as a
        // loud tripwire because silently omitting a referenced tx is exactly
        // what makes the peer disconnect — if this ever fires, the gate and
        // the needed-tx walk have diverged.
        if (missing > 0)
            LOG_WARNING << "[send_shares] " << missing << " referenced tx(s) not in "
                           "m_known_txs — peer may drop these shares "
                           "(tx-completeness gate bypassed?)";

        if (!known_hashes.empty() || !full_txs.empty())
        {
            auto rtx_msg = message_remember_tx::make_raw(known_hashes, full_txs);
            peer->write(std::move(rtx_msg));
        }
    }

    // Pack and send shares — use cached original bytes when available
    std::vector<chain::RawShare> rshares;
    rshares.reserve(shares.size());
    for (size_t i = 0; i < shares.size(); ++i)
    {
        auto it = m_raw_share_cache.find(shares[i].hash());
        if (it != m_raw_share_cache.end() && it->second.type == static_cast<uint64_t>(shares[i].version()))
        {
            rshares.push_back(it->second);
        }
        else
        {
            rshares.emplace_back(shares[i].version(), pack(shares[i]));
        }
    }

    auto shares_msg = message_shares::make_raw(rshares);
    peer->write(std::move(shares_msg));

    // Send forget_tx so peer can free the remembered txs
    if (!needed_txs.empty())
    {
        std::vector<uint256> forget_vec(needed_txs.begin(), needed_txs.end());
        auto ftx_msg = message_forget_tx::make_raw(forget_vec);
        peer->write(std::move(ftx_msg));
    }

    LOG_INFO << "[Pool] Sent " << shares.size() << " shares (+" << needed_txs.size()
             << " txs) to " << peer->addr().to_string();

    // F2: report exactly which shares reached this peer, so the caller marks only
    // those as broadcast. Anything the gate skipped, or any batch abandoned by an
    // early return above, stays unmarked and is retried on the next cycle.
    std::vector<uint256> sent;
    sent.reserve(shares.size());
    for (auto& share : shares)
        sent.push_back(share.hash());
    return sent;
}

void NodeImpl::post_broadcast_share(const uint256& share_hash)
{
    // Defer to the io thread. See node.hpp for the two reasons (caller's
    // exclusive lock; m_known_txs thread confinement). The share is copied into
    // the lambda — by the time it runs, the caller's stack is gone.
    if (m_context == nullptr) {
        // No io_context (unit-test construction). Run inline; the caller is
        // responsible for not holding the tracker lock.
        broadcast_share(share_hash);
        return;
    }
    boost::asio::post(*m_context, [this, share_hash]() {
        // The broadcast is now asynchronous, so the share may have been pruned
        // between submit and here. broadcast_share guards for that, but a throw
        // out of a posted handler would take down the io_context.
        try {
            broadcast_share(share_hash);
        } catch (const std::exception& e) {
            LOG_ERROR << "[broadcast_share] posted broadcast of "
                      << share_hash.GetHex().substr(0, 16) << " threw: " << e.what();
        } catch (...) {
            LOG_ERROR << "[broadcast_share] posted broadcast of "
                      << share_hash.GetHex().substr(0, 16) << " threw unknown";
        }
    });
}

void NodeImpl::broadcast_share(const uint256& share_hash)
{
    if (share_hash.IsNull())
        return;

    // try_to_lock per the architectural rule (node.hpp:67) — see freeze
    // analysis in handle_get_share above.  If think+clean holds the
    // exclusive lock right now, defer this broadcast: the share is still
    // in our chain; the next local share creation, the next think cycle,
    // or the next peer-driven SHAREREQ will pick it up.  Blocking here
    // was a contributing freeze trigger (called from local-share creation
    // and from the share-add hot path).
    //
    // LOCK DISCIPLINE — this is not only about the compute thread. A
    // std::shared_mutex refuses a shared lock to a thread that ALREADY HOLDS IT
    // EXCLUSIVELY, so a caller that invokes this from inside its own
    // unique_lock scope defers here 100% of the time and broadcasts nothing,
    // forever, with only a rate-limited INFO line to show for it. That is
    // exactly what the stratum mining-submit path used to do. Off-thread /
    // lock-holding callers must go through post_broadcast_share().
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock())
    {
        const uint64_t deferred =
            m_broadcast_deferred.fetch_add(1, std::memory_order_relaxed) + 1;
        static int defer_log = 0;
        if (defer_log++ % 50 == 0)
            LOG_INFO << "[broadcast_share] tracker busy — deferring broadcast of "
                     << share_hash.GetHex().substr(0, 16)
                     << " (next cycle will pick it up)";
        // Self-diagnosis for the wiring defect this discipline exists to prevent.
        // Contention with the compute thread is bursty and always interleaved
        // with successes. A long run of deferrals with ZERO successes is not
        // contention — it is a caller invoking us while holding the tracker
        // mutex exclusively on this very thread, which can never succeed, so the
        // node silently broadcasts nothing at all. Say so loudly and once.
        if (deferred >= 20 && m_broadcast_acquired.load(std::memory_order_relaxed) == 0) {
            static bool warned = false;
            if (!warned) {
                warned = true;
                LOG_WARNING << "[broadcast_share] " << deferred << " consecutive"
                            << " deferrals with ZERO successful acquisitions — a"
                               " caller is almost certainly holding the tracker"
                               " mutex EXCLUSIVELY across this call, which can"
                               " never grant a shared lock. NO SHARE IS BEING"
                               " BROADCAST. Route that caller through"
                               " post_broadcast_share().";
            }
        }
        return;
    }
    m_broadcast_acquired.fetch_add(1, std::memory_order_relaxed);

    // The broadcast can now be posted rather than run inline, so the share may
    // have been pruned between creation and here. get_height/get_chain on an
    // absent hash is not a defined query — bail out instead.
    if (!m_chain || !m_chain->contains(share_hash))
        return;

    // Walk the chain back from share_hash, collecting un-broadcast shares.
    //
    // F2: do NOT mark them shared here. send_shares() can abandon the entire
    // batch (no tracker lock passed, empty batch) or skip individual shares (the F3
    // tx-completeness gate), and with zero peers connected nothing is written at
    // all. Marking at walk time retires those shares permanently — the next walk
    // breaks on the marked hash, no retry path exists, and m_shared_share_hashes
    // is only ever cleared wholesale on overflow. A chain TIP lost that way is
    // silent PPLNS-credit loss. Mark only what reached >= 1 peer, below.
    const auto mark_now = reject_mark_now();
    std::vector<uint256> to_send;
    std::set<uint256> own;   // the locally minted subset of to_send
    int32_t height = m_chain->get_height(share_hash);
    int32_t walk = std::min(height, 5);

    for (auto [hash, data] : m_chain->get_chain(share_hash, walk))
    {
        if (m_shared_share_hashes.count(hash))
            break;
        if (m_own_share_rejects.suppressed(hash, mark_now))
            continue; // our own share a peer aborted on, within its TTL
        if (share_locally_minted(data.share))
            own.insert(hash);
        to_send.push_back(hash);
    }

    if (to_send.empty())
        return;

    // We have a non-empty batch and the lock: from here the per-peer send loop
    // runs. This counter is the one that stayed at zero in production.
    m_broadcast_reached_send.fetch_add(1, std::memory_order_relaxed);

    std::vector<uint256> actually_sent;
    for (auto& [nonce, peer] : m_peers) {
        auto sent = send_shares(peer, to_send, lock);
        actually_sent.insert(actually_sent.end(), sent.begin(), sent.end());
        // Record only OUR OWN shares that THIS peer was actually sent, not the
        // pre-gate batch: a share the gate withheld, or a batch send_shares
        // abandoned, was never a byte on the wire, and a share we received is
        // never ours to hold off. error() can turn this record into a TTL'd
        // re-broadcast hold-off if the peer aborts within the window.
        m_own_share_rejects.note_push(peer->addr(), own_subset(sent, own), mark_now);
    }
    // Mark ONLY the shares a peer actually accepted for write; anything skipped
    // for every peer (or with no peers connected) stays unmarked and is retried
    // by the next broadcast — once its txs are held or a peer appears.
    core::commit_broadcast_marks(m_shared_share_hashes, actually_sent);
}

void NodeImpl::notify_local_share(const uint256& share_hash, bool think)
{
    // p2pool: set_best_share() → think() synchronously on the reactor thread.
    // Use think() for ALL best_share decisions, as p2pool does.
    if (share_hash.IsNull())
        return;

    // Both the chain.contains() read AND attempt_verify() run UNDER the tracker
    // lock (mirrors LTC f445db8e). A bare m_tracker.chain.contains() here (the
    // prior code) raced the compute-thread clean_tracker() exclusive prune freeing
    // chain nodes -> SIGSEGV (kr1z1s LTC/DGB). try_to_lock keeps the IO thread
    // non-blocking; if think()/clean holds the lock we skip the inline verify —
    // the share is already in-chain and run_think() below will score it next cycle.
    //
    // attempt_verify fires the tracker hooks synchronously, under this lock:
    // m_on_block_found and m_on_merged_block_check (main_ltc) read the share
    // through read_tracker(). This thread owns the mutex exclusively, and a
    // shared try-lock by its owner is undefined behaviour (glibc refuses it),
    // so the hooks bailed: a block our own share solved got no found-block
    // row from this path, a DOGE one no merged row. The mark makes
    // read_tracker() on this thread read under the lock already held, as on
    // the compute thread, where the same hooks fire for every verified share.
    {
        std::unique_lock lock(m_tracker_mutex, std::try_to_lock);
        if (lock.owns_lock()) {
            TrackerLockHolderMark holder(this);   // ends before the unlock
            if (m_tracker.chain.contains(share_hash))
                m_tracker.attempt_verify(share_hash);
        }
    }

    // Trigger async think() — will pick up the local share through scoring.
    // The think goes through kick_think() (the caller may be the HTTP
    // JSON-RPC thread, mining.submit).
    if (think)
        kick_think();
}

void NodeImpl::kick_think()
{
    if (m_context != nullptr && !m_context->get_executor().running_in_this_thread()) {
        m_think_kicks_posted.fetch_add(1, std::memory_order_relaxed);
        boost::asio::post(*m_context, [this]() {
            try {
                run_think();
            } catch (const std::exception& e) {
                LOG_ERROR << "[kick_think] posted run_think threw: " << e.what();
            } catch (...) {
                LOG_ERROR << "[kick_think] posted run_think threw unknown";
            }
        });
        return;
    }
    run_think();
}

uint256 NodeImpl::best_share_hash()
{
    // Reader discipline (m_tracker_mutex, node.hpp): never block, never read
    // the tracker unlocked. The compute thread already holds the lock, and so
    // does a thread inside notify_local_share's exclusive verify.
    if (holds_tracker_lock())
        return best_share_hash_and_publish();
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock())
        return published_best_share();
    return best_share_hash_and_publish();
}

uint256 NodeImpl::best_share_hash(const TrackerReadGuard& held)
{
    if (!held)
        return published_best_share();
    return best_share_hash_and_publish();
}

uint256 NodeImpl::best_share_hash_and_publish()
{
    bool verified = false;
    const uint256 best = best_share_hash_locked(verified);
    std::lock_guard<std::mutex> lock(m_snapshot_mutex);
    m_published_best = verified ? best : uint256();
    return best;
}

uint256 NodeImpl::best_share_hash_locked(bool& verified)
{
    verified = false;
    // p2pool's think() returns the best VERIFIED head — not the raw chain tip.
    // This ensures shares are built on a chain that all peers agree on.
    // Use think().best ONLY if it's on the VERIFIED chain.
    // p2pool's think() only considers verified shares for the best head.
    // If think().best is on an unverified fork (e.g., our own shares that
    // p2pool hasn't verified yet), fall back to the best verified head.
    // This prevents building a self-reinforcing fork that never joins
    // the main chain.
    if (!m_best_share_hash.IsNull() && m_tracker.verified.contains(m_best_share_hash)) {
        static std::atomic<int> log_count{0};
        if (log_count.fetch_add(1, std::memory_order_relaxed) % 60 == 0) {
            auto h = m_tracker.verified.get_height(m_best_share_hash);
            LOG_INFO << "[best_share] using think() result height=" << h
                     << " verified=" << m_tracker.verified.size()
                     << " raw=" << (m_chain ? m_chain->size() : 0);
        }
        verified = true;
        return m_best_share_hash;
    }
    // Fallback: if think() hasn't run yet, pick best verified head by work
    auto& verified_chain = m_tracker.verified;
    if (verified_chain.size() > 0) {
        uint256 best;
        uint288 best_work;
        bool first = true;
        for (const auto& [head_hash, tail_hash] : verified_chain.get_heads()) {
            auto* idx = verified_chain.get_index(head_hash);
            if (idx && (first || idx->work > best_work)) {
                best = head_hash;
                best_work = idx->work;
                first = false;
            }
        }
        if (!best.IsNull()) {
            static std::atomic<int> log_count2{0};
            auto best_height = verified_chain.get_height(best);
            if (log_count2.fetch_add(1, std::memory_order_relaxed) % 60 == 0)
                LOG_INFO << "[best_share] fallback VERIFIED head height=" << best_height
                         << " work=" << best_work.GetHex().substr(0, 16)
                         << " verified=" << verified_chain.size()
                         << " raw=" << (m_chain ? m_chain->size() : 0);
            verified = true;
            return best;
        }
    }

    // No verified chain yet — return null to prevent creating shares with
    // MAX_TARGET max_bits.  p2pool does the same: best_share_var.value = None
    // until the verified chain exists, and generate_transaction refuses to
    // create work when best_share is None (with peers connected).
    //
    // On a genesis node (no peers, fresh chain), this returns ZERO which
    // triggers genesis share creation with 100% donation payout.
    const size_t peers = m_peer_count.load(std::memory_order_relaxed);
    if (peers > 0) {
        static std::atomic<int> wait_log{0};
        if (wait_log.fetch_add(1, std::memory_order_relaxed) % 12 == 0)
            LOG_INFO << "[best_share] waiting for verified chain (peers="
                     << peers << " raw="
                     << (m_chain ? m_chain->size() : 0) << ")";
        return uint256::ZERO;
    }

    // True genesis: no peers at all — use raw chain to bootstrap
    if (!m_chain || m_chain->size() == 0)
        return uint256::ZERO;

    uint256 best;
    int32_t best_height = -1;
    for (const auto& [head_hash, tail_hash] : m_chain->get_heads()) {
        auto h = m_chain->get_height(head_hash);
        if (h > best_height) {
            best = head_hash;
            best_height = h;
        }
    }
    static std::atomic<int> raw_log{0};
    if (raw_log.fetch_add(1, std::memory_order_relaxed) % 60 == 0)
        LOG_INFO << "[best_share] using RAW head (genesis, no peers) height=" << best_height;
    return best;
}

uint256 NodeImpl::advertised_best_share()
{
    // Peer-facing advertisement ONLY (version handshake + timer re-announce).
    // NEVER used for work/share creation — best_share_hash() owns that and
    // deliberately returns a VERIFIED head (or NULL) so we never build local
    // work on an unagreed chain.  For ADVERTISEMENT the opposite is right: a
    // peer must learn our tallest head to call download_shares() and pull our
    // chain.  ROOT-2 (Option-A net-id soak): a --genesis node whose verified
    // chain is still empty at handshake advertises NULL via best_share_hash();
    // the peer never downloads and broadcast can't backfill (head shares are
    // already de-dup-marked).  Advertising the raw head breaks that deadlock
    // without touching work creation.
    uint256 v = best_share_hash();
    if (!v.IsNull())
        return v;

    // Verified chain still empty — advertise our tallest RAW head instead.
    // The raw chain is the tracker's too: read it like any reader (the
    // compute thread holds the lock; elsewhere a shared try-lock). Busy:
    // nothing to advertise yet; the re-advert timer and the next best-share
    // change push the head once the lock is free.
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::defer_lock);
    if (!holds_tracker_lock() && !lock.try_lock())
        return uint256::ZERO;
    if (m_chain && m_chain->size() > 0) {
        uint256 best;
        int32_t best_height = -1;
        for (const auto& [head_hash, tail_hash] : m_chain->get_heads()) {
            auto h = m_chain->get_height(head_hash);
            if (h > best_height) {
                best = head_hash;
                best_height = h;
            }
        }
        return best;
    }
    return uint256::ZERO;
}

void NodeImpl::readvertise_best_share()
{
    // ROOT-2 re-advertisement.  A peer that finished its version handshake
    // while our verified chain was empty got a NULL best_share and never
    // called download_shares(); broadcast_share() may not wake it either, because
    // its walk breaks on the first hash already in m_shared_share_hashes.  Here
    // we re-push the tip walk to every peer WITHOUT consulting the de-dup set.
    // Advertise-only: never affects local work creation.
    //
    // (Historical note: this comment used to say the head shares were
    // "de-dup-marked at creation". That is no longer true on two counts — the
    // mark now happens only after a share actually reaches a peer, and the
    // mining-submit path no longer calls broadcast_share inline at all. The
    // de-dup set can still break the walk, so this re-push still earns its keep.)
    uint256 head = advertised_best_share();
    if (head.IsNull())
        return;

    // Same try_to_lock discipline as broadcast_share (node.hpp:67): never block
    // the IO thread on the tracker mutex.  If think() holds it now, the next
    // trigger (best-change or the timer) retries.
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock())
        return;

    if (!m_chain->contains(head))
        return;

    const auto mark_now = reject_mark_now();
    std::vector<uint256> to_send;
    std::set<uint256> own;   // the locally minted subset of to_send
    int32_t height = m_chain->get_height(head);
    int32_t walk = std::min(height, 5);
    for (auto [hash, data] : m_chain->get_chain(head, walk)) {
        if (m_own_share_rejects.suppressed(hash, mark_now))
            continue; // our own share a peer aborted on, within its TTL
        if (share_locally_minted(data.share))
            own.insert(hash);
        to_send.push_back(hash);
    }
    if (to_send.empty())
        return;

    for (auto& [nonce, peer] : m_peers) {
        auto sent = send_shares(peer, to_send, lock);
        // Own shares actually sent to THIS peer only; see broadcast_share.
        // Other miners' head shares are re-pushed here on every best change,
        // which is how dba0be63d came to brand them.
        m_own_share_rejects.note_push(peer->addr(), own_subset(sent, own), mark_now);
    }
    LOG_INFO << "[readvertise] re-pushed " << to_send.size()
             << " head share(s) to " << m_peers.size() << " peer(s) (ROOT-2)";
}

void NodeImpl::push_best_to_peers()
{
    // The best-change push, ahead of the work refresh. Advertise-only: a
    // failure is logged and the work refresh after it still runs.
    if (m_peers.empty())
        return;
    try {
        readvertise_best_share();
    } catch (const std::exception& e) {
        LOG_WARNING << "[readvertise] best-share push failed: " << e.what();
    }
}

std::optional<bool> NodeImpl::io_chain_contains(const uint256& hash) const
{
    // IO-thread read of the share chain: think() and clean_tracker() change it
    // on the compute thread under the exclusive tracker lock. try_to_lock, as
    // the stops build below: the IO thread never waits for the compute thread.
    // A thread that already holds the lock (the compute thread, or one marked
    // by TrackerLockHolderMark) reads directly: a std::shared_mutex must not be
    // shared-locked by a thread that owns it.
    if (holds_tracker_lock())
        return m_chain != nullptr && m_chain->contains(hash);
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        const uint64_t busy = ++m_io_chain_busy;
        if (busy % 100 == 1)
            LOG_INFO << "[Pool] share-chain read deferred (tracker busy) for "
                     << hash.ToString().substr(0, 16) << "; count=" << busy;
        return std::nullopt;
    }
    return m_chain != nullptr && m_chain->contains(hash);
}

bool NodeImpl::peer_best_share_held(const uint256& best) const
{
    return io_chain_contains(best).value_or(false);
}

bool NodeImpl::reply_should_ask_parent(const uint256& oldest_parent) const
{
    if (oldest_parent.IsNull())
        return false;
    const auto held = io_chain_contains(oldest_parent);
    // Busy: no parent this cycle; think() derives `desired` again and asks.
    return held.has_value() && !*held;
}

core::share_gate::Inputs NodeImpl::share_gate_inputs(bool may_start_chain)
{
    return core::share_gate::read_inputs(m_share_record, /*has_share_chain=*/true, may_start_chain,
                                         m_peer_count.load(std::memory_order_relaxed),
                                         [this]() { return best_share_hash().IsNull(); });
}

core::share_gate::Inputs NodeImpl::share_gate_inputs(bool may_start_chain,
                                                     const std::unique_lock<std::shared_mutex>& held)
{
    if (!held.owns_lock() || held.mutex() != &m_tracker_mutex)
        return share_gate_inputs(may_start_chain);
    return core::share_gate::read_inputs(m_share_record, /*has_share_chain=*/true, may_start_chain,
                                         m_peer_count.load(std::memory_order_relaxed),
                                         [this]() { return best_share_hash_and_publish().IsNull(); });
}

void NodeImpl::note_store_examined(const std::vector<std::pair<NetService, uint256>>& desired)
{
    m_share_record.examined(desired, /*complete=*/!m_tracker.m_think_needs_continue,
                            [this](const uint256& hash) { return m_tracker.chain.contains(hash); });
}

bool NodeImpl::share_wait_due(const share_wait_t& wait)
{
    const auto oldest = share_ask_now() - std::chrono::seconds(SHARE_REQUEST_TIMEOUT_SEC);
    std::erase_if(m_share_waits_asked, [&](const auto& w) { return w.second <= oldest; });
    return !m_share_waits_asked.contains(wait);
}

std::shared_ptr<const ShareAsk> NodeImpl::open_share_ask(const peer_ptr& peer, const uint256& hash)
{
    const NetService addr = peer->addr();
    share_wait_t wait{std::nullopt, hash};
    if (peer->m_named_best == hash)
        wait.first = addr;
    const bool counts = share_wait_due(wait);
    if (counts)
        m_share_waits_asked[wait] = share_ask_now();
    std::erase_if(m_share_asks, [](const auto& a) { return a.expired(); });
    auto ask = std::make_shared<const ShareAsk>(ShareAsk{addr, hash, counts});
    m_share_asks.push_back(ask);
    return ask;
}

bool NodeImpl::share_ask_open(const uint256& hash) const
{
    for (const auto& a : m_share_asks)
        if (const auto ask = a.lock(); ask && ask->hash == hash)
            return true;
    return false;
}

void NodeImpl::ask_waited_shares()
{
    std::size_t asked = 0;
    for (const auto& want : m_share_record.to_ask()) {
        if (share_ask_open(want.hash) || !share_wait_due({want.peer, want.hash}))
            continue;
        peer_ptr named_by;
        if (want.peer) {
            for (const auto& [nonce, p] : m_peers)
                if (p && p->addr() == *want.peer) { named_by = p; break; }
            if (!named_by)
                continue;
        }
        download_shares(named_by, want.hash, 0, /*only_peer=*/named_by != nullptr);
        if (++asked >= DESIRED_REQUEST_BUDGET)
            break;   // the rest at the next call
    }
}

void NodeImpl::download_shares(peer_ptr advertiser, const uint256& target_hash,
                               std::uint64_t walk_depth, bool only_peer)
{
    // download_shares(): C++ implementation of the p2pool share-download loop.
    //
    // v36-0.24 kr1z1s convergence hotfix #25(C) — parent-fetch failover:
    // 1. FAIL OVER across peers: skip peers that failed THIS hash within the TTL,
    //    prefer the peer that advertised it (the `advertiser` argument, which was
    //    previously discarded), and back off only once every peer has failed it.
    // 2. RANDOM parent count 0-499 (not fixed 500)
    // 3. STOPS list: known heads + their 10th parents (not empty)
    // 4. Log format: "Requesting parent share XXXX from IP:PORT"

    // Already downloading this hash — avoid duplicate requests
    if (m_downloading_shares.count(target_hash))
        return;

    m_downloading_shares.insert(target_hash);

    // p2pool: if len(self.peers) == 0: sleep(1); continue
    if (m_peers.empty()) {
        m_downloading_shares.erase(target_hash);
        return;
    }

    // Build the connected-peer key set and a key->peer lookup (IO thread owns
    // m_peers). The advertiser is the peer that told us about this hash.
    std::vector<NetService> peer_keys;
    peer_keys.reserve(m_peers.size());
    std::map<NetService, peer_ptr> by_key;
    for (auto& [nonce, p] : m_peers) {
        if (!p) continue;
        auto k = p->addr();
        peer_keys.push_back(k);
        by_key.emplace(k, p);
    }
    std::optional<NetService> advertiser_key;
    if (advertiser) advertiser_key = advertiser->addr();

    // Pick a peer that has not failed this exact hash (30 min memory), the
    // advertiser first while it has not; once every connected peer has failed
    // it, the one that failed it longest ago (FetchPeerRotation). The pacer, not
    // this choice, decides WHEN a hash every peer failed is asked again.
    const double fnow = static_cast<double>(std::time(nullptr));
    std::optional<NetService> chosen_key;
    {
        std::lock_guard<std::mutex> g(m_fetch_failover_mtx);
        m_fetch_failures.prune(fnow);
        m_peer_keys_snapshot = peer_keys;  // keep fresh for clean_tracker's parent_abandoned
    }
    if (only_peer)
        chosen_key = advertiser_key;
    else
        chosen_key = m_fetch_rotation.choose(
            target_hash, advertiser_key, peer_keys, fnow,
            [](std::size_t n) -> std::size_t {
                return static_cast<std::size_t>(core::random::random_uint256().GetLow64() % n);
            });
    if (!chosen_key.has_value()) {
        m_downloading_shares.erase(target_hash);
        return;
    }
    auto pk_it = by_key.find(*chosen_key);
    if (pk_it == by_key.end()) {
        m_downloading_shares.erase(target_hash);
        return;
    }
    auto& peer = pk_it->second;
    const NetService chosen_key_val = *chosen_key;

    // p2pool: parents=random.randrange(500)
    uint64_t parents = core::random::random_uint256().GetLow64() % 500;

    // p2pool: stops=list(set(tracker.heads) | set(
    //   tracker.get_nth_parent_hash(head, min(max(0, height-1), 10))
    //   for head in tracker.heads))[:100]
    //
    // Always include stops to bound per-request reply size to the actual
    // info-gap between our chain and the peer's. Without stops, peer dumps
    // up to `parents` shares in one single-branch burst — and with bootstrap
    // parents=random(500), the chain grows along one lineage until it
    // crosses 2*CHAIN_LENGTH+10, at which point clean_tracker drop-tails
    // collapses the whole branch and verified resets to 0.
    // The stops build reads the tracker, and get_heads() hands back a REFERENCE
    // to the live m_heads container (sharechain.hpp:322). Walking it here — on
    // the IO thread, while clean_tracker concurrently erases heads on the
    // compute thread — is a use-after-free. That is the prod SIGSEGV of
    // 2026-09-10 19:52:46: the fault was in base_uint<256>::CompareTo, inserting
    // a freed head hash into the stop set, in the log lines immediately after
    // [drop-heads-PRE] entries from the compute thread. The crash was latent for
    // as long as the node froze before it could ever reach a mass head drop.
    //
    // try_to_lock, never a blocking lock: the IO thread must NOT block on
    // m_tracker_mutex (node.cpp:1230, node.hpp:67, and the ":676" note recording
    // that a blocking shared_lock here was itself a bug). Blocking would trade
    // this segfault for the io-freeze watchdog — a strictly worse deal. When
    // think() holds the lock we abandon the request instead of sending it with
    // an empty stops list, because an unbounded reply is its own failure mode:
    // the peer dumps up to `parents` shares along one lineage, the chain crosses
    // 2*CHAIN_LENGTH+10, and drop-tails collapses the branch. The next think()
    // cycle re-derives desired and retries.
    //
    // Ports the pattern dash already runs (dash/node.cpp:880-891) and reuses its
    // shared helper, which is itself a port of the code replaced here — same
    // heads, same 10th-parent rule, same 100-stop cap, no behaviour change.
    std::vector<uint256> stops;
    {
        std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
        if (!lock.owns_lock()) {
            m_downloading_shares.erase(target_hash);
            // Visibility for the one cost this trade has: a request abandoned
            // because think() held the tracker. Backfill throughput depends on
            // how often that happens, so make it countable on a live node
            // instead of a thing we argue about. Logged sparsely — the drain can
            // call this hundreds of times a second.
            const uint64_t busy = ++m_stops_lock_busy;
            if (busy % 100 == 1)
                LOG_INFO << "[Pool] stops build deferred (tracker busy) — "
                         << "download abandoned, retried next think(); count="
                         << busy;
            return;
        }
        // A share already held is not requested (the version handler asks
        // for a peer's best share when its own read found the tracker busy),
        // and is settled as the share-reply callback settles a held share.
        if (m_chain != nullptr && m_chain->contains(target_hash)) {
            m_downloading_shares.erase(target_hash);
            m_fetch_rotation.clear_hash(target_hash);
            m_desired_pacer.record_success(target_hash);
            return;
        }
        stops = pool::download::build_stops(m_tracker.chain);
    }

    auto req_id = core::random::random_uint256();
    std::vector<uint256> hashes = { target_hash };

    // Track req_id → peer for selective cancellation on disconnect
    m_pending_share_reqs[req_id] = peer->addr();

    // p2pool: print 'Requesting parent share %s from %s'
    LOG_INFO << "[Pool] Requesting parent share "
             << target_hash.ToString().substr(0,16)
             << " from " << peer->addr().to_string()
             << " (parents=" << parents << " stops=" << stops.size() << ")";

    // weak_ptr prevents use-after-free if peer disconnects before reply
    std::weak_ptr<pool::Peer<ltc::Peer>> weak_peer = peer;
    auto peer_addr_for_log = peer->addr();

    request_shares(req_id, peer, hashes, parents, stops,
        [this, weak_peer, target_hash, peer_addr_for_log, req_id, chosen_key_val,
         advertiser_key, walk_depth,
         ask = open_share_ask(peer, target_hash)](ltc::ShareReplyData reply)
        {
            m_downloading_shares.erase(target_hash);
            m_pending_share_reqs.erase(req_id);

            if (reply.empty())
            {
                if (ask->counts)
                    m_share_record.request_failed(chosen_key_val, target_hash);
                // Empty reply = timeout, disconnect, or this peer had no
                // matching shares. #25(C): remember the (hash, peer) failure; the
                // head is abandoned only once the whole peer set has failed it
                // within 90 s (FetchFailureMemory::abandoned, unchanged).
                const double now = static_cast<double>(std::time(nullptr));
                {
                    std::lock_guard<std::mutex> g(m_fetch_failover_mtx);
                    m_fetch_failures.record(target_hash, chosen_key_val, now);
                }
                std::vector<NetService> connected;
                connected.reserve(m_peers.size());
                for (const auto& [nonce, p] : m_peers)
                    if (p) connected.push_back(p->addr());
                if (m_fetch_rotation.record_failure(target_hash, chosen_key_val, connected, now))
                {
                    // Already being fetched by another request, or already
                    // held (it arrived another way): nothing to ask for.
                    if (m_downloading_shares.count(target_hash))
                        return;
                    {
                        std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
                        if (lock.owns_lock() && m_chain && m_chain->contains(target_hash))
                        {
                            m_fetch_rotation.clear_hash(target_hash);
                            m_desired_pacer.record_success(target_hash);
                            return;
                        }
                    }
                    // A connected peer has not been asked for it yet: ask it
                    // now, no backoff. The peer that holds the share is often
                    // not the one that advertised it.
                    LOG_INFO << "[Pool] Share request empty for "
                             << target_hash.ToString().substr(0,16)
                             << " from " << peer_addr_for_log.to_string()
                             << " (asking an untried peer next)";
                    if (m_pending_desired.size() < DESIRED_QUEUE_MAX)
                    {
                        m_pending_desired.push_front(DesiredRequest{
                            advertiser_key.value_or(NetService{}), target_hash, walk_depth});
                        // Not from inside this callback: it also runs from
                        // error()/close_connection() cancelling a dropped
                        // peer's requests.
                        if (m_context)
                            schedule_desired_drain();
                        else
                            drain_pending_desired();
                    }
                    return;
                }
                // Every connected peer has failed it. Futility backoff (io
                // thread): damp THIS hash for a growing interval so a desired
                // set nobody can serve stops being re-requested at full rate
                // every think() cycle.
                m_desired_pacer.record_empty(target_hash, now);
                LOG_INFO << "[Pool] Share request empty for "
                         << target_hash.ToString().substr(0,16)
                         << " from " << peer_addr_for_log.to_string()
                         << " (every connected peer has failed it; backing off)";
                return;
            }

            // Success — this parent is fetchable again; clear its failure memory.
            {
                std::lock_guard<std::mutex> g(m_fetch_failover_mtx);
                m_fetch_failures.clear_hash(target_hash);
            }
            m_fetch_rotation.clear_hash(target_hash);
            m_desired_pacer.record_success(target_hash);

            auto& owned = *reply.m_owned;
            const std::size_t reply_count = owned.m_items.size();
            LOG_INFO << "[Pool] Received " << reply_count << " shares for download request";

            // Read the oldest share's parent BEFORE ownership moves out below.
            uint256 oldest_parent;
            owned.m_items.back().invoke([&](auto* obj) { oldest_parent = obj->m_prev_hash; });

            // Feed into processing pipeline. Ownership of the deserialised share
            // objects MOVES from the reply into the batch here: `data` frees
            // whatever the sharechain does not adopt, and clearing the reply's
            // vector (which holds raw pointers and has no destructor of its own)
            // keeps ~OwnedShares from freeing the same objects a second time.
            // Before this, a reply that was admitted leaked every duplicate and
            // every verify failure, and a reply that arrived after its 15 s
            // timeout — or after cancel() on disconnect — leaked in full.
            HandleSharesData data;
            data.m_ask = ask;
            for (size_t idx = 0; idx < owned.m_items.size(); ++idx)
            {
                if (idx < owned.m_raw_items.size())
                    data.add(owned.m_items[idx], {}, owned.m_raw_items[idx]);
                else
                    data.add(owned.m_items[idx], {});
            }
            owned.m_items.clear();
            const bool admitted = processing_shares(data, peer_addr_for_log);

            // ── Ancestor-walk bounds (RSS self-abort fix) ────────────────
            // 1. Do not recurse on a batch the ingest budget REFUSED. The old
            //    code queued the next hop unconditionally, and because the
            //    refused batch never reaches the chain, contains(oldest_parent)
            //    stays false — the walk re-requests the same segment forever
            //    while think() is busy. That treadmill is what kept the storm
            //    running long enough to hit the RSS limit.
            // 2. Stop at the pruning zone. The recursion had no depth bound at
            //    all: it walked to genesis, fetching shares that clean_tracker
            //    Step 3 drops as soon as they land, while think() itself already
            //    refuses to emit `desired` for that zone.
            // 3. Respect DESIRED_QUEUE_MAX, which the think() path at the IO
            //    phase enforces but this push bypassed.
            //
            // REWARD-SAFE: nothing here changes which shares are accepted. (1)
            // only declines to ASK for a parent this cycle — think() re-derives
            // `desired` every 5 s and asks again. (2) stops fetching shares
            // deeper than 2*chain_length+10 below a head, which are exactly the
            // shares drop-tails removes; the PPLNS window is chain_length, so
            // such a share can never enter a payout.
            if (!admitted)
                return;

            const std::uint64_t next_depth = walk_depth + reply_count;
            if (reply_should_ask_parent(oldest_parent))
            {
                if (!ltc::walk_may_continue(
                        next_depth,
                        static_cast<std::uint64_t>(m_tracker.m_params->chain_length)))
                {
                    LOG_INFO << "[Pool] ancestor walk depth cap: " << next_depth
                             << " >= " << (2 * m_tracker.m_params->chain_length + 10)
                             << " for " << oldest_parent.ToString().substr(0,16)
                             << " — leaving further backfill to think()";
                    return;
                }
                auto locked = weak_peer.lock();
                if (locked) {
                    // half-2: route the recursive re-request through the budgeted
                    // drain so backward chain-walk fan-out stays bounded on the io
                    // thread (same guard as the IO-phase desired drain).
                    if (m_pending_desired.size() >= DESIRED_QUEUE_MAX)
                        return;  // recomputed and re-queued next think() cycle
                    m_pending_desired.push_back(
                        DesiredRequest{locked->addr(), oldest_parent, next_depth});
                    drain_pending_desired();
                }
            }
        }
    );
}

void NodeImpl::drain_pending_desired()
{
    // IO thread only. Process up to DESIRED_REQUEST_BUDGET queued desired-share
    // requests per pass, then repost the remainder so the io_context pulse can
    // fire between chunks (half-2 of the boot io-freeze fix). Mirrors the
    // m_think_needs_continue chunk-yield-repost pattern already used by run_think.
    if (m_peers.empty()) {
        // No peers to ask; desired is recomputed next think(). Drop the queue
        // (matches the old `!m_peers.empty()` guard that skipped requesting).
        m_pending_desired.clear();
        return;
    }
    const double now = static_cast<double>(std::time(nullptr));
    std::size_t processed = 0;
    while (!m_pending_desired.empty() && processed < DESIRED_REQUEST_BUDGET) {
        auto entry = m_pending_desired.front();
        m_pending_desired.pop_front();
        // Futility backoff. A hash every connected peer has answered empty is
        // skipped until its backoff expires; unknown and healthy hashes, and
        // hashes some connected peer has not failed yet, are always eligible.
        // A skip does NOT consume budget -- it is a map lookup, and the point of
        // the pass is to reach the hashes that can still be served.
        if (!m_desired_pacer.eligible(entry.hash, now))
            continue;
        peer_ptr advertiser;
        for (auto& [nonce, p] : m_peers) {
            if (p && p->addr() == entry.addr) { advertiser = p; break; }
        }
        download_shares(advertiser, entry.hash, entry.depth);
        ++processed;
    }
    if (!m_pending_desired.empty())
        schedule_desired_drain();
}

void NodeImpl::schedule_desired_drain()
{
    // Space the next pass with a timer instead of reposting immediately. The
    // bare asio::post this replaces yielded to other handlers but imposed no
    // rate limit, so a desired set that keeps refilling (every reply empty) kept
    // the io thread at 98% CPU indefinitely. IO thread only.
    if (m_desired_drain_scheduled)
        return;
    if (!m_desired_drain_timer)
        m_desired_drain_timer = std::make_unique<boost::asio::steady_timer>(*m_context);
    m_desired_drain_scheduled = true;
    m_desired_drain_timer->expires_after(DESIRED_DRAIN_INTERVAL);
    m_desired_drain_timer->async_wait([this](const boost::system::error_code& ec) {
        m_desired_drain_scheduled = false;
        if (ec)  // cancelled at shutdown
            return;
        drain_pending_desired();
    });
}

void NodeImpl::load_persisted_shares()
{
    if (!m_storage || !m_storage->is_available())
        return;

    // Every stored share's own index record (absheight, verified), not the
    // height index: that one lost a height's main-chain share whenever a fork
    // share of the height was pruned, and a graceful stop skips its rebuild,
    // so a restart reloaded a fraction of the window in fragments and could
    // not reconnect its tip (persisted_reload.hpp). Reload every share in the
    // 2*CHAIN_LENGTH+10 absheights ending at the highest verified share, and
    // everything above it, in absheight order (parents before children).
    LOG_INFO << "[Pool] Scanning LevelDB share index for persisted shares...";
    auto t0 = std::chrono::steady_clock::now();
    std::vector<core::SharechainLevelDBStore::IndexEntry> entries;
    if (!m_storage->scan_share_index(entries))
    {
        LOG_ERROR << "[Pool] LevelDB share index scan failed — starting without persisted shares";
        return;
    }
    auto scan_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    if (entries.empty())
    {
        LOG_INFO << "No persisted shares found in LevelDB";
        return;
    }

    const uint64_t keep_per_head = m_tracker.m_params->chain_length * 2 + 10;
    const size_t total_in_db = entries.size();
    const ltc::ReloadWindow window = ltc::reload_window(entries, keep_per_head);
    const size_t first = static_cast<size_t>(
        std::lower_bound(entries.begin(), entries.end(), window.low,
                         [](const core::SharechainLevelDBStore::IndexEntry& e, uint64_t h) {
                             return e.height < h;
                         })
        - entries.begin());
    const size_t skip = first;   // entries below the window
    LOG_INFO << "[Pool] Share index scan: " << total_in_db << " shares, absheight "
             << entries.front().height << ".." << entries.back().height << " in " << scan_ms
             << "ms; reloading absheight >= " << window.low << " (anchor " << window.anchor
             << (window.anchored_on_verified ? ", highest verified" : ", highest stored; none verified")
             << ", window " << keep_per_head << "), " << skip << " older";

    const size_t to_load = total_in_db - skip;
    LOG_INFO << "[Pool] Loading shares from LevelDB: " << to_load << " shares to process...";
    int loaded = 0, skipped_contains = 0, skipped_load = 0, skipped_small = 0;
    std::vector<uint256> verified_hashes; // shares to pre-populate into verified
    for (size_t i = skip; i < total_in_db; ++i)
    {
        const auto& hash = entries[i].hash;
        std::vector<uint8_t> data;
        core::ShareMetadata meta;
        if (!m_storage->load_share(hash, data, meta)) {
            ++skipped_load;
            continue;
        }
        if (data.size() < 8) {
            ++skipped_small;
            continue;
        }

        try
        {
            // First 8 bytes = version (uint64_t LE), rest = packed share
            uint64_t ver;
            std::memcpy(&ver, data.data(), 8);

            std::vector<unsigned char> share_bytes(data.begin() + 8, data.end());
            PackStream ps(share_bytes);

            auto share = ltc::load_share(static_cast<int64_t>(ver), ps, ltc::restored_share_origin());
            // A stored share whose type number does not fit its timestamp
            // (the flag day): never into the tracker.
            if (const auto why = received_share_flag_day_problem(share); !why.empty()) {
                ++skipped_load;
                static int misfit_log = 0;
                if (misfit_log++ < 5)
                    LOG_WARNING << "[Pool] LevelDB share " << hash.GetHex().substr(0, 16) << " not loaded: " << why;
                share.destroy();
                continue;
            }
            // m_hash is not part of the serialized format — it's computed
            // during share_check validation.  Restore it from the LevelDB key.
            share.ACTION({ obj->m_hash = hash; });
            if (!m_chain->contains(share.hash()))
            {
                m_tracker.add(share);
                loaded++;

                // Restore or compute pow_hash on the index.
                // p2pool recomputes pow_hash on every load (data.py:1362).
                // We cache it in LevelDB to avoid scrypt, but recompute if missing.
                {
                    auto* idx = m_tracker.chain.get_index(share.hash());
                    if (idx) {
                        if (!meta.pow_hash.IsNull()) {
                            idx->pow_hash = meta.pow_hash;
                        } else {
                            // Recompute scrypt pow_hash (matching p2pool's __init__ behavior)
                            try {
                                g_last_pow_hash = uint256();
                                g_last_init_is_block = false;
                                uint256 computed_hash;
                                share.ACTION({ computed_hash = share_init_verify(*obj, *m_tracker.m_params, true); });
                                if (!g_last_pow_hash.IsNull())
                                    idx->pow_hash = g_last_pow_hash;
                                if (!computed_hash.IsNull() && computed_hash != hash) {
                                    static int hash_mismatch = 0;
                                    if (++hash_mismatch <= 3)
                                        LOG_WARNING << "pow_hash recompute: hash mismatch stored="
                                                    << hash.GetHex().substr(0,16)
                                                    << " computed=" << computed_hash.GetHex().substr(0,16);
                                }
                            } catch (...) {}
                        }
                    }
                }

                // p2pool known_verified: pre-populate verified tracker without re-verification.
                // Not verified again, so its block flag comes from its PoW hash and header
                // bits here, with no found-block event (the block was recorded when the
                // share was first verified; the found-block store survives the restart).
                if (meta.is_verified) {
                    if (auto* idx = m_tracker.chain.get_index(share.hash()))
                        share.ACTION({ core::restore_block_flag(*idx, *obj, idx->pow_hash); });
                    verified_hashes.push_back(share.hash());
                }

                if (loaded % 1000 == 0) {
                    size_t progress = i - skip + 1;
                    LOG_INFO << "[Pool] Loading shares: " << progress << "/" << to_load
                             << " (" << (100 * progress / to_load) << "%)";
                }
            } else {
                ++skipped_contains;
            }
        }
        catch (const std::exception& e)
        {
            LOG_WARNING << "Failed to load share " << hash.ToString()
                        << " from LevelDB: " << e.what();
        }
    }

    // Pre-populate verified chain from persisted known_verified set (p2pool node.py:190-192).
    // Shares are loaded by ascending height, so parent-before-child order is guaranteed.
    int pre_verified = 0;
    for (const auto& vh : verified_hashes) {
        if (m_tracker.chain.contains(vh) && !m_tracker.verified.contains(vh)) {
            try {
                auto& share_var = m_tracker.chain.get_share(vh);
                m_tracker.verified.add(share_var);
                ++pre_verified;
            } catch (...) {}
        }
    }
    if (pre_verified > 0)
        LOG_INFO << "[Pool] Pre-populated " << pre_verified << " verified shares from LevelDB";

    LOG_INFO << "[Pool] Loaded " << loaded << " shares from LevelDB storage"
             << " (DB total: " << total_in_db << ", window: " << keep_per_head
             << " absheights from " << window.low
             << ", skipped: load=" << skipped_load << " small=" << skipped_small
             << " dup=" << skipped_contains << ") in "
             << std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t0).count()
             << "ms";
    if (m_tracker.chain.size() > m_tracker.verified.size())
        m_share_record.loaded();

    // Prune the shares below the window (they are never reloaded, so nothing
    // else would ever remove them) — only below a VERIFIED anchor: an
    // unverified absheight is a peer's claim and never decides a deletion.
    if (skip > 0 && window.prune_below)
    {
        constexpr size_t PRUNE_CHUNK = 2000;   // one WriteBatch per chunk
        size_t pruned = 0;
        std::vector<uint256> chunk;
        chunk.reserve(PRUNE_CHUNK);
        for (size_t i = 0; i < skip; ++i)
        {
            chunk.push_back(entries[i].hash);
            if (chunk.size() == PRUNE_CHUNK || i + 1 == skip)
            {
                if (m_storage->remove_shares_batch(chunk))
                    pruned += chunk.size();
                chunk.clear();
            }
        }
        LOG_INFO << "[Pool] Pruned " << pruned << " old shares from LevelDB";
    }
    else if (skip > 0)
    {
        LOG_INFO << "[Pool] Kept " << skip << " shares below the reload window in LevelDB:"
                 << " no verified share anchors the window";
    }
}

void NodeImpl::flush_verified_to_leveldb()
{
    if (m_verified_flush_buf.empty() || !m_storage || !m_storage->is_available())
        return;
    // Persist pow_hash from tracker index alongside verified status
    std::vector<std::pair<uint256, uint256>> hash_pow_pairs;
    for (const auto& hash : m_verified_flush_buf) {
        uint256 pow;
        auto* idx = m_tracker.chain.get_index(hash);
        if (idx) pow = idx->pow_hash;
        hash_pow_pairs.emplace_back(hash, pow);
    }
    m_storage->mark_shares_verified_with_pow(hash_pow_pairs);
    m_verified_flush_buf.clear();
}

bool NodeImpl::stop_compute(std::chrono::milliseconds deadline)
{
    {
        // Held by a running call of the hook: this waits it out.
        std::lock_guard<std::mutex> lock(m_locked_best_hook_mutex);
        m_locked_best_hook = nullptr;
    }
    m_think_pool.stop();
    m_verify_pool.stop();
    auto joined = std::make_shared<std::promise<void>>();
    auto done = joined->get_future();
    std::thread joiner([this, joined]() {
        m_think_pool.join();
        m_verify_pool.join();
        joined->set_value();
    });
    if (done.wait_for(deadline) == std::future_status::ready) {
        joiner.join();
        return true;
    }
    joiner.detach();  // the caller exits without destroying the node
    LOG_ERROR << "[Pool] compute thread still running after "
              << std::chrono::duration_cast<std::chrono::milliseconds>(deadline).count() << " ms";
    return false;
}

void NodeImpl::shutdown()
{
    LOG_INFO << "[Pool] NodeImpl shutdown: flushing pending LevelDB buffers...";
    flush_verified_to_leveldb();
    if (!m_removal_flush_buf.empty() && m_storage && m_storage->is_available())
    {
        m_storage->remove_shares_batch(m_removal_flush_buf);
        m_removal_flush_buf.clear();
    }
    LOG_INFO << "[Pool] NodeImpl shutdown complete";
}

void NodeImpl::start_outbound_connections()
{
    // ── have_tx / losing_tx delta sweep ──────────────────────────────────
    // Started BEFORE the outbound-dialing early-return below: a node with
    // outbound dialing disabled still accepts inbound peers and must still
    // advertise its tx pool to them. Advert-only, no consensus state.
    if (m_context)
    {
        m_tx_advert_timer = std::make_unique<core::Timer>(m_context, true);
        m_tx_advert_timer->start(core::TX_ADVERT_INTERVAL_SECONDS,
                                 [this]() { advertise_known_txs(); });
        // Share version 3601 flag day: no peer below 3601 stays past it (a
        // timer of its own: on a quiet chain no think cycle runs).
        m_flag_day_timer = std::make_unique<core::Timer>(m_context, true);
        m_flag_day_timer->start(5, [this]() { disconnect_pre_3601_peers(); });
    }

    if (m_target_outbound_peers == 0)
    {
        LOG_INFO << "Outbound peer dialing disabled (target=0)";
        return;
    }

    // Try to connect to peers right away
    auto try_connect_peers = [this]() {
        size_t outbound = m_outbound_addrs.size();
        if (outbound >= m_target_outbound_peers || m_connections.size() >= m_max_peers)
            return;

        size_t needed = m_target_outbound_peers - outbound;
        // --offline: only the named peers; else the address store's best, a
        // few extra in case some are already connected.
        auto good_peers = m_outbound_named_only ? ltc::named_outbound_candidates(m_outbound_named)
                                                : get_good_peers(needed + 4);

        for (auto& ap : good_peers)
        {
            if (needed == 0)
                break;
            // Skip if already connected, already dialing, or banned
            if (m_connections.contains(ap.addr) || m_pending_outbound.contains(ap.addr) || is_banned(ap.addr))
                continue;
            // A node we already hold, or an address backed off (pool/peer_link_rule.hpp).
            if (::pool::link::dial_held(m_link_records, m_peers, ap.addr, std::time(nullptr)))
                continue;
            // A peer refused as too old for share version 3601: not redialed
            // for an hour (it is not banned).
            if (auto old = m_pre_3601_until.find(ap.addr);
                old != m_pre_3601_until.end() && old->second > std::chrono::steady_clock::now())
                continue;

            LOG_INFO << "[Pool] Dialing outbound peer " << ap.addr.to_string();
            m_pending_outbound.insert(ap.addr);
            core::Client::connect(ap.addr);
            --needed;
        }
    };

    // Initial burst
    try_connect_peers();

    // Periodic maintenance — every 30 seconds, check if we need more outbound peers
    m_connect_timer = std::make_unique<core::Timer>(m_context, true);
    m_connect_timer->start(30, try_connect_peers);
}

void NodeImpl::evict_caches_io_phase()
{
    // WAS prune_shares(). That function had NO CALL SITE anywhere in the tree
    // (git grep prune_shares: definition, declaration, three comments), so the
    // three cache_max_* operator knobs it implemented were inert and the caches
    // below grew for the life of the process — m_known_txs holds full
    // coin::Transaction objects fed straight from peers, m_shared_share_hashes
    // one uint256 per share ever broadcast.
    //
    // Its tail-drop loop is NOT resurrected: it duplicated clean_tracker Step 3
    // (which IS called, every 5 s) and running both would change pruning cadence.
    // Only the eviction survives, and it is now actually called — from the
    // clean_tracker IO-phase.
    //
    // IO-THREAD ONLY. m_known_txs is inserted into lock-free by remember_tx on
    // the io thread (node.hpp thread-discipline note); evicting from the compute
    // thread under the tracker lock — which is what the dead prune_shares would
    // have done — races that unlocked insert. Running here removes that race
    // instead of arming it. m_shared_share_hashes is likewise io-thread-only
    // (broadcast path).
    //
    // REWARD-SAFE: neither container is consensus state. m_shared_share_hashes
    // is a re-broadcast de-dup set; m_known_txs is the tx-forwarding pool whose
    // oldest-first bounded eviction shipped as reward-safe in #843 — this only
    // makes it execute. No share acceptance, PPLNS input or payout reads either.
    // Cache cleanup (kept from original)
    if (m_shared_share_hashes.size() > m_max_shared_hashes)
        m_shared_share_hashes.clear();
    // Recency-preserving bounded eviction (was: wholesale clear()). Dropping the
    // whole cache at once destroyed every forwardable tx byte, so a share relay
    // that referenced a just-dropped tx could no longer remember_tx-forward it
    // and the canonical peer disconnected with "referenced unknown transaction".
    // Evict oldest-first down to the cap, keeping the most-recently-learned txs.
    if (m_known_txs.size() > m_max_known_txs)
        core::evict_known_txs_to_cap(m_known_txs, m_known_txs_order, m_max_known_txs);

    // /p2p_stats gauges (observe-only): the SEND-side truth behind a peer
    // dashboard reporting TXPOOL=0 for us. Published here because this is the
    // periodic pass that already touches both containers. Relaxed
    // stores, no lock, no consensus/mint/payout state read or written.
    core::obs::p2p_stats().known_txs_size.store(
        m_known_txs.size(), std::memory_order_relaxed);
    core::obs::p2p_stats().known_txs_order_size.store(
        static_cast<std::int64_t>(m_known_txs_order.size()), std::memory_order_relaxed);
    core::obs::p2p_stats().known_txs_updated_at.store(
        static_cast<std::int64_t>(core::timestamp()), std::memory_order_relaxed);
    // NOTE: m_raw_share_cache is deliberately NOT touched here. Its primary
    // eviction is now the ShareChain on_removed hook (node.hpp
    // wire_chain_hooks), which fires on the COMPUTE thread under the exclusive
    // tracker lock, as does its size backstop in clean_tracker. Clearing it from
    // the io thread would race that erase.
}

// (old phases 5-7 removed — replaced by p2pool-style pruning above)

// ── think() watchdog (IO-thread timer; never touches m_tracker_mutex) ────
// Atomic deadline + generation counter so a late fire cannot report a newer
// cycle. Armed on dispatch (run_think / clean_tracker), disarmed in the
// corresponding IO-phase on normal completion. LOG-ONLY: it never releases
// the think slot (node.hpp, think()/clean watchdog).
void NodeImpl::arm_think_watchdog()
{
    if (!m_context)
        return;
    const auto started = std::chrono::steady_clock::now();
    m_think_deadline_ns.store(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            (started + m_think_watchdog_timeout).time_since_epoch()).count(),
        std::memory_order_relaxed);
    uint64_t gen = m_think_generation.fetch_add(1, std::memory_order_relaxed) + 1;

    if (!m_watchdog_timer)
        m_watchdog_timer = std::make_unique<boost::asio::steady_timer>(*m_context);
    wait_think_watchdog(gen, started, 0);
}

void NodeImpl::wait_think_watchdog(uint64_t gen, std::chrono::steady_clock::time_point started,
                                   unsigned report)
{
    m_watchdog_timer->expires_after(m_think_watchdog_timeout);
    m_watchdog_timer->async_wait([this, gen, started, report](const boost::system::error_code& ec) {
        if (ec) return;  // cancelled by disarm (normal completion)
        if (m_think_generation.load(std::memory_order_relaxed) != gen)
            return;  // a newer cycle armed since — not ours
        int64_t dl = m_think_deadline_ns.load(std::memory_order_relaxed);
        if (dl == 0)
            return;  // cycle completed in the gap before this fire
        const auto now = std::chrono::steady_clock::now();
        auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
            now.time_since_epoch()).count();
        if (now_ns < dl) {
            // Before the deadline: wait again, so a cycle that stays in
            // flight is still reported.
            wait_think_watchdog(gen, started, report);
            return;
        }

        LOG_ERROR << "[THINK-WATCHDOG] think()/clean cycle in flight for "
                  << std::chrono::duration_cast<std::chrono::milliseconds>(now - started).count()
                  << "ms (mark=" << m_think_watchdog_timeout.count() << "ms, report="
                  << (report + 1) << ", gen=" << gen
                  << ", pending_adds=" << m_pending_adds.size()
                  << ") — compute thread appears wedged under the tracker lock;"
                  << " the cycle keeps the think slot until it returns";
#ifndef _WIN32
        if (report == 0) {
            void* frames[64];
            int n = ::backtrace(frames, 64);
            char** syms = ::backtrace_symbols(frames, n);
            if (syms) {
                for (int i = 0; i < n; ++i)
                    LOG_ERROR << "[THINK-WATCHDOG] bt[" << i << "] " << syms[i];
                ::free(syms);
            }
        }
#else
        // Native backtrace is glibc-only (execinfo.h); on MSVC the timeout log
        // above plus pending_adds is the diagnostic.
#endif

        // Log-only: m_think_running stays with the cycle that owns it
        // (node.hpp, think()/clean watchdog). The same cycle is reported
        // again after another period for as long as it is in flight; its
        // epilogue's disarm cancels the wait.
        m_think_watchdog_fired.fetch_add(1, std::memory_order_relaxed);
        m_think_deadline_ns.store(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                (now + m_think_watchdog_timeout).time_since_epoch()).count(),
            std::memory_order_relaxed);
        try {
            wait_think_watchdog(gen, started, report + 1);
        } catch (const std::exception& e) {
            LOG_ERROR << "[THINK-WATCHDOG] re-arm failed: " << e.what();
        }
    });
}

void NodeImpl::disarm_think_watchdog()
{
    // Mark cycle complete: clears the deadline so a racing watchdog fire is a
    // no-op, and cancels the pending timer.
    m_think_deadline_ns.store(0, std::memory_order_relaxed);
    if (m_watchdog_timer)
        m_watchdog_timer->cancel();
}

void NodeImpl::abandon_cycle_dispatch(bool clean) noexcept
{
    // The cycle was never posted: no epilogue will release these.
    const bool rethink = ltc::think::release_think_slot(m_think_running, m_rethink_pending);
    if (clean)
        m_clean_running.store(false);
    // What was recorded is served first, in its own try: nothing after it
    // can drop the owed think.
    try {
        serve_owed_cycles(rethink);
    } catch (...) {
    }
    try {
        disarm_think_watchdog();
        LOG_ERROR << (clean ? "[CLEAN]" : "[ASYNC-THINK]")
                  << " dispatch failed — think slot released";
    } catch (...) {
    }
}

void NodeImpl::serve_owed_cycles(bool rethink)
{
    // The clean first, inline: it takes the free slot ahead of every queued
    // run_think(), so a stream of thinks cannot starve prune and the removal
    // flush. A think posted below finds the clean holding the slot and the
    // clean's release serves it. A clean whose dispatch throws has released
    // its flags (CycleDispatchGuard); the think is posted all the same.
    if (ltc::think::take_owed_clean(m_clean_owed)) {
        try {
            clean_tracker();
        } catch (const std::exception& e) {
            LOG_ERROR << "[CLEAN] owed clean failed to dispatch: " << e.what();
        } catch (...) {
            LOG_ERROR << "[CLEAN] owed clean failed to dispatch: unknown error";
        }
    }
    if (rethink)
        boost::asio::post(*m_context, [this]() { run_think(); });
}

ltc::SupersedeHint NodeImpl::gate_supersede_convergence(ltc::SupersedeHint hint)
{
    // Compute-thread only; caller holds the exclusive tracker lock.
    const auto now = std::chrono::steady_clock::now();

    // Expire old denylist entries so a segment whose parent later becomes
    // obtainable can be retried.
    for (auto it = m_supersede_denylist.begin(); it != m_supersede_denylist.end(); )
    {
        if (now - it->second >= SUPERSEDE_DENYLIST_TTL)
            it = m_supersede_denylist.erase(it);
        else
            ++it;
    }

    if (!hint.active)
        return hint;

    const uint256 seg = hint.target_segment_last;

    // Already proven unconvergeable and not yet expired — keep it suppressed so
    // the elevated-verify treadmill stays off and GC can reclaim the segment.
    if (m_supersede_denylist.count(seg))
    {
        static int dl_log = 0;
        if (dl_log++ % 20 == 0)
            LOG_INFO << "[SUPERSEDE] challenger segment " << seg.GetHex().substr(0, 16)
                     << " denylisted as unconvergeable (parent unobtainable) — hint"
                        " suppressed; normal argmax + GC continue";
        return ltc::SupersedeHint{};
    }

    // Forward-progress metric: the challenger's verified accumulated height. On a
    // genuinely converging fork this climbs every cycle as the elevated budget
    // verifies deeper; on an unrooted/unobtainable-parent fork it stays pinned.
    int32_t acc = 0;
    try { acc = m_tracker.verified.get_acc_height(hint.target_head); }
    catch (...) { acc = 0; }

    auto& prog = m_supersede_progress[seg];
    if (acc > prog.last_acc_height)
    {
        prog.last_acc_height = acc;
        prog.stall_cycles = 0;
    }
    else
    {
        ++prog.stall_cycles;
    }

    if (prog.stall_cycles >= SUPERSEDE_STALL_LIMIT)
    {
        LOG_WARNING << "[SUPERSEDE] challenger segment " << seg.GetHex().substr(0, 16)
                    << " made no verified-height progress in " << prog.stall_cycles
                    << " cycles (verified_acc_height stuck at " << acc
                    << "; missing parent unobtainable from all peers) — denylisting for "
                    << SUPERSEDE_DENYLIST_TTL.count()
                    << "m to break the elevated-verify treadmill and re-enable GC";
        m_supersede_denylist[seg] = now;
        m_supersede_progress.erase(seg);
        return ltc::SupersedeHint{};
    }
    return hint;
}

void NodeImpl::run_think()
{
    // Skip if a think() is already running on the compute thread.
    // The atomic flag serializes: only one think() in flight at a time.
    // A skipped request is remembered (m_rethink_pending) and the cycle that
    // holds the slot posts one run_think() from its epilogue: the slot is
    // still held after the compute thread released the tracker lock, so a
    // share minted or received in that window (notify_local_share,
    // processing_shares_phase2) was in the chain but never elected.
    if (!ltc::think::acquire_think_slot(m_think_running, m_rethink_pending)) {
        static int skip_log = 0;
        if (skip_log++ % 20 == 0)
            LOG_INFO << "[ASYNC-THINK] skipped — compute thread busy, re-think queued (skip_count="
                     << skip_log << ")";
        return;
    }

    // The slot is this cycle's. Until the post below succeeds the guard gives
    // it back on a throw; after that the IO-phase epilogue releases it.
    CycleDispatchGuard dispatch{*this, /*clean=*/false};

    // Arm the compute-thread watchdog for this think() cycle (disarmed in the
    // IO-phase on normal completion).
    arm_think_watchdog();
    LOG_INFO << "[ASYNC-THINK] dispatching to compute thread"
             << " pending_adds=" << m_pending_adds.size()
             << " peers=" << m_peers.size();

    // Capture block_rel_height fn by value for thread safety
    auto block_rel_height = m_block_rel_height_fn
        ? m_block_rel_height_fn
        : std::function<int32_t(uint256)>([](uint256) -> int32_t { return 0; });

    // ── Post think() to the dedicated compute thread ──────────────────────
    // The compute thread acquires m_tracker_mutex exclusively, guaranteeing
    // no concurrent IO-thread modifications to the tracker. The IO thread
    // uses try_to_lock for all tracker access — if the mutex is held, the
    // operation is deferred (shares queued, clean_tracker skipped). Network
    // I/O, keepalive timers, and stratum continue unimpeded.
    //
    // Previous attempt at threaded think() caused SIGSEGV because there was
    // NO synchronization — prune_shares freed shares while think traversed
    // them. The shared_mutex + try_to_lock pattern eliminates this race:
    // no mutations occur while the compute thread holds the exclusive lock.
    before_cycle_dispatch(/*clean=*/false);
    boost::asio::post(m_think_pool, [this, block_rel_height]() {
      m_compute_thread_id.store(std::this_thread::get_id(), std::memory_order_relaxed);

      // ── Compute thread: exclusive tracker access ──────────────────────
      // Collect results under the lock, then release before posting to IO.
      TrackerThinkResult result;
      bool best_changed = false;
      bool needs_continue = false;
      int64_t think_ms = 0;
      // The verified chain as this cycle leaves it, counted under the lock.
      // The IO phase reads these, never the live tracker: a stratum mint
      // changes the tracker under the exclusive lock from another thread
      // while the IO phase runs. Unset when the compute phase threw.
      struct VerifiedCounts { std::size_t size = 0, tails = 0, heads = 0; };
      std::optional<VerifiedCounts> verified_counts;

      try {
        auto lock_t0 = std::chrono::steady_clock::now();
        std::unique_lock lock(m_tracker_mutex);  // exclusive — IO defers
        auto lock_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - lock_t0).count();
        if (lock_ms > 10)
            LOG_INFO << "[ASYNC-THINK] mutex acquired after " << lock_ms << "ms wait";

        uint256 prev_block;
        uint32_t bits = 0;

        // Bootstrap mode: no verified chain yet → verify everything in one
        // pass with unlimited budget.  During bootstrap, stratum isn't serving
        // real work so no IO callbacks need the tracker lock.  Matches p2pool
        // where think() runs synchronously on the reactor during initial sync.
        bool bootstrap = m_tracker.verified.size() == 0;

        // Restart-reorg: detect a genuine higher-work fork the warm-loaded node
        // is stuck away from (see SupersedeHint). Skipped during bootstrap (empty
        // start already downloads to 2*CL+10 under the unlimited budget). No-op
        // on a healthy node whose persisted head already carries the most work.
        constexpr int SUPERSEDE_VERIFY_BUDGET = 400;  // bounded elevated per-tick verify
        ltc::SupersedeHint supersede = bootstrap
            ? ltc::SupersedeHint{}
            : m_tracker.compute_supersede_hint(m_best_share_hash, SUPERSEDE_VERIFY_BUDGET);
        // Tip-freeze fix: refuse to keep spending the elevated verify budget on a
        // challenger that never converges (missing parent unobtainable). Clears
        // the hint after SUPERSEDE_STALL_LIMIT cycles of zero verified-height
        // progress — breaking the treadmill and re-enabling GC of the zombie.
        supersede = gate_supersede_convergence(supersede);
        m_supersede_hint = supersede;
        uint256 prev_best_for_flip = m_best_share_hash;
        if (supersede.active) {
            LOG_WARNING << "[SUPERSEDE] restart-reorg trigger: incumbent="
                        << m_best_share_hash.GetHex().substr(0,16)
                        << " incumbent_verified_h="
                        << (m_tracker.verified.contains(m_best_share_hash)
                            ? m_tracker.verified.get_height(m_best_share_hash) : -1)
                        << " challenger=" << supersede.target_head.GetHex().substr(0,16)
                        << " challenger_chain_h="
                        << (m_tracker.chain.contains(supersede.target_head)
                            ? m_tracker.chain.get_height(supersede.target_head) : -1)
                        << " challenger_verified_h="
                        << m_tracker.verified.get_acc_height(supersede.target_head)
                        << " — challenger received work STRICTLY > incumbent verified work;"
                        << " granting bounded elevated verify budget + 2*CL+10 backfill";
        }

        LOG_INFO << "[ASYNC-THINK] compute: chain=" << m_tracker.chain.size()
                 << " verified=" << m_tracker.verified.size()
                 << " heads=" << m_tracker.chain.get_heads().size()
                 << " v_heads=" << m_tracker.verified.get_heads().size()
                 << (bootstrap ? " BOOTSTRAP" : "")
                 << (supersede.active ? " SUPERSEDE" : "");
        auto think_t0 = std::chrono::steady_clock::now();
        result = m_tracker.think(block_rel_height, prev_block, bits, bootstrap, supersede);
        think_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - think_t0).count();

        // Apply tracker-mutating results while still holding the lock:
        // - Ban list and download set are NodeImpl members (not tracker),
        //   but safe here since IO thread doesn't touch them during think.
        // - best_share update and top5_heads are consumed by IO-thread
        //   callbacks, so just record the values for the IO-thread phase.
        m_last_top5_heads = std::move(result.top5_heads);

        if (!result.best.IsNull()) {
            best_changed = (m_best_share_hash != result.best);
            m_best_share_hash = result.best;
        }

        // Restart-reorg: log the actual head flip once it happens, so the warm-
        // restart soak can be verified from logs. The flip is driven ENTIRELY by
        // the existing Phase-3 TailScore argmax — this only records it.
        if (best_changed && supersede.active && !result.best.IsNull()) {
            bool onto_challenger = false;
            try {
                onto_challenger =
                    (m_tracker.chain.get_last(result.best) == supersede.target_segment_last);
            } catch (...) {}
            if (onto_challenger)
                LOG_WARNING << "[SUPERSEDE] head FLIPPED to challenger chain: prev_best="
                            << prev_best_for_flip.GetHex().substr(0,16)
                            << " new_best=" << result.best.GetHex().substr(0,16)
                            << " new_verified_h="
                            << (m_tracker.verified.contains(result.best)
                                ? m_tracker.verified.get_height(result.best) : -1)
                            << " — converged onto the network highest-work chain";
        }

        // Publish lock-free snapshot for all IO-thread consumers
        publish_snapshot();
        note_store_examined(result.desired);

        needs_continue = m_tracker.m_think_needs_continue;

        // Flush verified hashes to LevelDB while lock is held
        flush_verified_to_leveldb();

        VerifiedCounts counts;
        counts.size = m_tracker.verified.size();
        if (result.best.IsNull()) {   // only the IO phase's warning needs these
            counts.tails = m_tracker.verified.get_tails().size();
            counts.heads = m_tracker.verified.get_heads().size();
        }
        verified_counts = counts;

        // Work refresh runs on the IO thread AFTER the lock is released.
        // It takes 1-5s (PPLNS + MM coinbase) — must NOT hold exclusive lock
        // or it blocks all shared_lock readers (handle_get_share, send_shares)
        // and kills peer connections.

      } catch (const std::exception& e) {
        LOG_ERROR << "run_think() failed on compute thread: " << e.what();
      } catch (...) {
        LOG_ERROR << "run_think() failed on compute thread: unknown error";
      }
      // ── Lock released here ────────────────────────────────────────────

      LOG_INFO << "[ASYNC-THINK] compute done in " << think_ms << "ms"
               << " best_changed=" << best_changed
               << " needs_continue=" << needs_continue
               << " bads=" << result.bad_peer_addresses.size()
               << " desired=" << result.desired.size();

      // ── Post IO-thread phase: work refresh + drain pending ────────────
      // These operations need the IO thread (send to peers, stratum notify).
      // The mutex is NOT held — IO thread can acquire it for drain_pending.
      boost::asio::post(*m_context, [this, result = std::move(result),
                                      best_changed, needs_continue,
                                      verified_counts]() {
        // Release the think slot once, on whichever path gets there first: a
        // second release could clear the slot of a cycle started since.
        bool slot_released = false;
        auto release_slot = [this, &slot_released]() -> bool {
            if (slot_released)
                return false;
            slot_released = true;
            return ltc::think::release_think_slot(m_think_running, m_rethink_pending);
        };
        // Whether this cycle owes a think (a skipped run_think(), or a
        // verification continuation). Decided inside the try, served after
        // it: nothing the serving throws can reach the catches below, whose
        // release_slot() reports nothing for a slot already released.
        bool rethink = false;
        try {
            // think() returned normally — disarm the watchdog for this cycle.
            disarm_think_watchdog();

            // Ban peers that provided invalid/unverifiable shares
            auto now = std::chrono::steady_clock::now();
            for (const auto& bad_addr : result.bad_peer_addresses) {
                if (bad_addr.port() == 0)
                    continue;
                LOG_WARNING << "run_think: banning peer " << bad_addr.to_string()
                            << " for unverifiable shares";
                m_ban_list[bad_addr] = now + m_ban_duration;
            }

            // Expire old bans
            for (auto it = m_ban_list.begin(); it != m_ban_list.end(); ) {
                if (it->second <= now) it = m_ban_list.erase(it);
                else ++it;
            }


            // Clear stale download set (p2pool node.py:108-141)
            m_downloading_shares.clear();

            // v36-0.24 #25(C): no per-think() fail-count reset. The old peer-blind
            // counter had to be cleared every cycle (else a tail parent that got 3
            // empty replies was blacklisted forever and the chain stuck below
            // CHAIN_LENGTH). The per-(hash,peer) failover memory ages out on its
            // 90s TTL instead, so a transiently-failed peer is retried on schedule
            // while a persistent black-hole stays skipped for that hash.
            {
                std::lock_guard<std::mutex> g(m_fetch_failover_mtx);
                m_fetch_failures.prune(static_cast<double>(std::time(nullptr)));
            }
            m_fetch_rotation.prune(static_cast<double>(std::time(nullptr)));
            // #1601: drop invalid-PoW scorer entries that have decayed to ~0, so
            // the misbehavior map stays bounded even under identity cycling.
            prune_pow_misbehavior();
            // Expire own-share re-broadcast hold-offs and stale push records.
            m_own_share_rejects.prune(reject_mark_now());
            // #1716 part B: apply the hourly canonical banscore forgiveness.
            run_forgiveness(std::chrono::steady_clock::now());
            // Keep the peer-key snapshot fresh for clean_tracker's parent_abandoned.
            refresh_peer_keys_snapshot();

            // Request desired shares. #25(C): pass the ADVERTISER (the peer whose
            // desired entry named the hash) so download_shares prefers it and fails
            // over to other peers instead of picking a fully random one.
            // half-2 boot io-freeze fix: queue the desired requests and drain
            // them in bounded passes instead of synchronously here. A large
            // persisted sharechain yields a huge result.desired; draining it all
            // in one go monopolizes the io thread and starves the io_context
            // pulse (main_ltc.cpp watchdog) -> abort during boot. result.desired
            // is recomputed authoritatively each think(), so replace the queue.
            m_pending_desired.clear();
            // Forget stale backoff entries so a hash that became servable is
            // retried (the backoff is a damper, never a permanent ban).
            m_desired_pacer.prune(static_cast<double>(std::time(nullptr)));
            if (!result.desired.empty()) {
                for (auto& [peer_addr, hash] : result.desired) {
                    if (m_pending_desired.size() >= DESIRED_QUEUE_MAX)
                        break;  // remainder is recomputed and re-queued next cycle
                    // depth 0: a think()-originated request starts a fresh walk.
                    m_pending_desired.push_back(DesiredRequest{peer_addr, hash, 0});
                }
                drain_pending_desired();
            }

            // Work refresh on IO thread — NO lock held. Takes 1-5s but doesn't
            // block shared_lock readers (handle_get_share, send_shares).
            // The tracker can change in this window (a stratum mint takes the
            // exclusive lock on another thread): this phase reads no tracker
            // member itself (the verified chain arrives in verified_counts,
            // taken under the lock); the functions it calls read the chain
            // under their own try-locks.
            if (best_changed) {
                // Peers first, then the miners' work. The oracle's broadcast
                // is a best_share_var watcher registered at P2P start
                // (p2pool node.py:240, main.py:376), ahead of the
                // WorkerBridge's new_work_event trigger (work.py:1099,
                // main.py:523): the new best share is queued to every peer
                // before any job is rebuilt (written at once on a socket with
                // nothing queued ahead of it).
                push_best_to_peers();
                LOG_INFO << "[ASYNC-THINK] IO-phase: best=" << m_best_share_hash.GetHex()
                         << " work refresh starting";
                auto wr_t0 = std::chrono::steady_clock::now();
                if (m_on_best_share_changed) m_on_best_share_changed();
                auto wr_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - wr_t0).count();
                LOG_INFO << "[ASYNC-THINK] IO-phase: work refresh done in " << wr_ms << "ms";
            } else if (result.best.IsNull()) {
                if (verified_counts)
                    LOG_WARNING << "[ASYNC-THINK] IO-phase: result.best is NULL — verified_tails="
                                << verified_counts->tails
                                << " verified_heads=" << verified_counts->heads;
                else
                    LOG_WARNING << "[ASYNC-THINK] IO-phase: result.best is NULL (compute phase failed)";
            }

            // ROOT-2: re-advertise our head so a peer that handshook while our
            // verified chain was empty can finally download it.  A best change
            // was pushed above, before the work refresh; additionally fire ONE
            // delayed re-advert when the verified chain first becomes non-empty
            // (covers peers that connected during the empty window and never
            // see a best-change event).
            if (m_verified_was_empty && verified_counts && verified_counts->size > 0) {
                m_verified_was_empty = false;
                if (!m_readvert_timer)
                    m_readvert_timer = std::make_unique<core::Timer>(m_context, false);
                m_readvert_timer->start(10, [this]() { readvertise_best_share(); });
                LOG_INFO << "[readvertise] verified chain populated — scheduled "
                            "10s re-advert (ROOT-2)";
            }

            // Drain share batches queued while think() held the mutex
            // The miners' solves that waited for the lock come first. The slot
            // is still held: the think they ask for is the one owed below.
            run_deferred_mint_drain();
            LOG_INFO << "[ASYNC-THINK] IO-phase: draining " << m_pending_adds.size()
                     << " pending batches, peers=" << m_peers.size();
            drain_pending_adds();
            publish_peer_info_snapshot();   // IO thread: keep uptime fresh

            // Clear flag AFTER drain — prevents new think() from starting
            // while deferred shares are still being added to the tracker.
            // The release reports whether a run_think() was skipped while
            // this cycle held the slot (a share minted or drained above):
            // serve it, once, or its election waits for some later trigger.
            // If verification budget was exhausted, schedule continuation.
            // The IO thread processes network I/O between verification batches.
            // One post serves both.
            const bool rethink_owed = release_slot();
            rethink = needs_continue || rethink_owed;
            LOG_INFO << "[ASYNC-THINK] cycle complete — IO thread free"
                     << (rethink_owed ? " (re-think queued)" : "");
        } catch (const std::exception& e) {
            LOG_ERROR << "run_think() IO phase failed: " << e.what();
            if (release_slot())
                rethink = true;
        } catch (...) {
            LOG_ERROR << "run_think() IO phase failed: unknown error";
            if (release_slot())
                rethink = true;
        }
        serve_owed_cycles(rethink);
      });
    });
    dispatch.posted = true;
}

void NodeImpl::run_deferred_mint_drain()
{
    if (!m_deferred_mint_drain)
        return;
    try {
        m_deferred_mint_drain();
    } catch (const std::exception& e) {
        LOG_ERROR << "[ShareCreate] drain failed: " << e.what();
    } catch (...) {
        LOG_ERROR << "[ShareCreate] drain failed: unknown error";
    }
}

// ── Drain pending share batches ─────────────────────────────────────────
// Called on the IO thread after think() releases m_tracker_mutex.
// Processes share batches that arrived while think was running.
void NodeImpl::drain_pending_adds()
{
    if (m_pending_adds.empty())
        return;

    // Take ownership of pending queue
    auto pending = std::move(m_pending_adds);
    m_pending_adds.clear();

    LOG_INFO << "[drain] Processing " << pending.size()
             << " deferred share batches";

    for (auto& batch : pending) {
        processing_shares_phase2(*batch.data, batch.addr);
    }
}

// ── Heartbeat logging ───────────────────────────────────────────────────
// p2pool-style status lines: chain height, local/pool hashrate, orphan/DOA.
// Runs on a separate 30s timer — diagnostic only, not consensus-critical.
// Previously ran inside run_think() blocking the IO thread on every share.
void NodeImpl::heartbeat_log()
{
    // Try shared lock — if think is running, skip this heartbeat
    std::shared_lock lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock())
        return;

    auto chain_sz  = m_tracker.chain.size();
    auto verified  = m_tracker.verified.size();
    auto peers     = m_peers.size();

    int incoming_peers = 0;
    for (auto& [nonce, peer] : m_peers) {
        if (peer && !m_outbound_addrs.contains(peer->addr()))
            ++incoming_peers;
    }

    int height = 0;
    if (!m_best_share_hash.IsNull()) {
        if (m_tracker.chain.contains(m_best_share_hash))
            height = m_tracker.chain.get_height(m_best_share_hash);
    }
    if (height == 0 && verified > 0)
        height = static_cast<int>(verified);

    // L1: chain status
    LOG_INFO << "c2pool: " << height << " shares in chain ("
             << verified << " verified/" << chain_sz << " total)"
             << " Peers: " << peers << " (" << incoming_peers << " incoming)";

    // L2: local hashrate
    uint32_t share_bits = 0;
    if (!m_best_share_hash.IsNull() && m_tracker.chain.contains(m_best_share_hash)) {
        m_tracker.chain.get(m_best_share_hash).share.invoke([&](auto* s) {
            share_bits = s->m_bits;
        });
    }
    if (m_local_rate_stats_fn) {
        auto stats = m_local_rate_stats_fn();
        std::ostringstream local_line;
        local_line << " Local: " << format_hashrate(stats.hashrate);
        if (stats.effective_dt > 0)
            local_line << " in last " << format_duration(stats.effective_dt);
        local_line << " Local dead on arrival: "
                   << format_binomial_conf(stats.dead_datums, stats.total_datums);
        if (stats.hashrate > 0 && share_bits != 0) {
            auto share_target = chain::bits_to_target(share_bits);
            auto share_aps = chain::target_to_average_attempts(share_target);
            double ets = static_cast<double>(share_aps.GetLow64()) / stats.hashrate;
            local_line << " Expected time to share: " << format_duration(ets);
        }
        LOG_INFO << local_line.str();
    } else if (m_local_hashrate_fn) {
        LOG_INFO << " Local: " << format_hashrate(m_local_hashrate_fn());
    }

    // L3: orphan/DOA/stale stats (chain walk — diagnostic only)
    int orphan_count = 0, doa_count = 0, total_recent = 0;
    uint256 walk_start = m_best_share_hash;
    if (walk_start.IsNull() || !m_tracker.chain.contains(walk_start)) {
        auto& vheads = m_tracker.verified.get_heads();
        if (!vheads.empty())
            walk_start = vheads.begin()->first;
    }
    if (!walk_start.IsNull() && m_tracker.chain.contains(walk_start)) {
        int window = std::min(height, static_cast<int>(
            std::min(size_t(3600) / m_tracker.m_params->share_period, size_t(height))));
        if (window > 0) {
            auto walkable = m_tracker.chain.get_height(walk_start);
            auto walk_n = std::min(window, walkable);
            if (walk_n > 0) {
                try {
                    auto view = m_tracker.chain.get_chain(walk_start, walk_n);
                    for (auto [hash, data] : view) {
                        data.share.invoke([&](auto* s) {
                            if (s->m_stale_info == ltc::StaleInfo::orphan) ++orphan_count;
                            else if (s->m_stale_info == ltc::StaleInfo::doa) ++doa_count;
                        });
                        ++total_recent;
                    }
                } catch (...) {}
            }
        }
    }
    double stale_prop = total_recent > 0
        ? static_cast<double>(orphan_count + doa_count) / total_recent : 0.0;

    {
        std::ostringstream shares_line;
        shares_line << " Shares: " << chain_sz
                    << " (" << orphan_count << " orphan, " << doa_count << " dead)"
                    << " Stale rate: " << format_binomial_conf(orphan_count + doa_count, total_recent)
                    << " Efficiency: " << format_binomial_conf_efficiency(orphan_count + doa_count, total_recent, stale_prop);

        if (m_current_pplns_fn) {
            auto outputs = m_current_pplns_fn();
            uint64_t my_payout = 0;
            std::set<std::string> local_scripts;
            if (!m_node_payout_script_hex.empty())
                local_scripts.insert(m_node_payout_script_hex);
            if (m_local_miner_scripts_fn) {
                for (const auto& s : m_local_miner_scripts_fn())
                    local_scripts.insert(s);
            }
            for (const auto& [script, amount] : outputs) {
                if (local_scripts.count(script))
                    my_payout += amount;
            }
            if (my_payout > 0) {
                double coins = static_cast<double>(my_payout) / 1e8;
                shares_line << " Current payout: (" << std::fixed << std::setprecision(4)
                            << coins << ")=" << coins << " tLTC";
            }
        }

        shares_line << " [heads=" << m_tracker.chain.get_heads().size()
                    << " v_heads=" << m_tracker.verified.get_heads().size()
                    << " rss=" << get_rss_mb() << "MB"
                    << " ingest=" << m_ingest_budget.shares() << "/" << MAX_INFLIGHT_SHARES
                    << " sh," << (m_ingest_budget.bytes() >> 20) << "/"
                    << (MAX_INFLIGHT_BYTES >> 20) << "MB"
                    << " rawcache=" << m_raw_share_cache.size() << "]";
        LOG_INFO << shares_line.str();
    }

    // L4: pool hashrate + ETB
    if (height > 2) {
        try {
            auto aps = m_tracker.get_pool_attempts_per_second(
                m_best_share_hash,
                std::min(height - 1, static_cast<int>(m_tracker.m_params->target_lookbehind)),
                /*min_work=*/false);
            double pool_hs = static_cast<double>(aps.GetLow64());
            double real_pool_hs = (stale_prop < 0.999 && pool_hs > 0)
                ? pool_hs / (1.0 - stale_prop) : pool_hs;
            double etb_secs = 0;
            uint32_t block_bits = 0;
            if (!m_best_share_hash.IsNull() && m_tracker.chain.contains(m_best_share_hash)) {
                m_tracker.chain.get(m_best_share_hash).share.invoke([&](auto* s) {
                    block_bits = s->m_min_header.m_bits;
                });
            }
            if (real_pool_hs > 0 && block_bits != 0) {
                auto block_target = chain::bits_to_target(block_bits);
                auto block_aps = chain::target_to_average_attempts(block_target);
                etb_secs = static_cast<double>(block_aps.GetLow64()) / real_pool_hs;
                if (block_aps.IsNull() && !block_target.IsNull())
                    etb_secs = 1e18;
            }
            LOG_INFO << " Pool: " << format_hashrate(real_pool_hs)
                     << " Stale rate: " << std::fixed << std::setprecision(1)
                     << (100.0 * stale_prop) << "% Expected time to block: "
                     << format_duration(etb_secs);
        } catch (...) {}
    }
}

// Periodic maintenance: eat stale heads, drop tails.
// C++ implementation of the p2pool clean_tracker() design (stale-head eating + tail dropping).
//
// Runs on the compute thread under exclusive lock — matching p2pool where
// clean_tracker + think() execute on the same reactor thread. Chain
// modifications (remove shares) MUST NOT happen concurrently with think().
void NodeImpl::clean_tracker()
{
    // Prevent concurrent clean_tracker (timer re-entry safety).
    if (m_clean_running.exchange(true))
        return;

    // A think() in flight keeps the slot: this clean is recorded
    // (m_clean_owed) and the think's epilogue runs one clean when it
    // releases, so a stream of thinks cannot starve the prune.
    // Taking the slot is one compare-exchange (it blocks think() re-entry
    // during clean); no run_think() can take it between a check and a store.
    // clean_tracker() and run_think() run on the io thread (kick_think()
    // posts the HTTP submit path's think there), as do the epilogues.
    if (!ltc::think::acquire_clean_slot(m_think_running, m_clean_owed)) {
        m_clean_running.store(false);
        return;
    }

    // Post the entire clean_tracker body to the compute thread.
    // This guarantees chain modifications happen under exclusive lock,
    // never concurrent with think() or IO-thread reads.

    // Both flags are this cycle's. Until the post below succeeds the guard
    // gives them back on a throw; after that the IO-phase epilogue does.
    CycleDispatchGuard dispatch{*this, /*clean=*/true};

    // clean_tracker runs think()+the removal walk under the same exclusive
    // lock — arm the watchdog here too (disarmed in this path's IO-phase).
    arm_think_watchdog();

    before_cycle_dispatch(/*clean=*/true);
    boost::asio::post(m_think_pool, [this]() {
      m_compute_thread_id.store(std::this_thread::get_id(), std::memory_order_relaxed);

      bool clean_best_changed = false;
      bool bootstrap = false;
      // The tip when this cycle took the lock, and after the last step that
      // set it. Step 1 and Step 4 both run think() and set the best share;
      // the change the miners must hear about is entry -> exit, wherever in
      // the cycle it happened (a Step-1 move used to be compared away).
      uint256 best_at_entry;
      uint256 best_at_exit;
      // v36-0.24 #25(B): the missing parents think() still wants (its `desired`
      // set), captured from Step-1's think() result and consulted by Step-2's head
      // GC so a head we are ACTIVELY downloading toward is not purged mid-catch-up.
      std::set<uint256> desired_parents;
      // Head GC: the dead heads of Step-1's own think() (the same result its
      // top-5 comes from), never run_think's.
      std::map<uint256, ltc::TrackerThinkResult::DeadHead> dead_heads;
      // [CLEAN] pass line: the exclusive hold, timed with steady_clock from the
      // lock taken to its release (the guard below is destroyed just before
      // the lock is, on every exit from the scope).
      ltc::CleanPassTiming pass_timing;
      bool pass_held = false;
      const auto pass_t0 = std::chrono::steady_clock::now();
      try {
        std::unique_lock lock(m_tracker_mutex);  // exclusive
        struct HoldTimer {
            ltc::CleanPassTiming& t;
            bool& held;
            std::chrono::steady_clock::time_point t0;
            std::chrono::steady_clock::time_point pass_t0;
            ~HoldTimer()
            {
                const auto now = std::chrono::steady_clock::now();
                t.held_us = std::chrono::duration_cast<std::chrono::microseconds>(now - t0).count();
                t.total_us = std::chrono::duration_cast<std::chrono::microseconds>(now - pass_t0).count();
                held = true;
            }
        } hold_timer{pass_timing, pass_held, std::chrono::steady_clock::now(), pass_t0};
        best_at_entry = best_at_exit = m_best_share_hash;

        // Step 1: Run think() inline (already holds the lock)
        {
            auto block_rel_height = m_block_rel_height_fn
                ? m_block_rel_height_fn
                : std::function<int32_t(uint256)>([](uint256) -> int32_t { return 0; });

            uint256 prev_block;
            uint32_t bits = 0;

            bootstrap = m_tracker.verified.size() == 0;
            // Restart-reorg hint (same detector as run_think). Recomputed here so
            // the Step-2/Step-3 GC exemptions below act on a current view, and so
            // Step-1 think() also advances the converging challenger.
            constexpr int SUPERSEDE_VERIFY_BUDGET = 400;
            m_supersede_hint = bootstrap
                ? ltc::SupersedeHint{}
                : gate_supersede_convergence(
                      m_tracker.compute_supersede_hint(m_best_share_hash, SUPERSEDE_VERIFY_BUDGET));
            LOG_INFO << "[CLEAN] think+clean starting on compute thread: chain="
                     << m_tracker.chain.size() << " verified=" << m_tracker.verified.size()
                     << (bootstrap ? " BOOTSTRAP" : "")
                     << (m_supersede_hint.active ? " SUPERSEDE" : "");
            auto think_t0 = std::chrono::steady_clock::now();
            auto result = m_tracker.think(block_rel_height, prev_block, bits, bootstrap,
                                          m_supersede_hint);
            auto think_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - think_t0).count();

            m_last_top5_heads = std::move(result.top5_heads);
            dead_heads = std::move(result.dead_heads);

            // #25(B): snapshot the parents think() still wants for Step-2's GC.
            for (const auto& [peer, hash] : result.desired)
                desired_parents.insert(hash);

            if (!result.best.IsNull()) {
                m_best_share_hash = result.best;
                best_at_exit = m_best_share_hash;
                // Same critical section as the decision: the merged payouts
                // for this best share are available before the prune below
                // (which can hold the lock for a long time).
                run_locked_best_hook();
            }

            flush_verified_to_leveldb();
            // Work refresh deferred to IO thread (after lock release)
        }

        // Steps 2-3: Prune (still holding exclusive lock)
        auto now_sec = static_cast<int64_t>(std::time(nullptr));
        auto CL = static_cast<int32_t>(m_tracker.m_params->chain_length);

    // Step 2: Eat stale heads (p2pool node.py:358-378)
    // Three guards protect useful heads:
    //   1. Top-5 scored heads (decorated_heads[-5:])
    //   2. Heads seen < 300s ago
    //   3. Unverified heads whose tail has recent child activity (< 120s)
    if (!m_last_top5_heads.empty())  // p2pool node.py:359: if decorated_heads:
    {
        // Build top-5 set for O(1) lookup
        std::set<uint256> top5_set(m_last_top5_heads.begin(), m_last_top5_heads.end());

        for (int iter = 0; iter < 1000; ++iter)
        {
            std::vector<uint256> to_remove;
            auto heads_copy = m_tracker.chain.get_heads();
            for (auto& [head_hash, tail_hash] : heads_copy)
            {
                if (!m_tracker.chain.contains(head_hash)) continue;

                // Assemble the retain/reap inputs for this head and delegate the
                // policy to ltc::head_retained() (p2pool node.py Node.clean_tracker
                // after the F2 (#23) + #25(B) convergence hotfixes). Extracting the
                // predicate into a pure header makes it KAT-testable; the guards
                // themselves are unchanged apart from the two ported fixes.
                ltc::HeadGcInput gc;
                gc.now = now_sec;

                // Guard 1: top-5 scored heads (p2pool node.py:363), unless dead
                // (head GC: Step-1 think's dead_heads).
                gc.in_top5 = top5_set.count(head_hash) != 0;
                gc.dead = m_head_gc_enabled && dead_heads.count(head_hash) != 0;

                // Guard 1b (c2pool restart-reorg): converging challenger segment.
                // Its verified height is below CHAIN_LENGTH so it is never in the
                // top-5; without this exemption its partial verification would be
                // eaten every ~300s and restarted forever. Matched by segment id.
                gc.in_supersede_segment = false;
                if (m_supersede_hint.active) {
                    try {
                        if (m_tracker.chain.get_last(head_hash) == m_supersede_hint.target_segment_last)
                            gc.in_supersede_segment = true;
                    } catch (...) {}
                }

                // Guard 2: head seen recently (p2pool node.py:366).
                auto* idx = m_tracker.chain.get_index(head_hash);
                gc.head_time_seen = idx ? idx->time_seen : 0;
                if (!idx) {
                    // No index => cannot evaluate freshness; keep (matches the old
                    // `!idx || ... continue` short-circuit) and move on.
                    continue;
                }

                gc.head_verified = m_tracker.verified.contains(head_hash);

                // Guard 3 (F2): frontier freshness — newest time_seen across
                // reverse[tail] (the oldest-downloaded shares). Evaluated
                // regardless of verification state after the fix.
                {
                    auto& rev = m_tracker.chain.get_reverse();
                    auto rev_it = rev.find(tail_hash);
                    if (rev_it != rev.end() && !rev_it->second.empty())
                    {
                        gc.frontier_present = true;
                        int64_t max_child_ts = 0;
                        for (const auto& child : rev_it->second)
                        {
                            auto* cidx = m_tracker.chain.get_index(child);
                            if (cidx && cidx->time_seen > max_child_ts)
                                max_child_ts = cidx->time_seen;
                        }
                        gc.frontier_max_time_seen = max_child_ts;
                    }
                }

                // Guard 2b (#25B): the node still wants this head's missing parent
                // (tail in `desired`) and the peer set has not collectively given
                // up on it (parent_fetch_abandoned takes m_fetch_failover_mtx).
                gc.tail_in_desired = desired_parents.count(tail_hash) != 0;
                gc.parent_abandoned = gc.tail_in_desired
                                      ? parent_fetch_abandoned(tail_hash)
                                      : false;

                if (ltc::head_retained(gc)) continue;

                if (gc.in_top5 && gc.dead) {
                    const auto& d = dead_heads.at(head_hash);
                    LOG_INFO << "[HEAD-GC] head=" << head_hash.GetHex().substr(0, 16)
                             << " work_below=" << d.work_below
                             << " age_ts=" << d.age_ts << "s age_seen=" << d.age_seen << "s"
                             << " (N=" << ltc::kHeadGcDepth << ", T=" << ltc::kHeadGcAge
                             << "): dead, not top-5 protected, removed";
                }
                to_remove.push_back(head_hash);
            }

            if (to_remove.empty()) break;

            size_t _dh_idx = 0;
            for (const auto& h : to_remove)
            {
                try {
                    // DIAG: per-remove marker so a freeze inside chain.contains()
                    // or verified.remove() leaves the last touched hash in the log.
                    std::fprintf(stderr,
                        "[drop-heads-PRE] drop_idx=%zu/%zu hash=%.16s "
                        "chain_size=%zu\n",
                        _dh_idx, to_remove.size(), h.GetHex().c_str(),
                        m_tracker.chain.size());
                    std::fflush(stderr);
                    ++_dh_idx;

                    if (m_tracker.verified.contains(h))
                        m_tracker.verified.remove(h, /*owns_data=*/false);
                    if (m_tracker.chain.contains(h))
                        m_tracker.chain.remove(h);
                } catch (...) {}
            }
        }
    }

    // Step 3: Drop tails — remove ALL children of qualifying tails.
    // C++ implementation of the p2pool tail-dropping step.
    // p2pool has NO best-chain protection — the 2*CHAIN_LENGTH+10 threshold
    // ensures only shares far beyond the PPLNS window are removed.
    // Each head's height is walked once per pass and then kept exact across
    // the removals (clean_drop_tails.hpp): same decisions, same order.
    // The supersede exemption is checked against the incumbent as Step 1
    // left it (m_best_share_hash after its think), not the one the hint was
    // taken with (drop_tails_hint, #2263).
    {
        const auto drop_t0 = std::chrono::steady_clock::now();
        const ltc::DropTailsResult dropped = ltc::drop_tails(
            m_tracker, ltc::drop_tails_hint(m_tracker, m_supersede_hint, m_best_share_hash), CL);
        pass_timing.drop_us = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - drop_t0).count();
        pass_timing.removed = dropped.total_dropped;
        pass_timing.layers = dropped.layers;
        pass_timing.cached = dropped.cached;
        if (dropped.cache_mismatch)
            LOG_ERROR << "[clean-drop-tails] head-height cache disagreed with a fresh walk:"
                      << " cache disabled, every later pass walks each height";
        if (dropped.total_dropped > 0)
            LOG_INFO << "[clean-drop-tails] dropped " << dropped.total_dropped << " shares"
                     << " chain_size=" << m_tracker.chain.size()
                     << " heads=" << m_tracker.chain.get_heads().size()
                     << " layers=" << dropped.layers;
    }

    // Step 4: re-score after pruning (inline, already holding lock)
    {
        auto block_rel_height = m_block_rel_height_fn
            ? m_block_rel_height_fn
            : std::function<int32_t(uint256)>([](uint256) -> int32_t { return 0; });
        uint256 prev_block;
        uint32_t bits = 0;
        // Restart-reorg: re-detect after pruning and pass the hint so the
        // re-score also advances/flips onto the challenger.
        constexpr int SUPERSEDE_VERIFY_BUDGET = 400;
        m_supersede_hint = bootstrap
            ? ltc::SupersedeHint{}
            : m_tracker.compute_supersede_hint(m_best_share_hash, SUPERSEDE_VERIFY_BUDGET);
        auto result = m_tracker.think(block_rel_height, prev_block, bits, bootstrap,
                                      m_supersede_hint);
        m_last_top5_heads = std::move(result.top5_heads);
        if (!result.best.IsNull()) {
            m_best_share_hash = result.best;
            best_at_exit = m_best_share_hash;
        }
        publish_snapshot();
        note_store_examined(result.desired);
        flush_verified_to_leveldb();
        // Work refresh deferred to IO thread (after lock release)
    }

    // Step 5: Flush pruned shares from LevelDB (p2pool main.py:269-270)
    if (!m_removal_flush_buf.empty() && m_storage && m_storage->is_available())
    {
        auto count = m_removal_flush_buf.size();
        if (m_storage->remove_shares_batch(m_removal_flush_buf))
            LOG_INFO << "[clean-leveldb] removed " << count << " pruned shares from LevelDB";
        else
            LOG_WARNING << "[clean-leveldb] batch remove failed, count=" << count;
        m_removal_flush_buf.clear();
    }

    // Step 5b: raw-share-cache size backstop (compute thread, exclusive lock).
    // The per-share erase in the on_removed hook is the primary bound and keeps
    // this cache proportional to chain membership; this is the belt-and-braces
    // ceiling for entries whose share never entered the chain at all. Kept on
    // the compute thread because the hook erases here too — a clear() from the
    // io thread would race it.
    // REWARD-SAFE: relay bytes only; send_shares and the LevelDB persist path
    // both fall back to pack(share) on a cache miss.
    if (m_raw_share_cache.size() > m_max_raw_shares)
    {
        LOG_INFO << "[clean] raw-share cache " << m_raw_share_cache.size()
                 << " > cap " << m_max_raw_shares << " — clearing (relay bytes only)";
        m_raw_share_cache.clear();
    }

    // Orphan/fork diagnostics — understand chain topology
    {
        auto& chain = m_tracker.chain;
        auto& verified = m_tracker.verified;
        size_t total_heads = chain.get_heads().size();
        size_t verified_heads = verified.get_heads().size();
        size_t total_tails = chain.get_tails().size();

        static int diag_count = 0;
        if (diag_count++ % 6 == 0) { // every 30s (5s * 6)
            LOG_INFO << "[FORK-DIAG] heads=" << total_heads
                     << " verified_heads=" << verified_heads
                     << " tails=" << total_tails
                     << " chain=" << chain.size()
                     << " verified=" << verified.size()
                     << " gap=" << (chain.size() - verified.size())
                     << " best_h=" << (m_best_share_hash.IsNull() ? 0
                         : (verified.contains(m_best_share_hash)
                            ? verified.get_height(m_best_share_hash) : -1))
                     << " chain_h=" << (m_best_share_hash.IsNull() ? 0
                         : (chain.contains(m_best_share_hash)
                            ? chain.get_height(m_best_share_hash) : -1))
                     << " best=" << (m_best_share_hash.IsNull()
                         ? std::string("null")
                         : m_best_share_hash.GetHex().substr(0, 16));
        }
    }

      } catch (const std::exception& e) {
        LOG_ERROR << "[CLEAN] failed on compute thread: " << e.what();
      } catch (...) {
        LOG_ERROR << "[CLEAN] failed on compute thread: unknown error";
      }
      // Lock released. One line per pass that held it: removed something, or
      // held it 1 ms or more (every hold of 100 ms or more is logged).
      if (pass_held && ltc::clean_pass_log_due(pass_timing))
          LOG_INFO << ltc::clean_pass_log_line(pass_timing);
      // Entry against exit: a best share Step 1 moved and Step 4 kept is a
      // change (it was compared Step 4 against Step 1 and never notified),
      // and one a later step threw past still is. Notified once, below.
      clean_best_changed = ltc::think::clean_cycle_best_changed(best_at_entry, best_at_exit);
      // Lock released — post work refresh + drain to IO thread.
      // Work refresh (1-5s) runs WITHOUT any lock so shared_lock readers
      // (handle_get_share, send_shares) are never blocked.
      const bool tails_dropped = pass_timing.removed > 0;
      boost::asio::post(*m_context, [this, clean_best_changed, tails_dropped]() {
        // The flags are released after the try, on every path: nothing else
        // releases a posted cycle's flags.
        try {
            disarm_think_watchdog();
            // Enforce the cache_max_* limits. This is the ONLY call site: the code
            // that used to do it (prune_shares) was never called at all.
            evict_caches_io_phase();
            // Peers learn the new best share the way they do after a think
            // (run_think's IO phase): re-push the head walk, before the work
            // refresh (the oracle's order, see run_think).
            if (clean_best_changed)
                push_best_to_peers();
            if (clean_best_changed && m_on_best_share_changed) {
                LOG_INFO << "[CLEAN] IO-phase: work refresh (best changed)";
                m_on_best_share_changed();
            } else if (tails_dropped && m_on_tails_dropped) {
                m_on_tails_dropped();
            }
            run_deferred_mint_drain();   // before the peers' batches, as after a think
            drain_pending_adds();
        } catch (const std::exception& e) {
            LOG_ERROR << "[CLEAN] IO phase failed: " << e.what();
        } catch (...) {
            LOG_ERROR << "[CLEAN] IO phase failed: unknown error";
        }
        // The clean cycle holds the think slot too: a run_think() skipped
        // during it (a mint, a peer batch) is served now.
        const bool rethink_owed = ltc::think::release_think_slot(m_think_running, m_rethink_pending);
        m_clean_running.store(false);
        if (rethink_owed)
            boost::asio::post(*m_context, [this]() { run_think(); });
      });
    }); // end of m_think_pool lambda
    dispatch.posted = true;
}



// ── Admin API implementation ──────────────────────────────────────────










nlohmann::json NodeImpl::admin_whitelist_add(const std::string& host, uint16_t port)
{
    if (host.empty() || port == 0)
        return {{"ok", false}, {"error", "host and port required"}};
    NetService addr(host, port);
    m_whitelist_ips.insert(host);
    m_whitelist_hosts.insert(addr);
    // Remove any existing ban for this host — whitelisting is an explicit override.
    m_ip_ban_list.erase(host);
    for (auto it = m_ban_list.begin(); it != m_ban_list.end(); ) {
        if (it->first.address() == host) it = m_ban_list.erase(it);
        else ++it;
    }
    save_whitelist_to_disk();
    LOG_INFO << "[Pool] Whitelisted " << addr.to_string();

    // Proactive dial: if not already connected, try immediately.
    if (!m_connections.contains(addr) && !m_pending_outbound.contains(addr)) {
        LOG_INFO << "[Pool] Dialing whitelisted peer " << addr.to_string();
        m_pending_outbound.insert(addr);
        core::Client::connect(addr);
    }
    return {{"ok", true}, {"action", "whitelist_add"},
            {"target", addr.to_string()},
            {"whitelist", build_whitelist_json(m_whitelist_hosts)}};
}


nlohmann::json NodeImpl::admin_list_peers() const
{
    auto arr = nlohmann::json::array();
    for (const auto& [addr, peer] : m_connections) {
        bool outbound = m_outbound_addrs.contains(addr);
        arr.push_back({
            {"host", addr.address()},
            {"port", addr.port()},
            {"outbound", outbound},
            {"whitelisted", is_whitelisted(addr)}
        });
    }
    return {{"ok", true}, {"peers", arr}};
}

nlohmann::json NodeImpl::admin_drop_peer(const std::string& ip)
{
    if (ip.empty())
        return {{"ok", false}, {"error", "ip required"}};
    std::vector<NetService> targets;
    for (const auto& [addr, peer] : m_connections)
        if (addr.address() == ip) targets.push_back(addr);
    for (const auto& addr : targets)
        close_connection(addr);
    LOG_INFO << "[Pool] Admin drop " << ip << " (" << targets.size() << " connections)";
    return {{"ok", true}, {"action", "drop"}, {"target", ip},
            {"dropped", targets.size()}};
}

nlohmann::json NodeImpl::admin_dial_peer(const std::string& host, uint16_t port)
{
    if (host.empty() || port == 0)
        return {{"ok", false}, {"error", "host and port required"}};
    NetService addr(host, port);
    m_link_records.pin(addr);   // an operator's peer: backoff cap 120 s
    if (m_connections.contains(addr))
        return {{"ok", true}, {"action", "dial"}, {"target", addr.to_string()},
                {"note", "already connected"}};
    if (m_pending_outbound.contains(addr))
        return {{"ok", true}, {"action", "dial"}, {"target", addr.to_string()},
                {"note", "dial already pending"}};
    m_pending_outbound.insert(addr);
    core::Client::connect(addr);
    return {{"ok", true}, {"action", "dial"}, {"target", addr.to_string()}};
}

void NodeImpl::set_rss_limit_mb(long mb)
{
    g_rss_limit_mb = mb;
}

} // namespace ltc