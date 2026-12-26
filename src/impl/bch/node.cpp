// SPDX-License-Identifier: AGPL-3.0-or-later
#include "node.hpp"
#include "known_txs_retention.hpp"  // bch::all_txs_backable / partition_backable / broadcast_and_mark (F2/F3)

#include "share_tx_refs.hpp"    // bch::new_tx_hashes -- uniform send-side probe (#905)
#include "clean_drop_tails.hpp"  // bch::drop_tails -- clean_tracker Step 3
#include "think_gate.hpp"        // bch::think -- think slot, re-think, clean best change

#include <core/common.hpp>
#include <core/log_text.hpp>
#include <core/hash.hpp>
#include <core/random.hpp>
#include <core/target_utils.hpp>
#include <sharechain/prepared_list.hpp>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <random>
#include <utility>

#ifndef _WIN32
#include <execinfo.h>  // backtrace() for think() watchdog stack dump (glibc-only)
#endif

// Static members for DensePPLNSWindow precomputed decay table
std::vector<uint64_t> bch::DensePPLNSWindow::s_decay_table;
uint64_t bch::DensePPLNSWindow::s_decay_per = 0;
bool bch::DensePPLNSWindow::s_table_initialized = false;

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

namespace bch
{

static uint64_t make_random_nonce()
{
    std::mt19937_64 rng(std::random_device{}());
    return rng();
}

void NodeImpl::send_ping(peer_ptr peer)
{
        auto rmsg = bch::message_ping::make_raw();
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
    const bool pinned = is_outbound && is_pinned(dialed);

    // Reject banned peers. A pinned peer we dialed is exempt, as python's
    // --p2pool-node connection (SingleClientFactory) never consults the bans.
    if (is_banned(addr) && !pinned)
    {
        // A name we dialed that landed on a banned endpoint takes its ban.
        if (is_outbound)
            ban_name_with(dialed, addr);
        LOG_INFO << "[Pool] Rejecting connection from banned peer " << addr.to_string();
        m_share_gate.dial_ended(dialed);
        socket->close();
        return;
    }

    // Our dial that landed on an endpoint which already has a link keeps that
    // link (pool/peer_link_rule.hpp landed_on_live_link).
    if (is_outbound && ::pool::link::landed_on_live_link(m_link_records, m_connections, m_peers, addr, dialed))
    {
        // A pin whose name resolves to that endpoint is served by the live
        // link, so maintain_pinned_peers does not dial it while the link
        // lives, and its delay is reset as for a refused pin dial.
        if (pinned)
            serve_pin(dialed, addr);
        LOG_INFO << "[Pool] Dial " << dialed.to_string() << " landed on " << addr.to_string()
                 << ", which already has a link: closed";
        m_share_gate.dial_ended(dialed);
        socket->close();
        return;
    }

    // Let BaseNode create the peer and set up the timeout timer
    base_t::connected(socket);
    m_share_gate.linked(dialed, addr);

    if (is_outbound)
        m_outbound_addrs.insert(addr);
    if (pinned)
        map_pin(addr, dialed);

    auto peer = m_connections[addr];
    // Links from some IPs get our version once they are kept
    // (pool/peer_link_rule.hpp version_waits).
    peer->m_version_waits = !is_outbound && m_link_records.version_waits(addr.address());
    if (!peer->m_version_waits)
        send_version(peer);
}

void NodeImpl::error(const message_error_type& err, const NetService& service, const std::source_location where)
{
    // One-link records (pool/peer_link_rule.hpp): an early end of our dial,
    // or a python link that ended unanswered.
    const auto link_nonce = ::pool::link::nonce_at(m_peers, service);
    ::pool::link::on_link_error(m_link_records, m_connections, m_peers, m_outbound_addrs, service,
                                err, std::time(nullptr));

    // If peer disconnected within 10s of us sending shares, those shares
    // were likely rejected (e.g. PoW-invalid).  Mark them so we don't
    // keep re-broadcasting the same bad share on every reconnection.
    {
        auto it = m_last_broadcast_to.find(service);
        if (it != m_last_broadcast_to.end()) {
            auto elapsed = std::chrono::steady_clock::now() - it->second.when;
            if (elapsed < std::chrono::seconds(10)) {
                for (const auto& h : it->second.hashes) {
                    if (m_rejected_share_hashes.insert(h).second) {
                        LOG_WARNING << "[Pool] Marking share " << h.GetHex()
                                    << " as rejected (peer " << service.to_string()
                                    << " disconnected " << std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count()
                                    << "ms after broadcast)";
                    }
                }
            }
            m_last_broadcast_to.erase(it);
        }
    }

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
    store_peer_count();

    // Clean outbound tracking before base removes the peer
    // m_pending_outbound stays: connected() took this link's own entry, and
    // one still under this address is another dial in flight to it.
    m_outbound_addrs.erase(service);
    publish_peer_info_snapshot();   // IO thread: refresh after peer removal
    // A pinned peer dropped: redial each pin it served with back-off (python
    // --p2pool-node), unless another live link of its node still serves it
    // (serve_pin).
    for (const auto& pin : pins_for(service))
        if (!pin_served_by_other(pin, service))
            schedule_pin_redial(pin, std::chrono::steady_clock::now());
    m_pin_live.erase(service);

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
    m_share_gate.left(service);

    ::pool::link::after_link_removed(m_link_records, m_peers, link_nonce, std::time(nullptr));
    base_t::error(err, service, where);
}

void NodeImpl::close_connection(const NetService& service)
{
    const auto link_nonce = ::pool::link::nonce_at(m_peers, service);
    // Same rejection tracking as error() — close_connection is another
    // path for peer disconnection.
    {
        auto it = m_last_broadcast_to.find(service);
        if (it != m_last_broadcast_to.end()) {
            auto elapsed = std::chrono::steady_clock::now() - it->second.when;
            if (elapsed < std::chrono::seconds(10)) {
                for (const auto& h : it->second.hashes)
                    m_rejected_share_hashes.insert(h);
            }
            m_last_broadcast_to.erase(it);
        }
    }

    // m_pending_outbound stays: connected() took this link's own entry, and
    // one still under this address is another dial in flight to it.
    m_outbound_addrs.erase(service);
    for (const auto& pin : pins_for(service))
        if (!pin_served_by_other(pin, service))
            schedule_pin_redial(pin, std::chrono::steady_clock::now());
    m_pin_live.erase(service);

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
    store_peer_count();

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
    m_share_gate.left(service);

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
    auto rmsg = bch::message_version::make_raw(
        bch::PoolConfig::ADVERTISED_PROTOCOL_VERSION,
        ::pool::link::OUR_SERVICES,         // services: c2pool + one-link rule (pool/peer_link_rule.hpp)
        addr_t{1, peer->addr()},              // addr_to (the remote)
        addr_t{1, NetService{"0.0.0.0", bch::PoolConfig::P2P_PORT}}, // addr_from (us)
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
        std::unique_ptr<bch::message_version> msg;
        msg = bch::message_version::make(rmsg->m_data);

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
        if (msg->m_version < bch::PoolConfig::MINIMUM_PROTOCOL_VERSION)
        {
            LOG_WARNING << "Peer " << msg->m_addr_from.m_endpoint.to_string()
                        << " protocol " << msg->m_version
                        << " < minimum " << bch::PoolConfig::MINIMUM_PROTOCOL_VERSION
                        << ", disconnecting";
            throw std::runtime_error("peer protocol too old");
        }

        // A node whose links to us end unacknowledged: we dial it instead
        // (pool/peer_link_rule.hpp take_over).
        if (::pool::link::take_over(m_link_records, m_peers, peer, msg->m_nonce, std::time(nullptr),
                                    [this](const NetService& a) { return m_connections.contains(a) || m_pending_outbound.contains(a); },
                                    [this](const NetService& a) { return !is_banned(a); },
                                    [this](const NetService& a) { begin_outbound_dial(a); }))
            return std::nullopt;

        // One link per peer node (pool/peer_link_rule.hpp). A python peer keeps
        // the old link, as p2pool p2p.py handle_version does; a c2pool peer with
        // the rule keeps the link dialed by the lower nonce (the new one when both
        // links run the same way); a c2pool peer without it keeps the new one.
        // A pin's link that gives way to another link of the same node leaves
        // the pin served by the link that stays, so the pin is connected and
        // its delay reset while that link lives (serve_pin).
        if (::pool::link::refuse_duplicate(m_link_records, m_peers, m_outbound_addrs, peer,
                                           m_nonce, msg->m_nonce, msg->m_services,
                                           [this, &peer](const NetService& a) {
                                               for (const auto& pin : pins_for(a))
                                                   serve_pin(pin, peer->addr());
                                               close_connection(a);
                                           })) {
            store_peer_count();   // refuse_duplicate may erase a stale entry
            if (auto kept = m_peers.find(msg->m_nonce); kept != m_peers.end() && kept->second)
                for (const auto& pin : pins_for(peer->addr()))
                    serve_pin(pin, kept->second->addr());
            return std::nullopt;
        }

        if (std::exchange(peer->m_version_waits, false))
            send_version(peer);

        peer->m_nonce = msg->m_nonce;
        m_peers[peer->m_nonce] = peer;
        store_peer_count();
        ::pool::link::on_handshake(m_link_records, m_outbound_addrs, peer, peer->m_nonce);
        publish_peer_info_snapshot();   // IO thread: refresh the display snapshot
        // Handshake done: a pinned peer's redial delay goes back to 1 s
        // (ReconnectingClientFactory.resetDelay from proto_connected).
        note_pin_handshake(peer->addr());

        // Request peers from the newly established connection
        {
            auto getaddrs_msg = bch::message_getaddrs::make_raw(8);
            peer->write(std::move(getaddrs_msg));
        }

        if (!msg->m_best_share.IsNull())
        {
            LOG_INFO << "Best share hash for " << msg->m_addr_from.m_endpoint.to_string()
                     << " = " << msg->m_best_share.ToString();

            // Read under a shared try-lock. Busy: treated as unknown;
            // download_shares' own try-lock then decides the request.
            if (!chain_contains_try(msg->m_best_share).value_or(false)) {
                // Start downloading shares we don't have
                m_share_gate.named(peer->addr(), msg->m_best_share);
                download_shares(peer, msg->m_best_share);
            } else {
                // p2pool: handle_share_hashes → handle_shares → set_best_share()
                // Even when the share is known, re-run think() to re-evaluate
                // best chain with the peer's perspective. Critical after restart:
                // shares loaded from LevelDB may have stale best_share selection.
                run_think();
            }
        }

        // Advertise ourselves to the peer. Canonical frstrtr/p2poolBCH
        // (6603b79) p2p.py:113 sendAdvertisement: `if
        // self.node.serverfactory.listen_port is not None`. A node whose
        // listen() bind failed (pool_entrypoint.hpp:214 logs and carries on,
        // then starts dialing out) has a closed acceptor, and the bare
        // core::Server::listen_port() throws bad_descriptor out of this
        // handler, dropping every peer (#925). No listener means nothing to
        // advertise: skip the addrme.
        if (auto our_listen_port = core::Server::listen_port_or_none())
        {
            auto addrme_msg = bch::message_addrme::make_raw(*our_listen_port);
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

        m_share_gate.handshake();   // after named(): its claim holds on from here
        return pool::PeerConnectionType::legacy;
}

void NodeImpl::processing_shares(HandleSharesData& data_ref, NetService addr)
{
    // Take ownership immediately so the caller can return/free its local.
    auto data = std::make_shared<HandleSharesData>(std::move(data_ref));
    size_t n = data->m_items.size();
    if (n == 0) return;

    // Phase 1 (thread pool, parallel): run share_init_verify() for each share.
    // share_init_verify() does SHA256d share PoW (BCH, NOT scrypt) — must NOT block io_context.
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
                            obj->m_hash = share_init_verify(*obj, true);
                            // Carry the PoW result WITH the share: the
                            // thread_local scratch set here (verify pool)
                            // is invisible to the compute thread that runs
                            // attempt_verify() later. Without this, peer
                            // shares meeting the block target were never
                            // reported (block-found + merged callbacks).
                            obj->m_pow_hash = g_last_pow_hash;
                        });
                    }
                    catch (const std::exception&)
                    {
                        // leave hash null — phase 2 will skip this share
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
}

// The LevelDB row of a share: its type number (8 bytes LE) and its bytes (the
// received ones when `raw` holds them under the same type number, else packed).
c2pool::storage::SharechainStorage::ShareBatchEntry NodeImpl::share_db_entry(ShareType& share,
                                                                             const chain::RawShare* raw)
{
    std::vector<uint8_t> bytes;
    if (raw && raw->type == share.version() && !raw->contents.m_data.empty())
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

// A share this node made (create_local_share) into LevelDB, as a received one
// is in processing_shares_phase2. The write reaches the OS before the call
// returns, so the share is there after any end of the process, whether a peer
// has it or not. Caller holds the tracker lock. Never throws: the share is
// broadcast whatever the store does.
bool NodeImpl::persist_local_share(const uint256& hash)
{
    try {
        if (!m_storage || !m_storage->is_available() || !m_chain || !m_chain->contains(hash))
            return false;
        auto& share = m_chain->get_share(hash);
        std::vector<c2pool::storage::SharechainStorage::ShareBatchEntry> one;
        one.push_back(share_db_entry(share, nullptr));
        return m_storage->store_shares_batch(one);
    } catch (const std::exception& e) {
        LOG_ERROR << "[Pool] local share " << hash.GetHex().substr(0, 16) << " not stored: " << e.what();
        return false;
    }
}

void NodeImpl::processing_shares_phase2(HandleSharesData& data, NetService addr)
{
    // Phase 2 (io_context thread): topological sort + chain insertion + LevelDB store.
    // All shared state (m_tracker, m_chain, m_raw_share_pending, m_storage) touched here.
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
            LOG_WARNING << "[ASYNC-DEFER] BACKPRESSURE: pending_adds at cap ("
                        << m_pending_adds.size() << "/" << MAX_PENDING_ADDS
                        << "), dropping batch of " << data.m_items.size()
                        << " shares from " << addr.to_string()
                        << " — think() may be wedged";
            // The request it answers ended without the share.
            if (data.m_ask)
                m_share_gate.failed(*data.m_ask);
            return;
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
    std::vector<ShareType> valid_shares;
    valid_shares.reserve(data.m_items.size());
    // The batch's original raw bytes, keyed by share OBJECT. The object the
    // chain adopts (Step 3) keeps them in m_raw_share_pending until it is
    // verified (node.hpp wire_chain_hooks); a duplicate by hash never replaces
    // them, and the rest are dropped with the batch.
    std::unordered_map<const void*, chain::RawShare> raw_by_object;
    for (size_t idx = 0; idx < data.m_items.size(); ++idx)
    {
        auto& share = data.m_items[idx];
        if (share.hash().IsNull())
            continue; // verification failed in phase 1

        if (idx < data.m_raw_items.size() && !data.m_raw_items[idx].contents.m_data.empty()
            && data.m_raw_items[idx].type == static_cast<uint64_t>(share.version()))
            raw_by_object.emplace(share_ptr_id(share), std::move(data.m_raw_items[idx]));
        valid_shares.push_back(share);
    }

    // Step 2: Topologically sort valid shares by hash/prev_hash linkage
    chain::PreparedList<uint256, ShareType> prepare_shares(valid_shares);
    std::vector<ShareType> shares = prepare_shares.build_list();

    // Step 3: Process sorted shares
    //
    // OWNERSHIP: `data` owns every ShareType in m_items until the sharechain
    // adopts it, and ~HandleSharesData frees whatever it still holds. The
    // hand-over is keyed by POINTER IDENTITY, never by hash: a duplicate
    // carries the hash of an object the chain owns but is another allocation.
    // The slot is released AT the hand-over, not in a sweep after the loop: a
    // throw further down (pack(share) can throw) would skip the sweep and the
    // destructor would free memory the sharechain owns.
    std::unordered_map<const void*, std::size_t> batch_slot;
    batch_slot.reserve(data.m_items.size());
    for (std::size_t bi = 0; bi < data.m_items.size(); ++bi)
        batch_slot.emplace(share_ptr_id(data.m_items[bi]), bi);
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
                // BCH divergence: plain pack(tx) -- no TX_WITH_WITNESS (no
                // witness on BCH). Matches protocol_actual.cpp/protocol_legacy.cpp
                // remember_tx hashing (plain pack(tx) -> Hash(span)).
                PackStream packed_tx = pack(new_tx);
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
            // Miner identity: pubkey_hash for v17/v33/v36, the address string for v34/v35
            std::string miner_hex;
            if constexpr (requires { obj->m_pubkey_hash; })
                miner_hex = obj->m_pubkey_hash.GetHex();
            else if constexpr (requires { obj->m_address; })
                for (unsigned char c : obj->m_address.m_data)
                    miner_hex.push_back((c >= 0x20 && c < 0x7f) ? static_cast<char>(c) : '?');
            LOG_INFO << "Received share: diff=" << std::scientific << std::setprecision(2) << diff
                     << " hash=" << obj->m_hash.GetHex()
                     << " miner=" << miner_hex;
        });

        m_tracker.add(share);

        // Adopted iff the chain now holds THIS allocation under that hash: null
        // the batch's slot so ~HandleSharesData leaves it to the chain, and
        // park its bytes in m_raw_share_pending until it is verified.
        {
            const void* adopted_id = share_ptr_id(share);
            if (m_tracker.chain.contains(share.hash()) &&
                share_ptr_id(m_tracker.chain.get_share(share.hash())) == adopted_id)
            {
                if (auto slot = batch_slot.find(adopted_id); slot != batch_slot.end())
                    share_release(data.m_items[slot->second]);
                if (auto raw = raw_by_object.find(adopted_id); raw != raw_by_object.end())
                    m_raw_share_pending[share.hash()] = std::move(raw->second);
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
            auto raw_it = m_raw_share_pending.find(share.hash());
            db_batch.push_back(share_db_entry(
                share, raw_it != m_raw_share_pending.end() ? &raw_it->second : nullptr));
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

    // The share gate: what came in, and whether the share asked for did.
    m_share_gate.stored(addr, new_count > 0, data.m_ask, m_tracker.chain);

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

std::vector<bch::ShareType> NodeImpl::handle_get_share(std::vector<uint256> hashes, uint64_t parents, std::vector<uint256> stops, NetService peer_addr)
{
    // try_to_lock per the architectural rule (node.hpp:67) — IO thread MUST
    // never block on m_tracker_mutex. With a blocking shared_lock here, a
    // compute thread holding the exclusive lock for a long think+clean cycle
    // on a wedged chain (~30+s) blocks an incoming SHAREREQ on the IO thread,
    // the io_context stops answering, the watchdog fires after 30s, and
    // systemd restarts the node.
    //
    // Empty reply does NOT cause peer disconnect — p2pool's downloader
    // (node.py:120) picks a random peer per request and retries; an empty
    // hit just shifts to a different peer next iteration.
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock())
    {
        static int defer_log = 0;
        if (defer_log++ % 50 == 0)
            LOG_INFO << "[handle_get_share] tracker busy — returning empty to "
                     << peer_addr.to_string()
                     << " (peer will retry against another peer)";
        return {};
    }

    parents = std::min(parents, (uint64_t)1000/hashes.size());
	std::vector<bch::ShareType> shares;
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
			if (m_rejected_share_hashes.count(hash))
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

std::vector<uint256> NodeImpl::send_shares(peer_ptr peer,
                                           const std::vector<uint256>& share_hashes)
{
    // Returns the hashes of the shares actually WRITTEN to this peer (F2). The
    // caller marks only those as broadcast, so a share skipped here — by the
    // try_to_lock miss below or by the F3 tx-completeness gate — is re-offered
    // on the next broadcast instead of being silently dropped forever.
    // try_to_lock per the architectural rule (node.hpp:67) — see freeze
    // analysis in handle_get_share above.  If we can't acquire NOW, skip
    // this batch.  The shares are still in our chain; the next broadcast
    // cycle (or the next think() result) picks them up.
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock())
    {
        static int defer_log = 0;
        if (defer_log++ % 50 == 0)
            LOG_INFO << "[send_shares] tracker busy — skipping send to "
                     << peer->addr().to_string() << " (will retry next cycle)";
        return {};
    }

    // Collect shares that exist in our chain (skip rejected)
    std::vector<ShareType> shares;
    for (const auto& hash : share_hashes)
    {
        if (!m_chain->contains(hash))
            continue;
        if (m_rejected_share_hashes.count(hash))
            continue;
        // Retrieve the share via get_chain(hash, 1) — first element is the share itself
        for (auto [h, data] : m_chain->get_chain(hash, 1))
        {
            shares.push_back(data.share);
            break;
        }
    }

    if (shares.empty())
        return {};

    // --- F3 tx-completeness broadcast gate --------------------------------
    // A share whose referenced new-tx BYTES we do not hold cannot be backed by
    // the remember_tx forward below, and canonical p2pool drops the connection
    // on "referenced unknown transaction" (p2p.py) — which isolates us from the
    // sharechain and orphans our shares. Shares pulled via sharereply arrive
    // WITHOUT their tx bytes, so this is reachable in normal operation.
    //
    // Gate on the BYTES in m_known_txs, not on the peer's have_tx advert: that
    // advert can be stale (the peer may have dropped the tx) and sending
    // hash-only for a tx the peer no longer holds is exactly the disconnect.
    // m_remote_txs is used ONLY below to choose the hash-vs-bytes encoding.
    //
    // CONSENSUS-NEUTRAL: this decides only WHETHER we broadcast. Share bytes,
    // minting and payout are untouched; a skipped share stays in our chain and
    // is re-offered once its txs arrive (send_shares reports it as unsent, so
    // broadcast_share leaves it un-marked).
    {
        const size_t skipped_incomplete = partition_backable(
            shares, m_known_txs, [](ShareType& share) {
                std::vector<uint256> hashes;
                share.invoke([&](auto* obj) {
                    // #880: route through the bch::new_tx_hashes SSOT (#913)
                    // instead of the dead flat probe -- v17/v33 nest the list in
                    // m_tx_info, v34+ carry none. The old probe was FALSE for
                    // every variant, so this F3 gate never withheld a share.
                    if (const auto* new_txs = bch::new_tx_hashes(obj))
                        hashes.assign(new_txs->begin(), new_txs->end());
                });
                return hashes;
            });
        if (skipped_incomplete > 0)
        {
            static int skip_log = 0;
            if (skip_log++ % 20 == 0)
                LOG_INFO << "[send_shares] skipped " << skipped_incomplete
                         << " share(s) whose new-tx bytes we do not hold "
                            "(downloaded via sharereply / evicted) to "
                         << peer->addr().to_string()
                         << " — avoids canonical 'unknown transaction' disconnect";
        }
        if (shares.empty())
            return {};
    }

    // Each share's new-tx hashes. Route through the accessor instead of probing
    // obj->m_new_transaction_hashes directly (as this used to). That flat probe
    // is FALSE for every BCH variant -- v17/v33 nest the list inside m_tx_info,
    // v34+ carry no list -- so this whole forwarding block was unreachable and
    // BCH forwarded no tx bytes (#905). new_tx_hashes() returns the nested list
    // for v17/v33 and nullptr for v34+ (nothing to forward), never a silent skip.
    std::vector<std::vector<uint256>> per_share_refs;
    per_share_refs.reserve(shares.size());
    for (auto& share : shares)
    {
        std::vector<uint256> refs;
        share.invoke([&](auto* obj) {
            if (const auto* new_txs = bch::new_tx_hashes(obj))
                refs.assign(new_txs->begin(), new_txs->end());
        });
        per_share_refs.push_back(std::move(refs));
    }

    // Per-peer remembered-tx cap, send side: the remember_tx below stays under
    // the receiver's MAX_REMEMBERED_TXS_SIZE (100 + packed size per tx). Shares
    // past the longest prefix that fits stay unsent this round.
    {
        const std::size_t fits = bch::remember_cap_prefix(
            per_share_refs, bch::Peer::MAX_REMEMBERED_TXS_SIZE,
            [&](const uint256& th) {
                return !peer->m_remote_txs.count(th) && !peer->m_remembered_txs.count(th);
            },
            [&](const uint256& th) -> std::int64_t {
                auto it = m_known_txs.find(th);
                if (it == m_known_txs.end())
                    return 0;
                return bch::Peer::remembered_tx_charge(static_cast<std::int64_t>(
                    pack(it->second).size()));
            });
        if (fits < shares.size())
        {
            LOG_WARNING << "[send_shares] withholding " << (shares.size() - fits)
                        << " share(s) from " << peer->addr().to_string()
                        << ": their txs would reach the peer's remembered-tx cap ("
                        << bch::Peer::MAX_REMEMBERED_TXS_SIZE << " bytes)";
            shares.erase(shares.begin() + static_cast<std::ptrdiff_t>(fits), shares.end());
            per_share_refs.erase(per_share_refs.begin() + static_cast<std::ptrdiff_t>(fits),
                                 per_share_refs.end());
            if (shares.empty())
                return {};
        }
    }

    // Collect transactions that the peer doesn't know about
    std::set<uint256> needed_txs;
    for (const auto& refs : per_share_refs)
        for (const auto& th : refs)
            if (!peer->m_remote_txs.count(th) &&
                !peer->m_remembered_txs.count(th))
                needed_txs.insert(th);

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
                    ++missing;  // unreachable after the gate above — see below
            }
        }

        // Defence in depth: the gate should already have removed every share
        // with an unheld tx, so this must stay at zero. If it ever fires, the
        // gate's view of the referenced hashes disagrees with needed_txs and
        // the peer may drop these shares — make that loud rather than silent.
        if (missing > 0)
            LOG_WARNING << "[send_shares] " << missing << " referenced tx(s) not in "
                           "m_known_txs after the completeness gate — peer may drop "
                           "these shares (share/tx hash accounting mismatch?)";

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
        if (it != m_raw_share_cache.end())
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

    // F2: report exactly which shares reached this peer.
    std::vector<uint256> sent;
    sent.reserve(shares.size());
    for (auto& share : shares)
        sent.push_back(share.hash());
    return sent;
}

void NodeImpl::broadcast_share(const uint256& share_hash)
{
    // try_to_lock per the architectural rule (node.hpp:67) — see freeze
    // analysis in handle_get_share above.  If think+clean holds the
    // exclusive lock right now, defer this broadcast: the share is still
    // in our chain; the next local share creation, the next think cycle,
    // or the next peer-driven SHAREREQ will pick it up.  Blocking here
    // was a contributing freeze trigger (called from local-share creation
    // and from the share-add hot path).
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock())
    {
        static int defer_log = 0;
        if (defer_log++ % 50 == 0)
            LOG_INFO << "[broadcast_share] tracker busy — deferring broadcast of "
                     << share_hash.GetHex().substr(0, 16)
                     << " (next cycle will pick it up)";
        return;
    }

    // Walk the chain back from share_hash, collecting un-broadcast shares.
    //
    // F2: do NOT mark them shared here. send_shares can abandon the whole batch
    // — the tx-completeness gate skipped it, its tracker try_to_lock missed, or
    // there are zero peers — and a share marked before that never gets another
    // chance: the next walk breaks on the first marked hash, so the tip is
    // permanently withheld from the sharechain and its PPLNS credit is lost.
    // We mark only what actually reached >= 1 peer, below.
    std::vector<uint256> to_send;
    int32_t height = m_chain->get_height(share_hash);
    int32_t walk = std::min(height, 5);

    for (auto [hash, data] : m_chain->get_chain(share_hash, walk))
    {
        if (m_shared_share_hashes.count(hash))
            break;
        if (m_rejected_share_hashes.count(hash))
            continue; // skip shares previously rejected by peers
        to_send.push_back(hash);
    }

    if (to_send.empty())
        return;

    auto now = std::chrono::steady_clock::now();
    broadcast_and_mark(m_shared_share_hashes, m_peers, to_send, [&](peer_ptr& peer) {
        std::vector<uint256> sent = send_shares(peer, to_send);
        // Record what we ACTUALLY wrote, not what we offered: a peer that drops
        // within 10s marks this record's hashes rejected, and a rejected hash is
        // never re-broadcast. Blaming a share we withheld would turn a transient
        // gate skip into permanent loss.
        if (!sent.empty())
            m_last_broadcast_to[peer->addr()] = {sent, now};
        return sent;
    });
}

void NodeImpl::notify_local_share(const uint256& share_hash)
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
    // This IO-thread section holds the lock EXCLUSIVELY without being the
    // compute thread: nothing it fires (m_on_share_verified, m_on_block_found)
    // may call best_share_hash(), advertised_best_share() or read_tracker()
    // -- their shared try-lock of a mutex this thread holds is refused (and
    // undefined). Pass the tracker down instead.
    {
        std::unique_lock lock(m_tracker_mutex, std::try_to_lock);
        if (lock.owns_lock() && m_tracker.chain.contains(share_hash)) {
            m_tracker.attempt_verify(share_hash);
            // The verified set may have grown: publish the election under
            // this lock, so a reader that finds the lock busy (the think
            // posted below) gets it. m_snapshot_mutex is a leaf.
            (void)best_share_hash_and_publish();
        }
    }

    // Trigger async think() — will pick up the local share through scoring.
    run_think();
}

uint256 NodeImpl::best_share_hash()
{
    // Reader discipline (m_tracker_mutex, node.hpp): never block, never read
    // the tracker unlocked. The compute thread already holds the lock.
    if (is_compute_thread())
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

uint256 NodeImpl::best_share_hash(const std::shared_lock<std::shared_mutex>& held)
{
    if (!held.owns_lock() || held.mutex() != &m_tracker_mutex)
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

    // No verified chain yet. With a peer connected the answer is null: an
    // unverified head is not built on. Null alone stops nothing: a job built
    // on it starts a new chain. Whether such a job is built, and a share made
    // of it, is the share gate's question (share_gate_inputs(),
    // core/share_gate.hpp).
    //
    // With no peer connected the tallest stored head is the best share. An
    // empty store answers null: the node's first share starts a chain.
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

// Head advertised to peers in the version handshake and re-advertisement ONLY.
// Unlike best_share_hash() -- which is verified-only and collapses to ZERO once
// peers exist so work/template never builds on a MAX_TARGET head -- this returns
// our tallest RAW chain head.  Root-2: on a fresh (--genesis) node the verified
// set is empty at handshake, so best_share_hash() advertised ZERO and the peer
// never issued download_shares() for our shares.  Advertising the raw head makes
// a connecting peer always learn we have a chain and pull it, while work/template
// stays on the verified head via best_share_hash().
uint256 NodeImpl::advertised_best_share()
{
    // m_best_share_hash and the raw chain are the tracker's: read them like
    // any reader (the compute thread holds the lock; elsewhere a shared
    // try-lock). Busy: the last verified best share published under the lock
    // (ZERO if none); the re-advert timer and the next best-share change push
    // the head once the lock is free.
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::defer_lock);
    if (!is_compute_thread() && !lock.try_lock())
        return published_best_share();

    // Prefer think()s current best (verified or not) -- our canonical head.
    if (!m_best_share_hash.IsNull())
        return m_best_share_hash;

    // Otherwise the tallest raw chain head (mirrors the genesis fallback above).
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
        if (!best.IsNull())
            return best;
    }

    // True genesis: no shares at all yet -- advertise ZERO exactly as before.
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
    // This is the ltc/dgb-style de-dup-bypass re-advert (ltc/node.cpp,
    // dgb/node.cpp).  The prior BCH readvertise_best() delegated to
    // broadcast_share, whose walk breaks on the first hash already in
    // m_shared_share_hashes, so a head share already accepted by some OTHER peer
    // stayed masked and the re-advert never reached a freshly-handshook peer.
    // Walking the head directly closes that gap.
    uint256 head = advertised_best_share();
    if (head.IsNull() || head == uint256::ZERO)
        return;

    // Same try_to_lock discipline as broadcast_share (node.hpp:67): never block
    // the IO thread on the tracker mutex.  If think() holds it now, the next
    // trigger (best-change or the timer) retries.
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock())
        return;

    if (!m_chain->contains(head))
        return;

    std::vector<uint256> to_send;
    int32_t height = m_chain->get_height(head);
    int32_t walk = std::min(height, 5);
    for (auto [hash, data] : m_chain->get_chain(head, walk)) {
        if (m_rejected_share_hashes.count(hash))
            continue; // never re-broadcast peer-rejected shares
        to_send.push_back(hash);
    }
    if (to_send.empty())
        return;

    // Advertise-only path: deliberately ignores the de-dup set, so nothing is
    // marked here.  Record only what was ACTUALLY written (F2) — a share the
    // tx-completeness gate withheld must not be blamed for a later peer drop,
    // which would mark it rejected and make the walk above `continue` past it
    // forever.
    auto now = std::chrono::steady_clock::now();
    for (auto& [nonce, peer] : m_peers) {
        std::vector<uint256> sent = send_shares(peer, to_send);
        if (!sent.empty())
            m_last_broadcast_to[peer->addr()] = {sent, now};
    }
    LOG_INFO << "[readvertise] re-pushed " << to_send.size()
             << " head share(s) to " << m_peers.size() << " peer(s) (ROOT-2)";
}

core::share_gate::Inputs NodeImpl::share_gate_inputs()
{
    return m_share_gate.inputs(m_peer_count.load(std::memory_order_relaxed), [this] { return best_share_hash(); });
}

core::share_gate::Inputs NodeImpl::share_gate_inputs(const std::unique_lock<std::shared_mutex>& held)
{
    if (!held.owns_lock() || held.mutex() != &m_tracker_mutex)
        return share_gate_inputs();
    return m_share_gate.inputs(m_peer_count.load(std::memory_order_relaxed),
                               [this] { return best_share_hash_and_publish(); });
}

void NodeImpl::ask_waited_shares()
{
    m_share_gate.ask_again([this](const std::optional<NetService>& named_by, const uint256& hash) {
        peer_ptr peer;
        if (named_by) {
            for (const auto& [nonce, p] : m_peers)
                if (p && p->addr() == *named_by) {
                    peer = p;
                    break;
                }
            if (!peer)
                return;
        }
        // The gate counts its own failures; the cycle's fail count is for
        // think()'s requests.
        m_download_fail_count.erase(hash);
        download_shares(nullptr, hash, peer);
    });
}

void NodeImpl::download_shares(peer_ptr /*unused_peer*/, const uint256& target_hash, peer_ptr named_by)
{
    // download_shares(): C++ implementation of the p2pool share-download loop.
    //
    // Key differences from old c2pool implementation:
    // 1. RANDOM peer selection (not the reporting peer)
    // 2. RANDOM parent count 0-499 (not fixed 500)
    // 3. STOPS list: known heads + their 10th parents (not empty)
    // 4. Log format: "Requesting parent share XXXX from IP:PORT"

    // Already downloading this hash — avoid duplicate requests
    if (m_downloading_shares.count(target_hash))
        return;

    // Stop requesting hashes that have returned empty too many times —
    // the share is pruned from the network. p2pool uses reactive desired_var
    // + sleep(1) backoff; we use explicit failure counting.
    if (m_download_fail_count[target_hash] >= MAX_EMPTY_RETRIES) {
        static int fail_log = 0;
        if (fail_log++ % 20 == 0)
            LOG_INFO << "[Pool] Skipping permanently failed hash "
                     << target_hash.ToString().substr(0,16)
                     << " (failed " << m_download_fail_count[target_hash] << " times)";
        return;
    }

    m_downloading_shares.insert(target_hash);

    // p2pool: if len(self.peers) == 0: sleep(1); continue
    if (m_peers.empty()) {
        m_downloading_shares.erase(target_hash);
        return;
    }

    // p2pool: peer = random.choice(self.peers.values())
    auto peer_it = m_peers.begin();
    if (m_peers.size() > 1) {
        std::advance(peer_it, core::random::random_uint256().GetLow64() % m_peers.size());
    }
    const peer_ptr peer = named_by ? std::move(named_by) : peer_it->second;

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
    //
    // The heads and their parents are the tracker's: read them under a
    // shared try-lock (think() and clean_tracker erase heads under the
    // exclusive lock). Busy: the step is deferred (counted, the hash queued
    // for the next IO phase of think() / clean_tracker()).
    // pool::download::build_stops is the same walk: heads, the 10th parent,
    // 100 stops.
    std::vector<uint256> stops;
    {
        std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
        if (!lock.owns_lock()) {
            m_downloading_shares.erase(target_hash);
            defer_tracker_busy(target_hash);
            return;
        }
        // A share already held is not requested (handle_version and the
        // reply continuation ask when their own read found the tracker busy).
        if (m_tracker.chain.contains(target_hash)) {
            m_downloading_shares.erase(target_hash);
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
    std::weak_ptr<pool::Peer<bch::Peer>> weak_peer = peer;
    auto peer_addr_for_log = peer->addr();

    request_shares(req_id, peer, hashes, parents, stops,
        [this, weak_peer, target_hash, peer_addr_for_log, req_id,
         ask = m_share_gate.open(peer_addr_for_log, target_hash)](bch::ShareReplyData reply)
        {
            m_downloading_shares.erase(target_hash);
            m_pending_share_reqs.erase(req_id);

            if (reply.empty())
            {
                // Empty reply = timeout or peer had no matching shares.
                m_share_gate.failed(*ask);
                // Track failures — stop requesting after MAX_EMPTY_RETRIES.
                auto& fail_cnt = m_download_fail_count[target_hash];
                ++fail_cnt;
                LOG_INFO << "[Pool] Share request empty for "
                         << target_hash.ToString().substr(0,16)
                         << " from " << peer_addr_for_log.to_string()
                         << " (fail " << fail_cnt << "/" << MAX_EMPTY_RETRIES << ")";
                return;
            }

            // Success — clear failure count for this hash
            m_download_fail_count.erase(target_hash);

            auto& owned = *reply.m_owned;
            LOG_INFO << "[Pool] Received " << owned.m_items.size() << " shares for download request";

            // The oldest share's parent, read before ownership moves below.
            uint256 oldest_parent;
            owned.m_items.back().invoke([&](auto* obj) { oldest_parent = obj->m_prev_hash; });

            // Feed into processing pipeline. Ownership MOVES from the reply to
            // the batch one share at a time, and `data` frees what the
            // sharechain does not adopt. The reply gives each share up just
            // before the batch takes it; the batch's vectors are reserved, so
            // the take (add()'s first step) cannot throw. A throw anywhere in
            // the loop therefore leaves every share with one owner.
            HandleSharesData data;
            data.m_ask = ask;
            data.m_items.reserve(owned.m_items.size());
            data.m_raw_items.reserve(owned.m_items.size());
            for (size_t idx = 0; idx < owned.m_items.size(); ++idx)
            {
                ShareType share = owned.m_items[idx];
                share_release(owned.m_items[idx]);
                if (idx < owned.m_raw_items.size())
                    data.add(share, {}, owned.m_raw_items[idx]);
                else
                    data.add(share, {});
            }
            processing_shares(data, peer_addr_for_log);

            // If the oldest share's parent is unknown, keep fetching.

            // Read under a shared try-lock; busy: treated as unknown
            // (download_shares' own try-lock decides the request).
            if (!oldest_parent.IsNull() && !chain_contains_try(oldest_parent).value_or(false))
            {
                auto locked = weak_peer.lock();
                if (locked)
                    download_shares(locked, oldest_parent);
            }
        }
    );
}

std::optional<bool> NodeImpl::chain_contains_try(const uint256& hash)
{
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock())
        return std::nullopt;
    return m_chain->contains(hash);
}

void NodeImpl::defer_tracker_busy(const uint256& hash)
{
    const uint64_t busy = ++m_download_busy_deferrals;
    // A hash parked again keeps its slot; a new one goes to the back, and at
    // the cap the oldest is dropped (the policy of every lane's retry queue).
    if (m_download_retry_pending.insert(hash).second) {
        m_download_retry_order.push_back(hash);
        if (m_download_retry_order.size() > kDownloadRetryPendingCap) {
            m_download_retry_pending.erase(m_download_retry_order.front());
            m_download_retry_order.pop_front();
            ++m_download_retry_dropped;
        }
    }
    if (busy % 100 == 1)
        LOG_INFO << "[Pool] download step deferred (tracker busy): deferrals=" << busy
                 << " queued=" << m_download_retry_order.size()
                 << " dropped=" << m_download_retry_dropped;
}

void NodeImpl::run_download_retries()
{
    if (m_download_retry_order.empty() || m_peers.empty())
        return;   // no peers: keep the queue (p2pool: no peers, sleep and retry)
    std::vector<uint256> todo;
    {
        std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
        if (!lock.owns_lock()) {
            ++m_download_busy_deferrals;
            return;   // keep the queue for the next IO phase
        }
        for (const auto& h : m_download_retry_order)   // oldest first
            if (!m_chain->contains(h))
                todo.push_back(h);
    }
    m_download_retry_order.clear();
    m_download_retry_pending.clear();
    for (const auto& h : todo)
        download_shares(nullptr, h);   // picks a random peer itself
}

void NodeImpl::load_persisted_shares()
{
    if (!m_storage || !m_storage->is_available())
        return;

    // load_sharechain iterates the height index and loads each share.
    // Limit to keep_per_head shares to avoid loading unbounded history
    // into memory (LevelDB is never pruned, so it accumulates forever).
    LOG_INFO << "[Pool] Scanning LevelDB height index for persisted shares...";
    auto t0 = std::chrono::steady_clock::now();
    auto all_hashes = m_storage->get_shares_by_height_range(0, UINT64_MAX);
    auto scan_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    {
        std::set<uint256> unique(all_hashes.begin(), all_hashes.end());
        LOG_INFO << "[Pool] Height index scan: " << all_hashes.size() << " entries ("
                 << unique.size() << " unique) in " << scan_ms << "ms";
    }
    if (all_hashes.empty())
    {
        LOG_INFO << "No persisted shares found in LevelDB";
        return;
    }

    const size_t keep_per_head = PoolConfig::chain_length() * 2 + 10;
    const size_t total_in_db = all_hashes.size();

    // Only load the most recent shares (highest height = end of vector)
    size_t skip = 0;
    if (total_in_db > keep_per_head)
    {
        skip = total_in_db - keep_per_head;
        LOG_INFO << "[Pool] LevelDB has " << total_in_db << " shares, loading only newest "
                 << keep_per_head << " (skipping " << skip << " old shares)";
    }

    const size_t to_load = total_in_db - skip;
    LOG_INFO << "[Pool] Loading shares from LevelDB: " << to_load << " shares to process...";
    int loaded = 0, skipped_contains = 0, skipped_load = 0, skipped_small = 0, skipped_address = 0;
    std::vector<uint256> verified_hashes; // shares to pre-populate into verified
    for (size_t i = skip; i < total_in_db; ++i)
    {
        const auto& hash = all_hashes[i];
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

            auto share = bch::load_share(static_cast<int64_t>(ver), ps, NetService{"database", 0});
            // m_hash is not part of the serialized format — it's computed
            // during share_check validation.  Restore it from the LevelDB key.
            share.ACTION({ obj->m_hash = hash; });
            // v34/v35: python cannot load a share whose address it cannot turn
            // into a script (Share.__init__ raises), so neither do we. This drops
            // e.g. shares an older build minted with a Litecoin-format address.
            bool bad_address = false;
            share.ACTION({
                if constexpr (requires { obj->m_address; }) {
                    try { (void)get_share_script(obj); }
                    catch (const V35AddressError&) { bad_address = true; }
                }
            });
            if (bad_address) {
                ++skipped_address;
                continue;
            }
            if (!m_chain->contains(share.hash()))
            {
                m_tracker.add(share);
                loaded++;

                // Restore or compute pow_hash on the index.
                // p2pool recomputes pow_hash on every load (data.py:1362).
                // We cache it in LevelDB to avoid recompute, but recompute if missing.
                {
                    auto* idx = m_tracker.chain.get_index(share.hash());
                    if (idx) {
                        if (!meta.pow_hash.IsNull()) {
                            idx->pow_hash = meta.pow_hash;
                        } else {
                            // Recompute SHA256d pow_hash (matching p2pool's __init__ behavior)
                            try {
                                g_last_pow_hash = uint256();
                                g_last_init_is_block = false;
                                uint256 computed_hash;
                                share.ACTION({ computed_hash = share_init_verify(*obj, true); });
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

                // p2pool known_verified: pre-populate verified tracker without re-verification
                if (meta.is_verified)
                    verified_hashes.push_back(share.hash());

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
             << " (DB total: " << total_in_db << ", limit: " << keep_per_head
             << ", skipped: load=" << skipped_load << " small=" << skipped_small
             << " dup=" << skipped_contains << " bad_address=" << skipped_address << ")";

    // Prune old shares from LevelDB that we skipped
    if (skip > 0)
    {
        size_t pruned = 0;
        for (size_t i = 0; i < skip; ++i)
        {
            if (m_storage->remove_share(all_hashes[i]))
                ++pruned;
        }
        LOG_INFO << "[Pool] Pruned " << pruned << " old shares from LevelDB";
    }
    m_share_gate.loaded(m_tracker.chain, m_tracker.verified.size());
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

void NodeImpl::stop_for_teardown()
{
    if (m_torn_down)
        return;
    m_torn_down = true;

    // Compute side first: stop() lets a running think()/verify task finish and
    // drops the queued ones, join() waits for it. Only then is nothing left
    // that can call the callbacks below, so clearing them is race-free.
    m_think_pool.stop();
    m_verify_pool.stop();
    m_think_pool.join();
    m_verify_pool.join();

    // Callbacks into objects the entrypoint owns (the embedded daemon behind
    // the won-block sink, the stratum work refresh). The node must not reach
    // them once the entrypoint starts destroying them.
    m_block_broadcaster = nullptr;
    clear_found_block_recorder();
    m_tracker.m_on_block_found = nullptr;
    m_on_best_share_changed = nullptr;
    m_on_bestblock = nullptr;

    shutdown();   // flush the LevelDB buffers while the node is quiet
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
    }

    // Pinned peers (--sharechain-addnode): dialed at once, kept connected and
    // redialed with back-off from a 1 s check, independent of the outbound
    // target below (python --p2pool-node, a SingleClientFactory per address).
    if (!m_pinned_peers.empty() && m_context)
    {
        maintain_pinned_peers(std::chrono::steady_clock::now());
        m_pin_timer = std::make_unique<core::Timer>(m_context, true);
        m_pin_timer->start(1, [this]() { maintain_pinned_peers(std::chrono::steady_clock::now()); });
    }

    // An empty share store waits for the first of the peers dialed here, the
    // pins included (pool::StartHold): a dial takes the connect timeout at
    // most, a silent link the handshake timeout.
    const auto first_round = [this]() {
        m_share_gate.first_round(m_pending_outbound,
                                 core::DIAL_CONNECT_TIMEOUT + std::chrono::seconds(NEW_PEER_TIMEOUT_TIME));
    };

    if (m_target_outbound_peers == 0)
    {
        LOG_INFO << "Outbound peer dialing disabled (target=0)";
        first_round();
        return;
    }

    // Try to connect to peers right away
    auto try_connect_peers = [this]() {
        size_t outbound = m_outbound_addrs.size();
        if (outbound >= m_target_outbound_peers || m_connections.size() >= m_max_peers)
            return;

        size_t needed = m_target_outbound_peers - outbound;
        auto good_peers = get_good_peers(needed + 4);  // ask for a few extra in case some are already connected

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

            LOG_INFO << "[Pool] Dialing outbound peer " << ap.addr.to_string();
            begin_outbound_dial(ap.addr);
            --needed;
        }
    };

    // Initial burst
    try_connect_peers();
    first_round();

    // Periodic maintenance — every 30 seconds, check if we need more outbound peers
    m_connect_timer = std::make_unique<core::Timer>(m_context, true);
    m_connect_timer->start(30, try_connect_peers);
}

// ── think() watchdog (IO-thread timer; never touches m_tracker_mutex) ────
// Atomic deadline + generation counter so a late fire cannot report a newer
// cycle. Armed on dispatch (run_think / clean_tracker), disarmed in the
// corresponding IO phase on normal completion. LOG-ONLY: it never releases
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
            return;  // a newer cycle armed since: not ours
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

        // Log + best-effort backtrace of the current (IO) thread on the first
        // report of a cycle. The compute thread's stack cannot be unwound
        // from here; the timing and the last [ASYNC-THINK] logs locate it.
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
    if (m_watchdog_timer) {
        m_watchdog_timer->cancel();
    }
}

void NodeImpl::abandon_cycle_dispatch(bool clean) noexcept
{
    // The cycle was never posted: no epilogue will release these.
    const bool rethink = bch::think::release_think_slot(m_think_running, m_rethink_pending);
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
    if (bch::think::take_owed_clean(m_clean_owed)) {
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

bch::SupersedeHint NodeImpl::gate_supersede_convergence(bch::SupersedeHint hint)
{
    // Compute-thread only; caller holds the exclusive tracker lock.
    const auto now = std::chrono::steady_clock::now();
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
    if (m_supersede_denylist.count(seg))
    {
        static int dl_log = 0;
        if (dl_log++ % 20 == 0)
            LOG_INFO << "[SUPERSEDE] challenger segment " << seg.GetHex().substr(0, 16)
                     << " denylisted as unconvergeable (parent unobtainable) — hint suppressed";
        return bch::SupersedeHint{};
    }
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
                    << ") — denylisting for " << SUPERSEDE_DENYLIST_TTL.count()
                    << "m to break the elevated-verify treadmill and re-enable GC";
        m_supersede_denylist[seg] = now;
        m_supersede_progress.erase(seg);
        return bch::SupersedeHint{};
    }
    return hint;
}

// The bch canonical is frstrtr/p2poolBCH @6603b79. p2p.py:160-161 raises
// PeerMisbehavingError on our own nonce. packetReceived (:92-94) turns that into
// badPeerHappened (:96-105), which bans the HOST, never 127.0.0.1, for
// 3600 * banscore^2 seconds. The ban is host-keyed (m_ip_ban_list), so the dial
// loop and connected() both refuse it through is_banned() on any port. Without
// it the endpoint stayed in the AddrStore and was redialled every think tick.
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

// One canonical pass, p2poolBCH p2p.py:715-719: every scored host loses one
// point, clamped at zero. Only the score is forgiven. A ban already written to
// m_ip_ban_list runs to its expiry, as canonical's self.bans does. Canonical
// keeps a host at score 0 rather than deleting it. The next offence scores 1
// either way, so the entry is dropped here to keep the map bounded.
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

// Canonical runs the pass from a LoopingCall started with the node (:712-713,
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

void NodeImpl::run_think()
{
    // Skip if a think() is already running on the compute thread.
    // The atomic flag serializes: only one think() in flight at a time.
    // A skipped request is remembered (m_rethink_pending) and the cycle that
    // holds the slot posts one run_think() from its epilogue: the slot is
    // still held after the compute thread released the tracker lock, so a
    // share minted or received in that window (notify_local_share,
    // processing_shares_phase2) was in the chain but never elected.
    if (!bch::think::acquire_think_slot(m_think_running, m_rethink_pending)) {
        static int skip_log = 0;
        if (skip_log++ % 20 == 0)
            LOG_INFO << "[ASYNC-THINK] skipped — compute thread busy, re-think queued (skip_count="
                     << skip_log << ")";
        return;
    }
    LOG_INFO << "[ASYNC-THINK] dispatching to compute thread"
             << " pending_adds=" << m_pending_adds.size()
             << " peers=" << m_peers.size();

    // The slot is this cycle's. Until the post below succeeds the guard gives
    // it back on a throw; after that the IO-phase epilogue releases it.
    CycleDispatchGuard dispatch{*this, /*clean=*/false};

    // Arm the think() watchdog (IO-thread timer; never touches the tracker
    // mutex). Disarmed in the IO-phase below on normal completion.
    arm_think_watchdog();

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
      // The IO phase reads these, never the live tracker: the tracker can
      // change under the exclusive lock (another compute cycle, a mint)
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
        on_cycle_locked(/*clean=*/false);

        uint256 prev_block;
        uint32_t bits = 0;

        // Bootstrap mode: no verified chain yet → verify everything in one
        // pass with unlimited budget.  During bootstrap, stratum isn't serving
        // real work so no IO callbacks need the tracker lock.  Matches p2pool
        // where think() runs synchronously on the reactor during initial sync.
        bool bootstrap = m_tracker.verified.size() == 0;

        // Restart-reorg: detect a genuine higher-work fork the warm-loaded node
        // is stuck away from (see SupersedeHint). Skipped during bootstrap. No-op
        // on a healthy node. gate_supersede_convergence clears the hint if the
        // challenger never converges (parent unobtainable).
        constexpr int SUPERSEDE_VERIFY_BUDGET = 400;  // bounded elevated per-tick verify
        bch::SupersedeHint supersede = bootstrap
            ? bch::SupersedeHint{}
            : gate_supersede_convergence(
                  m_tracker.compute_supersede_hint(m_best_share_hash, SUPERSEDE_VERIFY_BUDGET));
        m_supersede_hint = supersede;
        uint256 prev_best_for_flip = m_best_share_hash;
        if (supersede.active) {
            LOG_WARNING << "[SUPERSEDE] restart-reorg trigger: incumbent="
                        << m_best_share_hash.GetHex().substr(0,16)
                        << " challenger=" << supersede.target_head.GetHex().substr(0,16)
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
        // Restart-reorg: log the actual head flip once it happens.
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
                            << " — converged onto the network highest-work chain";
        }

        // Publish lock-free snapshot for all IO-thread consumers
        publish_snapshot();

        // Continue if EITHER the Phase 2 verification budget OR the V36
        // scoring-walk lock-yield budget was exhausted. Both reuse the same
        // run_think() re-post: lock released here, drain_pending_adds() runs,
        // continuation scheduled below.
        needs_continue = m_tracker.m_think_needs_continue
                      || m_tracker.m_think_walk_needs_continue;
        m_share_gate.examined(result.desired, /*complete=*/!needs_continue, m_tracker.chain);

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
            return bch::think::release_think_slot(m_think_running, m_rethink_pending);
        };
        // Whether this cycle owes a think (a skipped run_think(), or a
        // verification continuation). Decided inside the try, served after
        // it: nothing the serving throws can reach the catches below, whose
        // release_slot() reports nothing for a slot already released.
        bool rethink = false;
        try {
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
            // #1716 part B: apply the hourly canonical banscore forgiveness.
            run_forgiveness(now);

            // Clear stale download set (p2pool node.py:108-141)
            m_downloading_shares.clear();

            // Reset fail counts each think() cycle — matches p2pool which
            // re-adds desired hashes from scratch every cycle with sleep(1)
            // backoff.  Permanent blacklisting caused bootstrap stalls:
            // the tail parent hash would get 3 empty replies and never be
            // requested again, leaving the chain stuck at <CHAIN_LENGTH.
            m_download_fail_count.clear();

            // Request desired shares from random peers
            if (!result.desired.empty() && !m_peers.empty()) {
                for (auto& [peer_addr, hash] : result.desired) {
                    auto peer_it = m_peers.begin();
                    if (m_peers.size() > 1)
                        std::advance(peer_it, core::random::random_uint256().GetLow64() % m_peers.size());
                    download_shares(peer_it->second, hash);
                }
            }
            // Hashes a busy tracker deferred: asked again now.
            run_download_retries();

            // Work refresh on IO thread — NO lock held. Takes 1-5s but doesn't
            // block shared_lock readers (handle_get_share, send_shares).
            // The tracker can change in this window (the exclusive lock is
            // free): this phase reads the verified chain only through
            // verified_counts, taken under the lock.
            if (best_changed) {
                LOG_INFO << "[ASYNC-THINK] IO-phase: best=" << m_best_share_hash.GetHex()
                         << " work refresh starting";
                auto wr_t0 = std::chrono::steady_clock::now();
                if (m_on_best_share_changed) m_on_best_share_changed();
                auto wr_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - wr_t0).count();
                LOG_INFO << "[ASYNC-THINK] IO-phase: work refresh done in " << wr_ms << "ms";
                // Root-2: re-advertise our new head.  A peer that handshook
                // before we had a chain saw a ZERO advert and never issued
                // download_shares -- re-announce so it pulls our shares now.
                readvertise_best_share();
            } else if (result.best.IsNull()) {
                if (verified_counts)
                    LOG_WARNING << "[ASYNC-THINK] IO-phase: result.best is NULL — verified_tails="
                                << verified_counts->tails
                                << " verified_heads=" << verified_counts->heads;
                else
                    LOG_WARNING << "[ASYNC-THINK] IO-phase: result.best is NULL (compute phase failed)";
            }

            // ROOT-2: fire ONE think-independent delayed re-advert when the
            // verified chain first becomes non-empty.  Covers peers that
            // handshook during the empty window and so never see a best-change
            // event.  The one-shot timer runs on the IO thread, so it still
            // fires even if a later think() cycle wedges (composes with the
            // #97 think-watchdog).  Pure reads; broadcast stays try_to_lock.
            if (m_verified_was_empty && verified_counts && verified_counts->size > 0) {
                m_verified_was_empty = false;
                if (!m_readvert_timer)
                    m_readvert_timer = std::make_unique<core::Timer>(m_context, false);
                m_readvert_timer->start(10, [this]() { readvertise_best_share(); });
                LOG_INFO << "[readvertise] verified chain populated — scheduled "
                            "10s re-advert (ROOT-2)";
            }

            // Drain share batches queued while think() held the mutex
            LOG_INFO << "[ASYNC-THINK] IO-phase: draining " << m_pending_adds.size()
                     << " pending batches, peers=" << m_peers.size();
            drain_pending_adds();
            publish_peer_info_snapshot();   // IO thread: keep uptime fresh

            // Cycle completed normally — disarm the watchdog first so it
            // cannot fire on this (now-finished) generation.
            disarm_think_watchdog();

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
            disarm_think_watchdog();
            if (release_slot())
                rethink = true;
        } catch (...) {
            LOG_ERROR << "run_think() IO phase failed: unknown error";
            disarm_think_watchdog();
            if (release_slot())
                rethink = true;
        }
        serve_owed_cycles(rethink);
      });
    });
    dispatch.posted = true;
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
    // Observe-only: share bytes held off the chain and shares freed unadopted
    // (written under the exclusive lock; this reader holds the shared one).
    LOG_INFO << " Share bytes: " << m_raw_share_pending.size() << " pending/"
             << m_raw_share_cache.size() << " cached;"
             << " unadopted shares freed: "
             << orphan_share_destroy_counter().load(std::memory_order_relaxed);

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
            std::min(size_t(3600) / PoolConfig::share_period(), size_t(height))));
        if (window > 0) {
            auto walkable = m_tracker.chain.get_height(walk_start);
            auto walk_n = std::min(window, walkable);
            if (walk_n > 0) {
                try {
                    auto view = m_tracker.chain.get_chain(walk_start, walk_n);
                    for (auto [hash, data] : view) {
                        data.share.invoke([&](auto* s) {
                            if (s->m_stale_info == bch::StaleInfo::orphan) ++orphan_count;
                            else if (s->m_stale_info == bch::StaleInfo::doa) ++doa_count;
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
                            << coins << ")=" << coins << " BCH";
            }
        }

        shares_line << " [heads=" << m_tracker.chain.get_heads().size()
                    << " v_heads=" << m_tracker.verified.get_heads().size()
                    << " rss=" << get_rss_mb() << "MB]";
        LOG_INFO << shares_line.str();
    }

    // L4: pool hashrate + ETB
    if (height > 2) {
        try {
            auto aps = m_tracker.get_pool_attempts_per_second(
                m_best_share_hash,
                std::min(height - 1, static_cast<int>(PoolConfig::TARGET_LOOKBEHIND)),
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
// Each map is capped on its own, so pending bytes never displace verified
// ones. Relay bytes only: send_shares and the LevelDB persist path fall back
// to pack(share).
void NodeImpl::cap_raw_share_maps()
{
    if (m_raw_share_pending.size() > m_max_raw_shares)
    {
        LOG_INFO << "[clean] pending raw shares " << m_raw_share_pending.size()
                 << " > cap " << m_max_raw_shares << " — clearing (relay bytes only)";
        m_raw_share_pending.clear();
    }
    if (m_raw_share_cache.size() > m_max_raw_shares)
    {
        LOG_INFO << "[clean] raw-share cache " << m_raw_share_cache.size()
                 << " > cap " << m_max_raw_shares << " — clearing (relay bytes only)";
        m_raw_share_cache.clear();
    }
}

void NodeImpl::clean_tracker()
{
    // Prevent concurrent clean_tracker (timer re-entry safety).
    if (m_clean_running.exchange(true))
        return;

    // A think() in flight keeps the slot: this clean is recorded
    // (m_clean_owed) and the think's epilogue runs one clean when it
    // releases, so a stream of thinks cannot starve the prune.
    // Taking the slot is one compare-exchange (it blocks think() re-entry
    // during clean): a run_think() cannot take it between a check and a store.
    // clean_tracker() and run_think() run on the io thread, as do the
    // epilogues.
    if (!bch::think::acquire_clean_slot(m_think_running, m_clean_owed)) {
        m_clean_running.store(false);
        return;
    }

    // Post the entire clean_tracker body to the compute thread.
    // This guarantees chain modifications happen under exclusive lock,
    // never concurrent with think() or IO-thread reads.

    // Both flags are this cycle's. Until the post below succeeds the guard
    // gives them back on a throw; after that the IO-phase epilogue does.
    CycleDispatchGuard dispatch{*this, /*clean=*/true};

    // clean_tracker runs think() + the removal walk under the same exclusive
    // lock: arm the watchdog here too (disarmed in this path's IO phase). It
    // is log-only, so a clean that overruns keeps its slot.
    arm_think_watchdog();

    before_cycle_dispatch(/*clean=*/true);
    boost::asio::post(m_think_pool, [this]() {
      m_compute_thread_id.store(std::this_thread::get_id(), std::memory_order_relaxed);

      bool clean_best_changed = false;
      bool bootstrap = false;
      // The tip when this cycle took the lock, and after the last step that
      // set it. Step 1 and Step 4 both run think() and set the best share;
      // the change the miners and peers must hear about is entry -> exit,
      // wherever in the cycle it happened (a Step-1 move used to be compared
      // away). The best after Step 1 is kept too: a best Step 1 elected and
      // Step 4 replaced was in m_best_share_hash in between, where a stratum
      // job built during the clean can take it (clean_cycle_must_notify).
      uint256 best_at_entry;
      uint256 best_after_step1;
      uint256 best_at_exit;
      try {
        std::unique_lock lock(m_tracker_mutex);  // exclusive
        on_cycle_locked(/*clean=*/true);
        best_at_entry = best_at_exit = m_best_share_hash;
        best_after_step1 = best_at_entry;

        // Step 1: Run think() inline (already holds the lock)
        {
            auto block_rel_height = m_block_rel_height_fn
                ? m_block_rel_height_fn
                : std::function<int32_t(uint256)>([](uint256) -> int32_t { return 0; });

            uint256 prev_block;
            uint32_t bits = 0;

            bootstrap = m_tracker.verified.size() == 0;
            // Restart-reorg hint (same detector as run_think). Recomputed here so
            // the Step-2/Step-3 GC exemptions below act on a current view.
            constexpr int SUPERSEDE_VERIFY_BUDGET = 400;
            m_supersede_hint = bootstrap
                ? bch::SupersedeHint{}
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

            if (!result.best.IsNull()) {
                m_best_share_hash = result.best;
                best_at_exit = m_best_share_hash;
                best_after_step1 = best_at_exit;
            }
            // Publish the decision before the long prune below (same lock):
            // best_share_hash()'s busy fallback moves with it.
            (void)best_share_hash_and_publish();

            flush_verified_to_leveldb();
            // Work refresh deferred to IO thread (after lock release)
        }

        // Steps 2-3: Prune (still holding exclusive lock)
        auto now_sec = static_cast<int64_t>(std::time(nullptr));
        auto CL = static_cast<int32_t>(bch::PoolConfig::chain_length());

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

                // Guard 1: keep top-5 scored heads (p2pool node.py:363)
                if (top5_set.count(head_hash)) continue;

                // Guard 1b (restart-reorg): keep the converging challenger segment
                // (verified height below CHAIN_LENGTH so never in top-5; would else
                // be eaten every clean). Matched by segment id.
                if (m_supersede_hint.active) {
                    try {
                        if (m_tracker.chain.contains(head_hash) &&
                            m_tracker.chain.get_last(head_hash) == m_supersede_hint.target_segment_last)
                            continue;
                    } catch (...) {}
                }

                // Guard 2: keep heads seen < 300s ago (p2pool node.py:366)
                auto* idx = m_tracker.chain.get_index(head_hash);
                if (!idx || idx->time_seen > now_sec - 300) continue;

                // Guard 3: keep unverified heads with recent tail activity (p2pool node.py:369)
                if (!m_tracker.verified.contains(head_hash))
                {
                    auto& rev = m_tracker.chain.get_reverse();
                    auto rev_it = rev.find(tail_hash);
                    if (rev_it != rev.end() && !rev_it->second.empty())
                    {
                        int64_t max_child_ts = 0;
                        for (const auto& child : rev_it->second)
                        {
                            auto* cidx = m_tracker.chain.get_index(child);
                            if (cidx && cidx->time_seen > max_child_ts)
                                max_child_ts = cidx->time_seen;
                        }
                        if (max_child_ts > now_sec - 120) continue;
                    }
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

    // Step 3: Drop tails — remove ALL children of qualifying tails
    // (clean_drop_tails.hpp). p2pool has NO best-chain protection — the
    // 2*CHAIN_LENGTH+10 threshold ensures only shares far beyond the PPLNS
    // window are removed. While the supersede hint is active, the challenger
    // segment's tail (keyed by its segment id) is not trimmed.
    {
        const auto dropped = bch::drop_tails(m_tracker, m_supersede_hint, CL);
        if (dropped.total_dropped > 0 || dropped.exempted > 0)
            LOG_INFO << "[clean-drop-tails] dropped " << dropped.total_dropped << " shares"
                     << " chain_size=" << m_tracker.chain.size()
                     << " heads=" << m_tracker.chain.get_heads().size()
                     << " exempted=" << dropped.exempted;
    }

    // Step 3b: bounded known_txs eviction (B-BCH.EVICT). m_known_txs is the
    // tx-forward cache, recency-ordered by m_known_txs_order (push-only on learn
    // in protocol_{legacy,actual}.cpp). Its cap was only ever enforced inside the
    // dead lockless prune_shares() (zero callers), so m_known_txs grew unbounded.
    // Enforce it here on the live periodic clean pass, under the exclusive tracker
    // lock, mirroring btc/ltc/dgb. Tx-forward cache only â no consensus/mint/
    // payout state is read or written.
    {
        // The IO thread's remember_tx inserts concurrently.
        std::lock_guard<std::mutex> known_lk(m_known_txs_mutex);
        if (m_known_txs.size() > m_max_known_txs)
            core::evict_known_txs_to_cap(m_known_txs, m_known_txs_order, m_max_known_txs);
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
            ? bch::SupersedeHint{}
            : gate_supersede_convergence(
                  m_tracker.compute_supersede_hint(m_best_share_hash, SUPERSEDE_VERIFY_BUDGET));
        auto result = m_tracker.think(block_rel_height, prev_block, bits, bootstrap,
                                      m_supersede_hint);
        m_last_top5_heads = std::move(result.top5_heads);
        if (!result.best.IsNull()) {
            m_best_share_hash = result.best;
            best_at_exit = m_best_share_hash;
        }
        publish_snapshot();
        m_share_gate.examined(result.desired,
                              /*complete=*/!m_tracker.m_think_needs_continue
                                  && !m_tracker.m_think_walk_needs_continue,
                              m_tracker.chain);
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

    // Step 5b: raw share bytes, size backstop (compute thread, exclusive lock).
    // The hooks (node.hpp wire_chain_hooks) keep both maps to chain members;
    // this ceiling covers anything that escapes them. Here, not on the IO
    // thread, because the hooks erase under this same lock.
    cap_raw_share_maps();

    // Orphan/fork diagnostics — understand chain topology
    {
        auto& chain = m_tracker.chain;
        auto& verified = m_tracker.verified;
        size_t total_heads = chain.get_heads().size();
        size_t verified_heads = verified.get_heads().size();
        size_t total_tails = chain.get_tails().size();

        // Count c2pool's own shares in verified vs total
        int local_in_chain = 0, local_in_verified = 0;
        int total_in_chain = 0;
        for (auto& [head_hash, tail_hash] : chain.get_heads()) {
            auto height = chain.get_height(head_hash);
            total_in_chain += height;
            // Check if this head is in verified
            if (verified.contains(head_hash)) {
                // Walk backward and count local shares
                // (expensive — only sample first 50)
            }
        }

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
      // Entry against exit: a best share Step 1 moved and Step 4 kept is a
      // change (it was compared Step 4 against Step 1 and never notified),
      // and one a later step threw past still is. Also a Step-1 best that
      // Step 4 replaced (even back to the entry best): one push of the exit
      // best goes over any job taken from it. Notified once, below.
      clean_best_changed = bch::think::clean_cycle_must_notify(best_at_entry, best_after_step1, best_at_exit);
      // Lock released — post work refresh + drain to IO thread.
      // Work refresh (1-5s) runs WITHOUT any lock so shared_lock readers
      // (handle_get_share, send_shares) are never blocked.
      boost::asio::post(*m_context, [this, clean_best_changed]() {
        // The flags are released after the try, on every path: nothing else
        // releases a posted cycle's flags.
        try {
            disarm_think_watchdog();
            if (clean_best_changed && m_on_best_share_changed) {
                LOG_INFO << "[CLEAN] IO-phase: work refresh (best changed)";
                m_on_best_share_changed();
            }
            // Root-2: peers learn the new best share the way they do after a
            // think (run_think's IO phase), whether or not a slot is set.
            if (clean_best_changed && !m_peers.empty())
                readvertise_best_share();
            drain_pending_adds();
            // Hashes a busy tracker deferred: asked again now (every clean tick).
            run_download_retries();
        } catch (const std::exception& e) {
            LOG_ERROR << "[CLEAN] IO phase failed: " << e.what();
        } catch (...) {
            LOG_ERROR << "[CLEAN] IO phase failed: unknown error";
        }
        // The clean cycle holds the think slot too: a run_think() skipped
        // during it (a mint, a peer batch) is served now.
        const bool rethink_owed = bch::think::release_think_slot(m_think_running, m_rethink_pending);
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

} // namespace bch