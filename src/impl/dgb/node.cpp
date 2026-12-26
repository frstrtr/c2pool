// SPDX-License-Identifier: AGPL-3.0-or-later
#include "node.hpp"
#include <impl/dgb/network_plan.hpp>
#include "known_txs_retention.hpp"  // dgb::all_txs_backable / partition_backable / broadcast_and_mark (F2/F3)
#include "clean_drop_tails.hpp"  // dgb::drop_tails -- clean_tracker Step 3

#include <core/reloaded_block_flag.hpp>   // core::restore_block_flag (a reloaded share keeps its block flag)
#include <core/common.hpp>
#include <core/log_text.hpp>
#include <core/hash.hpp>
#include <core/random.hpp>
#include <core/target_utils.hpp>
#include <sharechain/prepared_list.hpp>
#include <impl/dgb/get_shares_walk.hpp>
#include <impl/dgb/download_stops.hpp>
#include <impl/dgb/pool_efficiency.hpp>
#include <impl/dgb/expected_time_to_block.hpp>
#include <impl/dgb/coin/binomial_conf_interval.hpp>
#include <impl/dgb/coin/share_tx_relay_refs.hpp>  // SSOT: per-share new-tx-ref probe (#905)
#include <impl/dgb/stored_share_filter.hpp>
#include <impl/dgb/auto_ratchet_origin.hpp>  // dgb::restored_share_origin

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <future>
#include <iomanip>
#include <random>
#include <utility>

// Static members for DensePPLNSWindow precomputed decay table
std::vector<uint64_t> dgb::DensePPLNSWindow::s_decay_table;
uint64_t dgb::DensePPLNSWindow::s_decay_per = 0;
bool dgb::DensePPLNSWindow::s_table_initialized = false;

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
    // Oracle-faithful Wilson score interval via the dgb::coin SSOT
    // (coin/binomial_conf_interval.hpp; p2pool util/math.py:133). This delegates
    // the prior inline z=1.96 + plain-[0,1]-clip approximation onto the SSOT,
    // which uses z = sqrt(2)*ierf(conf) and add_to_range bracketing. Output is
    // oracle-faithful and NOT byte-identical to the old literal-z form; diag
    // display only (heartbeat log), zero consensus surface.
    const std::array<double, 2> ci = dgb::coin::binomial_conf_interval(
        static_cast<double>(x), static_cast<double>(n), conf);
    const double p = static_cast<double>(x) / n;
    std::ostringstream os;
    os << "~" << std::fixed << std::setprecision(1) << (100.0 * p) << "% ("
       << static_cast<int>(std::floor(100.0 * ci[0])) << "-"
       << static_cast<int>(std::ceil(100.0 * ci[1])) << "%)";
    return os.str();
}

// Wilson score confidence interval for efficiency: 1 - stale_rate, scaled
static std::string format_binomial_conf_efficiency(int stale, int n, double stale_prop) {
    if (n == 0) return "???";
    // Stale-rate CI via the oracle-faithful SSOT, then mapped to efficiency.
    // See format_binomial_conf note: oracle-faithful, NOT byte-identical to the
    // prior inline z=1.96 form; diag display only.
    const std::array<double, 2> ci = dgb::coin::binomial_conf_interval(
        static_cast<double>(stale), static_cast<double>(n), 0.95);
    const double p = static_cast<double>(stale) / n;
    const double lo_stale = ci[0];
    const double hi_stale = ci[1];
    const double denom = (stale_prop < 0.999) ? (1.0 - stale_prop) : 1.0;
    const double eff = (1.0 - p) / denom;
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

namespace dgb
{

static uint64_t make_random_nonce()
{
    std::mt19937_64 rng(std::random_device{}());
    return rng();
}

void NodeImpl::send_ping(peer_ptr peer)
{
        auto rmsg = dgb::message_ping::make_raw();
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
                        LOG_WARNING << "[Pool] Marking share " << h.GetHex().substr(0, 16)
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
    auto rmsg = dgb::message_version::make_raw(
        m_tracker.m_params->advertised_protocol_version,  // advertise our capability (oracle p2p.py VERSION 3501), NOT the accept-floor (handle_version keeps minimum_protocol_version as the reject floor)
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
        std::unique_ptr<dgb::message_version> msg;
        msg = dgb::message_version::make(rmsg->m_data);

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
        // The floor is the RUNTIME ratcheted value (cold 1400, lifted to 3500 once
        // >=95% of window work desires the best share's version --
        // apply_min_protocol_ratchet), NOT the immutable config floor. Read
        // lock-free; compute thread publishes via store. A refusal is pre-insert
        // with a logged reason + a thrown disconnect — never a silent
        // accept-then-drop.
        const uint32_t min_proto =
            m_runtime_min_protocol_version.load(std::memory_order_relaxed);
        if (msg->m_version < min_proto)
        {
            LOG_WARNING << "Peer " << msg->m_addr_from.m_endpoint.to_string()
                        << " protocol " << msg->m_version
                        << " < minimum " << min_proto
                        << ", disconnecting";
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

        if (std::exchange(peer->m_version_waits, false))
            send_version(peer);

        peer->m_nonce = msg->m_nonce;
        m_peers[peer->m_nonce] = peer;
        ::pool::link::on_handshake(m_link_records, m_outbound_addrs, peer, peer->m_nonce);
        publish_peer_info_snapshot();   // IO thread: refresh the display snapshot

        // Request peers from the newly established connection
        {
            auto getaddrs_msg = dgb::message_getaddrs::make_raw(8);
            peer->write(std::move(getaddrs_msg));
        }

        if (!msg->m_best_share.IsNull())
        {
            LOG_INFO << "Best share hash for " << msg->m_addr_from.m_endpoint.to_string()
                     << " = " << msg->m_best_share.ToString();

            // Download it if unknown, else re-run think(). The chain is read
            // under the tracker guard; a busy tracker parks the check.
            check_version_best_share(peer, msg->m_best_share);
        }

        // Advertise ourselves to the peer. Canonical frstrtr/p2pool-dgb-scrypt
        // (22761e7) p2p.py:112-115 sendAdvertisement: `if
        // self.node.serverfactory.listen_port is not None`. A node whose
        // listen() bind failed (main_dgb.cpp logs and carries on, then starts
        // dialing out) has a closed acceptor, and the bare
        // core::Server::listen_port() throws bad_descriptor out of this
        // handler, dropping every peer (#925). No listener means nothing to
        // advertise: skip the addrme.
        if (auto our_listen_port = core::Server::listen_port_or_none())
        {
            auto addrme_msg = dgb::message_addrme::make_raw(*our_listen_port);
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

void NodeImpl::processing_shares(HandleSharesData& data_ref, NetService addr)
{
    // Take ownership immediately so the caller can return/free its local.
    auto data = std::make_shared<HandleSharesData>(std::move(data_ref));
    size_t n = data->m_items.size();
    if (n == 0) return;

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
    // The lock is HELD across the whole body below, as LTC/BTC/BCH do (LTC
    // f445db8e): once think() has been posted to the compute thread it can take
    // the exclusive lock at any moment, so a body run after a released
    // try_to_lock was adding to the chain while think() read it and
    // clean_tracker() freed from it. Released just before run_think().
    std::unique_lock lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        // Backpressure: the queue is bounded (MAX_PENDING_ADDS, node.hpp).
        // At the cap the OLDEST queued batch makes room for this one.
        if (m_pending_adds.size() >= MAX_PENDING_ADDS) {
            auto& oldest = m_pending_adds.front();
            LOG_WARNING << "[ASYNC-DEFER] BACKPRESSURE: pending_adds at cap ("
                        << m_pending_adds.size() << "/" << MAX_PENDING_ADDS
                        << "), dropping OLDEST queued batch (" << oldest.data->m_items.size()
                        << " shares from " << oldest.addr.to_string() << ") to admit "
                        << data.m_items.size() << " newer shares from " << addr.to_string()
                        << " — think() may be slow";
            // A queued batch was never offered to the tracker: it is the only
            // owner of its share objects, so erasing it frees them
            // (~HandleSharesData -> destroy_orphan_share, once each).
            m_pending_adds.erase(m_pending_adds.begin());
            ++m_pending_adds_dropped;
            // fall through: the incoming batch is queued below
        }
        LOG_INFO << "[ASYNC-DEFER] processing_shares_phase2: mutex busy, queuing "
                 << data.m_items.size() << " shares from " << addr.to_string()
                 << " (pending=" << m_pending_adds.size() + 1 << ")";
        m_pending_adds.push_back(PendingShareBatch{
            std::make_unique<HandleSharesData>(std::move(data)), addr});
        return;
    }

    // Step 1: collect verified shares (skip any that failed verification, hash still null)
    // and keep each one's received bytes by share OBJECT. They go to the
    // node's maps in step 3 only for the object the chain adopts, never for a
    // duplicate (by hash it would replace the bytes of the share the chain
    // holds) nor for a share the chain does not take.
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
            raw_by_object.emplace(dgb::share_ptr_id(share), std::move(data.m_raw_items[idx]));
        valid_shares.push_back(share);
    }

    // Step 2: Topologically sort valid shares by hash/prev_hash linkage
    chain::PreparedList<uint256, ShareType> prepare_shares(valid_shares);
    std::vector<ShareType> shares = prepare_shares.build_list();

    // Step 3: Process sorted shares
    //
    // OWNERSHIP: `data` owns every ShareType in m_items until the sharechain
    // adopts it, and ~HandleSharesData frees whatever it still holds (the
    // phase-1 failures, the duplicates, anything the topological build above
    // left out). The hand-over below is keyed by POINTER, never by hash: a
    // duplicate carries the hash of an object the chain already owns but is
    // another allocation. It happens AT the hand-over, not in a sweep after
    // the loop, so a throw further down (pack(share) can throw) cannot leave
    // the batch owning what the chain owns.
    std::unordered_map<const void*, std::size_t> batch_slot;
    batch_slot.reserve(data.m_items.size());
    for (std::size_t bi = 0; bi < data.m_items.size(); ++bi)
        batch_slot.emplace(dgb::share_ptr_id(data.m_items[bi]), bi);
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
        // Adopted iff the chain now holds THIS object under that hash: the
        // batch gives it up (ShareChain::remove()/~ShareChain free it). Its
        // received bytes wait in m_raw_share_pending until attempt_verify()
        // accepts the share (wire_chain_hooks()); the relay cache never holds
        // the bytes of a share the chain has not verified.
        {
            const void* adopted_id = dgb::share_ptr_id(share);
            if (m_chain->contains(share.hash()) &&
                dgb::share_ptr_id(m_chain->get_share(share.hash())) == adopted_id)
            {
                if (auto slot = batch_slot.find(adopted_id); slot != batch_slot.end())
                    dgb::share_release(data.m_items[slot->second]);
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

    // Every chain change above is done: release before run_think() posts the
    // think and prune job, which needs the exclusive lock.
    lock.unlock();

    // Trigger think() after every share batch (p2pool: set_best_share after handle_shares).
    // p2pool calls set_best_share() after EVERY batch with new_count > 0 — no size gate.
    // think() scores heads and updates best_share + desired set for download_shares.
    if (new_count > 0) {
        run_think();
    }
}

std::vector<dgb::ShareType> NodeImpl::handle_get_share(std::vector<uint256> hashes, uint64_t parents, std::vector<uint256> stops, NetService peer_addr)
{
    // try_to_lock per the architectural rule (node.hpp:67) — IO thread MUST
    // never block on m_tracker_mutex.  A blocking shared_lock here gives a
    // periodic event-loop freeze + SIGABRT cycle. When the compute thread
    // holds the exclusive lock for a long think+clean cycle on a wedged
    // chain (~30+s), an incoming SHAREREQ on the IO thread would block
    // here, the watchdog would fire after 30s of io_context unresponsive,
    // and systemd would restart.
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

    // Delegate the walk to the SSOT (get_shares_walk.hpp) so the parents cap,
    // the per-hash walk bound, the stop-hash break, and the missing/rejected
    // skips stay byte-identical to the p2pool node.py oracle and are pinned by
    // the get_shares_walk conformance KAT. The try_to_lock guard above and the
    // node-local logging stay here; only the pure walk moves to the SSOT.
    auto shares = dgb::collect_get_shares<dgb::ShareType>(
        *m_chain,
        hashes,
        parents,
        stops,
        [this](const uint256& h) { return m_rejected_share_hashes.count(h) != 0; },
        [this](const uint256& handle_hash) {
            static int miss_log = 0;
            if (miss_log++ < 5)
                LOG_WARNING << "[handle_get_share] hash NOT in chain: "
                            << handle_hash.ToString().substr(0, 16)
                            << " chain_size=" << m_chain->size()
                            << " tracker_chain_size=" << m_tracker.chain.size();
        });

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
                                           const std::vector<uint256>& share_hashes,
                                           const std::shared_lock<std::shared_mutex>& held)
{
    // Returns the hashes of the shares actually WRITTEN to this peer (F2). The
    // caller marks only those as broadcast, so a share skipped here — by the
    // F3 tx-completeness gate, or all of them without the caller's lock — is
    // re-offered on the next broadcast instead of being silently dropped
    // forever.
    //
    // Runs under the caller's shared tracker lock (broadcast_share,
    // readvertise_best_share took it without blocking, per the architectural
    // rule, node.hpp:67). Taking the tracker lock again here would lock a
    // std::shared_mutex twice on one thread, which is undefined. Without the
    // caller's lock nothing is sent.
    if (!held.owns_lock() || held.mutex() != &m_tracker_mutex)
    {
        static int unheld_log = 0;
        if (unheld_log++ % 50 == 0)
            LOG_WARNING << "[send_shares] called without the caller's tracker lock — nothing sent"
                        << " (" << share_hashes.size() << " share(s) stay un-marked)";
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
                    // #880: route through the dgb::append_share_tx_refs SSOT
                    // (#914) instead of the dead flat probe -- the refs live in
                    // m_tx_info on v17/v33, absent v34+. The old probe was FALSE
                    // for every version, so this F3 gate never withheld a share.
                    dgb::append_share_tx_refs(obj, hashes);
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

    // Collect transactions that the peer doesn't know about. A share's
    // referenced new-tx hashes live INSIDE m_tx_info (dgb::ShareTxInfo) on
    // v17/v33 and are absent on v34/v35/v36. The pre-fix probe named a
    // top-level m_new_transaction_hashes NO dgb share type declares, so it was
    // ALWAYS false and this relay block was silently dead for every version.
    // append_share_tx_refs is the SSOT that guards on m_tx_info (#905).
    std::set<uint256> needed_txs;
    for (auto& share : shares)
    {
        share.invoke([&](auto* obj) {
            std::vector<uint256> refs;
            dgb::append_share_tx_refs(obj, refs);
            for (const auto& th : refs)
            {
                if (!peer->m_remote_txs.count(th) &&
                    !peer->m_remembered_txs.count(th))
                    needed_txs.insert(th);
            }
        });
    }

    // Send remember_tx for txs the peer needs
    std::int64_t remembered_batch_size = 0;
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

        // Send-side cap, p2pool-dgb-scrypt p2p.py:382-387 (sendShares): the
        // batch charges the peer remembered_tx_size per tx, and a batch that
        // takes the peer's remembered total past MAX_REMEMBERED_TXS_SIZE is not
        // sent, nor are its shares.
        for (const auto& th : known_hashes)
            if (auto it = m_known_txs.find(th); it != m_known_txs.end())
                remembered_batch_size += dgb::remembered_tx_size(it->second);
        for (const auto& tx : full_txs)
            remembered_batch_size += dgb::remembered_tx_size(tx);
        if (!peer->reserve_remote_remembered(remembered_batch_size))
        {
            static int cap_log = 0;
            if (cap_log++ % 20 == 0)
                LOG_WARNING << "[send_shares] remember_tx batch of " << remembered_batch_size
                            << " bytes exceeds the peer's remembered_txs cap ("
                            << dgb::Peer::MAX_REMEMBERED_TXS_SIZE << "); not sending "
                            << shares.size() << " share(s) to " << peer->addr().to_string();
            return {};
        }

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
        peer->release_remote_remembered(remembered_batch_size);   // p2pool-dgb-scrypt p2p.py:396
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

// Called for every locally minted share: the main_dgb.cpp mint path (#884)
// calls broadcast_share and notify_local_share once the tracker lock it minted
// under is released. The F2 mark-after-send rule below decides which of the
// minted shares stay un-marked for the next broadcast. readvertise_best_share()
// above is the other send path (peer-received heads, de-dup set bypassed).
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
    // — the tx-completeness gate skipped it, or there are zero peers — and a
    // share marked before that never gets another chance: the next walk breaks
    // on the first marked hash, so the tip is permanently withheld from the
    // sharechain and its PPLNS credit is lost.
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
        std::vector<uint256> sent = send_shares(peer, to_send, lock);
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
    // lock (BTC origin btc/node.cpp:1054; LTC mirrored f445db8e). A bare
    // m_tracker.chain.contains() here (the prior code) raced the compute-thread
    // clean_tracker() exclusive prune freeing chain nodes -> SIGSEGV (kr1z1s
    // LTC/DGB). try_to_lock keeps the IO thread non-blocking; if think()/clean
    // holds the lock we skip the inline verify — the share is already in-chain
    // and run_think() below will score it next cycle.
    {
        std::unique_lock lock(m_tracker_mutex, std::try_to_lock);
        if (lock.owns_lock() && m_tracker.chain.contains(share_hash))
            m_tracker.attempt_verify(share_hash);
    }

    // Trigger async think() — will pick up the local share through scoring.
    run_think();
}

void NodeImpl::apply_min_protocol_ratchet()
{
    // Runtime wiring of the accept-floor ratchet #602 landed as a pure function.
    // Mirrors oracle main.py:213-216 (run on each best-share advance) + data.py:857
    // update_min_protocol_version: over the window [CHAIN_LENGTH*9/10, CHAIN_LENGTH]
    // behind the best share's PARENT, lift the inbound P2P accept-floor 1400 -> 3500
    // once the best share's VERSION holds >=95% of the work-weighted desired-version
    // tally. Runtime sibling of the 60% version-switch gate (share_check.hpp step 2),
    // reading the SAME window. MUST be called under exclusive m_tracker_mutex.
    //
    // No distinct-origin gate here (#920): the target is the current share
    // version's own protocol floor (data.py:81, 3500), which the current
    // release (3501) already meets, so the lift does not shut out a peer of
    // the current version.
    // If the target ever moves to the successor version's protocol number,
    // the lift turns away the old version's peers and needs the same rule as
    // the share-version step (auto_ratchet_origin.hpp): YES-votes from at
    // least MIN_DISTINCT_ORIGINS origins, restored shares adding none.
    const uint32_t target  = PoolConfig::SHARE_MINIMUM_PROTOCOL_VERSION;  // 3500
    const uint32_t current =
        m_runtime_min_protocol_version.load(std::memory_order_relaxed);
    if (current >= target)                    // already ratcheted -> latched, no-op
        return;
    if (m_best_share_hash.IsNull() || !m_tracker.chain.contains(m_best_share_hash))
        return;

    // best share's VERSION (share TYPE version) + its parent hash
    // (oracle: previous_share = shares[best_share.previous_share_hash]).
    int64_t best_version = 0;
    uint256 prev_hash;
    m_tracker.chain.get_share(m_best_share_hash).invoke([&](auto* obj) {
        best_version = std::remove_pointer_t<decltype(obj)>::version;
        prev_hash    = obj->m_prev_hash;
    });
    if (prev_hash.IsNull() || !m_tracker.chain.contains(prev_hash))
        return;

    const int32_t CL            = static_cast<int32_t>(m_tracker.m_params->chain_length);
    const int32_t parent_height = m_tracker.chain.get_height(prev_hash);

    // Sample the SAME window the 60% switch gate reads (share_check.hpp:1610):
    // anchor = nth_parent(parent, CHAIN_LENGTH*9/10), size = CHAIN_LENGTH/10.
    const uint32_t window_start = (static_cast<uint32_t>(CL) * 9) / 10;
    const uint32_t window_size  =  static_cast<uint32_t>(CL) / 10;
    auto anchor  = m_tracker.chain.get_nth_parent_key(prev_hash, window_start);
    auto weights = m_tracker.get_desired_version_weights(
        anchor, static_cast<int32_t>(window_size));

    // apply_min_protocol_ratchet_decision applies the main.py:212 full-window
    // guard (parent_height >= CHAIN_LENGTH) the pure ratchet omits, then delegates.
    const uint32_t lifted = dgb::apply_min_protocol_ratchet_decision(
        parent_height, CL, weights, best_version, current, target);
    if (lifted != current) {
        m_runtime_min_protocol_version.store(lifted, std::memory_order_relaxed);
        LOG_INFO << "[min-proto-ratchet] MINIMUM_PROTOCOL_VERSION " << current
                 << " -> " << lifted << " (>=95% window work desires v"
                 << best_version << ", best="
                 << m_best_share_hash.GetHex().substr(0, 16) << ")";
    }
}

uint256 NodeImpl::best_share_hash()
{
    // p2pool's think() returns the best VERIFIED head — not the raw chain tip.
    // This ensures shares are built on a chain that all peers agree on.
    // Use think().best ONLY if it's on the VERIFIED chain.
    // p2pool's think() only considers verified shares for the best head.
    // If think().best is on an unverified fork (e.g., our own shares that
    // p2pool hasn't verified yet), fall back to the best verified head.
    // This prevents building a self-reinforcing fork that never joins
    // the main chain.
    if (!m_best_share_hash.IsNull() && m_tracker.verified.contains(m_best_share_hash)) {
        static int log_count = 0;
        if (log_count++ % 60 == 0) {
            auto h = m_tracker.verified.get_height(m_best_share_hash);
            LOG_INFO << "[best_share] using think() result height=" << h
                     << " verified=" << m_tracker.verified.size()
                     << " raw=" << (m_chain ? m_chain->size() : 0);
        }
        return m_best_share_hash;
    }
    // Fallback: if think() hasn't run yet, pick best verified head by work
    auto& verified = m_tracker.verified;
    if (const uint256 best = best_verified_head_by_work(); !best.IsNull()) {
        static int log_count2 = 0;
        auto best_height = verified.get_height(best);
        if (log_count2++ % 60 == 0) {
            auto* idx = verified.get_index(best);
            LOG_INFO << "[best_share] fallback VERIFIED head height=" << best_height
                     << " work=" << (idx ? idx->work.GetHex().substr(0, 16) : std::string("?"))
                     << " verified=" << verified.size()
                     << " raw=" << (m_chain ? m_chain->size() : 0);
        }
        return best;
    }

    // No verified chain yet. With a peer connected the answer is null: an
    // unverified head is not built on. Null alone stops nothing: a job built
    // on it starts a new chain. On mainnet the work gate
    // (stratum_work_gate.hpp) gives no work while the best share is null.
    //
    // With no peer connected the tallest stored head is the best share. An
    // empty store answers null: the node's first share starts a chain.
    if (!m_peers.empty()) {
        static int wait_log = 0;
        if (wait_log++ % 12 == 0)
            LOG_INFO << "[best_share] waiting for verified chain (peers="
                     << m_peers.size() << " raw="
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
    static int raw_log = 0;
    if (raw_log++ % 60 == 0)
        LOG_INFO << "[best_share] using RAW head (genesis, no peers) height=" << best_height;
    return best;
}

uint256 NodeImpl::best_verified_head_by_work()
{
    auto& verified = m_tracker.verified;
    uint256 best;
    uint288 best_work;
    bool first = true;
    for (const auto& [head_hash, tail_hash] : verified.get_heads()) {
        auto* idx = verified.get_index(head_hash);
        if (idx && (first || idx->work > best_work)) {
            best = head_hash;
            best_work = idx->work;
            first = false;
        }
    }
    return best;
}

uint256 NodeImpl::best_share_hash(const TrackerReadGuard& held)
{
    // The input of the share-version ratchet's one stepping entry
    // (DgbVersionPolicy::step_at_best): the node's best, read under the
    // guard the caller steps with, from any thread. m_best_share_hash and the
    // verified chain are written only under the exclusive tracker lock, so
    // under `held` this read sees one best. It is best_share_hash()'s answer
    // without its last branch, which reads the peer set (IO thread only): a
    // node with no verified chain gets ZERO here, and the ratchet steps
    // nothing. A failed guard gives ZERO, never an unguarded read.
    if (!held.guards(m_tracker))
        return uint256::ZERO;
    if (!m_best_share_hash.IsNull() && m_tracker.verified.contains(m_best_share_hash))
        return m_best_share_hash;
    return best_verified_head_by_work();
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
    //
    // best_share_hash() and the raw heads are the tracker's: read under the
    // tracker guard (the compute thread already holds the lock; elsewhere a
    // shared try-lock). While think() holds it, the head last read under the
    // lock is advertised; the next best change and the re-advert timer push the
    // current one.
    auto guard = read_tracker();
    if (!guard) {
        std::lock_guard<std::mutex> g(m_last_advertised_mtx);
        return m_last_advertised;
    }
    uint256 head = best_share_hash();
    if (head.IsNull() && m_chain && m_chain->size() > 0) {
        // Verified chain still empty — advertise our tallest RAW head instead.
        int32_t best_height = -1;
        for (const auto& [head_hash, tail_hash] : m_chain->get_heads()) {
            auto h = m_chain->get_height(head_hash);
            if (h > best_height) {
                head = head_hash;
                best_height = h;
            }
        }
    }
    std::lock_guard<std::mutex> g(m_last_advertised_mtx);
    m_last_advertised = head;
    return head;
}

void NodeImpl::readvertise_best_share()
{
    // ROOT-2 re-advertisement.  A peer that finished its version handshake
    // while our verified chain was empty got a NULL best_share and never
    // called download_shares(); broadcast_share() can't wake it either because
    // our head shares are already in m_shared_share_hashes (de-dup-marked at
    // creation) so its walk breaks immediately.  Here we re-push the tip walk
    // to every peer WITHOUT consulting the de-dup set.  Advertise-only: never
    // affects local work creation.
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
    // marked here. But record only what was ACTUALLY written — a share the F3
    // completeness gate withheld must not be blamed for a later peer drop, which
    // would mark it rejected and make the walk above `continue` past it forever.
    // This and broadcast_share below (the mint path's, #884) are DGB's two
    // marking paths.
    auto now = std::chrono::steady_clock::now();
    readvertise_and_record(
        m_peers, to_send,
        [&](peer_ptr& peer) { return send_shares(peer, to_send, lock); },
        [&](peer_ptr& peer, const std::vector<uint256>& sent) {
            m_last_broadcast_to[peer->addr()] = {sent, now};
        });
    LOG_INFO << "[readvertise] re-pushed " << to_send.size()
             << " head share(s) to " << m_peers.size() << " peer(s) (ROOT-2)";
}

void NodeImpl::check_version_best_share(std::weak_ptr<peer_t> weak_peer, const uint256& best)
{
    // IO thread. think() and clean_tracker() change the chain on the compute
    // thread under the exclusive tracker lock, so contains() runs only under
    // the guard. The guard is released before download_shares(), which takes
    // the same lock itself (a second shared lock on one thread is undefined),
    // and before run_think().
    if (weak_peer.expired())
        return;   // the peer has gone

    bool busy = true;
    bool known = false;
    {
        auto guard = read_tracker();
        if (guard) {
            busy = false;
            known = m_chain->contains(best);
        }
    }

    if (busy) {
        // Parked, not dropped: on a quiet pair of nodes no later share from
        // the peer would start this download.
        defer_tracker_busy(best, std::move(weak_peer));
        return;
    }
    if (known) {
        // p2pool: handle_share_hashes → handle_shares → set_best_share()
        // Even when the share is known, re-run think() to re-evaluate
        // best chain with the peer's perspective. Critical after restart:
        // shares loaded from LevelDB may have stale best_share selection.
        run_think();
        return;
    }
    // Start downloading shares we don't have.
    request_or_park(std::move(weak_peer), best);
}

void NodeImpl::request_or_park(std::weak_ptr<peer_t> weak_peer, const uint256& hash, uint64_t seq)
{
    auto peer = weak_peer.lock();
    if (!peer) {
        ++m_download_retry_peer_gone;
        return;
    }
    // False: the stops build found the tracker busy and sent nothing.
    if (!download_shares(peer, hash))
        defer_tracker_busy(hash, std::move(weak_peer), seq);
}

void NodeImpl::defer_tracker_busy(const uint256& hash, std::weak_ptr<peer_t> peer, uint64_t seq)
{
    const uint64_t busy = ++m_download_busy_deferrals;
    auto it = m_download_retry_pending.find(hash);
    if (it == m_download_retry_pending.end()) {
        const bool full = m_download_retry_pending.size() >= kDownloadRetryPendingCap;
        if (full) {
            // At the cap, room comes first from entries whose peer has gone
            // (counted as such)...
            for (auto e = m_download_retry_pending.begin(); e != m_download_retry_pending.end(); ) {
                if (e->second.peer.expired()) {
                    e = m_download_retry_pending.erase(e);
                    ++m_download_retry_peer_gone;
                } else {
                    ++e;
                }
            }
        }
        if (full && m_download_retry_pending.size() >= kDownloadRetryPendingCap) {
            // ...and only then from the oldest live entry.
            auto oldest = m_download_retry_pending.begin();
            for (auto e = std::next(oldest); e != m_download_retry_pending.end(); ++e)
                if (e->second.seq < oldest->second.seq)
                    oldest = e;
            m_download_retry_pending.erase(oldest);
            const uint64_t dropped = ++m_download_retry_dropped;
            if (dropped % 100 == 1)
                LOG_WARNING << "[Pool] parked download dropped at the cap of "
                            << kDownloadRetryPendingCap << " (oldest first): dropped=" << dropped;
        }
        it = m_download_retry_pending.emplace(hash, ParkedCheck{}).first;
        it->second.peer = std::move(peer);
    } else if (it->second.peer.expired()) {
        // The peer the entry waited on has gone: the new namer takes over.
        // A live one is kept, so a later namer leaving does not end it.
        it->second.peer = std::move(peer);
    }
    // A new naming makes the entry the newest; a re-park from the drain
    // (seq given) keeps the age it had.
    it->second.seq = seq ? seq : ++m_download_retry_seq;
    if (busy % 100 == 1)
        LOG_INFO << "[Pool] download step deferred (tracker busy): deferrals=" << busy
                 << " queued=" << m_download_retry_pending.size()
                 << " dropped=" << m_download_retry_dropped.load()
                 << " peer_gone=" << m_download_retry_peer_gone.load();
}

void NodeImpl::run_download_retries()
{
    // IO thread, from the IO phase of think() and clean_tracker(). The compute
    // slot is still taken there, so no think() or clean_tracker() compute
    // phase holds the tracker lock; a busy lock is still handled.
    for (auto it = m_download_retry_pending.begin(); it != m_download_retry_pending.end(); ) {
        if (it->second.peer.expired()) {
            it = m_download_retry_pending.erase(it);
            ++m_download_retry_peer_gone;
        } else {
            ++it;
        }
    }
    if (m_download_retry_pending.empty() || m_peers.empty())
        return;   // no peers: keep the queue (p2pool: no peers, sleep and retry)

    struct Retry {
        uint256 hash;
        std::weak_ptr<peer_t> peer;
        uint64_t seq;
    };
    std::vector<Retry> todo;
    {
        auto guard = read_tracker();
        if (!guard) {
            ++m_download_busy_deferrals;
            return;   // every entry kept for the next IO phase
        }
        for (const auto& [hash, parked] : m_download_retry_pending)
            if (!m_chain->contains(hash))
                todo.push_back({hash, parked.peer, parked.seq});
    }
    m_download_retry_pending.clear();
    // A re-park (the stops build found the tracker busy) keeps its age.
    for (auto& r : todo)
        request_or_park(std::move(r.peer), r.hash, r.seq);
}

bool NodeImpl::download_shares(peer_ptr /*unused_peer*/, const uint256& target_hash)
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
        return true;

    // Stop requesting hashes that have returned empty too many times —
    // the share is pruned from the network. p2pool uses reactive desired_var
    // + sleep(1) backoff; we use explicit failure counting.
    if (m_download_fail_count[target_hash] >= MAX_EMPTY_RETRIES) {
        static int fail_log = 0;
        if (fail_log++ % 20 == 0)
            LOG_INFO << "[Pool] Skipping permanently failed hash "
                     << target_hash.ToString().substr(0,16)
                     << " (failed " << m_download_fail_count[target_hash] << " times)";
        return true;
    }

    m_downloading_shares.insert(target_hash);

    // p2pool: if len(self.peers) == 0: sleep(1); continue
    if (m_peers.empty()) {
        m_downloading_shares.erase(target_hash);
        return true;
    }

    // p2pool: peer = random.choice(self.peers.values())
    auto peer_it = m_peers.begin();
    if (m_peers.size() > 1) {
        std::advance(peer_it, core::random::random_uint256().GetLow64() % m_peers.size());
    }
    auto& peer = peer_it->second;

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
    // Delegate the stops construction to the SSOT (download_stops.hpp) so the
    // per-head nth-parent depth min(max(0,height-1),10), the head-inclusion,
    // the null-parent skip, and the 100-cap stay byte-identical to the p2pool
    // node.py download_shares oracle and are pinned by the download_stops
    // conformance KAT (#348). Only the pure stops computation moves; the
    // duplicate-request / fail-count / random-peer / random-parents node-local
    // logic above stays here. The std::set<uint256> ordering inside the SSOT
    // reproduces this region's prior inline std::set insert + ordered-iteration
    // (and 100-cap survivor selection) exactly.
    //
    // The stops are read from the tracker, so under the tracker guard, as LTC
    // (#1562): get_heads() is the live heads container, which clean_tracker()
    // erases from on the compute thread. Never a blocking lock on the IO
    // thread: when think() holds the tracker the request is abandoned, not sent
    // with no stops (an unbounded reply). think()'s own IO phase runs with the
    // compute thread idle, so the abandon happens on the calls from
    // handle_version (the peer's best share) and from the reply walk (a
    // batch's oldest parent). A parent abandoned on the reply walk is asked for
    // again when think() next puts it in the desired set; a handshake best
    // share is parked by request_or_park, which sees the false returned here,
    // and asked for again in the next IO phase of think() or clean_tracker().
    std::vector<uint256> stops;
    {
        auto guard = read_tracker();
        if (!guard) {
            m_downloading_shares.erase(target_hash);
            const uint64_t busy = ++m_stops_lock_busy;
            if (busy % 100 == 1)
                LOG_INFO << "[Pool] stops build deferred (tracker busy): request not sent "
                         << "(a handshake best share is parked, a parent returns in "
                         << "think()'s desired set); count=" << busy;
            return false;
        }
        // A share the chain already holds is not requested: the caller read
        // the chain before this lock was taken, and the share may be held by
        // now.
        if (m_tracker.chain.contains(target_hash)) {
            m_downloading_shares.erase(target_hash);
            ++m_download_target_held;
            return true;
        }
        std::vector<uint256> heads;
        for (auto& [head_hash, tail_hash] : m_tracker.chain.get_heads())
            heads.push_back(head_hash);
        stops = dgb::compute_download_stops(
            heads,
            [this](const uint256& h) { return m_tracker.chain.get_acc_height(h); },
            [this](const uint256& h, int nth) {
                return m_tracker.chain.get_nth_parent_via_skip(h, nth);
            });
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
    std::weak_ptr<pool::Peer<dgb::Peer>> weak_peer = peer;
    auto peer_addr_for_log = peer->addr();

    request_shares(req_id, peer, hashes, parents, stops,
        [this, weak_peer, target_hash, peer_addr_for_log, req_id](dgb::ShareReplyData reply)
        {
            m_downloading_shares.erase(target_hash);
            m_pending_share_reqs.erase(req_id);

            if (reply.empty())
            {
                // Empty reply = timeout or peer had no matching shares.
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

            // The oldest share's parent, read BEFORE ownership moves below.
            uint256 oldest_parent;
            owned.m_items.back().invoke([&](auto* obj) { oldest_parent = obj->m_prev_hash; });

            // Feed into processing pipeline. Ownership of the share objects
            // MOVES from the reply into the batch: `data` frees what the
            // sharechain does not adopt. The reply's vector is emptied
            // BEFORE the first add, so ~OwnedShares never frees an object
            // the batch holds, even if an add throws part way.
            std::vector<ShareType> items = std::move(owned.m_items);
            owned.m_items.clear();
            HandleSharesData data;
            for (size_t idx = 0; idx < items.size(); ++idx)
            {
                if (idx < owned.m_raw_items.size())
                    data.add(items[idx], {}, owned.m_raw_items[idx]);
                else
                    data.add(items[idx], {});
            }
            processing_shares(data, peer_addr_for_log);

            // If the oldest share's parent is unknown, keep fetching

            // Read under the tracker guard; busy: the walk stops here and
            // the parent is asked for when think() next puts it in the
            // desired set.
            bool parent_unknown = false;
            if (!oldest_parent.IsNull())
                if (auto guard = read_tracker())
                    parent_unknown = !m_chain->contains(oldest_parent);
            if (parent_unknown)
            {
                auto locked = weak_peer.lock();
                if (locked)
                    download_shares(locked, oldest_parent);
            }
        }
    );
    return true;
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

    const size_t keep_per_head = m_tracker.m_params->chain_length * 2 + 10;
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
    int loaded = 0, skipped_contains = 0, skipped_load = 0, skipped_small = 0;
    dgb::StoredShareFilter version_filter;   // stored_share_filter.hpp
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
            // A stored share of a version this node does not accept is not
            // loaded, nor are its descendants (stored_share_filter.hpp).
            if (version_filter.version_refused(static_cast<int64_t>(ver), hash))
                continue;

            std::vector<unsigned char> share_bytes(data.begin() + 8, data.end());
            PackStream ps(share_bytes);

            // The restored marker: the AutoRatchet origin rule counts a share
            // restored here as no origin (auto_ratchet_origin.hpp).
            auto share = dgb::load_share(static_cast<int64_t>(ver), ps,
                                         dgb::restored_share_origin());
            // m_hash is not part of the serialized format — it's computed
            // during share_check validation.  Restore it from the LevelDB key.
            share.ACTION({ obj->m_hash = hash; });
            uint256 stored_prev;
            share.ACTION({ stored_prev = obj->m_prev_hash; });
            if (version_filter.parent_refused(stored_prev, hash))
                continue;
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
                if (meta.is_verified && m_trust_stored_verified) {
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
             << " (DB total: " << total_in_db << ", limit: " << keep_per_head
             << ", skipped: load=" << skipped_load << " small=" << skipped_small
             << " dup=" << skipped_contains << " version=" << version_filter.skipped << ")";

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

bool NodeImpl::stop_for_teardown(std::chrono::milliseconds deadline)
{
    if (m_torn_down)
        return *m_torn_down;

    // Compute side first: stop() drops the queued tasks and lets a running
    // think()/verify task end; the joiner waits for it. A block the last cycle
    // found has its relay queued to the IO context by then.
    m_think_pool.stop();
    m_verify_pool.stop();
    auto joined = std::make_shared<std::promise<void>>();
    auto done = joined->get_future();
    std::thread joiner([this, joined]() {
        m_think_pool.join();
        m_verify_pool.join();
        joined->set_value();
    });
    if (done.wait_for(deadline) != std::future_status::ready) {
        joiner.detach();  // the caller exits without destroying the node
        LOG_ERROR << "[Pool] compute thread still running after "
                  << deadline.count() << " ms";
        m_torn_down = false;
        return false;
    }
    joiner.join();
    // The stop's order is checked on this line: it comes before any store
    // closes and before the node can be freed.
    LOG_INFO << "[Pool] compute pools joined";

    // Nothing left can call these: clear the ones that point into main.
    m_tracker.m_on_block_found = nullptr;
    m_on_best_share_changed = nullptr;
    m_on_bestblock = nullptr;
    m_on_clean_pass = nullptr;
    m_block_rel_height_fn = nullptr;
    m_torn_down = true;
    return true;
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
        // --offline: only the named peers; else the address table's best,
        // a few extra in case some are already connected.
        std::vector<NetService> good;
        if (!m_outbound_named_only)
            for (auto& ap : get_good_peers(needed + 4))
                good.push_back(ap.addr);
        const auto candidates = dgb::outbound_candidates(m_outbound_named_only, m_outbound_named, good);

        for (const auto& addr : candidates)
        {
            if (needed == 0)
                break;
            // Skip if already connected, already dialing, or banned
            if (m_connections.contains(addr) || m_pending_outbound.contains(addr) || is_banned(addr))
                continue;
            // A node we already hold, or an address backed off (pool/peer_link_rule.hpp).
            if (::pool::link::dial_held(m_link_records, m_peers, addr, std::time(nullptr)))
                continue;

            LOG_INFO << "[Pool] Dialing outbound peer " << addr.to_string();
            m_pending_outbound.insert(addr);
            core::Client::connect(addr);
            --needed;
        }
    };

    // Initial burst
    try_connect_peers();

    // Periodic maintenance — every 30 seconds, check if we need more outbound peers
    m_connect_timer = std::make_unique<core::Timer>(m_context, true);
    m_connect_timer->start(30, try_connect_peers);
}

void NodeImpl::prune_shares(const uint256& /*best_share*/)
{
    // Tail-dropping (as in p2pool's clean_tracker):
    // - Check each tail: if min(height(head) for heads) < 2*CL+10 → skip
    // - Remove ONE child of qualifying tail per iteration
    // - Loop up to 1000 times (gradual, not bulk)
    // - Also cascade removal to verified
    const auto CL = static_cast<int32_t>(m_tracker.m_params->chain_length);
    const int32_t min_depth = 2 * CL + 10;

    for (int iter = 0; iter < 1000; ++iter)
    {
        // p2pool node.py:382-398: find ONE qualifying tail child to remove
        uint256 to_remove;
        bool found = false;
        auto tails_copy = m_tracker.chain.get_tails();
        for (auto& [tail_hash, head_hashes] : tails_copy)
        {
            // Check min height across ALL heads for this tail
            int32_t min_height = std::numeric_limits<int32_t>::max();
            for (auto& hh : head_hashes) {
                if (!m_tracker.chain.contains(hh)) continue;
                try {
                    min_height = std::min(min_height, m_tracker.chain.get_height(hh));
                } catch (...) { continue; }
            }
            if (min_height < min_depth) continue;

            // Find ONE child of this tail (p2pool removes one at a time)
            auto& rev = m_tracker.chain.get_reverse();
            auto rev_it = rev.find(tail_hash);
            if (rev_it != rev.end() && !rev_it->second.empty()) {
                to_remove = *rev_it->second.begin();
                found = true;
                break;  // one per iteration
            }
        }

        if (!found) break;

        if (!m_tracker.chain.contains(to_remove)) continue;
        // p2pool node.py:393 — safety check: parent must be a tail
        auto* idx = m_tracker.chain.get_index(to_remove);
        if (!idx) continue;
        bool parent_is_tail = m_tracker.chain.get_tails().contains(idx->tail);
        if (!parent_is_tail) {
            LOG_DEBUG_POOL << "prune skip: parent " << idx->tail.ToString().substr(0,16)
                           << " not a tail";
            continue;
        }
        if (m_tracker.verified.contains(to_remove))
            m_tracker.verified.remove(to_remove, /*owns_data=*/false);
        m_tracker.chain.remove(to_remove);
    }

    // Cache cleanup (kept from original)
    if (m_shared_share_hashes.size() > m_max_shared_hashes)
        m_shared_share_hashes.clear();
    // m_known_txs eviction moved to evict_known_txs_io_phase(): this function
    // has zero callers, so the cap it enforced here never ran, and it would run
    // on the compute thread, racing the lock-free io-thread remember_tx insert.
    // The raw-byte size limit moved to clean_tracker() for the same reason
    // (Step 5b): nothing calls this function.
}

void NodeImpl::evict_known_txs_io_phase()
{
    // Recency-preserving bounded eviction (was: wholesale clear()). Dropping the
    // whole cache at once destroyed every forwardable tx byte, so a share relay
    // that referenced a just-dropped tx could no longer remember_tx-forward it
    // and the canonical peer disconnected with "referenced unknown transaction".
    // Evict oldest-first down to the cap, keeping the most-recently-learned txs.
    //
    // IO-THREAD ONLY (called from clean_tracker's IO-phase post): every other
    // m_known_txs mutator is the io-thread remember_tx insert, so no lock is
    // needed and none is taken. Tx-forward cache only; no consensus/mint/payout
    // state is read or written.
    dgb::enforce_known_txs_cap(m_known_txs, m_known_txs_order, m_max_known_txs);

    // /p2p_stats gauges (observe-only): the SEND-side truth behind a peer
    // dashboard reporting TXPOOL=0 for us. Published here because this is the
    // periodic pass that already touches both containers. Relaxed stores, no
    // lock, no consensus/mint/payout state read or written.
    core::obs::p2p_stats().known_txs_size.store(
        m_known_txs.size(), std::memory_order_relaxed);
    core::obs::p2p_stats().known_txs_order_size.store(
        static_cast<std::int64_t>(m_known_txs_order.size()), std::memory_order_relaxed);
    core::obs::p2p_stats().known_txs_updated_at.store(
        static_cast<std::int64_t>(core::timestamp()), std::memory_order_relaxed);
}

// (old phases 5-7 removed — replaced by p2pool-style pruning above)

dgb::SupersedeHint NodeImpl::gate_supersede_convergence(dgb::SupersedeHint hint)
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
        return dgb::SupersedeHint{};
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
        return dgb::SupersedeHint{};
    }
    return hint;
}

// The dgb canonical is frstrtr/p2pool-dgb-scrypt @22761e7, the oracle our dgb
// network runs. p2p.py:160-161 raises PeerMisbehavingError on our own nonce.
// badPeerHappened (:96-105) turns that into a ban on the HOST, never 127.0.0.1,
// for 3600 * banscore^2 seconds. The ban is host-keyed (m_ip_ban_list), so the
// dial loop and connected() both refuse it through is_banned() on any port.
// Without it the endpoint stayed in the AddrStore and was redialled every think
// tick.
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

// One hourly pass: every scored host loses one point, clamped at zero. Only the
// score is forgiven. A ban already written to m_ip_ban_list runs to its expiry,
// as canonical's self.bans does.
//
// This DIVERGES from the letter of the anchor on purpose. 22761e7
// forgive_transgressions (p2p.py:715-719) reads self.banscore, singular, so its
// first pass raises AttributeError inside the LoopingCall (:712-713), the task
// stops, and the dgb oracle never forgives at all. The intent is plain from the
// loop, and the bch anchor (p2poolBCH @6603b79) carries the same pass with the
// right name. This port forgives, as bch and ltc do.
//
// Canonical keeps a host at score 0 rather than deleting it. The next offence
// scores 1 either way, so the entry is dropped here to keep the map bounded.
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
    if (m_think_running.exchange(true)) {
        static int skip_log = 0;
        if (skip_log++ % 20 == 0)
            LOG_INFO << "[ASYNC-THINK] skipped — compute thread busy (skip_count=" << skip_log << ")";
        return;
    }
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
    boost::asio::post(m_think_pool, [this, block_rel_height]() {
      m_compute_thread_id.store(std::this_thread::get_id(), std::memory_order_relaxed);

      // ── Compute thread: exclusive tracker access ──────────────────────
      // Collect results under the lock, then release before posting to IO.
      TrackerThinkResult result;
      bool best_changed = false;
      bool needs_continue = false;
      int64_t think_ms = 0;
      // The verified chain as this cycle leaves it, counted under the lock.
      // The IO phase reads these, never the live tracker: it runs with no
      // lock held, and a share minted meanwhile changes the tracker under
      // the exclusive lock. Unset when the compute phase threw.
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
        // is stuck away from (see SupersedeHint). Skipped during bootstrap. No-op
        // on a healthy node. gate_supersede_convergence clears the hint if the
        // challenger never converges (parent unobtainable).
        constexpr int SUPERSEDE_VERIFY_BUDGET = 400;  // bounded elevated per-tick verify
        dgb::SupersedeHint supersede = bootstrap
            ? dgb::SupersedeHint{}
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
            apply_min_protocol_ratchet();  // oracle main.py:216 (per best-share advance)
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

        // Phase 1c: drive the whale-departure detector with the fresh best
        // share while we still hold the tracker lock exclusively (race-free).
        // detect() emits [WHALE-DEPARTURE]/[WHALE-RECOVERY] log lines itself;
        // we publish its verdict for the local work path (local_desired_target).
        m_whale_departure_active.store(
            m_whale_departure.detect(m_tracker, m_best_share_hash),
            std::memory_order_relaxed);

        // Phase 3L: log-based pool monitor on a ~30s cadence (same exclusive
        // tracker lock). Consensus-neutral — emits [MONITOR-*] lines only.
        {
            auto mon_now = static_cast<uint32_t>(std::time(nullptr));
            if (mon_now - m_last_monitor_ts >= MONITOR_INTERVAL_S) {
                m_last_monitor_ts = mon_now;
                m_pool_monitor.run_cycle(m_tracker, m_best_share_hash);
            }
        }

        // Publish lock-free snapshot for all IO-thread consumers
        publish_snapshot();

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
            // #1716 part B: apply the hourly banscore forgiveness.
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
            // Parked version-message checks: run again now.
            run_download_retries();

            // Work refresh on IO thread — NO lock held. Takes 1-5s but doesn't
            // block shared_lock readers (handle_get_share, send_shares).
            // This phase reads the verified chain only through
            // verified_counts, taken under the lock: a share minted in this
            // window changes the tracker under the exclusive lock.
            if (best_changed) {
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
            // verified chain was empty can finally download it.  On best-change
            // push immediately; additionally fire ONE delayed re-advert when the
            // verified chain first becomes non-empty (covers peers that connected
            // during the empty window and never see a best-change event).
            if (best_changed && !m_peers.empty()) {
                readvertise_best_share();
            }
            // The count this cycle took under the lock: a share minted after
            // the unlock is seen by the next cycle.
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

            // Clear flag AFTER drain — prevents new think() from starting
            // while deferred shares are still being added to the tracker.
            m_think_running.store(false);
            LOG_INFO << "[ASYNC-THINK] cycle complete — IO thread free";

            // If verification budget was exhausted, schedule continuation.
            // The IO thread processes network I/O between verification batches.
            if (needs_continue) {
                boost::asio::post(*m_context, [this]() { run_think(); });
            }
        } catch (const std::exception& e) {
            LOG_ERROR << "run_think() IO phase failed: " << e.what();
            m_think_running.store(false);
        } catch (...) {
            LOG_ERROR << "run_think() IO phase failed: unknown error";
            m_think_running.store(false);
        }
      });
    });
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
                            if (s->m_stale_info == dgb::StaleInfo::orphan) ++orphan_count;
                            else if (s->m_stale_info == dgb::StaleInfo::doa) ++doa_count;
                        });
                        ++total_recent;
                    }
                } catch (...) {}
            }
        }
    }
    double stale_prop = dgb::compute_stale_prop(orphan_count, doa_count, total_recent);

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
                            << coins << ")=" << coins << " tDGB";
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
                std::min(height - 1, static_cast<int>(m_tracker.m_params->target_lookbehind)),
                /*min_work=*/false);
            double pool_hs = static_cast<double>(aps.GetLow64());
            double real_pool_hs = dgb::compute_real_pool_hashrate(pool_hs, stale_prop);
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
                etb_secs = dgb::compute_expected_time_to_block(
                    static_cast<double>(block_aps.GetLow64()), real_pool_hs,
                    /*average_attempts_overflowed=*/block_aps.IsNull(),
                    /*block_target_nonzero=*/!block_target.IsNull());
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

    // Skip if think() is already in flight — the 5s timer will retry.
    if (m_think_running.load()) {
        m_clean_running.store(false);
        return;
    }

    // Post the entire clean_tracker body to the compute thread.
    // This guarantees chain modifications happen under exclusive lock,
    // never concurrent with think() or IO-thread reads.
    m_think_running.store(true);  // block think() re-entry during clean

    boost::asio::post(m_think_pool, [this]() {
      m_compute_thread_id.store(std::this_thread::get_id(), std::memory_order_relaxed);

      bool clean_best_changed = false;
      bool clean_tails_dropped = false;
      bool bootstrap = false;
      try {
        std::unique_lock lock(m_tracker_mutex);  // exclusive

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
                ? dgb::SupersedeHint{}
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
                apply_min_protocol_ratchet();  // oracle main.py:216 (per best-share advance)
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
    // 2*CHAIN_LENGTH+10 threshold ensures only shares well beyond the PPLNS
    // window are removed. While the supersede hint is active, the challenger
    // segment's tail (keyed by its segment id) is not trimmed.
    {
        const auto dropped = dgb::drop_tails(m_tracker, m_supersede_hint, CL);
        const int total_dropped = dropped.total_dropped;
        clean_tails_dropped = total_dropped > 0;
        if (total_dropped > 0 || dropped.exempted > 0)
            LOG_INFO << "[clean-drop-tails] dropped " << total_dropped << " shares"
                     << " chain_size=" << m_tracker.chain.size()
                     << " heads=" << m_tracker.chain.get_heads().size()
                     << " exempted=" << dropped.exempted;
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
            ? dgb::SupersedeHint{}
            : gate_supersede_convergence(
                  m_tracker.compute_supersede_hint(m_best_share_hash, SUPERSEDE_VERIFY_BUDGET));
        auto result = m_tracker.think(block_rel_height, prev_block, bits, bootstrap,
                                      m_supersede_hint);
        m_last_top5_heads = std::move(result.top5_heads);
        if (!result.best.IsNull()) {
            clean_best_changed = (m_best_share_hash != result.best);
            m_best_share_hash = result.best;
            apply_min_protocol_ratchet();  // oracle main.py:216 (per best-share advance)
        }
        publish_snapshot();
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

    // Step 5b: size limit on the two raw-byte maps (compute thread, exclusive
    // lock). Removal from the chain already drops a share's bytes
    // (wire_chain_hooks()), so both maps track chain membership; this is the
    // ceiling on top. Each map is limited on its own, so bytes of shares not
    // yet verified never push out the relay bytes of verified ones. Relay
    // bytes only: send_shares and the LevelDB persist fall back to
    // pack(share) on a miss.
    if (m_raw_share_pending.size() > m_max_raw_shares)
    {
        LOG_INFO << "[clean] unverified raw-share bytes " << m_raw_share_pending.size()
                 << " > limit " << m_max_raw_shares << ": cleared (relay bytes only)";
        m_raw_share_pending.clear();
    }
    if (m_raw_share_cache.size() > m_max_raw_shares)
    {
        LOG_INFO << "[clean] raw-share cache " << m_raw_share_cache.size()
                 << " > limit " << m_max_raw_shares << ": cleared (relay bytes only)";
        m_raw_share_cache.clear();
    }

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
      // Lock released — post work refresh + drain to IO thread.
      // Work refresh (1-5s) runs WITHOUT any lock so shared_lock readers
      // (handle_get_share, send_shares) are never blocked.
      boost::asio::post(*m_context, [this, clean_best_changed, clean_tails_dropped]() {
        // Enforce the m_known_txs cap once per clean cycle. This is the only
        // live call site; it must stay on the IO thread (see the function).
        evict_known_txs_io_phase();
        if (clean_best_changed && m_on_best_share_changed) {
            LOG_INFO << "[CLEAN] IO-phase: work refresh (best changed)";
            m_on_best_share_changed();
        }
        // Every pass, with whether it dropped tails: dropping tails lowers
        // the depth of the best without changing it, so the hook above does
        // not fire. Before the drain below adds the pending shares.
        if (m_on_clean_pass)
            m_on_clean_pass(clean_tails_dropped);
        drain_pending_adds();
        // Parked version-message checks: run again now (every clean tick,
        // so the wait is bounded even when no share arrives).
        run_download_retries();
        m_think_running.store(false);
        m_clean_running.store(false);
      });
    }); // end of m_think_pool lambda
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

} // namespace dgb