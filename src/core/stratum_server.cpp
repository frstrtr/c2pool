// SPDX-License-Identifier: AGPL-3.0-or-later
#include <cctype>
#include <algorithm>
#include "stratum_server.hpp"
#include "mining_interface.hpp" // MiningInterface
#include "address_utils.hpp"    // address utilities
#include "stratum_username.hpp"  // pure login-field parsers
#include "merged_chain_addr.hpp"  // merged chains' address versions (SSOT: aux_chain_params)
#include "known_key_payout.hpp"   // payouts whose private key is public (login policy)
#include "segwit_login.hpp"       // the segwit checksum / version rule at the door (login policy)
#include "log_text.hpp"           // miner-supplied strings stay on one log line

#include <core/hash.hpp>
#include <core/target_utils.hpp>
#include <btclibs/util/strencodings.h>
#include <crypto/scrypt.h>

#include <algorithm>
#include <iomanip>
#include <sstream>
#include <ctime>
#include <chrono>
#include <cmath>
#include <cstring>
#include <exception>
#include <boost/algorithm/string.hpp>
#ifndef _WIN32
#include <signal.h>   // sigaction: the SIGHUP disposition the TLS listener restores
#endif
#ifdef __linux__
#include <cerrno>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#endif

namespace {
// Sample kernel-measured TCP round-trip time for a connected socket, in ms.
// Same value `ss -ti` prints (tcpi_rtt, microseconds). Linux-only; 0 elsewhere
// or on any error (socket closed, not yet established).
inline double sample_tcp_rtt_ms(int fd) {
#ifdef __linux__
    struct tcp_info ti;
    socklen_t len = sizeof(ti);
    if (fd >= 0 && ::getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &len) == 0)
        return static_cast<double>(ti.tcpi_rtt) / 1000.0;
#else
    (void)fd;
#endif
    return 0.0;
}

}  // namespace

namespace core {

// ─── RateMonitor implementation (p2pool: util.math.RateMonitor) ───

void RateMonitor::prune_locked() {
    double start_time = std::chrono::duration<double>(
        std::chrono::system_clock::now().time_since_epoch()).count() - max_lookback_time_;
    while (!datums_.empty() && datums_.front().timestamp <= start_time)
        datums_.pop_front();
}

void RateMonitor::add_datum(double work, const std::array<uint8_t, 20>& pubkey_hash,
                            const std::string& user, bool dead) {
    std::lock_guard<std::mutex> lock(mutex_);
    prune_locked();
    double t = std::chrono::duration<double>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    if (first_timestamp_ == 0.0) {
        // p2pool: first datum sets first_timestamp but is NOT added to datums
        first_timestamp_ = t;
    } else {
        datums_.push_back({t, work, pubkey_hash, user, dead});
    }
}

std::pair<std::vector<RateMonitor::Datum>, double>
RateMonitor::get_datums_in_last(double dt) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const_cast<RateMonitor*>(this)->prune_locked();
    if (dt <= 0) dt = max_lookback_time_;
    double now = std::chrono::duration<double>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    double cutoff = now - dt;
    std::vector<Datum> result;
    for (const auto& d : datums_) {
        if (d.timestamp > cutoff)
            result.push_back(d);
    }
    double effective_dt = (first_timestamp_ > 0.0)
        ? std::min(dt, now - first_timestamp_)
        : 0.0;
    return {std::move(result), effective_dt};
}

/// Static member definition
std::atomic<uint64_t> StratumSession::job_counter_{0};

// HTTP connections taken from the stratum port: how many are live (in total
// and per cap key; both connection caps count them), the hand-offs in
// progress (in total and per cap key; the hand-off budget counts them) and
// the rate limit on their log lines. Shared with every connection's slot and
// log callbacks.
struct StratumServer::HttpState {
    std::mutex mutex;
    size_t live = 0;
    std::map<boost::asio::ip::address, size_t> per_key;   // per_ip_cap_key -> live
    size_t handoffs = 0;
    size_t handoffs_peak = 0;
    std::map<boost::asio::ip::address, size_t> handoff_per_key;   // per_ip_cap_key -> hand-offs
    // At most one full line per 60 s; the requests in between are counted and
    // summarised in one line written with the first request after the 60 s
    // (there is no timer: with no later request, no summary). Failed requests
    // (malformed, cut off, timed out) the same way, on their own limiter.
    RefusalLogLimiter log{std::chrono::seconds(60)};
    RefusalLogLimiter err_log{std::chrono::seconds(60)};
    std::atomic<uint64_t> requests{0};
    std::atomic<uint64_t> log_lines{0};
    std::atomic<uint64_t> error_log_lines{0};

    size_t from(const boost::asio::ip::address& key)
    {
        std::lock_guard<std::mutex> lk(mutex);
        auto it = per_key.find(key);
        return it == per_key.end() ? 0 : it->second;
    }
    size_t total()
    {
        std::lock_guard<std::mutex> lk(mutex);
        return live;
    }
};

// Constructed with st->mutex held; the destructor takes it. Entries at zero
// are erased from both maps.
struct StratumServer::HttpSlot {
    std::shared_ptr<HttpState> st;
    boost::asio::ip::address key;
    bool handoff = false;

    HttpSlot(std::shared_ptr<HttpState> s, boost::asio::ip::address k, bool h)
        : st(std::move(s)), key(k), handoff(h)
    {
        ++st->live;
        ++st->per_key[key];
        if (handoff) {
            ++st->handoff_per_key[key];
            st->handoffs_peak = std::max(st->handoffs_peak, ++st->handoffs);
        }
    }
    HttpSlot(const HttpSlot&) = delete;
    HttpSlot& operator=(const HttpSlot&) = delete;
    ~HttpSlot()
    {
        std::lock_guard<std::mutex> lk(st->mutex);
        --st->live;
        auto it = st->per_key.find(key);
        if (it != st->per_key.end() && --it->second == 0)
            st->per_key.erase(it);
        if (handoff) {
            --st->handoffs;
            auto h = st->handoff_per_key.find(key);
            if (h != st->handoff_per_key.end() && --h->second == 0)
                st->handoff_per_key.erase(h);
        }
    }
};

StratumServer::StratumServer(net::io_context& ioc, const std::string& address, uint16_t port, std::shared_ptr<IWorkSource> mining_interface)
    : ioc_(ioc)
    , acceptor_(ioc)
    , mining_interface_(mining_interface)
    , bind_address_(address)
    , port_(port)
    , running_(false)
    , http_state_(std::make_shared<HttpState>())
    , idle_reap_timer_(ioc)
    , refusal_log_timer_(ioc)
{
}

void StratumServer::set_http(bool on, StratumHttpHandler handler, StratumHttpLimits limits)
{
    std::lock_guard<std::mutex> lk(http_mutex_);
    http_on_ = on;
    http_handler_ = std::move(handler);
    http_limits_ = limits;
}

bool StratumServer::http_on() const
{
    std::lock_guard<std::mutex> lk(http_mutex_);
    return http_on_;
}

StratumServer::HttpConfig StratumServer::http_config() const
{
    std::lock_guard<std::mutex> lk(http_mutex_);
    return {http_on_, http_handler_, http_limits_};
}

std::size_t StratumServer::connection_cap() const
{
    return mining_interface_ ? mining_interface_->get_stratum_config().max_stratum_connections : 0;
}

size_t StratumServer::get_http_connection_count() const
{
    return http_state_->total();
}

uint64_t StratumServer::get_http_requests() const
{
    return http_state_->requests.load();
}

uint64_t StratumServer::get_http_log_lines() const
{
    return http_state_->log_lines.load();
}

uint64_t StratumServer::get_http_error_log_lines() const
{
    return http_state_->error_log_lines.load();
}

std::shared_ptr<void> StratumServer::acquire_http_slot(const boost::asio::ip::address& peer)
{
    const auto key = per_ip_cap_key(peer);
    std::shared_ptr<HttpSlot> slot;
    {
        std::lock_guard<std::mutex> lk(http_state_->mutex);
        slot = std::make_shared<HttpSlot>(http_state_, key, false);
    }
    http_state_->requests.fetch_add(1);
    return slot;
}

StratumServer::HttpHandoff StratumServer::try_acquire_http_handoff(const boost::asio::ip::address& peer,
                                                                  std::size_t cap,
                                                                  const StratumHttpLimits& limits)
{
    const auto budget = stratum_http_budget(cap, limits.budget, limits.per_ip);
    const auto key = per_ip_cap_key(peer);
    HttpHandoff r;
    std::shared_ptr<HttpSlot> slot;
    {
        std::lock_guard<std::mutex> lk(http_state_->mutex);
        if (http_state_->handoffs >= budget.handoffs) {
            r.refusal = HttpRefusal::Budget;
            return r;
        }
        const auto it = http_state_->handoff_per_key.find(key);
        if ((it == http_state_->handoff_per_key.end() ? 0 : it->second) >= budget.per_key) {
            r.refusal = HttpRefusal::Share;
            return r;
        }
        slot = std::make_shared<HttpSlot>(http_state_, key, true);
    }
    http_state_->requests.fetch_add(1);
    r.slot = std::move(slot);
    return r;
}

void StratumServer::record_http_refusal(HttpRefusal refusal, const std::string& peer_ip, std::size_t cap,
                                        const StratumHttpLimits& limits)
{
    const auto budget = stratum_http_budget(cap, limits.budget, limits.per_ip);
    const std::string peer = peer_ip.empty() ? std::string{} : " peer=" + peer_ip;
    if (refusal == HttpRefusal::Budget) {
        const uint64_t total = refused_http_budget_.fetch_add(1) + 1;
        log_refusal(http_budget_refusal_log_, peer_ip, peer,
                    "HTTP request answered 503: " + std::to_string(budget.handoffs)
                        + " HTTP requests in progress (--stratum-http-budget)",
                    "refused_http_budget_total", total);
    } else if (refusal == HttpRefusal::Share) {
        const uint64_t total = refused_http_share_.fetch_add(1) + 1;
        log_refusal(http_share_refusal_log_, peer_ip, peer,
                    "HTTP request answered 503: " + std::to_string(budget.per_key)
                        + " HTTP requests in progress from one address, IPv6 /64 (--stratum-http-per-ip)",
                    "refused_http_share_total", total);
    }
}

size_t StratumServer::get_http_handoffs() const
{
    std::lock_guard<std::mutex> lk(http_state_->mutex);
    return http_state_->handoffs;
}

size_t StratumServer::get_http_handoffs_peak() const
{
    std::lock_guard<std::mutex> lk(http_state_->mutex);
    return http_state_->handoffs_peak;
}

size_t StratumServer::get_http_handoff_keys() const
{
    std::lock_guard<std::mutex> lk(http_state_->mutex);
    return http_state_->handoff_per_key.size();
}

namespace {
// A C0 control byte (0x00..0x1f) or DEL (0x7f): never part of an address, a
// worker name, a job id this server issued or a hex field.
bool has_control_byte(const std::string& s)
{
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c == 0x7f)
            return true;
    }
    return false;
}

// Printable ASCII only, at most `max` bytes.
std::string printable(const std::string& in, std::size_t max)
{
    std::string out;
    for (char c : in) {
        if (out.size() >= max) { out += "..."; break; }
        out += (c >= 0x20 && c < 0x7f) ? c : '?';
    }
    return out;
}
}  // namespace

std::function<void(const std::string&, const std::string&, unsigned)>
StratumServer::http_response_logger(const std::string& peer_ip) const
{
    return [st = http_state_, peer_ip](const std::string& method, const std::string& target,
                                       unsigned status) {
        const std::string what = printable(method, 16) + " " + printable(target, 120)
                               + " -> " + std::to_string(status);
        std::lock_guard<std::mutex> lk(st->mutex);
        const auto now = RefusalLogLimiter::clock::now();
        if (auto summary = st->log.flush(now)) {
            LOG_INFO << "HTTP requests on stratum port: " << *summary;
            st->log_lines.fetch_add(1);
        }
        if (st->log.record(now, peer_ip, what)) {
            LOG_INFO << "HTTP request on stratum port from "
                     << (peer_ip.empty() ? std::string("?") : peer_ip) << ": " << what
                     << " (the next 60 s are counted, and summarised with the first request after)";
            st->log_lines.fetch_add(1);
        }
    };
}

std::function<void(const std::string&)>
StratumServer::http_error_logger(const std::string& peer_ip) const
{
    return [st = http_state_, peer_ip](const std::string& what_failed) {
        const std::string what = printable(what_failed, 160);
        std::lock_guard<std::mutex> lk(st->mutex);
        const auto now = RefusalLogLimiter::clock::now();
        if (auto summary = st->err_log.flush(now)) {
            LOG_WARNING << "HTTP requests on stratum port failed: " << *summary;
            st->error_log_lines.fetch_add(1);
        }
        if (st->err_log.record(now, peer_ip, what)) {
            LOG_WARNING << "HTTP request on stratum port from "
                        << (peer_ip.empty() ? std::string("?") : peer_ip) << " failed: " << what
                        << " (the next 60 s are counted, and summarised with the first failure after)";
            st->error_log_lines.fetch_add(1);
        }
    };
}

// ── The TLS listener (core/stratum_tls.hpp) ─────────────────────────────────
// A second acceptor feeding admit(), the plain listener's admission path, with
// the certificate store's current context: same caps, same sessions.

#ifndef _WIN32
namespace {
// SIGHUP's disposition before the first TLS listener of the process took it,
// and how many listeners hold it now. A process normally has one TLS
// listener; with several, the disposition goes back when the last closes
// (asio keeps its handler while any signal_set still has SIGHUP).
struct HupState {
    std::mutex mutex;
    int open = 0;
    struct sigaction saved {};
    bool saved_ok = false;
};
HupState& hup_state()
{
    static HupState s;
    return s;
}
void hup_listener_opened()
{
    auto& st = hup_state();
    std::lock_guard<std::mutex> lk(st.mutex);
    if (st.open++ == 0)
        st.saved_ok = ::sigaction(SIGHUP, nullptr, &st.saved) == 0;
}
void hup_listener_closed()
{
    auto& st = hup_state();
    std::lock_guard<std::mutex> lk(st.mutex);
    if (st.open > 0 && --st.open == 0 && st.saved_ok)
        ::sigaction(SIGHUP, &st.saved, nullptr);
}
}  // namespace
#endif

struct StratumServer::TlsListener {
    TlsListener(net::io_context& ioc, const TlsOptions& o)
        : acceptor(ioc)
        , certs(o.cert_file, o.key_file)
        , limiter(o.accept_rate, o.accept_burst, o.accept_rate_per_ip, o.accept_burst_per_ip)
        , options(o)
#ifndef _WIN32
        , reload_signal(ioc)
#endif
    {
    }
    tcp::acceptor acceptor;
    StratumTlsCertStore certs;
    StratumTlsAcceptLimiter limiter;        // io-thread state
    StratumTlsHandshakeGate handshake_gate;
    TlsOptions options;
    std::string bind_address;
    uint16_t port = 0;
#ifndef _WIN32
    net::signal_set reload_signal;   // SIGHUP: re-read the certificate and key
    bool hup_registered = false;     // counted in hup_listener_opened()
#endif
    // Failed handshakes: one line, then the rest of the minute counted into
    // the next one. io-thread state.
    RefusalLogLimiter failure_log{std::chrono::seconds(60)};
    std::atomic<uint64_t> failure_log_lines{0};
    std::atomic<uint64_t> handshakes{0};
    std::atomic<uint64_t> failures{0};
    std::atomic<uint64_t> refused_rate{0};
    std::atomic<uint64_t> refused_rate_per_ip{0};
    std::atomic<uint64_t> refused_handshakes{0};
};

bool StratumServer::start_tls(const TlsOptions& options, std::string* error)
{
    auto fail = [&](const std::string& why) {
        if (error) *error = why;
        return false;
    };
    if (!running_)
        return fail("the stratum listener is not running");
    if (tls_)
        return fail("the TLS listener is already open");
    if (!stratum_tls_supported())
        return fail("this build has no TLS support (built without OpenSSL: CMake option C2POOL_STRATUM_TLS=OFF)");
    const std::string host = options.bind_address.empty() ? bind_address_ : options.bind_address;
    if (options.port != 0 && options.port == port_ && host == bind_address_)
        return fail(host + ":" + std::to_string(options.port) + " is the plain stratum listener's own address");
    auto l = std::make_unique<TlsListener>(ioc_, options);
    std::string why;
    if (!l->certs.reload(why))
        return fail(why);
    try {
        const tcp::endpoint endpoint{net::ip::make_address(host), options.port};
        l->acceptor.open(endpoint.protocol());
        l->acceptor.set_option(net::socket_base::reuse_address(true));
        l->acceptor.bind(endpoint);
        l->acceptor.listen(net::socket_base::max_listen_connections);
        l->port = l->acceptor.local_endpoint().port();
    } catch (const std::exception& e) {
        return fail("cannot listen on " + host + ":" + std::to_string(options.port) + ": " + e.what());
    }
    l->bind_address = host;
#ifndef _WIN32
    // SA_RESTART: a restartable system call interrupted by SIGHUP in another
    // thread resumes instead of failing with EINTR. Waits that are never
    // restarted (poll, epoll_wait, and so zmq receives) still see EINTR and
    // retry themselves. The disposition before (SIG_IGN under nohup, say) is
    // put back when the last TLS listener of the process closes.
    hup_listener_opened();
    l->hup_registered = true;
    boost::system::error_code sig_ec;
    l->reload_signal.add(SIGHUP, net::signal_set::flags::restart, sig_ec);
    if (sig_ec)
        LOG_WARNING << "stratum TLS: SIGHUP will not re-read the certificate: " << sig_ec.message();
#endif
    tls_ = std::move(l);
    accept_tls_connections();
    arm_tls_reload_signal();
    return true;
}

void StratumServer::accept_tls_connections()
{
    tls_->acceptor.async_accept(
        [this](boost::system::error_code ec, tcp::socket socket)
        {
            handle_tls_accept(ec, std::move(socket));
        });
}

void StratumServer::handle_tls_accept(boost::system::error_code ec, tcp::socket socket)
{
    if (ec == net::error::operation_aborted)
        return;   // stop() closed the listener
    if (ec) {
        retry_accept_after_failure(ec, "Stratum TLS accept error", tls_accept_backoff_, tls_accept_retry_timer_,
                                   [this] {
                                       if (running_ && tls_ && tls_->acceptor.is_open())
                                           accept_tls_connections();
                                   });
        return;
    }
    if (const uint64_t n = tls_accept_backoff_.on_accepted())
        LOG_INFO << "Stratum TLS accepting again after " << n << " failed accept(s)";
    std::shared_ptr<StratumTlsContext> ctx;
    std::shared_ptr<StratumTlsHandshakeGate::Slot> slot;
    bool refused = false;
    if (!ec) {
        // Before any TLS work: the accept rate (all addresses, then this
        // address's) and the handshakes in progress (total, then this
        // address's). Over any: closed here, counted, logged rate-limited.
        boost::system::error_code ep_ec;
        const auto ep = socket.remote_endpoint(ep_ec);
        const auto key = ep_ec ? boost::asio::ip::address{} : per_ip_cap_key(ep.address());
        const std::string peer_ip = ep_ec ? std::string{} : ep.address().to_string();
        const std::string peer = ep_ec ? std::string{}
            : " peer=" + peer_ip + ":" + std::to_string(ep.port());
        const auto& o = tls_->options;
        std::string detail;
        const auto now = StratumTlsAcceptLimiter::clock::now();
        // The rate is checked first and spent last: an accept the handshake
        // bound refuses takes no token.
        const auto verdict = tls_->limiter.check(key, now);
        if (verdict == StratumTlsAcceptLimiter::Verdict::Rate) {
            tls_->refused_rate.fetch_add(1);
            std::ostringstream d;
            d << "TLS accept rate " << o.accept_rate << "/s (burst " << o.accept_burst << ") reached";
            detail = d.str();
        } else if (verdict == StratumTlsAcceptLimiter::Verdict::RatePerIp) {
            tls_->refused_rate_per_ip.fetch_add(1);
            std::ostringstream d;
            d << "TLS accept rate from one address, IPv6 /64, " << o.accept_rate_per_ip
              << "/s (burst " << o.accept_burst_per_ip << ") reached";
            detail = d.str();
        } else if (!(slot = tls_->handshake_gate.try_acquire(
                         key, o.max_handshakes, o.max_handshakes_per_ip, now,
                         // Evict for the newcomer only when admit() would take it.
                         would_admit(ep_ec ? boost::asio::ip::address{} : ep.address())
                             ? std::chrono::duration_cast<StratumTlsHandshakeGate::clock::duration>(o.evict_after)
                             : StratumTlsHandshakeGate::clock::duration::max()))) {
            tls_->refused_handshakes.fetch_add(1);
            detail = std::to_string(tls_->handshake_gate.in_progress()) + " TLS handshakes in progress, "
                   + std::to_string(tls_->handshake_gate.in_progress_from(key))
                   + " from one address, none older than " + std::to_string(o.evict_after.count())
                   + " ms to evict (at most " + std::to_string(o.max_handshakes) + ", "
                   + std::to_string(o.max_handshakes_per_ip) + " per address)";
        } else {
            tls_->limiter.take(key);
        }
        if (!detail.empty()) {
            refused = true;
            const uint64_t total = tls_->refused_rate.load() + tls_->refused_rate_per_ip.load()
                                 + tls_->refused_handshakes.load();
            // Counted by per_ip_cap_key: an IPv6 /64 is one entry.
            log_refusal(tls_refusal_log_, ep_ec ? std::string{} : key.to_string(), peer, detail,
                        "refused_tls_total", total);
            boost::system::error_code ignore;
            socket.shutdown(tcp::socket::shutdown_both, ignore);
            socket.close(ignore);
        } else {
            ctx = tls_->certs.current();   // re-read first when a file changed
            if (!ctx) {
                refused = true;
                boost::system::error_code ignore;
                socket.close(ignore);
            }
        }
    }
    if (!refused)
        admit(ec, std::move(socket), std::move(ctx), std::move(slot));
    if (running_ && tls_->acceptor.is_open())
        accept_tls_connections();
}

void StratumServer::arm_tls_reload_signal()
{
#ifndef _WIN32
    tls_->reload_signal.async_wait([this](const boost::system::error_code& ec, int) {
        if (ec)
            return;   // cancelled: stop()
        LOG_INFO << "stratum TLS: SIGHUP: re-reading the certificate and key";
        reload_tls();
        if (running_)
            arm_tls_reload_signal();
    });
#endif
}

void StratumServer::stop_tls_listener()
{
    if (!tls_)
        return;
    boost::system::error_code ec;
    tls_->acceptor.cancel(ec);
    tls_->acceptor.close(ec);
#ifndef _WIN32
    tls_->reload_signal.cancel(ec);
    tls_->reload_signal.clear(ec);   // asio sets SIG_DFL when no signal_set has SIGHUP left
    if (tls_->hup_registered) {
        tls_->hup_registered = false;
        hup_listener_closed();       // the last one: the disposition before goes back
    }
#endif
}

bool StratumServer::is_tls_running() const
{
    return tls_ && tls_->acceptor.is_open();
}

std::string StratumServer::get_tls_bind_address() const
{
    return tls_ ? tls_->bind_address : std::string{};
}

uint16_t StratumServer::get_tls_port() const
{
    return tls_ && tls_->acceptor.is_open() ? tls_->port : 0;
}

bool StratumServer::reload_tls(std::string* error)
{
    if (!tls_) {
        if (error) *error = "the TLS listener is not open";
        return false;
    }
    std::string why;
    if (!tls_->certs.reload(why)) {
        LOG_WARNING << "stratum TLS: " << tls_->certs.cert_file() << " / " << tls_->certs.key_file()
                    << " did not load (" << why
                    << "); new connections keep the certificate loaded before";
        if (error) *error = why;
        return false;
    }
    LOG_INFO << "stratum TLS: reloaded " << tls_->certs.cert_file() << " / " << tls_->certs.key_file()
             << " (" << get_tls_certificate_summary() << "); new connections use it";
    if (auto ctx = tls_->certs.current(); ctx && stratum_tls_validity_problem(*ctx))
        LOG_WARNING << "stratum TLS: the certificate " << tls_->certs.cert_file() << " is "
                    << *stratum_tls_validity_problem(*ctx) << "; miners that verify it will refuse it";
    return true;
}

uint64_t StratumServer::get_tls_reloads() const
{
    return tls_ ? tls_->certs.reloads() : 0;
}

uint64_t StratumServer::get_tls_reload_failures() const
{
    return tls_ ? tls_->certs.reload_failures() : 0;
}

uint64_t StratumServer::get_tls_handshakes() const
{
    return tls_ ? tls_->handshakes.load() : 0;
}

uint64_t StratumServer::get_tls_handshake_failures() const
{
    return tls_ ? tls_->failures.load() : 0;
}

uint64_t StratumServer::get_tls_handshake_log_lines() const
{
    return tls_ ? tls_->failure_log_lines.load() : 0;
}

uint64_t StratumServer::get_tls_refused_rate() const
{
    return tls_ ? tls_->refused_rate.load() : 0;
}

uint64_t StratumServer::get_tls_refused_rate_per_ip() const
{
    return tls_ ? tls_->refused_rate_per_ip.load() : 0;
}

uint64_t StratumServer::get_tls_refused_handshakes() const
{
    return tls_ ? tls_->refused_handshakes.load() : 0;
}

uint64_t StratumServer::get_tls_handshake_evictions() const
{
    return tls_ ? tls_->handshake_gate.evictions() : 0;
}

StratumServer::TlsOptions StratumServer::get_tls_options() const
{
    return tls_ ? tls_->options : TlsOptions{};
}

std::chrono::milliseconds StratumServer::tls_first_byte_timeout() const
{
    return tls_ ? tls_->options.first_byte_timeout : kStratumTlsFirstByteTimeout;
}

std::size_t StratumServer::get_tls_handshakes_in_progress() const
{
    return tls_ ? tls_->handshake_gate.in_progress() : 0;
}

std::chrono::milliseconds StratumServer::tls_handshake_timeout() const
{
    return tls_ ? tls_->options.handshake_timeout : kStratumTlsHandshakeTimeout;
}

std::string StratumServer::get_tls_certificate_summary() const
{
    if (!tls_)
        return {};
    auto ctx = tls_->certs.current();
    return ctx ? describe_stratum_tls_context(*ctx) : std::string{};
}

std::optional<std::string> StratumServer::get_tls_certificate_validity_problem() const
{
    if (!tls_)
        return std::nullopt;
    auto ctx = tls_->certs.current();
    return ctx ? stratum_tls_validity_problem(*ctx) : std::nullopt;
}

void StratumServer::record_tls_handshake(bool ok, const std::string& peer_key, const std::string& peer_ip,
                                         const std::string& what)
{
    if (!tls_)
        return;
    if (ok) {
        tls_->handshakes.fetch_add(1);
        return;
    }
    const uint64_t total = tls_->failures.fetch_add(1) + 1;
    const std::string why = printable(what, 160);
    const auto now = RefusalLogLimiter::clock::now();
    if (auto summary = tls_->failure_log.flush(now)) {
        LOG_INFO << "Stratum TLS handshakes failed: " << *summary
                 << " tls_handshake_failures_total=" << (total - 1);
        tls_->failure_log_lines.fetch_add(1);
    }
    if (tls_->failure_log.record(now, peer_key, why)) {
        LOG_INFO << "Stratum TLS handshake failed: " << why
                 << (peer_ip.empty() ? std::string{} : " peer=" + peer_ip)
                 << " tls_handshake_failures_total=" << total
                 << " (the next 60 s are counted, and summarised with the first failure after)";
        tls_->failure_log_lines.fetch_add(1);
    }
}

bool configure_stratum_tls(StratumServer* stratum, const StratumTlsSettings& s)
{
    if (!s.enabled())
        return false;
    if (!stratum) {
        LOG_WARNING << "stratum TLS: not started: --stratum-tls " << s.bind
                    << " needs the stratum listener, which is disabled or did not start";
        return false;
    }
    std::string host;
    uint16_t port = 0;
    if (!parse_stratum_tls_bind(s.bind, host, port)) {
        LOG_ERROR << "stratum TLS: not started: --stratum-tls " << s.bind << " is not [HOST:]PORT";
        return false;
    }
    StratumServer::TlsOptions options;
    options.bind_address = host;
    options.port = port;
    options.cert_file = s.cert;
    options.key_file = s.key;
    options.accept_rate_per_ip = s.rate_per_ip;
    options.accept_burst_per_ip = static_cast<double>(s.burst_per_ip);
    options.max_handshakes = s.max_handshakes;
    options.max_handshakes_per_ip = s.max_handshakes_per_ip;
    std::string why;
    if (!stratum->start_tls(options, &why)) {
        // As for the plain stratum listener: logged, the node runs on
        // without it (the flags themselves were checked at start).
        LOG_ERROR << "stratum TLS: not started: " << why;
        return false;
    }
    const std::string bound = stratum->get_tls_bind_address();
    LOG_INFO << "stratum TLS: listening on "
             << (bound.find(':') != std::string::npos ? "[" + bound + "]" : bound) << ":"
             << stratum->get_tls_port() << " (stratum+ssl://, TLS 1.2+; "
             << stratum->get_tls_certificate_summary() << "; " << s.cert << " / " << s.key
             << " re-read when either changes, and on SIGHUP; " << stratum_tls_library_version() << ")";
    LOG_INFO << "stratum TLS: accept limits: " << options.accept_rate << "/s in total (burst "
             << options.accept_burst << "), " << options.accept_rate_per_ip << "/s per address (burst "
             << options.accept_burst_per_ip << "), " << options.max_handshakes << " handshakes in progress ("
             << options.max_handshakes_per_ip << " per address; 0 = no limit), first byte within "
             << options.first_byte_timeout.count() << " ms, handshake within "
             << options.handshake_timeout.count() << " ms";
    if (auto problem = stratum->get_tls_certificate_validity_problem())
        LOG_WARNING << "stratum TLS: the certificate " << s.cert << " is " << *problem
                    << "; miners that verify it will refuse it";
    if (auto problem = stratum_tls_key_permissions_problem(s.key))
        LOG_WARNING << "stratum TLS: " << *problem;
    return true;
}

StratumServer::~StratumServer()
{
    stop();
}

bool StratumServer::start()
{
    try {
        auto const address = net::ip::make_address(bind_address_);
        tcp::endpoint endpoint{address, port_};
        
        acceptor_.open(endpoint.protocol());
        acceptor_.set_option(net::socket_base::reuse_address(true));
        acceptor_.bind(endpoint);
        acceptor_.listen(net::socket_base::max_listen_connections);
        
        running_ = true;
        accept_connections();
        start_idle_reaper();   // no-op unless session_idle_timeout_sec > 0

        LOG_INFO << "StratumServer started on " << bind_address_ << ":" << port_;
        return true;
        
    } catch (const std::exception& e) {
        LOG_ERROR << "Failed to start StratumServer: " << e.what();
        return false;
    }
}

void StratumServer::stop()
{
    if (!running_) return;

    try {
        // Stop accepting new connections first — no more sessions can spawn
        // after this point, so the snapshot below is exhaustive.
        boost::system::error_code ec;
        acceptor_.cancel(ec);
        acceptor_.close(ec);
        stop_tls_listener();           // the TLS acceptor and its SIGHUP wait, if open
        idle_reap_timer_.cancel();     // stop the zombie-session reaper
        refusal_log_timer_.cancel();   // a pending refusal summary is dropped at shutdown
        if (accept_retry_timer_) accept_retry_timer_->cancel();       // a pending accept retry
        if (tls_accept_retry_timer_) tls_accept_retry_timer_->cancel();
        running_ = false;

        // Snapshot + clear the live-sessions set under the mutex, then close
        // each one OUTSIDE the lock. cancel_timers() does asio operations
        // (timer.cancel + socket.close) that should not run with our
        // sessions_mutex_ held — the read-error handler will fire on the
        // io_context thread and try to acquire sessions_mutex_ via
        // unregister_session.
        std::set<std::shared_ptr<StratumSession>> snapshot;
        {
            std::lock_guard<std::mutex> lk(sessions_mutex_);
            snapshot = std::move(sessions_);
            sessions_.clear();
        }

        for (auto& session : snapshot) {
            try {
                session->shutdown();
            } catch (const std::exception& e) {
                LOG_WARNING << "StratumSession shutdown threw: " << e.what();
            }
        }

        LOG_INFO << "StratumServer stopped (closed " << snapshot.size()
                 << " active session" << (snapshot.size() == 1 ? "" : "s") << ")";
    } catch (const std::exception& e) {
        LOG_ERROR << "Error stopping StratumServer: " << e.what();
    }
}

void StratumServer::accept_connections()
{
    acceptor_.async_accept(
        [this](boost::system::error_code ec, tcp::socket socket)
        {
            handle_accept(ec, std::move(socket));
        });
}

void StratumServer::handle_accept(boost::system::error_code ec, tcp::socket socket)
{
    if (ec && ec != net::error::operation_aborted) {
        retry_accept_after_failure(ec, "Stratum accept error", accept_backoff_, accept_retry_timer_,
                                   [this] {
                                       if (running_)
                                           accept_connections();
                                   });
        return;
    }
    if (!ec) {
        if (const uint64_t n = accept_backoff_.on_accepted())
            LOG_INFO << "Stratum accepting again after " << n << " failed accept(s)";
    }
    admit(ec, std::move(socket), nullptr);

    // Continue accepting new connections
    if (running_) {
        accept_connections();
    }
}

void StratumServer::retry_accept_after_failure(const boost::system::error_code& ec, const char* what,
                                               core::AcceptBackoff& backoff,
                                               std::unique_ptr<net::steady_timer>& timer,
                                               std::function<void()> rearm)
{
    // Out of descriptors (EMFILE) an immediate retry fails again at once: the
    // loop spun and flooded the log. Wait 100 ms doubling to 1 s; report at
    // most once a minute.
    // The retry is armed before the report: a log sink that throws must not
    // leave the listener deaf.
    const auto f = backoff.on_failed(core::AcceptBackoff::clock::now());
    if (running_) {
        if (!timer)
            timer = std::make_unique<net::steady_timer>(ioc_);
        timer->expires_after(f.delay);
        timer->async_wait([rearm = std::move(rearm)](boost::system::error_code wait_ec) {
            if (!wait_ec)
                rearm();
        });
    }
    if (f.report)
        LOG_ERROR << what << ": " << ec.message()
                  << (f.unreported ? " (" + std::to_string(f.unreported) + " more since the last report)" : std::string())
                  << "; next accept in " << f.delay.count() << " ms";
}

bool StratumServer::would_admit(const boost::asio::ip::address& peer) const
{
    // admit()'s refusals, read only: the drain gate, the node cap and the
    // per-IP cap over the connected sessions (admit() would also close the
    // ones the hygiene knobs condemn; not counted here, so this errs toward
    // "no").
    if (!accepting_.load())
        return false;
    const core::stratum::StratumConfig* cfg =
        mining_interface_ ? &mining_interface_->get_stratum_config() : nullptr;
    const size_t cap = cfg ? cfg->max_stratum_connections : 0;
    const size_t ip_cap = cfg ? cfg->max_stratum_connections_per_ip : 0;
    if (cap == 0 && ip_cap == 0)
        return true;
    const bool per_ip = ip_cap > 0 && !peer.is_unspecified();
    const auto ip_key = per_ip ? per_ip_cap_key(peer) : boost::asio::ip::address{};
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    size_t live = http_state_->total();
    size_t from_ip = per_ip ? http_state_->from(ip_key) : 0;
    for (const auto& s : sessions_) {
        if (!s->is_connected()) continue;
        ++live;
        if (per_ip && per_ip_cap_key(s->peer_address()) == ip_key) ++from_ip;
    }
    return !(cap > 0 && live >= cap) && !(per_ip && from_ip >= ip_cap);
}

void StratumServer::admit(boost::system::error_code ec, tcp::socket socket,
                          std::shared_ptr<StratumTlsContext> tls,
                          std::shared_ptr<StratumTlsHandshakeGate::Slot> tls_slot)
{
    if (!ec && !accepting_.load()) {
        // ── Drain mode (#866 action 2): refuse every new connection so miners
        // dropped by a ramp-down step cannot reconnect here. Counted apart from
        // the cap refusals so the two causes stay distinguishable.
        refused_draining_.fetch_add(1);
        boost::system::error_code ignore;
        socket.shutdown(tcp::socket::shutdown_both, ignore);
        socket.close(ignore);
    } else if (!ec) {
        // ── STRICT per-node miner cap (interim hardening fix #5) ──
        // Admission control BEFORE register_session: if the node already holds
        // max_stratum_connections live sessions, close the new socket cleanly,
        // WARN, bump the refused counter, and keep accepting. 0 = unlimited.
        // Dead sessions are normally pruned lazily in notify_all(); prune here
        // too when at cap so lingering closed sockets never starve real miners.
        // The per-source-IP cap (max_stratum_connections_per_ip, 0 = unlimited)
        // is checked the same way after the node cap.
        // At either cap, live sessions the hygiene knobs already condemn
        // (StratumSession::reclaim_reason: no authorize by the handshake
        // deadline, or idle past the idle timeout) are closed here as well:
        // their timer / the next reaper sweep would close them a little later,
        // and until then a real miner would be refused.
        const core::stratum::StratumConfig* cfg =
            mining_interface_ ? &mining_interface_->get_stratum_config() : nullptr;
        const size_t cap = cfg ? cfg->max_stratum_connections : 0;
        const size_t ip_cap = cfg ? cfg->max_stratum_connections_per_ip : 0;
        boost::system::error_code ep_ec;
        const auto ep = socket.remote_endpoint(ep_ec);
        const bool per_ip = ip_cap > 0 && !ep_ec;
        const auto ip_key = per_ip ? per_ip_cap_key(ep.address()) : boost::asio::ip::address{};
        size_t live = 0;
        size_t from_ip = 0;
        // An HTTP connection taken from this port (core/stratum_http.hpp) is
        // not a session; while open it counts toward both caps.
        size_t http_live = 0;
        std::vector<std::pair<std::shared_ptr<StratumSession>, const char*>> reclaimed;
        if (cap > 0 || per_ip) {
            std::lock_guard<std::mutex> lock(sessions_mutex_);
            http_live = http_state_->total();
            const size_t http_from_ip = per_ip ? http_state_->from(ip_key) : 0;
            auto count_from_ip = [&] {
                size_t n = http_from_ip;
                for (const auto& s : sessions_)
                    if (s->is_connected() && per_ip_cap_key(s->peer_address()) == ip_key)
                        ++n;
                return n;
            };
            if ((cap > 0 && sessions_.size() + http_live >= cap)
                || (per_ip && count_from_ip() >= ip_cap)) {
                for (auto it = sessions_.begin(); it != sessions_.end(); ) {
                    if (!(*it)->is_connected()) {
                        it = sessions_.erase(it);
                    } else if (const char* why = (*it)->reclaim_reason(*cfg)) {
                        reclaimed.emplace_back(*it, why);
                        it = sessions_.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
            live = sessions_.size() + http_live;
            if (per_ip)
                from_ip = count_from_ip();
        }
        // Closed outside sessions_mutex_ (as drop_sessions does): each close
        // runs the normal disconnect path, which may re-take the mutex.
        for (auto& [s, why] : reclaimed)
            s->drop_stale(why);
        if (!reclaimed.empty())
            LOG_INFO << "[Stratum] at a connection cap: closed " << reclaimed.size()
                     << " stale session(s) before admitting a new one";
        const std::string peer_ip = ep_ec ? std::string{} : ep.address().to_string();
        const std::string peer = ep_ec ? std::string{}
            : " peer=" + peer_ip + ":" + std::to_string(ep.port());
        // Refusal WARN lines are rate-limited per cap (log_refusal); the
        // counters count every refusal.
        if (cap > 0 && live >= cap) {
            const uint64_t total = refused_connections_.fetch_add(1) + 1;
            log_refusal(cap_refusal_log_, peer_ip, peer,
                        "node at miner cap " + std::to_string(live) + "/" + std::to_string(cap)
                            + (http_live ? " incl. " + std::to_string(http_live) + " HTTP" : std::string{})
                            + " (max_stratum_connections)",
                        "refused_total", total);
            boost::system::error_code ignore;
            socket.shutdown(tcp::socket::shutdown_both, ignore);
            socket.close(ignore);
        } else if (per_ip && from_ip >= ip_cap) {
            const uint64_t total = refused_per_ip_.fetch_add(1) + 1;
            log_refusal(per_ip_refusal_log_, peer_ip, peer,
                        std::to_string(from_ip) + "/" + std::to_string(ip_cap)
                            + " sessions from one address, IPv6 /64 (max_stratum_connections_per_ip)",
                        "refused_per_ip_total", total);
            boost::system::error_code ignore;
            socket.shutdown(tcp::socket::shutdown_both, ignore);
            socket.close(ignore);
        } else {
            // Create, register, and start Stratum session
            auto session = std::make_shared<StratumSession>(std::move(socket), mining_interface_, this,
                                                            std::move(tls));
            if (tls_slot)
                session->hold_tls_handshake_slot(std::move(tls_slot));
            register_session(session);
            session->start();
        }
    } else {
        LOG_ERROR << "Stratum accept error: " << ec.message();
    }
}

void StratumServer::log_refusal(RefusalLogLimiter& lim, const std::string& peer_ip,
                                const std::string& peer, const std::string& detail,
                                const char* total_name, uint64_t total)
{
    const uint32_t interval = mining_interface_
        ? mining_interface_->get_stratum_config().refusal_log_interval_sec : 10;
    lim.set_window(std::chrono::seconds(interval));
    const auto now = RefusalLogLimiter::clock::now();
    // A due summary goes out first, so a new window starts counting after it.
    if (auto summary = lim.flush(now)) {
        LOG_WARNING << "Stratum connections refused: " << *summary
                    << " " << total_name << "=" << (total - 1);
        refusal_lines_logged_.fetch_add(1);
    }
    if (lim.record(now, peer_ip, detail)) {
        LOG_WARNING << "Stratum connection refused: " << detail << peer
                    << " " << total_name << "=" << total
                    << (interval > 0 ? " (further refusals summarised every "
                                           + std::to_string(interval) + " s)"
                                     : std::string{});
        refusal_lines_logged_.fetch_add(1);
        return;
    }
    // Counted into a summary: written when its window ends, even if no
    // further refusal arrives.
    arm_refusal_log_timer();
}

void StratumServer::arm_refusal_log_timer()
{
    if (!running_)
        return;
    std::optional<RefusalLogLimiter::clock::time_point> next;
    for (const auto* lim : {&cap_refusal_log_, &per_ip_refusal_log_,
                            &http_budget_refusal_log_, &http_share_refusal_log_, &tls_refusal_log_})
        if (auto d = lim->due(); d && (!next || *d < *next))
            next = d;
    // Armed already for this summary or an earlier one: keep it.
    if (!next || (refusal_log_timer_due_ && *refusal_log_timer_due_ <= *next))
        return;
    // expires_at() aborts an armed wait (its handler sees operation_aborted).
    refusal_log_timer_due_ = next;
    refusal_log_timer_.expires_at(*next);
    refusal_log_timer_.async_wait([this](const boost::system::error_code& ec) {
        if (ec) return;   // re-armed earlier, or cancelled at shutdown
        if (!running_) return;
        refusal_log_timer_due_.reset();
        flush_refusal_logs();
    });
}

void StratumServer::flush_refusal_logs()
{
    const auto now = RefusalLogLimiter::clock::now();
    if (auto summary = cap_refusal_log_.flush(now)) {
        LOG_WARNING << "Stratum connections refused: " << *summary
                    << " refused_total=" << refused_connections_.load();
        refusal_lines_logged_.fetch_add(1);
    }
    if (auto summary = per_ip_refusal_log_.flush(now)) {
        LOG_WARNING << "Stratum connections refused: " << *summary
                    << " refused_per_ip_total=" << refused_per_ip_.load();
        refusal_lines_logged_.fetch_add(1);
    }
    if (auto summary = http_budget_refusal_log_.flush(now)) {
        LOG_WARNING << "Stratum connections refused: " << *summary
                    << " refused_http_budget_total=" << refused_http_budget_.load();
        refusal_lines_logged_.fetch_add(1);
    }
    if (auto summary = http_share_refusal_log_.flush(now)) {
        LOG_WARNING << "Stratum connections refused: " << *summary
                    << " refused_http_share_total=" << refused_http_share_.load();
        refusal_lines_logged_.fetch_add(1);
    }
    if (auto summary = tls_refusal_log_.flush(now)) {
        LOG_WARNING << "Stratum connections refused: " << *summary << " refused_tls_total="
                    << (get_tls_refused_rate() + get_tls_refused_rate_per_ip() + get_tls_refused_handshakes());
        refusal_lines_logged_.fetch_add(1);
    }
    arm_refusal_log_timer();   // the other cap's summary may fall due later
}

void StratumServer::register_session(std::shared_ptr<StratumSession> s)
{
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    sessions_.insert(std::move(s));
}

void StratumServer::unregister_session(std::shared_ptr<StratumSession> s)
{
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    sessions_.erase(s);
}

size_t StratumServer::get_session_count() const
{
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    return sessions_.size();
}

size_t StratumServer::get_live_session_count() const
{
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    size_t n = 0;
    for (const auto& s : sessions_)
        if (s->is_connected()) ++n;
    return n;
}

size_t StratumServer::drop_sessions(size_t n)
{
    if (n == 0) return 0;
    std::vector<std::shared_ptr<StratumSession>> live;
    {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        for (const auto& s : sessions_)
            if (s->is_connected()) live.push_back(s);
    }
    // Unauthorized sessions (handshake never finished) go first, then the
    // lowest-hashrate rigs, so each drain step sheds the least pool hashrate.
    std::sort(live.begin(), live.end(), [](const auto& a, const auto& b) {
        if (a->is_authorized() != b->is_authorized()) return !a->is_authorized();
        return a->get_hashrate() < b->get_hashrate();
    });
    const size_t k = std::min(n, live.size());
    // Closed outside sessions_mutex_: the disconnect path re-takes it via
    // unregister_session.
    for (size_t i = 0; i < k; ++i)
        live[i]->drop_stale("drain ramp-down");
    if (k)
        LOG_INFO << "[Stratum] drain closed " << k << " of " << live.size()
                 << " live session(s)";
    return k;
}

std::pair<size_t, size_t> StratumServer::get_job_payload_stats() const
{
    // Snapshot sessions under the mutex, count outside it (session job maps
    // are io-thread state — see header comment: call quiesced).
    std::vector<std::shared_ptr<StratumSession>> snapshot;
    {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        snapshot.assign(sessions_.begin(), sessions_.end());
    }
    size_t distinct = 0, total = 0;
    for (const auto& s : snapshot) {
        distinct += s->distinct_job_payloads();
        total    += s->active_job_count();
    }
    return {distinct, total};
}

double StratumServer::get_total_hashrate() const
{
    // Sum all hashrate from the addr rate monitor (consistent with get_local_addr_rates)
    auto [datums, dt] = local_addr_rate_monitor_.get_datums_in_last();
    if (dt <= 0) return 0.0;
    double total_work = 0.0;
    for (const auto& d : datums)
        total_work += d.work;
    return total_work / dt;
}

AddrRateMap StratumServer::get_local_addr_rates() const
{
    // p2pool: get_local_addr_rates() with 2-second cache (work.py:1975-1990).
    // Uses RateMonitor (records ALL pseudoshares at VARDIFF target) instead of
    // summing per-session hashrate (which only counted pool-quality shares).
    double now = std::chrono::duration<double>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        if (now - addr_rates_cache_ts_ < 2.0)
            return addr_rates_cache_;
    }

    auto [datums, dt] = local_addr_rate_monitor_.get_datums_in_last();
    AddrRateMap rates;
    if (dt > 0) {
        for (const auto& d : datums)
            rates[d.pubkey_hash] += d.work / dt;
    }

    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        addr_rates_cache_ = rates;
        addr_rates_cache_ts_ = now;
    }
    return rates;
}

std::pair<std::unordered_map<std::string, double>,
          std::unordered_map<std::string, double>>
StratumServer::get_local_rates() const
{
    // p2pool: get_local_rates() (work.py:1965-1973)
    auto [datums, dt] = local_rate_monitor_.get_datums_in_last();
    std::unordered_map<std::string, double> hash_rates, dead_hash_rates;
    if (dt > 0) {
        for (const auto& d : datums) {
            hash_rates[d.user] += d.work / dt;
            if (d.dead)
                dead_hash_rates[d.user] += d.work / dt;
        }
    }
    return {hash_rates, dead_hash_rates};
}

StratumServer::RateStats StratumServer::get_rate_stats() const
{
    auto [datums, dt] = local_rate_monitor_.get_datums_in_last();
    RateStats stats;
    stats.effective_dt = dt;
    stats.total_datums = static_cast<int>(datums.size());
    if (dt > 0) {
        double total_work = 0;
        for (const auto& d : datums) {
            total_work += d.work;
            if (d.dead) ++stats.dead_datums;
        }
        stats.hashrate = total_work / dt;
    }
    return stats;
}

void StratumServer::record_pseudoshare(double work, const std::array<uint8_t, 20>& pubkey_hash,
                                        const std::string& user, bool dead)
{
    local_rate_monitor_.add_datum(work, pubkey_hash, user, dead);
    local_addr_rate_monitor_.add_datum(work, pubkey_hash, user, dead);
}

void StratumServer::notify_all(bool force_clean)
{
    // ── Lock hierarchy: m_work_mutex (1) > sessions_mutex_ (2) ──
    // send_notify_work() acquires m_work_mutex internally.
    // We must NOT hold sessions_mutex_ while calling it, otherwise:
    //   Thread A: sessions_mutex_ → m_work_mutex  (here)
    //   Thread B: m_work_mutex → sessions_mutex_  (build_connection_coinbase → get_local_addr_rates)
    //   = ABBA deadlock.
    //
    // Pattern: snapshot session shared_ptrs under lock, release, then notify.
    // Sessions are shared_ptr so they stay alive even if unregistered mid-iteration.

    // Freeze best_share ONCE for the entire cycle — matches p2pool's single-threaded
    // reactor where best_share_var.value can't change during a _send_work() loop.
    // Without this, a share arriving mid-iteration causes each subsequent miner to
    // see a different best_share → triggers PPLNS recomputation per miner.
    uint256 frozen_best;
    if (auto fn = mining_interface_->get_best_share_hash_fn())
        frozen_best = fn();

    std::vector<std::shared_ptr<StratumSession>> snapshot;
    {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        snapshot.reserve(sessions_.size());
        for (auto& s : sessions_)
            snapshot.push_back(s);
        // Prune dead sessions while we hold the lock
        for (auto it = sessions_.begin(); it != sessions_.end(); ) {
            if (!(*it)->is_connected())
                it = sessions_.erase(it);
            else
                ++it;
        }
    }
    // sessions_mutex_ RELEASED — safe to call into m_work_mutex territory
    for (auto& s : snapshot) {
        try {
            if (s->is_connected() && s->is_subscribed())
                // clean_jobs=true: miner switches to new prev_share immediately (p2pool behavior)
                s->send_notify_work(force_clean, &frozen_best);
        } catch (...) {}
    }
}

void StratumServer::start_idle_reaper()
{
    // Zombie-session reaper (belt-and-suspenders alongside OS TCP keepalive):
    // periodically close sessions that have sent no inbound line past the idle
    // timeout. A live miner submits shares far inside the window; a half-open
    // NAT-dead peer sends nothing. No-op (never re-armed) unless the coin set
    // StratumConfig::session_idle_timeout_sec > 0 (DASH, BTC, LTC).
    const auto& cfg0 = mining_interface_ ? mining_interface_->get_stratum_config()
                                         : core::stratum::StratumConfig{};
    const uint32_t timeout = cfg0.session_idle_timeout_sec;
    const bool keepalive_on = cfg0.tcp_keepalive_enabled;
    if (timeout == 0 || !running_) return;

    // Sweep at half the timeout, bounded to [15 s, 60 s], so a dead session is
    // reclaimed within ~1.5x the timeout.
    const uint32_t period = std::max<uint32_t>(15, std::min<uint32_t>(60, timeout / 2));
    idle_reap_timer_.expires_after(std::chrono::seconds(period));
    idle_reap_timer_.async_wait([this, timeout, keepalive_on](const boost::system::error_code& ec) {
        if (ec) return;        // cancelled at shutdown
        if (!running_) return;
        std::vector<std::shared_ptr<StratumSession>> snapshot;
        {
            std::lock_guard<std::mutex> lk(sessions_mutex_);
            snapshot.assign(sessions_.begin(), sessions_.end());
        }
        size_t reaped = 0;
        for (auto& s : snapshot) {
            if (!s->is_connected())
                continue;   // socket already dead -> notify_all prunes it
            if (!s->idle_reapable(timeout, keepalive_on))
                continue;   // recently active, or a keepalive-validated rig
            s->drop_stale("idle timeout (no inbound share/line)");
            ++reaped;
        }
        if (reaped)
            LOG_INFO << "[Stratum] idle-reaper closed " << reaped
                     << " stale session(s) (> " << timeout << "s idle)";
        start_idle_reaper();   // re-arm
    });
}

/// StratumSession Implementation
StratumSession::StratumSession(tcp::socket socket, std::shared_ptr<IWorkSource> mining_interface,
                               StratumServer* server, std::shared_ptr<StratumTlsContext> tls)
    : socket_(std::move(socket), std::move(tls))
    , mining_interface_(mining_interface)
    , server_(server)
    , connected_at_(std::chrono::steady_clock::now())
    , last_activity_(connected_at_)
    , last_notify_at_(connected_at_)
    , work_push_timer_(socket_.get_executor())
    , handshake_timer_(socket_.get_executor())
    , tls_handshake_timer_(socket_.get_executor())
{
    subscription_id_ = generate_subscription_id();
    extranonce1_ = generate_extranonce1();
    session_id_ = subscription_id_;  // unique session key
    {
        boost::system::error_code ep_ec;
        const auto ep = socket_.remote_endpoint(ep_ec);
        if (!ep_ec)
            peer_address_ = ep.address();
    }

    // Apply stratum tuning from MiningInterface config (populated from CLI/YAML)
    configure_session_vardiff(hashrate_tracker_, mining_interface_->get_stratum_config());
}

void configure_session_vardiff(c2pool::hashrate::HashrateTracker& tracker,
                               const core::stratum::StratumConfig& cfg)
{
    tracker.set_difficulty_bounds(cfg.min_difficulty, cfg.max_difficulty);
    tracker.set_target_time_per_mining_share(cfg.target_time);
    tracker.set_hashrate_vardiff(cfg.use_hashrate_vardiff);
    if (cfg.vardiff_enabled)
        tracker.enable_vardiff();
    // After the hashrate vardiff is set: its grid applies to the start. A
    // hint (mining.suggest_difficulty, "d=N", "+N", the work-source seed)
    // replaces the start when it arrives.
    tracker.set_start_difficulty(cfg.start_difficulty);
}

void StratumSession::start()
{
    boost::system::error_code ec;
    auto ep = socket_.remote_endpoint(ec);
    if (ec) {        // socket closed before start() was dispatched
        tls_handshake_slot_.reset();
        return;
    }
    if (socket_.is_tls())
        LOG_INFO << "StratumSession started for client: " << ep << " (TLS)";
    else
        LOG_INFO << "StratumSession started for client: " << ep;
    apply_socket_keepalive();   // OS keepalive (no-op unless enabled) -- reaps NAT-dead peers
    arm_handshake_timer();      // authorize deadline (no-op unless configured)
    if (socket_.is_tls()) {
        start_tls_handshake();  // then read_message()
        return;
    }
    read_message();
}

void StratumSession::start_tls_handshake()
{
    // The TLS handshake has its own bounds, whatever the authorize deadline
    // (which, when set, counts from the accept and so covers it too): the
    // first byte (the ClientHello) within the first-byte timeout, the whole
    // handshake within the handshake timeout, both from here. A client that
    // never sends (a plaintext client waiting for the server to speak, a
    // silent slot holder) or never finishes (a stalled scanner) is closed.
    const auto total = server_ ? server_->tls_handshake_timeout() : kStratumTlsHandshakeTimeout;
    const auto first = server_ ? server_->tls_first_byte_timeout() : kStratumTlsFirstByteTimeout;
    const auto now = std::chrono::steady_clock::now();
    tls_handshake_deadline_ = now + total;
    tls_waiting_first_byte_ = true;
    arm_tls_handshake_timer(now + std::min(first, total));
    auto self = shared_from_this();
    socket_.lowest_layer().async_wait(tcp::socket::wait_read, [self](const boost::system::error_code& ec) {
        if (ec || !self->is_connected()) {
            boost::system::error_code e = ec;
            if (!e) e = boost::asio::error::operation_aborted;
            self->finish_tls_handshake(e);
            return;
        }
        self->tls_waiting_first_byte_ = false;
        self->arm_tls_handshake_timer(self->tls_handshake_deadline_);
        self->socket_.async_handshake([self](const boost::system::error_code& hec) {
            self->finish_tls_handshake(hec);
        });
    });
}

void StratumSession::arm_tls_handshake_timer(std::chrono::steady_clock::time_point at)
{
    // expires_at() aborts a wait already armed (its handler sees ec), except
    // one whose expiry is already queued with success: the generation tells
    // that stale run apart (a ClientHello read at the first-byte boundary).
    const uint64_t generation = ++tls_timer_generation_;
    tls_handshake_timer_.expires_at(at);
    std::weak_ptr<StratumSession> weak = shared_from_this();
    tls_handshake_timer_.async_wait([weak, generation](const boost::system::error_code& ec) {
        if (ec) return;   // re-armed, the handshake ended, or the session closed
        auto self = weak.lock();
        if (!self || generation != self->tls_timer_generation_) return;   // re-armed since
        if (self->tls_handshake_done_ || !self->is_connected()) return;
        // Closing the socket ends the pending wait or handshake, whose
        // handler counts and logs it (rate-limited).
        self->tls_handshake_timed_out_ = true;
        self->cancel_timers();
    });
}

void StratumSession::evict_tls_handshake()
{
    if (tls_handshake_done_ || !is_connected())
        return;
    tls_handshake_evicted_ = true;
    cancel_timers();   // the pending wait or handshake ends; counted there
}

void StratumSession::hold_tls_handshake_slot(std::shared_ptr<StratumTlsHandshakeGate::Slot> slot)
{
    tls_handshake_slot_ = std::move(slot);
    if (tls_handshake_slot_)
        tls_handshake_slot_->on_evict([weak = weak_from_this()] {
            if (auto self = weak.lock())
                self->evict_tls_handshake();
        });
}

void StratumSession::finish_tls_handshake(const boost::system::error_code& ec)
{
    tls_handshake_slot_.reset();   // the handshake is over, whatever the outcome
    ++tls_timer_generation_;       // any expiry still queued is stale
    tls_handshake_timer_.cancel();
    // Closed under the handshake by stop(), a reaper or a cap (neither by the
    // timeouts nor by an eviction): no failure, and server_ may be stopping.
    if (ec && !is_connected() && !tls_handshake_timed_out_ && !tls_handshake_evicted_)
        return;
    const std::string peer_ip = peer_address_.is_unspecified() ? std::string{} : peer_address_.to_string();
    const std::string peer_key =
        peer_address_.is_unspecified() ? std::string{} : per_ip_cap_key(peer_address_).to_string();
    if (ec) {
        // A plaintext client on the TLS port, a client that refused the
        // certificate, a timeout, an eviction: the session ends here, as a
        // disconnect before any stratum line does.
        if (server_) {
            std::string what;
            if (tls_handshake_evicted_)
                what = "evicted: TLS handshakes in progress at their limit, this one the oldest";
            else if (tls_handshake_timed_out_ && tls_waiting_first_byte_)
                what = "no ClientHello within "
                     + std::to_string(std::min(server_->tls_first_byte_timeout(), server_->tls_handshake_timeout()).count())
                     + " ms";
            else if (tls_handshake_timed_out_)
                what = "no handshake within " + std::to_string(server_->tls_handshake_timeout().count()) + " ms";
            else
                what = ec.message();
            server_->record_tls_handshake(false, peer_key, peer_ip, what);
        }
        cancel_timers();
        return;
    }
    tls_handshake_done_ = true;
    if (server_)
        server_->record_tls_handshake(true, peer_key, peer_ip, {});
    read_message();
}

std::string StratumSession::generate_subscription_id()
{
    static std::atomic<uint64_t> subscription_counter{0};
    return "sub_" + std::to_string(subscription_counter.fetch_add(1));
}

void StratumSession::read_message()
{
    auto self = shared_from_this();
    
    boost::asio::async_read_until(socket_, buffer_, '\n',
        [self](boost::system::error_code ec, std::size_t bytes_read)
        {
            if (!ec) {
                if (!self->first_line_seen_) {
                    // RFC 9112 2.2: empty lines before a request line are
                    // ignored (at most 4, while HTTP is on).
                    if (self->skip_leading_blank_line(bytes_read))
                        return self->read_message();
                    self->first_line_seen_ = true;
                    // An HTTP request line: handed off, this session stops
                    // reading.
                    if (self->try_http_handoff(bytes_read))
                        return;
                }
                self->process_message(bytes_read);
                self->read_message();  // Continue reading
            } else {
                if (ec == boost::asio::error::not_found) {
                    // The buffer filled to its max_size with no '\n': the line
                    // is longer than kMaxStratumLineBytes. Drop the peer, as
                    // p2pool's LineOnlyReceiver does. Read the endpoint before
                    // cancel_timers() closes the socket.
                    boost::system::error_code ep_ec;
                    auto ep = self->socket_.remote_endpoint(ep_ec);
                    if (self->server_)
                        self->server_->record_oversized_line_drop();
                    LOG_WARNING << "Stratum session " << self->session_id_
                                << " dropped: line over " << kMaxStratumLineBytes
                                << " bytes without a newline"
                                << (ep_ec ? std::string{} : " peer=" + ep.address().to_string()
                                                + ":" + std::to_string(ep.port()));
                }
                // Session disconnected — cancel timers to break prevent zombie callbacks,
                // then unregister from worker tracking.
                self->cancel_timers();
                self->flush_suppressed_log("the session ended");
                if (self->authorized_ && self->mining_interface_) {
                    self->mining_interface_->unregister_stratum_worker(self->session_id_);
                }
                LOG_INFO << "StratumSession ended: " << ec.message();
            }
        });
}

void StratumSession::process_message(std::size_t bytes_read)
{
    try {
        // Zombie-session reaper: a received line is proof of a live peer.
        last_activity_ = std::chrono::steady_clock::now();

        std::istream is(&buffer_);
        std::string line;
        std::getline(is, line);

        if (!line.empty() && line.back() == '\r') {
            line.pop_back();  // Remove \r if present
        }
        
        LOG_TRACE << "[Stratum] Received: " << core::log_text(line, kMaxStratumLineBytes);
        
        auto request = nlohmann::json::parse(line);
        std::string method = request.value("method", "");
        auto params = request.value("params", nlohmann::json::array());
        auto id = request.value("id", nlohmann::json{});
        
        nlohmann::json response;
        
        if (method == "mining.subscribe") {
            response = handle_subscribe(params, id);
        } else if (method == "mining.authorize") {
            response = handle_authorize(params, id);
        } else if (method == "mining.submit") {
            response = handle_submit(params, id);
        } else if (method == "mining.configure") {
            response = handle_configure(params, id);
        } else if (method == "mining.extranonce.subscribe") {
            response = handle_extranonce_subscribe(params, id);
        } else if (method == "mining.suggest_difficulty") {
            response = handle_suggest_difficulty(params, id);
        } else if (method == "mining.set_merged_addresses") {
            response = handle_set_merged_addresses(params, id);
        } else {
            // Unknown method
            send_error(-1, "Unknown method", id);
            return;
        }

        send_response(response);

        // After subscribe response is sent, follow up with difficulty + work.
        // p2pool: pseudoshare difficulty starts low and VARDIFF ramps it up:
        // at StratumConfig::start_difficulty (0: the vardiff floor).
        // Do NOT floor at pool share_bits — that defeats VARDIFF.
        // A mining.suggest_difficulty received before subscribe is already
        // in the tracker (handle_suggest_difficulty), so the difficulty
        // advertised here is the one the first job is issued at.
        if (method == "mining.subscribe") {
            send_set_difficulty(hashrate_tracker_.get_current_difficulty());
            send_notify_work();
            // Idle keepalive only: arm the periodic work-push / keepalive timer
            // as soon as the session is subscribed -- a backup pool connection
            // commonly subscribes and then sits idle without ever submitting, and
            // it must still be fed keepalive notifies (D9 60 s watchdog).
            // Idempotent: the authorize path re-calls start_periodic_work_push()
            // and it no-ops. Gated on keepalive being enabled so coins with it
            // OFF (LTC/BTC/DGB) keep the legacy authorize-only arming.
            if (mining_interface_
                && mining_interface_->get_stratum_config().keepalive_notify_sec > 0)
                start_periodic_work_push();
        }
        
    } catch (const std::exception& e) {
        LOG_ERROR << "Error processing Stratum message: " << core::log_text(e.what(), 1024);
        send_error(-2, "Invalid JSON", nlohmann::json{});
    }
}

bool StratumSession::skip_leading_blank_line(std::size_t bytes_read)
{
    static constexpr int kMaxLeadingBlankLines = 4;
    // HTTP on the stratum port is served on the plain listener only.
    if (!server_ || socket_.is_tls() || blank_lines_skipped_ >= kMaxLeadingBlankLines
        || !(bytes_read == 1 || bytes_read == 2))
        return false;
    const char* bytes = static_cast<const char*>(buffer_.data().data());
    const bool blank = bytes_read == 1 ? bytes[0] == '\n' : (bytes[0] == '\r' && bytes[1] == '\n');
    if (!blank || !server_->http_on())
        return false;
    buffer_.consume(bytes_read);
    ++blank_lines_skipped_;
    return true;
}

bool StratumSession::try_http_handoff(std::size_t bytes_read)
{
    // HTTP on the stratum port is served on the plain listener only: on a TLS
    // connection an HTTP request line is an invalid stratum line.
    if (!server_ || socket_.is_tls())
        return false;
    // The first line is the front of buffer_ (async_read_until's bytes_read
    // includes its '\n'); boost::asio::streambuf keeps its input contiguous.
    const auto data = buffer_.data();
    const char* bytes = static_cast<const char*>(data.data());
    const std::size_t buffered = data.size();
    std::string_view line(bytes, std::min(bytes_read, buffered));
    if (!line.empty() && line.back() == '\n')
        line.remove_suffix(1);
    if (!looks_like_http_request_line(line))
        return false;
    auto http = server_->http_config();
    if (!http.on)
        return false;   // --stratum-http off: an invalid stratum line, as before

    // Request line parts for the 503 answer and its log line.
    std::string method, target;
    {
        std::string_view l = line;
        if (!l.empty() && l.back() == '\r') l.remove_suffix(1);
        const auto sp = l.find(' ');
        const auto sp2 = l.rfind(' ');
        method = std::string(l.substr(0, sp));
        target = std::string(l.substr(sp + 1, sp2 - sp - 1));
        const auto q = target.find('?');
        if (q != std::string::npos) target.resize(q);   // never log a query (?token=)
    }

    // From here the connection is HTTP: its slot under the caps is taken
    // before it leaves the sessions; it is not a miner session; the stratum
    // timers are cancelled. With a web handler the slot is a hand-off slot
    // when the hand-off budget and this address's share allow one
    // (StratumServer::try_acquire_http_handoff), else a plain slot and a busy
    // 503; with no handler, a plain slot and the not-served 503.
    const auto& cfg = mining_interface_->get_stratum_config();
    auto req = std::make_shared<StratumHttpRequest>(StratumHttpRequest{
        tcp::socket(socket_.get_executor()), {}, {}, {}, {}, {}, {}});
    const std::string peer_ip =
        peer_address_.is_unspecified() ? std::string{} : peer_address_.to_string();
    auto refusal = StratumServer::HttpRefusal::None;
    if (http.handler) {
        auto handoff = server_->try_acquire_http_handoff(peer_address_, cfg.max_stratum_connections,
                                                         http.limits);
        refusal = handoff.refusal;
        req->slot = handoff.slot ? std::move(handoff.slot) : server_->acquire_http_slot(peer_address_);
    } else {
        req->slot = server_->acquire_http_slot(peer_address_);
    }
    req->on_response = server_->http_response_logger(peer_ip);
    req->on_error = server_->http_error_logger(peer_ip);
    server_->unregister_session(shared_from_this());
    work_push_timer_.cancel();
    handshake_timer_.cancel();

    // The stratum handshake deadline, counted from the accept, ends the whole
    // exchange: the request, its answer and the close. Already past: closed,
    // nothing counted.
    req->handed_off_at = std::chrono::steady_clock::now();
    if (cfg.handshake_timeout_sec > 0) {
        req->deadline = connected_at_ + std::chrono::seconds(cfg.handshake_timeout_sec);
        if (*req->deadline <= req->handed_off_at) {
            boost::system::error_code ignore;
            socket_.close(ignore);
            return true;
        }
    }

    req->head.assign(bytes, buffered);
    buffer_.consume(buffered);
    req->socket = std::move(socket_.lowest_layer());

    if (refusal != StratumServer::HttpRefusal::None) {
        server_->record_http_refusal(refusal, peer_ip, cfg.max_stratum_connections, http.limits);
        answer_http_unavailable(std::move(req), method, target, StratumHttpUnavailable::Busy);
        return true;
    }
    if (http.handler && http.handler(*req))
        return true;
    answer_http_unavailable(std::move(req), method, target, StratumHttpUnavailable::NotServed);
    return true;
}

void StratumSession::answer_http_unavailable(std::shared_ptr<StratumHttpRequest> req,
                                             const std::string& method,
                                             const std::string& target,
                                             StratumHttpUnavailable kind)
{
    // A fixed 503 of at most 300 bytes with the web port's security headers,
    // then the close, written on this io_context. NotServed: no web server to
    // answer (--stratum-http=true on a node without one, or it is stopping or
    // declined). Busy: the hand-off budget or the per-address share is in use.
    // The write is closed at min(req->deadline, write start +
    // kStratumHttpUnavailableWriteTimeout).
    const std::string body = stratum_http_unavailable_body(kind);
    auto msg = std::make_shared<std::string>(
        "HTTP/1.1 503 Service Unavailable\r\n"
        "Content-Type: application/json\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Connection: close\r\n"
        "\r\n" + (method == "HEAD" ? std::string{} : body));
    if (req->on_response)
        req->on_response(method, target, 503);
    auto& sock = req->socket;
    auto timer = std::make_shared<boost::asio::steady_timer>(sock.get_executor());
    auto at = std::chrono::steady_clock::now() + kStratumHttpUnavailableWriteTimeout;
    if (req->deadline)
        at = std::min(at, *req->deadline);
    timer->expires_at(at);
    timer->async_wait([req](boost::system::error_code ec) {
        if (ec)
            return;
        boost::system::error_code ignore;
        req->socket.shutdown(tcp::socket::shutdown_both, ignore);
        req->socket.close(ignore);
    });
    boost::asio::async_write(sock, boost::asio::buffer(*msg),
        [req, msg, timer](boost::system::error_code, std::size_t) {
            timer->cancel();
            boost::system::error_code ignore;
            req->socket.shutdown(tcp::socket::shutdown_both, ignore);
            req->socket.close(ignore);
        });
}

nlohmann::json StratumSession::handle_subscribe(const nlohmann::json& params, const nlohmann::json& request_id)
{
    subscribed_ = true;
    
    nlohmann::json response;
    response["id"] = request_id;
    response["result"] = nlohmann::json::array({
        nlohmann::json::array({
            nlohmann::json::array({"mining.set_difficulty", subscription_id_}),
            nlohmann::json::array({"mining.notify", subscription_id_})
        }),
        extranonce1_,
        EXTRANONCE2_SIZE  // 4 bytes
    });
    response["error"] = nullptr;
    
    LOG_INFO << "Mining subscription successful for: " << subscription_id_;
    
    // NOTE: set_difficulty + notify are sent from process_message()
    // AFTER this response is written, so the miner gets the subscribe
    // reply (with extranonce1) before any work notifications.
    
    return response;
}

nlohmann::json StratumSession::handle_authorize(const nlohmann::json& params, const nlohmann::json& request_id)
{
    if (params.size() >= 1 && params[0].is_string()
        && has_control_byte(params[0].get<std::string>())) {
        // A login with a control byte is refused: it is logged here and by the
        // work source on every lane, one line per record.
        LOG_WARNING << "[Stratum] REJECTED mining.authorize: login "
                    << core::log_text(params[0].get<std::string>())
                    << " has a control byte";
        authorized_ = false;
        arm_handshake_timer_if_disarmed();
        nlohmann::json response;
        response["id"] = request_id;
        response["result"] = false;
        response["error"] = nlohmann::json::array({24, "Unauthorized: login has a control byte", nullptr});
        return response;
    }
    if (params.size() >= 1 && params[0].is_string()) {
        // Whether this connection already mined for an identity: a re-authorize
        // to another one (even an empty login) gets new work at once.
        const bool had_identity = !username_.empty() || !merged_addresses_.empty();
        username_ = params[0].get<std::string>();
        // The login key goes with the login: a re-authorize to a keyless login
        // (empty, P2WSH, P2TR) must not keep the previous login's key, which
        // its pseudoshares would be recorded under and its jobs sized by.
        pubkey_hash_ = {};
        authorized_ = true;
        if (!mining_interface_->merged_ready()) {
            // Merged chains are configured but not attached yet: a login
            // resolved now would miss them (no merged addresses in its shares).
            authorized_ = false;
            arm_handshake_timer_if_disarmed();
            nlohmann::json response;
            response["id"] = request_id;
            response["result"] = false;
            response["error"] = nlohmann::json::array(
                {24, "Unauthorized: the node is starting (merged mining not ready yet); retry shortly", nullptr});
            return response;
        }
        // ─── Steps 1-2: the login's parameters and worker name ───
        // p2pool get_user_details (stratum_username.hpp): the text before the
        // first '+' or '/' is the address (and worker), each "+X" / "/X"
        // after it a parameter, in any order ("ADDR+1024/512" and
        // "ADDR/512+1024" both give "+1024" and "/512").
        //   "+N": a fixed pseudoshare difficulty in INTERNAL units, as python
        //     p2pool reads it (difficulty_to_target(float(N)); the miner is
        //     sent N * set_difficulty_multiplier), applied once the login is
        //     accepted (below). "+0", negatives, "+inf" and "+nan" set no
        //     difficulty (std::stod accepts inf/nan, so a bare "> 0" check let
        //     "+inf" through).
        //   "/N": this login's share difficulty (p2pool desired_share_target),
        //     handed to the work source with every job (send_notify_work).
        //     Set or cleared by every authorize.
        // Worker: '.' or '_' (python compat; '_' wins), cut from the address.
        const auto login = stratum_username::parse_login(username_);
        username_ = login.user;
        const std::optional<double> fixed_diff = login.pseudo_diff;
        if (!login.worker.empty())
            worker_name_ = login.worker;
        share_difficulty_override_ = login.slash.share_diff;
        if (share_difficulty_override_)
            LOG_INFO << "[Stratum] Share difficulty from username: " << *share_difficulty_override_;

        // ─── Step 3: Parse multi-chain addresses ───
        // Supported separator formats for merged mining addresses:
        //   Slash+colon: PRIMARY/CHAIN_ID:ADDR/CHAIN_ID:ADDR   (explicit chain IDs)
        //   Comma:       PRIMARY,MERGED_ADDR                    (standard Stratum)
        //   Pipe:        PRIMARY|MERGED_ADDR                    (Vnish firmware)
        //   Space:       PRIMARY MERGED_ADDR                    (some web UIs)
        //   Semicolon:   PRIMARY;MERGED_ADDR                    (alternative separator)
        //
        // Vnish firmware and some ASIC control software cannot use commas in the
        // login field, so we support pipe (|) and space as alternatives.
        // ─── Merged chain address identification (core/merged_chain_addr.hpp) ───
        // Shared with send_notify_work()'s #961 payout check.
        const auto& MERGED_CHAINS = merged_table();

        // Parent/primary-coin identification (for swap + Case-5 detection),
        // REGISTRY-SOURCED from the running coin's StratumConfig (issue #961
        // blocker #3 — no hardcoded LTC version bytes here). Empty when a coin's
        // main() left the acceptance triple unset; the merged-chain resolution
        // below only fires when a merged chain is configured, so an empty set
        // simply disables parent-address detection for non-merged coins.
        const auto& scfg = mining_interface_->get_stratum_config();
        const std::vector<std::string>& LTC_HRPS = scfg.payout_bech32_hrps;
        std::vector<uint8_t> LTC_VERSIONS = scfg.payout_p2pkh_versions;
        LTC_VERSIONS.insert(LTC_VERSIONS.end(),
            scfg.payout_p2sh_versions.begin(), scfg.payout_p2sh_versions.end());

        // A re-authorize starts again from mining.set_merged_addresses. The
        // addresses the previous login gave (comma form, slash form, swapped
        // pair, a merged address as the primary) are kept when the new login
        // has the same primary, for the chains it names no address for; with
        // another primary nothing of the previous login is carried over (its
        // auto-derived entries were that primary's hash160).
        merged_addresses_ = set_merged_addresses_;
        std::string merged_addr_raw;
        std::set<uint32_t> named_now;   // the slash form's chains
        parse_address_separators(username_, merged_addr_raw, login.slash, login.merged_sep, &named_now);
        std::set<uint32_t> carried;
        if (!login_primary_.empty() && username_ == login_primary_)
            for (const auto& [id, a] : login_given_)
                if (!named_now.count(id)) {
                    merged_addresses_[id] = a;
                    carried.insert(id);
                }
        std::map<uint32_t, std::string> given_now;   // committed after the door check

        // Which configured chain each login address is for (merged_chain_addr.hpp:
        // with one merged chain as before; with several, an address two chains
        // could take, or none identifies, is ignored with a warning instead of
        // being given to one by guessing), then each configured chain without
        // one reuses the primary's hash160.
        bool usable_primary = true;
        bool p2sh_derived = false;
        {
            auto res = core::merged_addr::resolve_merged_login(
                username_, merged_addr_raw, merged_addresses_, MERGED_CHAINS,
                [this](uint32_t id) { return mining_interface_ && mining_interface_->has_merged_chain(id); },
                LTC_VERSIONS, LTC_HRPS, /*second_may_swap=*/!login.first_had_worker);
            const std::string who = username_.empty() ? std::string("(empty login)") : username_;
            for (const auto& n : res.notes)
                LOG_INFO << "[Stratum] " << n;
            for (const auto& w : res.warnings)
                LOG_WARNING << "[Stratum] " << who << ": " << w;
            username_ = std::move(res.primary);
            merged_addresses_ = std::move(res.addresses);
            usable_primary = res.usable_primary;
            p2sh_derived = res.p2sh_derived;
            std::set<uint32_t> given(named_now);
            given.insert(carried.begin(), carried.end());
            given.insert(res.from_login.begin(), res.from_login.end());
            for (auto id : given)
                if (merged_addresses_.count(id))
                    given_now[id] = merged_addresses_.at(id);
        }
        if (!merged_addresses_.empty())
            LOG_INFO << "[Stratum] Merged addresses from login: " << merged_addresses_.size() << " chain(s)";

        // ─── A payout whose private key is public (core/known_key_payout.hpp) ─
        // Refused on every lane, with or without a published acceptance set
        // and whatever redistribute_unusable_logins says: the miner is told why
        // instead of mining to a key anyone can sweep.
        {
            std::string known_key;
            if (core::is_known_key_payout_address(username_)) {
                known_key = username_;
            } else {
                for (const auto& [id, addr] : merged_addresses_)
                    if (core::is_known_key_payout_address(addr)) { known_key = addr; break; }
            }
            if (!known_key.empty()) {
                const std::string why = core::known_key_payout_refusal(known_key);
                LOG_WARNING << "[Stratum] REJECTED mining.authorize: " << why;
                authorized_ = false;
                nlohmann::json response;
                response["id"] = request_id;
                response["result"] = false;
                response["error"] = nlohmann::json::array({24, "Unauthorized: " + why, nullptr});
                return response;
            }
        }

        // ─── A segwit address against the BIP350 rule (core/segwit_login.hpp) ─
        // The checksum constant is the witness version's, and the version is
        // 0, or 1 with a 32-byte program. Refused on every lane, for the
        // primary and every merged address.
        {
            std::string why = core::segwit_login_refusal(username_);
            for (auto it = merged_addresses_.begin(); why.empty() && it != merged_addresses_.end(); ++it)
                why = core::segwit_login_refusal(it->second);
            if (!why.empty()) {
                LOG_WARNING << "[Stratum] REJECTED mining.authorize: " << why;
                authorized_ = false;
                nlohmann::json response;
                response["id"] = request_id;
                response["result"] = false;
                response["error"] = nlohmann::json::array({24, "Unauthorized: " + why, nullptr});
                return response;
            }
        }

        // ─── #961 B1: a foreign-coin payout at the door ──────────────────────
        // If this coin published its OWN acceptance set (StratumConfig.payout_*
        // — the LTC/DOGE merged-mining server does), a username that is neither
        // an own-coin address NOR a CONFIGURED merged chain's address is never
        // turned into a payout script (a foreign address repurposed into a
        // wrong-coin script, or an empty payout PPLNS would burn). A work
        // source that redistributes such logins (StratumConfig::
        // redistribute_unusable_logins: the LTC pool, as p2pool does) accepts
        // them and redistributes their shares; any other lane refuses them.
        // Lanes that leave payout_* empty keep the legacy accept-any behaviour
        // (they validate at mining_submit in their work source).
        payout_unusable_ = false;
        payout_uncarried_ = false;
        parent_script_.clear();
        payout_warning_.clear();
        {
            const auto& acfg = mining_interface_->get_stratum_config();
            const bool acceptance_configured =
                !acfg.payout_p2pkh_versions.empty() ||
                !acfg.payout_p2sh_versions.empty() ||
                !acfg.payout_bech32_hrps.empty();
            bool rejected = false;
            if (acceptance_configured && !username_.empty()) {
                const core::CoinAddressAcceptance own{acfg.payout_p2pkh_versions,
                    acfg.payout_p2sh_versions, acfg.payout_bech32_hrps};
                std::vector<core::MergedChainAddr> merged_cfg;
                for (const auto& chain : MERGED_CHAINS)
                    if (mining_interface_->has_merged_chain(chain.chain_id))
                        merged_cfg.push_back({chain.hrps, chain.versions});
                rejected = core::decide_payout_address(username_, own, merged_cfg)
                           == core::PayoutAddressDecision::Reject;
            }
            // A login whose own address pays no share: unusable (empty,
            // invalid, another coin's) or one a share cannot carry (P2WSH /
            // P2TR: a V36 share has a 20-byte payout hash). Its parent payout
            // is case 4's, from a merged address the login named
            // (update_case4_parent, once the login is accepted), else the
            // work source redistributes it (decide_job_payout).
            if (acfg.redistribute_unusable_logins && (rejected || username_.empty() || !usable_primary)) {
                payout_unusable_ = true;
            } else if (rejected) {
                LOG_WARNING << "[Stratum] REJECTED mining.authorize: payout address "
                            << username_ << " is not a"
                            << (acfg.coin_symbol.empty() ? "" : " " + acfg.coin_symbol)
                            << " address and not a configured merged chain — refusing "
                               "to authorize (issue #961: would burn the reward)";
                authorized_ = false;
                arm_handshake_timer_if_disarmed();
                nlohmann::json response;
                response["id"] = request_id;
                response["result"] = false;
                response["error"] = nlohmann::json::array(
                    {24, "Unauthorized: payout address is not for this coin "
                         "(and not a configured merged chain)", nullptr});
                return response;
            }
            if (!payout_unusable_ && acfg.redistribute_unusable_logins && !username_.empty()) {
                if (!core::merged_addr::share_carries(address_to_script(username_))) {
                    payout_unusable_ = true;
                    payout_uncarried_ = true;
                } else if (p2sh_derived) {
                    payout_warning_ = "P2SH address: if segwit-wrapped, give a DOGE address";
                }
            }
        }

        // Asked for an empty login too: a work source that cannot build shares
        // for one (DGB) tells the miner why. The default and BCH have no
        // reason for an empty login, so every other lane is unchanged.
        if (mining_interface_) {
            const std::string why = mining_interface_->authorize_refusal(username_);
            if (!why.empty()) {
                LOG_WARNING << "[Stratum] REJECTED mining.authorize: "
                            << (username_.empty() ? std::string("(empty login)") : username_) << ": " << why;
                authorized_ = false;
                arm_handshake_timer_if_disarmed();
                nlohmann::json response;
                response["id"] = request_id;
                response["result"] = false;
                response["error"] = nlohmann::json::array({24, "Unauthorized: " + why, nullptr});
                return response;
            }
        }

        LOG_INFO << "[Stratum] Mining authorization successful for: " << username_;
        // The login is accepted: the authorize deadline is disarmed. A refused
        // authorize (above) leaves it armed.
        handshake_deadline_.disarm();
        handshake_timer_.cancel();
        // The set_merged_addresses sent before the first authorize of this
        // connection are this login's own, for the chains it names no
        // address for itself (its own address wins): committed with the
        // login's (login_given_), so a re-authorize of the same primary
        // keeps them, another login never does.
        for (const auto& [id, addr] : pre_auth_merged_)
            if (!given_now.count(id) && merged_addresses_.count(id) && merged_addresses_.at(id) == addr)
                given_now[id] = addr;
        pre_auth_merged_.clear();
        login_primary_ = username_;
        login_given_ = std::move(given_now);
        ever_authorized_ = true;
        // Case 4 from the addresses this login gave itself (login_given_).
        update_case4_parent(/*at_authorize=*/true);

        // ─── Login difficulty ───
        // "+N" (INTERNAL units, as python p2pool and earlier c2pool read it)
        // is fixed for the session: vardiff stops, and "d=N" and
        // mining.suggest_difficulty are ignored (p2pool desired_pseudoshare_
        // target: fixed_target). Otherwise "d=N" in the password (WIRE units,
        // the pool convention: / set_difficulty_multiplier) is the start
        // difficulty vardiff continues from (the first successful authorize
        // only), and mining.suggest_difficulty sets the difficulty when it
        // arrives, as before. Every value is bounded by [min, max] and by the
        // pool-share difficulty of the jobs (the tracker's ceiling), and the
        // miner is sent it at once.
        {
            const double mult_cfg = mining_interface_->get_stratum_config().set_difficulty_multiplier;
            const double mult = mult_cfg > 0.0 ? mult_cfg : 1.0;
            const std::string who = (username_.empty() ? std::string("(empty login)") : username_)
                                    + (worker_name_.empty() ? "" : "." + worker_name_);
            if (fixed_diff) {
                hashrate_tracker_.set_fixed_difficulty(*fixed_diff);
                LOG_INFO << "[Stratum] " << who << ": fixed difficulty +" << *fixed_diff
                         << " (internal; wire " << *fixed_diff * mult << ", issued "
                         << hashrate_tracker_.get_current_difficulty() << ")";
            } else {
                hashrate_tracker_.set_fixed_difficulty(0.0);  // re-authorize without "+N": vardiff resumes
            }
            if (!password_diff_applied_ && params.size() >= 2 && params[1].is_string()) {
                const auto pd = stratum_username::parse_password_start_diff(params[1].get<std::string>());
                if (pd.diff) {
                    password_diff_applied_ = true;
                    if (fixed_diff) {
                        LOG_INFO << "[Stratum] " << who << ": password d=" << *pd.diff
                                 << " ignored, the login's +" << *fixed_diff << " is fixed";
                    } else {
                        hashrate_tracker_.set_difficulty_hint(*pd.diff / mult);
                        LOG_INFO << "[Stratum] " << who << ": start difficulty d=" << *pd.diff
                                 << " (internal " << *pd.diff / mult << ", issued "
                                 << hashrate_tracker_.get_current_difficulty() << ")";
                    }
                } else if (pd.bad && !password_diff_logged_) {
                    password_diff_logged_ = true;
                    LOG_WARNING << "[Stratum] " << who << ": password d= ignored (not a finite number > 0)";
                }
            }
            if (subscribed_ && hashrate_tracker_.get_current_difficulty() != advertised_difficulty_)
                send_set_difficulty(hashrate_tracker_.get_current_difficulty());
        }

        // Auto-derive: for each configured merged chain without an explicit address,
        // reuse the primary address hash160 (works because chains share secp256k1 keys).
        if (mining_interface_) {
            std::string atype;
            auto h160 = address_to_hash160(username_, atype);
            // Store pubkey_hash for per-address hashrate aggregation
            // p2pool: get_local_addr_rates uses pubkey_hash as key
            if (h160.size() == 40) {
                auto h160_bytes = ParseHex(h160);
                if (h160_bytes.size() == 20)
                    std::copy(h160_bytes.begin(), h160_bytes.end(), pubkey_hash_.begin());
            }
            // (The configured chains without an address got the primary's
            // hash160 in the resolution above.)
            // Cases 7-9: P2WSH/P2TR addresses have 32-byte witness programs that
            // cannot be converted to 20-byte hash160 for merged chain addresses.
            if (atype == "p2wsh" || atype == "p2tr") {
                LOG_WARNING << "[Stratum] Primary address is " << atype
                            << " — cannot auto-derive merged mining addresses "
                            << "(non-convertible witness program); a share carries a 20-byte "
                            << "payout hash only: "
                            << (!parent_script_.empty()
                                    ? "the parent payout uses the key of the merged address the login gave "
                                      "(p2pool case 4)"
                                    : "with no merged address given, the work source decides its payout "
                                      "(the LTC pool redistributes it by --redistribute)");
            }
        }

        // Seeded start difficulty (IWorkSource::start_difficulty): a login
        // that names no difficulty (no "+N", no password "d=N", no
        // mining.suggest_difficulty) starts where the work source suggests,
        // on the first authorize only, in place of
        // StratumConfig::start_difficulty. 0 (the default): unchanged.
        if (mining_interface_ && !start_difficulty_applied_) {
            start_difficulty_applied_ = true;
            if (!fixed_diff && !password_diff_applied_ && !(suggested_difficulty_ > 0.0)) {
                const double seed = mining_interface_->start_difficulty(pubkey_hash_);
                if (seed > 0.0) {
                    hashrate_tracker_.set_difficulty_hint(seed);
                    LOG_INFO << "[Stratum] " << (username_.empty() ? std::string("(empty login)") : username_)
                             << ": start difficulty " << seed << " (work source; issued "
                             << hashrate_tracker_.get_current_difficulty() << ")";
                    if (subscribed_ && hashrate_tracker_.get_current_difficulty() != advertised_difficulty_)
                        send_set_difficulty(hashrate_tracker_.get_current_difficulty());
                }
            }
        }

        // Resend work after a successful authorize. The job sent right after
        // subscribe was built before authorize ran, so it carried neither the
        // miner's primary payout address (username_ was empty -> empty
        // payout_script: the work source's decide_job_payout gives it its
        // payout -- the LTC pool's --redistribute split: the node owner with the
        // split donation -- or it stays empty and no share is minted from it)
        // nor any merged addresses. Its job id stays active: a share found on it
        // and submitted after this authorize is accepted and carries that job's
        // decided payout and donation (JobEntry), as its ref_hash committed to.
        // Two distinct primary classes need this resend, and NEITHER
        // populates merged_addresses_:
        //   (1) Standalone parent coins (BCH/BTC, no merged chains) never
        //       populate merged_addresses_ at all.
        //   (2) A P2WSH/P2TR primary (Cases 7-9) carries a 32-byte witness
        //       program that cannot reduce to a 20-byte hash160, so the
        //       auto-derive above is skipped and merged_addresses_ stays empty
        //       even for a merged coin (LTC/DOGE) whose username_ IS set.
        // Gating the resend on merged_addresses_ alone left BOTH classes mining
        // the payout-less coinbase -> BCHN bad-txns/BIP30 on a won block. Resend
        // whenever the now-known username_ or merged addrs can change the
        // coinbase: (1) gets its P2PKH payout; (2) a share cannot carry its
        // witness program, so its jobs pay the key of a merged address the
        // login gave (case 4, update_case4_parent) or are redistributed.
        // force_clean so the miner drops the stale job.
        if (mining_interface_ && (!username_.empty() || !merged_addresses_.empty() || had_identity)) {
            // A hold begun before the login (a job with no payout yet) is not
            // the login's job: the hold limit of the job sent now starts afresh.
            hold_retries_ = 0;
            send_notify_work(true);
        }
        
        // Start periodic work push (every SHARE_PERIOD) to keep miner on fresh work
        start_periodic_work_push();

        // Register this session in the worker tracker
        if (mining_interface_) {
            MiningInterface::WorkerInfo wi;
            wi.username = username_;
            wi.worker_name = worker_name_;
            wi.payout_warning = payout_warning_;
            wi.difficulty = hashrate_tracker_.get_current_difficulty();
            wi.connected_at = connected_at_;
            try {
                const auto rep = socket_.remote_endpoint();
                const auto addr = rep.address().to_string();
                // #965 Phase-2: bracket IPv6 so "host:port" stays unambiguous
                // for the web_server per-IP grouping consumer.
                wi.remote_endpoint = (rep.address().is_v6() ? "[" + addr + "]" : addr)
                    + ":" + std::to_string(rep.port());
            } catch (...) {}
            wi.rtt_ms = sample_tcp_rtt_ms(socket_.native_handle());
            wi.submit_window = submit_window_;
            mining_interface_->register_stratum_worker(session_id_, wi);
        }
        
        nlohmann::json response;
        response["id"] = request_id;
        response["result"] = true;
        response["error"] = nullptr;
        
        return response;
    } else {
        nlohmann::json response;
        response["id"] = request_id;
        response["result"] = false;
        response["error"] = nlohmann::json::array({21, "Invalid username", nullptr});
        
        return response;
    }
}

// ═══════════════════════════════════════════════════════════════════
// BIP 310: mining.configure — extension negotiation
// ═══════════════════════════════════════════════════════════════════
// params: [["version-rolling", "subscribe-extranonce", ...], {"version-rolling.mask": "1fffe000", ...}]
// Returns: {"version-rolling": true, "version-rolling.mask": "1fffe000", "subscribe-extranonce": true}
//
// Coinbase safety: version-rolling only touches block header version bits.
// subscribe-extranonce enables mining.set_extranonce notifications —
// extranonce1/2 are in the OP_RETURN output (last 8 bytes), completely
// separate from the scriptSig where merged mining markers (fabe6d6d) live.
nlohmann::json StratumSession::handle_configure(const nlohmann::json& params, const nlohmann::json& request_id)
{
    nlohmann::json result = nlohmann::json::object();

    if (params.size() < 2 || !params[0].is_array() || !params[1].is_object()) {
        nlohmann::json response;
        response["id"] = request_id;
        response["result"] = result;
        response["error"] = nullptr;
        return response;
    }

    const auto& extensions = params[0];
    const auto& ext_params = params[1];

    for (const auto& ext : extensions) {
        if (!ext.is_string()) continue;
        std::string ext_name = ext.get<std::string>();

        if (ext_name == "version-rolling") {
            // BIP-110 (and any lane that commits the block version inside the
            // frozen pseudo-header) MUST NOT let miners roll the version — a
            // rolled version yields a header the pool never committed to and the
            // share is 100%-rejected. Refuse the extension so miners don't waste
            // shares (fail-closed, no money loss).
            if (mining_interface_->get_stratum_config().disable_version_rolling) {
                version_rolling_enabled_ = false;
                result["version-rolling"] = false;
                LOG_INFO << "[Stratum] Version-rolling DISABLED for this lane "
                            "(header commits version) — declining negotiation";
                continue;
            }
            // Miner provides its mask and optional min-bit-count
            std::string miner_mask_hex = "ffffffff";
            if (ext_params.contains("version-rolling.mask") && ext_params["version-rolling.mask"].is_string())
                miner_mask_hex = ext_params["version-rolling.mask"].get<std::string>();

            uint32_t miner_mask = 0;
            try {
                miner_mask = static_cast<uint32_t>(std::stoul(miner_mask_hex, nullptr, 16));
            } catch (...) {
                LOG_WARNING << "[Stratum] Invalid version-rolling.mask from miner: " << core::log_text(miner_mask_hex);
                miner_mask = 0;
            }

            // Negotiated mask = intersection of pool and miner masks
            const uint32_t pool_mask =
                mining_interface_->get_stratum_config().version_rolling_pool_mask;
            version_rolling_mask_ = pool_mask & miner_mask;
            version_rolling_enabled_ = true;

            std::ostringstream mask_ss;
            mask_ss << std::hex << std::setw(8) << std::setfill('0') << version_rolling_mask_;

            result["version-rolling"] = true;
            result["version-rolling.mask"] = mask_ss.str();

            LOG_INFO << "[Stratum] Version-rolling enabled, negotiated mask: " << mask_ss.str()
                     << " (pool=" << std::hex << pool_mask
                     << ", miner=" << miner_mask << ")" << std::dec;

        } else if (ext_name == "subscribe-extranonce") {
            // BIP 310 extranonce subscription — enables mining.set_extranonce notifications
            extranonce_subscribe_ = true;
            result["subscribe-extranonce"] = true;
            LOG_INFO << "[Stratum] Extranonce subscription enabled (BIP 310)";

        } else if (ext_name == "minimum-difficulty") {
            // Optional extension — not implemented but acknowledge it
            result["minimum-difficulty"] = false;
        }
    }

    nlohmann::json response;
    response["id"] = request_id;
    response["result"] = result;
    response["error"] = nullptr;
    return response;
}

// ═══════════════════════════════════════════════════════════════════
// NiceHash: mining.extranonce.subscribe — extranonce change subscription
// ═══════════════════════════════════════════════════════════════════
// params: [] (no params)
// Returns: true
// After this, the server may send mining.set_extranonce notifications.
nlohmann::json StratumSession::handle_extranonce_subscribe(const nlohmann::json& params, const nlohmann::json& request_id)
{
    extranonce_subscribe_ = true;
    LOG_INFO << "[Stratum] Extranonce subscription enabled (NiceHash protocol)";

    nlohmann::json response;
    response["id"] = request_id;
    response["result"] = true;
    response["error"] = nullptr;
    return response;
}

// ═══════════════════════════════════════════════════════════════════
// mining.suggest_difficulty — miner suggests initial difficulty
// ═══════════════════════════════════════════════════════════════════
// params: [difficulty] (number)
// Returns: true
// The pool may use this as a hint for the initial set_difficulty.
// If received BEFORE subscribe, we use it as starting difficulty.
// If received AFTER, it feeds into VARDIFF as a hint.
nlohmann::json StratumSession::handle_suggest_difficulty(const nlohmann::json& params, const nlohmann::json& request_id)
{
    double suggested = 0.0;
    if (!params.empty()) {
        if (params[0].is_number())
            suggested = params[0].get<double>();
        else if (params[0].is_string()) {
            try { suggested = std::stod(params[0].get<std::string>()); } catch (...) {}
        }
    }

    if (suggested > 0.0) {
        // Miners send wire difficulty scaled by the per-network multiplier
        // (p2pool net.DUMB_SCRYPT_DIFF): 2^16 for scrypt nets (LTC/DOGE), 1 for
        // SHA256d nets (bitcoin). Invert the SAME config-driven factor used by
        // send_set_difficulty() to recover internal difficulty -- otherwise a
        // SHA256d miner suggestion is divided by 65536 and collapses to ~0.
        const double diff_multiplier =
            mining_interface_->get_stratum_config().set_difficulty_multiplier;
        double internal_diff = suggested / diff_multiplier;
        suggested_difficulty_ = internal_diff;
        // Into the tracker at once (ignored under a fixed "+N"), so the jobs
        // are issued at the difficulty the miner is told. Before subscribe
        // the subscribe reply's set_difficulty carries it.
        hashrate_tracker_.set_difficulty_hint(internal_diff);
        if (subscribed_)
            send_set_difficulty(hashrate_tracker_.get_current_difficulty());
        LOG_INFO << "[Stratum] Miner suggested difficulty: " << suggested
                 << " (internal: " << internal_diff << ")";
    }

    nlohmann::json response;
    response["id"] = request_id;
    response["result"] = true;
    response["error"] = nullptr;
    return response;
}

// ═══════════════════════════════════════════════════════════════════
// mining.set_extranonce notification (server → client)
// ═══════════════════════════════════════════════════════════════════
// Sent to miners that subscribed via mining.configure(subscribe-extranonce)
// or mining.extranonce.subscribe.
//
// Coinbase safety analysis:
//   - extranonce1/2 occupy the LAST 8 bytes of the OP_RETURN output
//   - They are NOT in the scriptSig (where merged mining fabe6d6d markers live)
//   - Changing extranonce1 requires rebuilding coinb1/coinb2 (which includes ref_hash)
//   - We MUST send clean_jobs=true after set_extranonce to invalidate old jobs
//   - The atomic counter in generate_extranonce1() prevents collisions
void StratumSession::send_set_extranonce(const std::string& extranonce1, int extranonce2_size)
{
    nlohmann::json notification;
    notification["id"] = nullptr;
    notification["method"] = "mining.set_extranonce";
    notification["params"] = nlohmann::json::array({extranonce1, extranonce2_size});

    send_response(notification);
}

bool StratumSession::testnet_network() const
{
    return mining_interface_ && mining_interface_->is_testnet();
}

const std::vector<core::merged_addr::ChainAddrInfo>& StratumSession::merged_table() const
{
    if (!merged_table_built_) {
        const auto& scfg = mining_interface_->get_stratum_config();
        merged_table_ = core::merged_addr::merged_chain_table(testnet_network(), scfg.merged_parent_versions);
        merged_table_built_ = true;
    }
    return merged_table_;
}

std::vector<unsigned char> StratumSession::merged_script_for(uint32_t chain_id, const std::string& addr) const
{
    return core::merged_addr::merged_payout_script(core::merged_addr::find_chain(merged_table(), chain_id), addr);
}

// p2pool's case 4 (extended): a login whose own address pays no share
// (payout_unusable_) takes its parent payout from a merged address it named
// itself (login_given_: comma or slash form, a swapped pair, a re-authorize
// of the same primary, mining.set_merged_addresses while it is accepted or
// before the first authorize of a fresh connection), never one carried over
// from another login -- of a
// configured chain on this network, in its legacy form (P2PKH or P2SH:
// core::merged_addr::case4_parent), with the node's donation. None: the
// work source redistributes it. The worker label names the chain ("DOGE",
// else "chain_id=N"). Returns whether the payout changed; logs at the
// authorize, and afterwards only on a change.
bool StratumSession::update_case4_parent(bool at_authorize)
{
    const auto before = parent_script_;
    parent_script_.clear();
    if (!payout_unusable_)
        return parent_script_ != before;
    const auto c4 = core::merged_addr::case4_parent(
        login_given_, merged_table(), [this](uint32_t id) { return mining_interface_ && mining_interface_->has_merged_chain(id); });
    parent_script_ = c4.script;
    const bool changed = parent_script_ != before;
    const auto& acfg = mining_interface_->get_stratum_config();
    const std::string who = (username_.empty() ? std::string("(empty login)") : username_)
                            + (worker_name_.empty() ? "" : "." + worker_name_);
    const std::string chain = c4.chain_id == core::merged_addr::kDogeChainId ? std::string("DOGE")
                                                                              : "chain_id=" + std::to_string(c4.chain_id);
    if (payout_uncarried_) {
        payout_warning_ = !parent_script_.empty() ? "P2WSH/P2TR address → parent paid to the " + chain + " address's key"
                                                  : "P2WSH/P2TR address → redistributed";
        if (!at_authorize && !changed)
            return false;
        LOG_WARNING << "[Stratum] " << who
                    << ": a P2WSH/P2TR address cannot be carried by a V36 share (20-byte payout hash): "
                    << (!parent_script_.empty()
                            ? "its parent payout is paid to the key of the " + chain + " address " + c4.address
                                  + " the login gave (p2pool case 4), its merged addresses as given"
                            : std::string("no merged address is given with it: its payout is redistributed by "
                                          "--redistribute (the default, split: half to the node owner, half to "
                                          "the donation), merged chains included; use a P2PKH or P2WPKH "
                                          "address, or give a DOGE address (LTC_ADDRESS,DOGE_ADDRESS) to be "
                                          "paid on both chains"));
        return changed;
    }
    payout_warning_ = !parent_script_.empty() ? "address invalid → parent paid to the " + chain + " address's key"
                      : username_.empty()     ? "no address → redistributed"
                                              : "address invalid → redistributed";
    if (!at_authorize && !changed)
        return false;
    LOG_WARNING << "[Stratum] " << who << ": "
                << (username_.empty() ? std::string("no payout address")
                                      : "payout address is not a"
                                            + (acfg.coin_symbol.empty() ? std::string() : " " + acfg.coin_symbol)
                                            + " address (nor a configured merged chain's)")
                << (!parent_script_.empty()
                        ? ": the parent payout uses the key of the " + chain + " address " + c4.address
                              + " the login gave (p2pool case 4)"
                        : std::string(": its shares are redistributed (--redistribute), merged chains included"));
    return changed;
}

// mining.set_merged_addresses extension
// params: [{ "chain_id": "address", ... }]  — keys are chain_id as strings
// Example: [{"98": "DQkwFoo...", "2": "1btcAddr..."}]
nlohmann::json StratumSession::handle_set_merged_addresses(const nlohmann::json& params, const nlohmann::json& request_id)
{
    if (params.empty() || !params[0].is_object()) {
        nlohmann::json response;
        response["id"] = request_id;
        response["result"] = false;
        response["error"] = nlohmann::json::array({20, "Expected object param {chain_id: address}", nullptr});
        return response;
    }

    // A payout whose private key is public (core/known_key_payout.hpp): the
    // whole request is refused and nothing in it is stored.
    for (auto& [key, val] : params[0].items()) {
        if (val.is_string() && core::is_known_key_payout_address(val.get<std::string>())) {
            const std::string why = core::known_key_payout_refusal(val.get<std::string>());
            LOG_WARNING << "[Stratum] REJECTED mining.set_merged_addresses: " << why;
            nlohmann::json response;
            response["id"] = request_id;
            response["result"] = false;
            response["error"] = nlohmann::json::array({24, "Unauthorized: " + why, nullptr});
            return response;
        }
    }

    // A segwit address against the BIP350 rule (core/segwit_login.hpp): the
    // whole request is refused and nothing in it is stored.
    for (auto& [key, val] : params[0].items()) {
        if (!val.is_string())
            continue;
        const std::string why = core::segwit_login_refusal(val.get<std::string>());
        if (!why.empty()) {
            LOG_WARNING << "[Stratum] REJECTED mining.set_merged_addresses: " << why;
            nlohmann::json response;
            response["id"] = request_id;
            response["result"] = false;
            response["error"] = nlohmann::json::array({24, "Unauthorized: " + why, nullptr});
            return response;
        }
    }

    for (auto& [key, val] : params[0].items()) {
        if (val.is_string()) {
            try {
                uint32_t chain_id = static_cast<uint32_t>(std::stoul(key));
                const std::string addr = val.get<std::string>();
                if (core::merged_addr::merged_payout_script(core::merged_addr::find_chain(merged_table(), chain_id),
                                                            addr).empty()) {
                    // Pays nothing (bad checksum, not an address): not stored,
                    // the chain keeps what it had.
                    LOG_WARNING << "[Stratum] mining.set_merged_addresses: " << core::log_text(addr) << " for chain_id="
                                << chain_id << " is not a valid address: ignored";
                    continue;
                }
                merged_addresses_[chain_id] = addr;
                set_merged_addresses_[chain_id] = addr;
                // Set by the accepted login: its own address for the chain,
                // kept by a re-authorize of the same primary (login_given_),
                // never by another login. Before the first authorize of the
                // connection: the next login's own (pre_auth_merged_, folded
                // into its login_given_ when it is accepted).
                if (authorized_) {
                    login_given_[chain_id] = addr;
                } else {
                    login_given_.erase(chain_id);   // superseded by the address set now
                    if (!ever_authorized_)
                        pre_auth_merged_[chain_id] = addr;
                }
            } catch (...) {
                // skip malformed
            }
        }
    }

    LOG_INFO << "Set merged addresses for " << username_ << ": " << merged_addresses_.size() << " chain(s)";

    // Case 4 takes an address set after the authorize as well as one set
    // before the first authorize of a fresh connection: an accepted login
    // whose own address pays no share takes its parent payout from an
    // address set now; when that changes the payout, its worker label is
    // updated and it is sent new work at once (nothing when it does not).
    if (authorized_ && payout_unusable_ && update_case4_parent(/*at_authorize=*/false) && mining_interface_) {
        mining_interface_->update_stratum_worker_payout_warning(session_id_, payout_warning_);
        send_notify_work(true);
    }

    nlohmann::json response;
    response["id"] = request_id;
    response["result"] = true;
    response["error"] = nullptr;
    return response;
}

nlohmann::json StratumSession::handle_submit(const nlohmann::json& params, const nlohmann::json& request_id)
{
    if (!authorized_) {
        nlohmann::json response;
        response["id"] = request_id;
        response["result"] = false;
        response["error"] = nlohmann::json::array({24, "Unauthorized", nullptr});
        return response;
    }
    
    // Extract Stratum submit parameters: [username, job_id, extranonce2, ntime, nonce]
    if (params.size() < 5 || !params[1].is_string() || !params[2].is_string()
        || !params[3].is_string() || !params[4].is_string()) {
        ++rejected_shares_;
        // Rate-limited (≤ once / REJECT_LOG_INTERVAL / session) malformed-params
        // reject diagnostic — a misbehaving client sending garbage submits is
        // otherwise silent. INFO + throttled so it cannot flood.
        {
            auto now_lg = std::chrono::steady_clock::now();
            if (now_lg - last_badparams_log_ >= REJECT_LOG_INTERVAL) {
                last_badparams_log_ = now_lg;
                LOG_INFO << "[Stratum] REJECT bad-params user=" << username_
                         << " nparams=" << params.size();
            }
        }
        nlohmann::json response;
        response["id"] = request_id;
        response["result"] = false;
        response["error"] = nlohmann::json::array({20, "Invalid parameters", nullptr});
        return response;
    }
    
    std::string job_id      = params[1].get<std::string>();
    std::string extranonce2 = params[2].get<std::string>();
    std::string ntime       = params[3].get<std::string>();
    std::string nonce       = params[4].get<std::string>();

    // ASICBoost: optional 6th parameter is version_bits (hex mask of rolled bits)
    std::string version_bits;
    if (params.size() >= 6 && params[5].is_string())
        version_bits = params[5].get<std::string>();

    // A submit field with a control byte is refused (error 20): these fields
    // are logged here and by the work source, and neither a job id this server
    // issued nor a hex field has one.
    if (has_control_byte(job_id) || has_control_byte(extranonce2) || has_control_byte(ntime)
        || has_control_byte(nonce) || has_control_byte(version_bits)) {
        ++rejected_shares_;
        auto now_lg = std::chrono::steady_clock::now();
        if (now_lg - last_badparams_log_ >= REJECT_LOG_INTERVAL) {
            last_badparams_log_ = now_lg;
            LOG_INFO << "[Stratum] REJECT control byte in submit fields user=" << username_
                     << " job=" << core::log_text(job_id, 64);
        }
        nlohmann::json response;
        response["id"] = request_id;
        response["result"] = false;
        response["error"] = nlohmann::json::array({20, "Invalid parameters", nullptr});
        return response;
    }

    // With duplicate submits refused, one header must have one spelling: the
    // coin parsers are lenient ("1", "0x1", "00000001zz" and 300 leading
    // zeros are all nonce 1), so each spelling would be a new key, counted and
    // dispatched again, and stored up to the line limit. Refused unless
    // canonical, as python's stratum refuses any other format.
    if (mining_interface_->get_stratum_config().reject_duplicate_submits
        && !core::stratum::canonical_submit_fields(extranonce2, ntime, nonce, version_bits, EXTRANONCE2_SIZE)) {
        ++rejected_shares_;
        auto now_lg = std::chrono::steady_clock::now();
        if (now_lg - last_badparams_log_ >= REJECT_LOG_INTERVAL) {
            last_badparams_log_ = now_lg;
            LOG_INFO << "[Stratum] REJECT non-canonical submit fields user=" << username_
                     << " sizes en2=" << extranonce2.size() << " ntime=" << ntime.size()
                     << " nonce=" << nonce.size() << " version_bits=" << version_bits.size();
        }
        nlohmann::json response;
        response["id"] = request_id;
        response["result"] = false;
        response["error"] = nlohmann::json::array({20, "Invalid parameters", nullptr});
        return response;
    }

    // Stale detection: check if job_id is still active.
    auto job_it = active_jobs_.find(job_id);
    bool is_stale = (job_it == active_jobs_.end());
    if (is_stale) {
        ++stale_shares_;
        // A job id that is neither active nor among this session's recently
        // expired ids was never issued on this connection: typically results
        // a rig buffered before a node restart (job ids from the previous
        // process) or from its previous connection. Same reply to the miner
        // and still in stale_shares_; counted apart so the miner page does
        // not show the burst as DOA.
        const bool unknown_job =
            std::find(expired_job_ids_.begin(), expired_job_ids_.end(), job_id)
            == expired_job_ids_.end();
        submit_window_->record(unknown_job
            ? core::stratum::SubmitOutcomeWindow::Outcome::UnknownJob
            : core::stratum::SubmitOutcomeWindow::Outcome::Stale);
        LOG_INFO << "[Stratum] Stale share from " << username_ << " for "
                 << (unknown_job ? "unknown job " : "expired job ") << job_id
                 << " (active_jobs=" << active_jobs_.size() << ")";
        if (mining_interface_) {
            mining_interface_->update_stratum_worker(session_id_,
                hashrate_tracker_.get_current_hashrate(),
                0.0,
                hashrate_tracker_.get_current_difficulty(),
                accepted_shares_, rejected_shares_, stale_shares_);
        }
        // Job data evicted — can't reconstruct block or share.
        // Return stale response to the miner.
        nlohmann::json response;
        response["id"] = request_id;
        response["result"] = false;
        response["error"] = nlohmann::json::array({21, "Stale share", nullptr});
        return response;
    }

    // DOA detection: if GBT previousblockhash changed since job creation,
    // this share is for an old block. Track for statistics but do NOT modify
    // job.stale_info — that field is part of ref_hash (frozen at template time).
    // Changing it at submit time would break ref_hash consistency → GENTX-FAIL.
    // p2pool computes stale_info at get_work() time (job creation), not at submit.
    {
        auto current_prevhash = mining_interface_->get_current_gbt_prevhash();
        if (!current_prevhash.empty() && !job_it->second.gbt_prevhash.empty()
            && current_prevhash != job_it->second.gbt_prevhash)
        {
            LOG_INFO << "[Stratum] DOA share from " << username_
                     << ": block template changed (job=" << job_id
                     << " job_prev=" << job_it->second.gbt_prevhash.substr(0, 16)
                     << " current_prev=" << current_prevhash.substr(0, 16) << ")";
            ++doa_shares_;
            // DON'T set job.stale_info here — it would break ref_hash.
            // The share is still created and broadcast (matches p2pool behavior).
            // DOA tracking is for statistics/dashboard only.
        }
    }
    
    // Calculate share difficulty using per-connection coinbase and job-specific template data
    // CRITICAL: copy the job snapshot — do NOT hold a reference.
    // handle_submit() may trigger notify_all() → send_notify_work() → new job
    // added to active_jobs_ → map rebalance → reference invalidated → SIGSEGV.
    // (The heavyweight template data is behind job.payload, a shared_ptr, so
    // this copy is cheap and the payload stays alive even if the entry is
    // evicted mid-processing.)
    const auto job = job_it->second;

    // ASICBoost: apply version rolling bits to the job version
    uint32_t effective_version = job.version;
    if (version_rolling_enabled_ && !version_bits.empty()) {
        try {
            uint32_t miner_version_bits = static_cast<uint32_t>(std::stoul(version_bits, nullptr, 16));
            // Validate: miner must not modify bits outside the negotiated mask
            if ((~version_rolling_mask_ & miner_version_bits) != 0) {
                ++rejected_shares_;
                LOG_WARNING << "[Stratum] Miner " << username_
                            << " modified version bits outside negotiated mask: "
                            << version_bits << " (mask=" << std::hex << version_rolling_mask_ << ")" << std::dec;
                nlohmann::json response;
                response["id"] = request_id;
                response["result"] = false;
                response["error"] = nlohmann::json::array({20, "Invalid version mask", nullptr});
                return response;
            }
            // BIP 320: version_bits is the XOR-difference between the miner's
            // rolled version and the job version (per spec: "bits set by miner
            // to be different from version field given by mining.notify").
            // Recovery: effective = job ^ version_bits.  ESP-Miner / bitaxe
            // firmware sends version_bits this way (asic_result_task.c:60:
            // `version_bits = rolled_version ^ active_job->version`). Earlier
            // mask check ensures version_bits flips only mask-bits, so XOR
            // only modifies the negotiated bits.
            //
            // Old REPLACE convention `(job & ~mask) | (bits & mask)` silently
            // zeroed any job-version bits in the mask region (e.g. BIP 9
            // signal bits) before OR'ing — produced a header version that
            // bitaxe never hashed, every share rejected at vardiff gate.
            effective_version = job.version ^ miner_version_bits;
        } catch (...) {
            LOG_WARNING << "[Stratum] Invalid version_bits hex from " << username_ << ": " << version_bits;
        }
    }

    // Use gbt_prevhash (BE display hex) — SetHex converts to LE internal,
    // matching build_block_from_stratum which the daemon accepts.
    // Per-coin PoW dispatch via IWorkSource virtual: LTC delegates to the
    // existing static scrypt-based calculate_share_difficulty; BTC's
    // BTCWorkSource implements this with SHA256d. Without this dispatch
    // every BTC stratum submission gets a garbage scrypt-based diff and
    // rejects at the vardiff gate.
    // gate_pow: the header this hashed and its digest, handed to mining_submit
    // in the snapshot so a work source does not hash the same header twice.
    core::stratum::SharePow gate_pow;
    double share_difficulty = mining_interface_->compute_share_difficulty_pow(
        job.payload->coinb1, job.payload->coinb2,
        extranonce1_, extranonce2, ntime, nonce,
        effective_version, job.gbt_prevhash, job.nbits, job.payload->merkle_branches,
        gate_pow);
    // VARDIFF: acceptance threshold is the per-connection adaptive difficulty.
    // p2pool accepts ALL pseudoshares meeting effective_target (VARDIFF level),
    // not just those meeting pool share_bits. This gives smooth hashrate data.
    double vardiff_difficulty = hashrate_tracker_.get_current_difficulty();

    // Pool share difficulty (for P2P share creation threshold): this job's
    // own share bits, the bits the share it makes carries; the live ones
    // (the last job built for any connection) only for a job without them
    // (core::stratum::pool_share_bits).
    double pool_difficulty = 0.0;
    uint32_t sb = core::stratum::pool_share_bits(job.frozen_bits, mining_interface_->get_share_bits());
    if (sb != 0)
        pool_difficulty = chain::target_to_difficulty(chain::bits_to_target(sb));

    // Use VARDIFF as stratum acceptance threshold — but validate the share
    // against the difficulty THIS job was issued at (the target the miner
    // actually received), not the live vardiff. A vardiff UP-retarget between
    // job-issue and submit must not reject the miner's in-flight shares — that
    // was the sole source of the DASH production node's ~28% "Low difficulty share"
    // rejects (X11 hashrate swings oscillate vardiff; every up-retarget
    // rejected in-flight work). Faithful port of p2pool-dash work.py:477
    // ("within 3 work events" grace): p2pool judges each share by its OWN job's
    // target. Take the lenient lower of {live vardiff, this job's issued diff}.
    // issued_difficulty==0 (unset) ⇒ old behavior. REWARD-NEUTRAL: the pool
    // target + block-target checks below are independent and unchanged, so a
    // real block (which far exceeds any vardiff) is unaffected on all coins.
    double required_difficulty = vardiff_difficulty;
    if (job.issued_difficulty > 0.0 && job.issued_difficulty < required_difficulty)
        required_difficulty = job.issued_difficulty;

    // Build JobSnapshot BEFORE the rejection gate — needed for block-level
    // checking which must run on ALL submissions, not just accepted ones.
    // P2Pool checks every share against the block target regardless of
    // pool-level difficulty acceptance.  Missing this check means ~75% of
    // valid blocks are silently discarded.
    // The merged scripts the job committed to (its ref_hash); a job built
    // without a per-connection coinbase: the session's current ones.
    std::map<uint32_t, std::vector<unsigned char>> merged_scripts;
    if (job.has_payout) {
        merged_scripts = job.merged_scripts;
    } else {
        for (const auto& [chain_id, addr] : merged_addresses_) {
            auto script = merged_script_for(chain_id, addr);
            if (!script.empty())
                merged_scripts[chain_id] = std::move(script);
        }
    }

    MiningInterface::JobSnapshot snapshot;
    snapshot.has_payout      = job.has_payout;
    snapshot.payout_script   = job.payout_script;
    snapshot.share_donation  = job.share_donation;
    snapshot.coinb1          = job.payload->coinb1;
    snapshot.coinb2          = job.payload->coinb2;
    snapshot.gbt_prevhash    = job.gbt_prevhash;
    snapshot.nbits           = job.nbits;           // share target bits (for header construction)
    snapshot.block_nbits     = job.gbt_block_nbits; // original GBT block bits (for block target check)
    snapshot.version         = effective_version;  // use rolled version for block construction
    snapshot.merkle_branches = job.payload->merkle_branches;
    snapshot.tx_data         = job.tx_data;
    snapshot.mweb            = job.mweb;
    snapshot.mweb_active     = job.mweb_active;
    snapshot.degraded        = job.degraded;
    snapshot.segwit_active   = job.segwit_active;
    snapshot.prev_share_hash = job.prev_share_hash;
    snapshot.subsidy         = job.subsidy;
    snapshot.witness_commitment_hex = job.witness_commitment_hex;
    snapshot.witness_root            = job.witness_root;
    // The share bits the gate below judged this submission by (its job's own;
    // the live ones only for a job without them): work sources classify the
    // submission against these (BTC/BCH mining_submit).
    snapshot.share_bits      = sb;
    snapshot.share_max_bits  = core::stratum::pool_share_bits(job.frozen_max_bits,
                                                               mining_interface_->get_share_max_bits());
    // Pass frozen share fields through to ShareCreationParams
    snapshot.frozen_ref.absheight = job.frozen_absheight;
    snapshot.frozen_ref.abswork = job.frozen_abswork;
    snapshot.frozen_ref.far_share_hash = job.frozen_far_share_hash;
    snapshot.frozen_ref.max_bits = job.frozen_max_bits;
    snapshot.frozen_ref.bits = job.frozen_bits;
    snapshot.frozen_ref.timestamp = job.frozen_timestamp;
    snapshot.frozen_ref.merged_payout_hash = job.frozen_merged_payout_hash;
    snapshot.frozen_ref.frozen_merkle_branches = job.payload->frozen_merkle_branches;
    snapshot.frozen_ref.frozen_witness_root = job.frozen_witness_root;
    snapshot.frozen_ref.ref_hash = job.frozen_ref_hash;
    snapshot.frozen_ref.last_txout_nonce = job.frozen_last_txout_nonce;
    snapshot.frozen_ref.frozen_merged_coinbase_info = job.payload->frozen_merged_coinbase_info;
    snapshot.frozen_ref.share_version = job.share_version;
    snapshot.frozen_ref.desired_version = job.desired_version;
    snapshot.gate_pow = gate_pow;
    // stale_info: the byte ref_hash_fn chose and the ref_hash committed to at
    // job creation (p2pool get_work), never a value computed at submit time
    // (that would break ref_hash consistency). The share carries it.
    snapshot.frozen_ref.stale_info = job.frozen_stale_info;
    snapshot.stale_info = job.frozen_stale_info;

    // ── Pseudoshare acceptance gate (VARDIFF level) ──
    // p2pool accepts ALL submissions meeting effective_target (VARDIFF).
    // Below VARDIFF → reject. Above VARDIFF → pseudoshare (record for hashrate).
    // Above pool target → also a P2P share (broadcast to network).
    if (share_difficulty < required_difficulty) {
        ++rejected_shares_;
        // Rate-limited (≤ once / REJECT_LOG_INTERVAL / session) low-diff reject
        // diagnostic: surfaces the exact diff triplet so a firmware-grid gap
        // between advertised/issued and required is visible in the field.
        {
            auto now_lg = std::chrono::steady_clock::now();
            if (now_lg - last_lowdiff_log_ >= REJECT_LOG_INTERVAL) {
                last_lowdiff_log_ = now_lg;
                LOG_INFO << "[Stratum] REJECT low-diff user=" << username_ << " job=" << job_id
                         << " hash_diff=" << share_difficulty << " required=" << required_difficulty
                         << " issued=" << job.issued_difficulty << " vardiff=" << vardiff_difficulty;
            }
        }
        // Record rejection for VARDIFF timing (p2pool only records accepted,
        // but we need the timing signal to avoid stalling VARDIFF).
        hashrate_tracker_.record_mining_share_submission(vardiff_difficulty, false);
        nlohmann::json response;
        response["id"] = request_id;
        response["result"] = false;
        response["error"] = nlohmann::json::array({23, "Low difficulty share", nullptr});
        return response;
    }

    // ── Duplicate submit (StratumConfig::reject_duplicate_submits) ──
    // The same (extranonce2, ntime, nonce, version) twice on one job is the
    // same header. Only submissions that passed the gate above are
    // remembered (p2pool work.py received_header_hashes, filled after
    // pow <= pseudoshare target), at most duplicate_submit_keys_per_job per
    // job; a repeat is neither counted nor dispatched.
    if (const auto& scfg = mining_interface_->get_stratum_config(); scfg.reject_duplicate_submits) {
        auto lower = [](std::string v) {
            for (auto& c : v)
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return v;
        };
        auto live = active_jobs_.find(job_id);
        if (live != active_jobs_.end()) {
            if (!live->second.submitted)
                live->second.submitted = std::make_shared<std::unordered_set<std::string>>();
            auto& seen = *live->second.submitted;
            std::ostringstream key;
            key << lower(extranonce2) << ':' << lower(ntime) << ':' << lower(nonce) << ':' << effective_version;
            const std::string k = key.str();
            if (seen.count(k)) {
                ++rejected_shares_;
                LOG_INFO << "[Stratum] duplicate submit from " << username_ << " (job=" << job_id << ")";
                nlohmann::json response;
                response["id"] = request_id;
                response["result"] = false;
                response["error"] = nlohmann::json::array({22, "Duplicate share", nullptr});
                return response;
            }
            if (seen.size() < scfg.duplicate_submit_keys_per_job)
                seen.insert(k);
        }
    }

    // ── Pseudoshare accepted — record in RateMonitor ──
    // p2pool: work = target_to_average_attempts(effective_target)
    // For us: work = credited_difficulty × 2^32 (equivalent unit conversion)
    ++accepted_shares_;
    submit_window_->record(core::stratum::SubmitOutcomeWindow::Outcome::Accepted);
    static constexpr double TWO_32 = 4294967296.0;
    // #766/#762: credit the hashrate estimate at the difficulty THIS job was
    // actually issued/mined at, not the live vardiff. A vardiff retarget
    // between job-issue and submit must not skew the EWMA/RateMonitor input —
    // the share represents work at its own job's target. Falls back to the live
    // vardiff when issued_difficulty is unset (0). Estimate/stats only; the
    // acceptance gate above is unchanged.
    double credited_difficulty =
        (job.issued_difficulty > 0.0) ? job.issued_difficulty : vardiff_difficulty;
    submit_window_->add_accepted_work(credited_difficulty);
    double work = credited_difficulty * TWO_32;
    bool is_dead = (job.stale_info != 0);

    // Record in global RateMonitor (for get_local_addr_rates)
    if (server_)
        server_->record_pseudoshare(work, pubkey_hash_, username_, is_dead);

    // Record in per-connection tracker (for VARDIFF adjustment + per-session stats)
    hashrate_tracker_.record_mining_share_submission(credited_difficulty, true);

    // Best-share dashboard feed: every ACCEPTED pseudoshare's real (X11/scrypt)
    // difficulty is a candidate for the "Best Share" card (highest-difficulty
    // share seen — how close a miner got to a block), once per accepted
    // submission, a pool share included (p2pool work.py got_response). It is
    // the ACHIEVED difficulty, independent of the pool-share gate below (the
    // job's frozen share bits). Default no-op; MiningInterface (LTC) and
    // DASHWorkSource override it. share_difficulty is the true per-hash
    // difficulty computed above; pass the raw submit fields so the implementor
    // can recover the exact pow-hash. Display only.
    mining_interface_->record_best_pseudoshare(
        share_difficulty, username_,
        job.payload->coinb1, job.payload->coinb2,
        extranonce1_, extranonce2, ntime, nonce,
        effective_version, job.gbt_prevhash, job.nbits,
        job.payload->merkle_branches);

    // Check if VARDIFF changed → send new difficulty AND new work to miner.
    // p2pool (stratum.py:594-595): after adjusting target, calls _send_work()
    // which sends both set_difficulty and mining.notify. Without new work,
    // the miner continues hashing at the OLD difficulty until the next natural
    // work refresh, causing VARDIFF oscillation and hashrate undercount.
    if (hashrate_tracker_.difficulty_changed_since(vardiff_difficulty)) {
        double new_diff = hashrate_tracker_.get_current_difficulty();
        send_set_difficulty(new_diff);
        send_notify_work(false);  // VARDIFF: same block, only difficulty changed — don't wipe ASIC pipeline
        LOG_INFO << "[Stratum] VARDIFF: " << vardiff_difficulty << " -> " << new_diff
                 << " for " << username_;
    }

    // ── Pool-quality share gate ──
    // Only create P2P share + block check for submissions meeting pool target.
    bool is_pool_share = (pool_difficulty > 0.0 && share_difficulty >= pool_difficulty);
    if (is_pool_share) {
        // Full share creation + block-level PoW check
        mining_interface_->mining_submit(username_, job_id, extranonce1_, extranonce2, ntime, nonce, "", merged_scripts,
            &snapshot);
        LOG_INFO << "[Stratum] P2P share from " << username_ << " (diff=" << share_difficulty
                 << " >= pool=" << pool_difficulty << ")";
    } else {
        // Pseudoshare only — still check for blocks.
        // A pseudoshare can meet the block target on testnet where
        // block_difficulty < vardiff_difficulty.
        double block_difficulty = 0.0;
        if (!job.gbt_block_nbits.empty()) {
            uint32_t block_bits = static_cast<uint32_t>(std::stoul(job.gbt_block_nbits, nullptr, 16));
            block_difficulty = chain::target_to_difficulty(chain::bits_to_target(block_bits));
        }
        if (block_difficulty > 0.0 && share_difficulty >= block_difficulty) {
            // Rare: pseudoshare is a block! Submit it.
            mining_interface_->mining_submit(username_, job_id, extranonce1_, extranonce2, ntime, nonce, "", merged_scripts,
                &snapshot);
            LOG_INFO << "[Stratum] Pseudoshare IS A BLOCK from " << username_
                     << " (diff=" << share_difficulty << " >= block=" << block_difficulty << ")";
        } else if (const double merged_difficulty = mining_interface_->merged_check_difficulty();
                   merged_difficulty > 0.0 && share_difficulty >= merged_difficulty) {
            // At or above an aux target but not a pool share (the share bits
            // may not be known yet, or the pool target is the harder one):
            // the merged check alone, no share. mining_submit, above, runs it
            // for pool shares and blocks.
            mining_interface_->check_merged_submission(username_, extranonce1_, extranonce2, ntime, nonce,
                                                       &snapshot);
            LOG_INFO << "[Stratum] Pseudoshare meets a merged target from " << username_
                     << " (diff=" << share_difficulty << " >= merged=" << merged_difficulty
                     << ", pool=" << pool_difficulty << ")";
        }
    }

    LOG_TRACE << "[Stratum] Pseudoshare accepted from " << username_
              << " (hash_diff=" << share_difficulty << ", vardiff=" << vardiff_difficulty
              << ", pool=" << pool_difficulty
              << ", accepted=" << accepted_shares_ << ", rejected=" << rejected_shares_ << ")";

    // Update worker tracker with latest stats
    if (mining_interface_) {
        mining_interface_->update_stratum_worker(session_id_,
            hashrate_tracker_.get_current_hashrate(),
            0.0,
            hashrate_tracker_.get_current_difficulty(),
            accepted_shares_, rejected_shares_, stale_shares_);
        mining_interface_->update_stratum_worker_rtt(session_id_,
            sample_tcp_rtt_ms(socket_.native_handle()));
    }

    nlohmann::json response;
    response["id"] = request_id;
    response["result"] = true;
    response["error"] = nullptr;

    return response;
}

void StratumSession::send_response(const nlohmann::json& response)
{
    try {
        // Write-queue backlog cap (zombie-session fix): a dead peer whose kernel
        // send buffer has filled never drains the async_write, so the queue
        // grows unbounded. Past the configured depth, drop the session rather
        // than accumulate. 0 = unlimited (legacy; other coins unchanged).
        const size_t cap = mining_interface_
            ? mining_interface_->get_stratum_config().max_write_queue_depth
            : 0;
        if (cap > 0 && write_queue_.size() >= cap) {
            LOG_WARNING << "[Stratum] session " << session_id_
                        << " write backlog " << write_queue_.size()
                        << " >= cap " << cap << " -- dropping stuck session";
            drop_stale("write-queue backlog exceeded");
            return;
        }
        std::string message = response.dump() + "\n";
        write_queue_.push_back(std::move(message));
        if (!writing_)
            do_write();
    } catch (const std::exception& e) {
        LOG_ERROR << "[Stratum] Error queueing response: " << e.what();
    }
}

void StratumSession::do_write()
{
    if (write_queue_.empty() || !is_connected()) {
        writing_ = false;
        return;
    }
    writing_ = true;
    auto self = shared_from_this();
    boost::asio::async_write(socket_, boost::asio::buffer(write_queue_.front()),
        [this, self](boost::system::error_code ec, std::size_t /*bytes*/) {
            if (ec) {
                LOG_ERROR << "[Stratum] Error sending response: " << ec.message();
                write_queue_.clear();
                writing_ = false;
                // Through the single-owner close, so a later stop() or
                // reaper pass does not close this socket again.
                cancel_timers();
                return;
            }
            write_queue_.pop_front();
            do_write();
        });
}

void StratumSession::send_error(int code, const std::string& message, const nlohmann::json& request_id)
{
    nlohmann::json response;
    response["id"] = request_id;
    response["result"] = nullptr;
    response["error"] = nlohmann::json::array({code, message, nullptr});
    
    send_response(response);
}

void StratumSession::send_set_difficulty(double difficulty)
{
    // p2pool sends mining.set_difficulty as target_to_difficulty(target) *
    // net.DUMB_SCRYPT_DIFF. That multiplier is PER-NETWORK and tracks the PoW
    // algorithm: 2^16 (65536) for scrypt nets (LTC/DOGE), but 1 for SHA256d
    // nets (p2pool bitcoin.py: DUMB_SCRYPT_DIFF = 1). Applying the scrypt 2^16
    // to a SHA256d coin inflates the advertised diff 65536x, so a low-rate
    // SHA256d miner self-throttles and never submits an acceptable share. The
    // multiplier is therefore config-driven: StratumConfig defaults to the
    // scrypt 65536; BTC's SHA256d work source overrides it to 1.0.
    // Reference: p2pool stratum.py line 465:
    //   target_to_difficulty(self.target) * self.wb.net.DUMB_SCRYPT_DIFF
    const double diff_multiplier =
        mining_interface_->get_stratum_config().set_difficulty_multiplier;

    nlohmann::json notification;
    notification["id"] = nullptr;
    notification["method"] = "mining.set_difficulty";
    notification["params"] = nlohmann::json::array({difficulty * diff_multiplier});

    LOG_INFO << "[Stratum] set_difficulty: internal=" << difficulty
             << " wire=" << (difficulty * diff_multiplier);
    advertised_difficulty_ = difficulty;
    send_response(notification);
}

// Convert GBT previousblockhash (big-endian display hex) to Stratum prevhash format.
// Stratum prevhash = internal LE bytes with each 4-byte chunk reversed.
static std::string gbt_to_stratum_prevhash(const std::string& gbt_hex)
{
    if (gbt_hex.size() != 64) return gbt_hex;
    // 1. Parse BE hex to bytes
    std::vector<unsigned char> bytes;
    bytes.reserve(32);
    for (size_t i = 0; i < 64; i += 2)
        bytes.push_back(static_cast<unsigned char>(
            std::stoul(gbt_hex.substr(i, 2), nullptr, 16)));
    // 2. Reverse to get internal LE  
    std::reverse(bytes.begin(), bytes.end());
    // 3. Reverse each 4-byte chunk
    for (int i = 0; i < 32; i += 4)
        std::reverse(bytes.begin() + i, bytes.begin() + i + 4);
    // 4. Hex encode
    static const char* HEX = "0123456789abcdef";
    std::string result;
    result.reserve(64);
    for (unsigned char b : bytes) {
        result += HEX[b >> 4];
        result += HEX[b & 0x0f];
    }
    return result;
}

// A notify retry run from a timer handler (a held job, or work not ready). An
// exception must not escape the io_context: it is logged (at most once per
// 30 s) and the session waits for the next notify; send_notify_work() keeps
// the clean request the retry carried owed to the next job sent.
static void run_notify_retry(StratumSession& session, bool clean)
{
    std::string what;
    try {
        session.send_notify_work(clean);
        return;
    } catch (const std::exception& e) {
        what = e.what();
    } catch (...) {
        what = "unknown exception";
    }
    static std::atomic<int64_t> s_last_log_ms{0};
    const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    int64_t prev = s_last_log_ms.load();
    if (now_ms - prev > 30'000 && s_last_log_ms.compare_exchange_strong(prev, now_ms))
        LOG_WARNING << "[Stratum] notify retry failed: " << what
                    << " (no further retry until the next notify)";
}

void StratumSession::retry_notify_when_work_ready(bool force_clean)
{
    // A clean notify requested while the work was not ready must make the
    // retried job clean: accumulate it, and keep ONE pending retry per session
    // (a timer per notify would send one job per notify made during the wait).
    template_waiting_ = true;
    template_retry_clean_ = template_retry_clean_ || force_clean;
    if (template_retry_pending_)
        return;
    template_retry_pending_ = true;
    auto timer = std::make_shared<boost::asio::steady_timer>(socket_.get_executor());
    timer->expires_after(std::chrono::seconds(1));
    timer->async_wait([weak_self = weak_from_this(), timer](boost::system::error_code ec) {
        auto self = weak_self.lock();
        if (!self)
            return;
        self->template_retry_pending_ = false;
        if (ec || !self->is_connected())
            return;
        // The wait ended meanwhile (the work became ready and a notify took
        // it on) and no clean request is owed: nothing to retry.
        if (!self->template_waiting_ && !self->template_retry_clean_)
            return;
        const bool clean = self->template_retry_clean_;
        self->template_retry_clean_ = false;
        run_notify_retry(*self, clean);
    });
}

void StratumSession::send_notify_work(bool force_clean, const uint256* frozen_best_share)
{
    // Should an exception end this call before a job goes out (a malformed
    // template, the work source), the clean request it carries (its own, or
    // one owed and folded in below) stays owed to the next job sent.
    struct KeepCleanOwedOnThrow {
        StratumSession& session;
        const bool& clean;
        const int exceptions_on_entry = std::uncaught_exceptions();
        ~KeepCleanOwedOnThrow()
        {
            if (std::uncaught_exceptions() > exceptions_on_entry)
                session.template_retry_clean_ = session.template_retry_clean_ || clean;
        }
    } keep_clean_owed{*this, force_clean};

    // Don't send work until a valid block template is available
    auto tmpl = mining_interface_->get_current_work_template();
    // Fail-closed on a template that carries no difficulty bits. Every coin lane
    // emits "bits" in its work template (btc/ltc/bch/dash/nmc template_builder,
    // bip110 work_source, dgb MultiShield V4 / GBT fallback); a NON-empty template
    // that omits it can only mean a broken work source, and the old default here
    // fabricated diff-1 (0x1d00ffff) -- putting a KNOWN-INVALID nBits into the
    // header the miner hashes, so any won block was rejected and every share was
    // weighed against a fake coin target (#179, the daemonless DGB arm). Treat a
    // bits-less template as "no template": wait and retry, never fabricate.
    const bool no_template   = tmpl.empty() || tmpl.is_null();
    const bool missing_bits  = !no_template && !tmpl.contains("bits");
    if (no_template || missing_bits) {
        // Rate-limit "no template" log to avoid spam during header sync
        static std::atomic<int64_t> s_last_warn{0};
        auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        auto prev = s_last_warn.load();
        if (now - prev > 30'000'000'000LL) { // 30 seconds
            if (s_last_warn.compare_exchange_strong(prev, now)) {
                // Runtime coin tag from the work-source config — this core is
                // coin-agnostic and must never hardcode a coin (issue #732:
                // a DASH binary logging "[LTC]" sent the operator diagnosing
                // the wrong coin). Neutral fallback when unset.
                const std::string& sym =
                    mining_interface_->get_stratum_config().coin_symbol;
                if (missing_bits)
                    LOG_ERROR << "[" << (sym.empty() ? "Stratum" : sym)
                              << "] Work template missing difficulty bits — holding"
                                 " work (fail-closed, refusing to fabricate a"
                                 " diff-1 nBits that would invalidate any won block).";
                else
                    LOG_WARNING << "[" << (sym.empty() ? "Stratum" : sym)
                                << "] Waiting for block template (header sync in progress)...";
            }
        }
        retry_notify_when_work_ready(force_clean);
        return;
    }

    // The work is ready: any template wait is over. A clean notify requested
    // while the work was not ready is owed to the first job that goes out,
    // whichever notify sends it. Every exit below that sends no job hands
    // force_clean on (the held retry and its limit, the suppressed-job retry,
    // the foreign-payout refusal, an exception), so the flag is not lost by
    // taking it here.
    force_clean = force_clean || template_retry_clean_;
    template_retry_clean_ = false;
    template_waiting_ = false;

    nlohmann::json notification;
    notification["id"] = nullptr;
    notification["method"] = "mining.notify";

    std::string job_id  = "job_" + std::to_string(job_counter_.fetch_add(1));

    std::string prevhash;
    std::string gbt_prevhash;
    std::string version;
    uint32_t    version_u32;
    std::string nbits;
    uint32_t    curtime  = static_cast<uint32_t>(std::time(nullptr));
    nlohmann::json merkle_branches = nlohmann::json::array();
    std::vector<std::string> merkle_branches_vec;
    std::string coinb1 = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff";
    std::string coinb2 = "0000000000f2052a010000001976a914000000000000000000000000000000000000000088ac00000000";
    std::string gbt_block_nbits;  // original GBT block bits (preserved for block-level target check)

    // Populate from live block template
    {
        gbt_prevhash = tmpl.value("previousblockhash", "");
        // BIP-110: the wire prevhash is the raw Sia prevblock_hidden; other coins
        // apply the BE-display -> stratum-internal transform (default).
        prevhash = mining_interface_->get_stratum_config().raw_prevhash_wire
                       ? gbt_prevhash
                       : gbt_to_stratum_prevhash(gbt_prevhash);

        version_u32 = static_cast<uint32_t>(tmpl.value("version", 0x20000000));
        std::ostringstream ss;
        ss << std::hex << std::setw(8) << std::setfill('0')
           << version_u32;
        version = ss.str();

        // Save original GBT block bits for block-level target check. Presence is
        // guaranteed by the fail-closed guard above (a bits-less template is held
        // as "no template" and never reaches here), so this reads the authoritative
        // value directly — no fabricated diff-1 default (#179).
        gbt_block_nbits = tmpl["bits"].get<std::string>();

        // nbits in mining.notify = GBT BLOCK difficulty (not share target).
        // p2pool sends block_bits here. The miner puts this in the 80-byte header's
        // nBits field. The share difficulty is communicated separately via
        // mining.set_difficulty (VARDIFF). This is critical for interoperability:
        // p2pool stores min_header.bits = header.bits = GBT block bits.
        nbits = gbt_block_nbits;

        if (tmpl.contains("curtime"))
            curtime = static_cast<uint32_t>(tmpl["curtime"].get<uint64_t>());

        LOG_TRACE << "[Stratum] send_notify_work: height="
                  << tmpl.value("height", 0) << " prevhash=" << prevhash
                  << " nbits=" << nbits;
    }

    // Encode curtime as 8-hex-char (4-byte big-endian)
    std::ostringstream ntime_ss;
    ntime_ss << std::hex << std::setw(8) << std::setfill('0') << curtime;
    std::string ntime = ntime_ss.str();

    // Per-connection coinbase: build with ref_hash from this session's extranonce1
    // This ensures the OP_RETURN commitment matches this miner's specific coinbase.
    // Freeze share chain tip ONCE — used for both ref_hash computation
    // and the job's stored prev_share_hash to avoid race conditions.
    // p2pool: previous_share_hash = self.node.best_share_var.value
    // Uses best_share directly — no peer filtering.
    // think() Phase 5 (punish walk + best_descendent) ensures best is correct.
    uint256 frozen_prev_share;
    MiningInterface::CoinbaseResult cbr;
    bool job_has_payout = false;
    std::vector<unsigned char> job_payout_script;
    std::map<uint32_t, std::vector<unsigned char>> job_merged_scripts;
    std::optional<uint16_t> job_share_donation;
    // The login's "/N", read once for this job: the job's share bits
    // (frozen_ref) are sized by it, so a re-authorize changes the jobs built
    // after it only.
    const std::optional<double> job_share_difficulty = share_difficulty_override_;
    if (frozen_best_share)
        frozen_prev_share = *frozen_best_share;  // use cycle-frozen value (from notify_all)
    else if (auto fn = mining_interface_->get_best_share_hash_fn())
        frozen_prev_share = fn();  // standalone call (VARDIFF, safety timer)
    {
        // Build payout script from username (authorized address: P2PKH, P2SH, or bech32).
        //
        // #961 (LTC-lane money leak): the chain-agnostic address_to_script()
        // decodes the version byte / bech32 HRP of ANY supported coin and builds
        // a scriptPubKey for whatever coin THIS node runs — so a foreign-coin
        // payout address (an unconfigured coin's address) was silently
        // repurposed into a wrong-coin script, MISDIRECTING the miner's reward
        // from a hash160 they do not control on this chain. Validate against the
        // running coin's own registry-sourced acceptance set FIRST (via
        // StratumConfig.payout_*), keeping the legitimate merged-mining reuse:
        //   • Own-coin address                       → build it (byte-identical).
        //   • A CONFIGURED merged chain's address    → build it: the same
        //     hash160 pays P2PKH on the parent — the intended merged-mining
        //     reuse (Case 5 / auto-derive), byte-identical to before.
        //   • Foreign-and-unconfigured, or unparseable → REJECT loudly, empty
        //     payout (the existing degenerate/empty-payout path), never a
        //     wrong-coin payment.
        // When a coin's main() left payout_* unset (empty triple), no acceptance
        // is configured for this server and the legacy chain-agnostic build is
        // preserved byte-for-byte (non-LTC lanes validate at mining_submit).
        std::vector<unsigned char> payout_script;
        if (payout_unusable_) {
            // No payout address a share can carry: empty (the work source
            // redistributes it), or p2pool's case 4 (a DOGE address's key).
            payout_script = parent_script_;
        } else if (!username_.empty()) {
            const auto& scfg = mining_interface_->get_stratum_config();
            const bool acceptance_configured =
                !scfg.payout_p2pkh_versions.empty() ||
                !scfg.payout_p2sh_versions.empty() ||
                !scfg.payout_bech32_hrps.empty();
            if (!acceptance_configured) {
                payout_script = address_to_script(username_);  // legacy, byte-identical
            } else {
                // #961 B1: consult the shared payout decision (SSOT with
                // handle_authorize's door check). Own-coin OR a CONFIGURED merged
                // chain builds byte-identically to the pre-#961 script (reward-
                // safe); a foreign-unconfigured address is REJECTED.
                const core::CoinAddressAcceptance own{scfg.payout_p2pkh_versions,
                    scfg.payout_p2sh_versions, scfg.payout_bech32_hrps};
                std::vector<core::MergedChainAddr> merged_cfg;
                for (const auto& chain : merged_table())
                    if (mining_interface_->has_merged_chain(chain.chain_id))
                        merged_cfg.push_back({chain.hrps, chain.versions});
                if (core::decide_payout_address(username_, own, merged_cfg)
                        == core::PayoutAddressDecision::Reject) {
                    // ── B1 GUARD: never build a share with an empty/zero-hash160
                    // payout. An empty payout_script here would make build_
                    // connection_coinbase() emit the degenerate value-0 / zero-
                    // hash160 coinbase; PPLNS would then record this miner's work
                    // weight against an UNSPENDABLE output and BURN their reward
                    // every block. Refuse to issue the job at all (no active_jobs_
                    // entry, no mining.notify) — combined with handle_authorize's
                    // reject, a foreign-unconfigured address can never be mined.
                    LOG_WARNING << "[Stratum] REFUSING to build work: foreign-coin "
                                   "payout address (user=" << username_ << ") — not a"
                                << (scfg.coin_symbol.empty() ? "" : " " + scfg.coin_symbol)
                                << " address and not a configured merged chain; "
                                   "no zero-payout share will be built (issue #961)";
                    // No job: a clean request taken above stays owed.
                    template_retry_clean_ = template_retry_clean_ || force_clean;
                    return;
                }
                // Accepted (own-coin OR configured-merged). An own-coin address
                // pays its own script type (accepted_payout_script); anything
                // else is byte-identical to address_to_script.
                payout_script = core::accepted_payout_script(username_, own);
            }
        }

        // Build merged address entries (bech32+base58, P2PKH+P2SH)
        std::vector<std::pair<uint32_t, std::vector<unsigned char>>> merged_addrs;
        for (const auto& [chain_id, addr] : merged_addresses_) {
            auto script = merged_script_for(chain_id, addr);
            if (!script.empty())
                merged_addrs.push_back({chain_id, std::move(script)});
        }

        // No payout (an accepted empty login) on a lane whose work source
        // pays it (StratumConfig::case4_from_login_given): case 4's parent
        // from the addresses this login named itself, as update_case4_parent;
        // none named: the payout is left to the work source.
        if (!payout_unusable_ && authorized_ && payout_script.empty()
            && mining_interface_->get_stratum_config().case4_from_login_given) {
            auto c4 = core::merged_addr::case4_parent(login_given_, merged_table(), [this](uint32_t id) {
                return mining_interface_ && mining_interface_->has_merged_chain(id);
            });
            if (!c4.script.empty())
                payout_script = std::move(c4.script);
        }

        // A payout decided here is the job's for good: a share submitted
        // for this job after a re-authorize (the job sent after subscribe,
        // built with no login) carries this payout and donation, not the
        // login's, as its ref_hash committed to them.
        job_share_donation = mining_interface_->decide_job_payout(payout_script, merged_addrs);
        job_has_payout = true;
        job_payout_script = payout_script;
        job_merged_scripts = std::map<uint32_t, std::vector<unsigned char>>(merged_addrs.begin(), merged_addrs.end());
        // The share target is sized by this connection's login key (its
        // pseudoshares' key, zero for a keyless login), not by the job's
        // payout: a node-fee job is its miner's job but for the payout; and
        // by the login's "/N" when it gave one.
        cbr = mining_interface_->build_connection_coinbase_for(
            pubkey_hash_, frozen_prev_share, extranonce1_, payout_script, merged_addrs, job_share_donation,
            job_share_difficulty);
        if (cbr.held) {
            // No coinbase its shares could verify (the sharechain is busy): no
            // job now — the miner keeps its last one — never the global
            // coinbase. One pending retry per session, bounded in time.
            const auto now = std::chrono::steady_clock::now();
            const std::chrono::seconds limit(mining_interface_->get_stratum_config().job_hold_limit_sec);
            if (hold_retries_ == 0)
                hold_since_ = now;
            ++hold_retries_;
            hold_retry_clean_ = hold_retry_clean_ || force_clean;
            if (now - hold_since_ >= limit) {
                LOG_WARNING << "[Stratum] job held for " << limit.count() << " s ("
                            << core::stratum::held_log_reason(cbr)
                            << "): no more retries, the miner keeps its last job until the next notify";
                hold_retries_ = 0;
                // hold_retry_clean_ is kept: a clean notify held meanwhile is
                // still owed to the next job sent (folded where a hold ends).
                return;
            }
            if (!hold_retry_pending_) {
                hold_retry_pending_ = true;
                auto timer = std::make_shared<boost::asio::steady_timer>(socket_.get_executor());
                timer->expires_after(std::chrono::milliseconds(500));
                timer->async_wait([weak_self = weak_from_this(), timer](boost::system::error_code ec) {
                    auto self = weak_self.lock();
                    if (!self)
                        return;
                    self->hold_retry_pending_ = false;
                    // The hold ended meanwhile (a job went out, or the limit
                    // was reached): nothing to retry.
                    if (ec || !self->is_connected() || self->hold_retries_ == 0)
                        return;
                    const bool clean = self->hold_retry_clean_;
                    self->hold_retry_clean_ = false;
                    run_notify_retry(*self, clean);
                });
            }
            return;
        }
        // The hold is over. A clean notify held meanwhile is owed to this
        // job even when another notify, not the held retry, builds it.
        hold_retries_ = 0;
        force_clean = force_clean || hold_retry_clean_;
        hold_retry_clean_ = false;
        if (!cbr.coinb1.empty()) {
            coinb1 = std::move(cbr.coinb1);
            coinb2 = std::move(cbr.coinb2);
        } else {
            // Fallback to global coinbase (no ref_hash callback wired)
            auto [gcb1, gcb2] = mining_interface_->get_coinbase_parts();
            if (!gcb1.empty()) {
                coinb1 = std::move(gcb1);
                coinb2 = std::move(gcb2);
            }
        }
    }

    // ── ATOMIC SNAPSHOT: header fields (stale-payee fix) ──
    // When the work source froze the header fields WITH the coinbase
    // (snapshot.has_header — DASH does; the masternode payee rotates every
    // block), they OVERRIDE the tmpl values fetched separately at the top of
    // this function. tmpl and the coinbase are otherwise two independent
    // fetches that can straddle a template refresh (TTL expiry / tip move /
    // RPC-reconnect churn): the issued job would then carry the NEW tip's
    // prevhash with a coinbase built for the OLD height's masternode payee —
    // hex-confirmed on DASH testnet as a submit-time bad-cb-payee reject of a
    // byte-correct-at-build coinbase (a lost block reward). With the override,
    // header + coinbase + branches + tx set are ONE frozen template unit.
    // Work sources that leave has_header false are byte-unchanged.
    if (cbr.snapshot.has_header) {
        gbt_prevhash = cbr.snapshot.gbt_prevhash;
        prevhash     = mining_interface_->get_stratum_config().raw_prevhash_wire
                           ? gbt_prevhash
                           : gbt_to_stratum_prevhash(gbt_prevhash);
        version_u32  = cbr.snapshot.header_version;
        {
            std::ostringstream ss;
            ss << std::hex << std::setw(8) << std::setfill('0') << version_u32;
            version = ss.str();
        }
        if (!cbr.snapshot.block_nbits_hex.empty()) {
            gbt_block_nbits = cbr.snapshot.block_nbits_hex;
            nbits           = gbt_block_nbits;
        }
        if (cbr.snapshot.curtime) {
            curtime = cbr.snapshot.curtime;
            std::ostringstream ts;
            ts << std::hex << std::setw(8) << std::setfill('0') << curtime;
            ntime = ts.str();
        }
    }

    // ── Unmineable-job gate (stale-payee fix, defect 2) ──
    // Refuse to register/serve a job that is not real mineable work:
    //   (a) require_job_snapshot set (DASH) but the per-connection builder did
    //       NOT return an atomic snapshot — assembling a job from the separate
    //       tmpl fetch + the stub/global coinbase would be exactly the MIXED
    //       template unit the atomic binding above exists to prevent;
    //   (b) an empty / all-zero prevhash (the observed pre-auth zero-hash
    //       job_0 defect): a zeroed prev is not work on any chain.
    // Same retry posture as the no-template path at the top: skip + 1 s timer.
    if (mining_interface_->get_stratum_config().require_job_snapshot) {
        const bool snapshot_missing = !cbr.snapshot.has_header;
        const bool zero_prev = gbt_prevhash.empty()
            || gbt_prevhash.find_first_not_of('0') == std::string::npos;
        if (snapshot_missing || zero_prev) {
            // One line a minute at most per session; the suppressions in
            // between are counted into the next line.
            const auto now_suppressed = std::chrono::steady_clock::now();
            if (!last_suppressed_log_
                || now_suppressed - *last_suppressed_log_ >= SUPPRESSED_LOG_INTERVAL) {
                const std::string& sym =
                    mining_interface_->get_stratum_config().coin_symbol;
                const std::string more = suppressed_since_log_
                    ? " (" + std::to_string(suppressed_since_log_) + " more since the last line)"
                    : std::string{};
                LOG_WARNING << "[" << (sym.empty() ? "Stratum" : sym)
                            << "] job suppressed ("
                            << (snapshot_missing ? "no atomic header+coinbase snapshot"
                                                 : "empty/zero prevhash")
                            << ") — not serving unmineable/mixed work; retrying in 1s" << more;
                last_suppressed_log_ = now_suppressed;
                suppressed_since_log_ = 0;
            } else {
                ++suppressed_since_log_;
            }
            retry_notify_when_work_ready(force_clean);
            return;
        }
    }

    // ── ATOMIC SNAPSHOT: merkle branches ──
    // The job's merkle branches are the snapshot's whenever the work source
    // gave the job its header (has_header) or its transactions (tx_data, set
    // even when the template has none but the coinbase): the snapshot's list
    // as it is, an empty one included (a coinbase-only template). The job's
    // coinbase and tx_data are that snapshot's too, so its merkle root is over
    // its own transactions. A snapshot that gives neither: its branches when
    // it has some, else the work source's (get_stratum_merkle_branches, read
    // only then).
    // NOTE: For work sources without has_header, the header fields (prevhash,
    // version, bits, ntime) are NOT overridden — they come from the current
    // daemon state and are independent of the coinbase/tx_data consistency.
    // Overriding them from a DIFFERENT fetch caused GENTX validation failures
    // on p2pool nodes (absheight, bits mismatch); the has_header override
    // above is safe because its fields come from the SAME snapshot as the
    // coinbase itself.
    const bool snapshot_gives_branches =
        cbr.snapshot.has_header || cbr.snapshot.tx_data != nullptr;
    if (snapshot_gives_branches || !cbr.snapshot.merkle_branches.empty())
        merkle_branches_vec = std::move(cbr.snapshot.merkle_branches);
    else
        merkle_branches_vec = mining_interface_->get_stratum_merkle_branches();
    for (const auto& h : merkle_branches_vec)
        merkle_branches.push_back(h);

    // clean_jobs = true when prevhash changed OR forced (e.g. after authorize,
    // or a clean notify owed from a wait / a hold)
    bool clean_jobs = force_clean || (prevhash != last_prevhash_);
    last_prevhash_ = prevhash;

    // ── A job is new work (StratumConfig::new_time_per_job) ──
    // Every sender ends here: a new tip or share, a difficulty change, the idle
    // repeat, a refresh that changed nothing. One number per connection covers
    // them all, also work A, work B and A again within one second.
    if (mining_interface_->get_stratum_config().new_time_per_job) {
        const uint32_t t = core::stratum::next_job_time(
            curtime, last_job_time_, static_cast<uint32_t>(std::time(nullptr)),
            cbr.snapshot.bits_hold_until);
        if (t != curtime) {
            curtime = t;
            std::ostringstream ts;
            ts << std::hex << std::setw(8) << std::setfill('0') << curtime;
            ntime = ts.str();
        }
        last_job_time_ = std::max(last_job_time_, curtime);
    }

    // ── Shared per-generation payload (interim hardening fix #2) ──
    // coinb1/coinb2 (coinb2 carries the PPLNS outputs) + the merkle branch
    // vectors are the dominant per-job allocations. Within one work generation
    // a session rebuilds byte-identical copies on every notify (VARDIFF pushes,
    // safety timer, best-share-unchanged refreshes) — fold them into ONE
    // refcounted block shared by all jobs of that generation. Reuse is gated
    // on a full byte-compare, so any change (new template, new tip, rolled
    // extranonce, changed payout set) allocates a fresh payload: the bytes a
    // miner receives are IDENTICAL to the pre-fix per-job copies.
    const uint64_t work_generation = mining_interface_->get_work_generation();
    std::shared_ptr<const JobEntry::SharedJobPayload> payload;
    if (payload_cache_ && payload_cache_generation_ == work_generation
        && payload_cache_->coinb1 == coinb1
        && payload_cache_->coinb2 == coinb2
        && payload_cache_->merkle_branches == merkle_branches_vec
        && payload_cache_->frozen_merkle_branches == cbr.snapshot.frozen_ref.frozen_merkle_branches
        && payload_cache_->frozen_merged_coinbase_info == cbr.snapshot.frozen_ref.frozen_merged_coinbase_info) {
        payload = payload_cache_;  // byte-identical → share the block
    } else {
        auto p = std::make_shared<JobEntry::SharedJobPayload>();
        p->coinb1 = coinb1;
        p->coinb2 = coinb2;
        p->merkle_branches = std::move(merkle_branches_vec);
        p->frozen_merkle_branches = cbr.snapshot.frozen_ref.frozen_merkle_branches;
        p->frozen_merged_coinbase_info = cbr.snapshot.frozen_ref.frozen_merged_coinbase_info;
        payload = std::move(p);
        payload_cache_ = payload;
        payload_cache_generation_ = work_generation;
    }

    // ── Job tracking: FIFO + 300 s TTL eviction (interim hardening fix #1) ──
    // active_jobs_ is an unordered_map: erase(begin()) removed an ARBITRARY
    // entry — possibly the job the miner is hashing right now — producing
    // nondeterministic stale-rejects under notify storms. job_order_ records
    // insertion order so we evict the genuinely-OLDEST job first, and a TTL
    // sweep expires entries older than JOB_TTL (300 s), mirroring p2pool's
    // ExpiringDict semantics. The most recently issued job (deque back) is
    // never evicted — it is the job the miner is currently on.
    const auto now_steady = std::chrono::steady_clock::now();
    // Evicted ids are remembered (bounded) so a late submit for one is told
    // apart from a submit for a job id this connection never issued.
    auto evict_oldest = [this] {
        expired_job_ids_.push_back(std::move(job_order_.front()));
        job_order_.pop_front();
        if (expired_job_ids_.size() > RECENT_EXPIRED_JOBS)
            expired_job_ids_.pop_front();
    };
    // TTL sweep (oldest-first; stop at the first young entry).
    while (job_order_.size() > 1) {
        auto oldest = active_jobs_.find(job_order_.front());
        if (oldest == active_jobs_.end()) {  // defensive: desynced id
            job_order_.pop_front();
            continue;
        }
        if (now_steady - oldest->second.created_at < JOB_TTL)
            break;
        active_jobs_.erase(oldest);
        evict_oldest();
    }
    // FIFO capacity eviction (keep MAX_ACTIVE_JOBS for late shares).
    while (active_jobs_.size() >= MAX_ACTIVE_JOBS && job_order_.size() > 1) {
        active_jobs_.erase(job_order_.front());
        evict_oldest();
    }
    // ── Pool-share bound on the issued difficulty (money guard) ──
    // p2pool work.py: target = max(target, share_info['bits'].target) -- a
    // pseudoshare difficulty above the job's pool-share difficulty makes the
    // miner withhold every share between the two (its PPLNS weight; a rig
    // ramped to max_difficulty withheld ~99%). Bound it by the difficulty of
    // the bits the submit gate judges this job's shares by (its frozen share
    // bits, core::stratum::pool_share_bits), and tell the miner before the
    // job when that changes what it was last sent. Unknown bits (0): no share
    // can be made, no bound.
    {
        const uint32_t job_sb = core::stratum::pool_share_bits(
            cbr.snapshot.frozen_ref.bits, mining_interface_->get_share_bits());
        hashrate_tracker_.set_difficulty_ceiling(
            job_sb != 0 ? chain::target_to_difficulty(chain::bits_to_target(job_sb)) : 0.0);
    }
    const double issued_difficulty = hashrate_tracker_.get_current_difficulty();
    if (issued_difficulty != advertised_difficulty_)
        send_set_difficulty(issued_difficulty);
    {
        JobEntry je;
        je.prevhash = prevhash;
        je.gbt_prevhash = gbt_prevhash;
        je.nbits = nbits;
        je.ntime = curtime;
        je.payload = payload;
        je.version = version_u32;
        je.gbt_block_nbits = gbt_block_nbits;
        je.created_at = now_steady;
        // Freeze the vardiff advertised with this job so the submit gate can
        // validate a share against the target the miner actually received
        // (p2pool-dash work.py:477 grace), immune to later vardiff retargets.
        je.issued_difficulty = issued_difficulty;
        je.has_payout = job_has_payout;
        je.payout_script = std::move(job_payout_script);
        je.merged_scripts = std::move(job_merged_scripts);
        je.share_donation = job_share_donation;
        active_jobs_[job_id] = std::move(je);
        job_order_.push_back(job_id);
    }

    // Store the SAME frozen prev_share_hash that was used for ref_hash computation
    active_jobs_[job_id].prev_share_hash = frozen_prev_share;

    // Populate tx_data, mweb, segwit_active, subsidy, witness_commitment from snapshot.
    // CRITICAL: witness_commitment and witness_root MUST be read atomically with
    // the coinbase parts (coinb1 contains the witness commitment bytes).
    // We snapshot them under the work mutex via get_work_snapshot() to prevent
    // refresh_work() from changing them between coinbase build and job storage.
    {
        auto& je = active_jobs_[job_id];
        // Use the snapshot captured atomically with coinbase parts
        // to prevent race with refresh_work() changing witness data.
        je.segwit_active = cbr.snapshot.segwit_active;
        je.mweb = std::move(cbr.snapshot.mweb);
        je.mweb_active = cbr.snapshot.mweb_active;
        je.degraded = cbr.snapshot.degraded;
        je.subsidy = cbr.snapshot.subsidy;
        je.witness_commitment_hex = std::move(cbr.snapshot.witness_commitment_hex);
        je.witness_root = cbr.snapshot.witness_root;
        je.frozen_absheight = cbr.snapshot.frozen_ref.absheight;
        je.frozen_abswork = cbr.snapshot.frozen_ref.abswork;
        je.frozen_far_share_hash = cbr.snapshot.frozen_ref.far_share_hash;
        je.frozen_max_bits = cbr.snapshot.frozen_ref.max_bits;
        je.frozen_bits = cbr.snapshot.frozen_ref.bits;
        je.frozen_timestamp = cbr.snapshot.frozen_ref.timestamp;
        je.frozen_merged_payout_hash = cbr.snapshot.frozen_ref.merged_payout_hash;
        // frozen_merkle_branches + frozen_merged_coinbase_info live in the
        // shared payload (je.payload) — see fix #2 above.
        je.frozen_witness_root = cbr.snapshot.frozen_ref.frozen_witness_root;
        je.frozen_ref_hash = cbr.snapshot.frozen_ref.ref_hash;
        je.frozen_last_txout_nonce = cbr.snapshot.frozen_ref.last_txout_nonce;
        je.frozen_stale_info = cbr.snapshot.frozen_ref.stale_info;
        je.share_version = cbr.snapshot.frozen_ref.share_version;
        je.desired_version = cbr.snapshot.frozen_ref.desired_version;
        je.has_frozen = true;

        // Use tx_data from the atomic snapshot — NOT from the potentially stale
        // tmpl fetched at the top of send_notify_work(). This ensures the block
        // body transactions match the witness commitment and merkle branches.
        // std::move because cbr is a local of this function and snapshot.tx_data
        // is not referenced again after this assignment — saves a deep copy of
        // the per-tx hex string vector on every notify (Option 2 fix).
        je.tx_data = std::move(cbr.snapshot.tx_data);
    }

    // VARDIFF: do NOT override per-connection difficulty with pool share_bits
    // (it is only bounded by them, above).
    // p2pool sends pseudoshare difficulty (VARDIFF) to miners, NOT pool target.
    // Miners submit many pseudoshares at low difficulty; only those meeting
    // share_bits become P2P shares. This gives smooth hashrate estimation.
    // VARDIFF adjustment happens in handle_submit after each pseudoshare.

    notification["params"] = nlohmann::json::array({
        job_id, prevhash, coinb1, coinb2, merkle_branches,
        version, nbits, ntime, clean_jobs
    });

    // Track generation so safety timer doesn't re-push unchanged work
    last_pushed_generation_ = mining_interface_->get_work_generation();

    // Idle keepalive-notify bookkeeping: record when we last put a mining.notify
    // on the wire so the periodic push can tell an idle session (no notify for
    // keepalive_notify_sec) from a recently-fed one. Covers EVERY notify path
    // (event-driven, VARDIFF, safety, keepalive) so a real notify resets the
    // idle clock and the keepalive never piggybacks right after one.
    last_notify_at_ = std::chrono::steady_clock::now();

    flush_suppressed_log("a job is sent");
    send_response(notification);
}

void StratumSession::flush_suppressed_log(const char* what)
{
    // The suppressions counted since the last "job suppressed" line, told
    // when a job is sent or the session ends: one summary line, at most one
    // per SUPPRESSED_LOG_INTERVAL (the count is kept for the next line).
    if (suppressed_since_log_ == 0)
        return;
    const auto now = std::chrono::steady_clock::now();
    if (last_suppressed_summary_ && now - *last_suppressed_summary_ < SUPPRESSED_LOG_INTERVAL)
        return;
    const std::string& sym = mining_interface_->get_stratum_config().coin_symbol;
    LOG_WARNING << "[" << (sym.empty() ? "Stratum" : sym) << "] " << suppressed_since_log_
                << " more job(s) suppressed since the last line; " << what;
    last_suppressed_summary_ = now;
    suppressed_since_log_ = 0;
}

void StratumSession::start_periodic_work_push()
{
    // Safety-net timer: push work only if the template changed since last push.
    // p2pool has no periodic push — work is pushed purely by events (new block,
    // new best_share, VARDIFF). This fallback catches edge cases where an
    // event-driven notify_all() might miss a session. When idle keepalive-notify
    // is enabled (StratumConfig::keepalive_notify_sec) the SAME timer also feeds
    // an idle-but-live session a non-clean refresh so a client-side no-notify
    // watchdog never drops it (see schedule_work_push_timer). First tick soon;
    // never later than the keepalive interval so an idle session is fed promptly.
    if (periodic_push_started_) return;   // arm exactly once (subscribe/authorize)
    periodic_push_started_ = true;
    const auto& cfg = mining_interface_->get_stratum_config();
    uint32_t first = 5;
    if (cfg.keepalive_notify_sec > 0)
        first = std::min<uint32_t>(first, cfg.keepalive_notify_sec);
    work_push_timer_.expires_after(std::chrono::seconds(first));
    schedule_work_push_timer();
}

void StratumSession::schedule_work_push_timer()
{
    // shared_from_this(): session stays alive until callback fires, preventing
    // use-after-free on the member timer.  cancel_timers() closes the socket,
    // so is_connected() returns false for any already-dequeued callbacks.
    // Matches p2pool Twisted: transport owns timers, connectionLost is teardown.
    work_push_timer_.async_wait([self = shared_from_this()](boost::system::error_code ec) {
        if (ec || !self->is_connected()) return;
        const auto& cfg = self->mining_interface_->get_stratum_config();
        // Re-arm at the keepalive interval when enabled (so the idle check runs
        // often enough to stay under the client watchdog), else the legacy 30 s
        // safety cadence -- LTC/BTC/DGB (keepalive_notify_sec == 0) unchanged.
        const uint32_t interval =
            cfg.keepalive_notify_sec > 0 ? cfg.keepalive_notify_sec : 30;
        self->work_push_timer_.expires_after(std::chrono::seconds(interval));
        self->schedule_work_push_timer();
        try {
            auto current_gen = self->mining_interface_->get_work_generation();
            if (current_gen != self->last_pushed_generation_) {
                // Work actually changed -> event-style push (may be clean_jobs).
                self->send_notify_work();
                self->last_pushed_generation_ = current_gen;
            } else if (cfg.keepalive_notify_sec > 0
                       && self->is_subscribed()
                       && self->seconds_since_last_notify() * 2
                              >= static_cast<double>(cfg.keepalive_notify_sec)) {
                // Idle keepalive: nothing changed and this session has had no
                // notify for >= half the interval. Re-send the CURRENT job as a
                // non-clean (force_clean=false) mining.notify to feed a client-
                // side no-notify watchdog (measured D9: 60 s) so an otherwise-
                // idle BACKUP connection never flaps. clean_jobs stays false, so
                // the ASIC keeps its current work -- this is a liveness ping, not
                // a work reset. The half-interval guard bounds the worst-case gap
                // between notifies to ~1.5x the interval (well under the watchdog)
                // while never piggybacking right after an event notify.
                self->send_notify_work(false);
            }
        } catch (const std::exception& e) {
            LOG_WARNING << "[STRATUM] Work push error: " << e.what();
        }
    });
}

size_t StratumSession::distinct_job_payloads() const
{
    // Pointer-identity census of the shared per-generation payloads (fix #2).
    // Bounded-memory evidence for the flat-RSS KAT: with N active jobs of one
    // work generation this returns 1, not N.
    std::set<const void*> ptrs;
    for (const auto& [id, je] : active_jobs_) {
        (void)id;
        if (je.payload)
            ptrs.insert(static_cast<const void*>(je.payload.get()));
    }
    return ptrs.size();
}

void StratumSession::cancel_timers()
{
    // Single-owner close (see close_claimed_): only the first caller cancels
    // and closes; a later caller (stop() after EOF, a drain after a write
    // error) must not touch the socket again.
    if (close_claimed_.exchange(true, std::memory_order_acq_rel))
        return;
    // Cancel pending timer — callback fires with ec=operation_aborted → returns.
    // Timer is a member, so it outlives all its callbacks (no use-after-free).
    work_push_timer_.cancel();
    handshake_timer_.cancel();
    tls_handshake_timer_.cancel();
    // Close socket so is_connected() returns false for any already-dequeued
    // callbacks that fire with ec=success after cancel().
    boost::system::error_code ec;
    socket_.close(ec);
    if (server_)
        server_->record_session_socket_close();
}

// ── Zombie-session fixes (transport/liveness only; consensus-neutral) ────────

void StratumSession::apply_socket_keepalive()
{
    // OS TCP liveness (keepalive + user timeout) so a peer whose NAT path went
    // dead without FIN/RST errors the pending async_read, which runs the
    // normal disconnect -- socket_.is_open() alone never falsifies for a
    // half-open drop. No-op unless the coin enabled tcp_keepalive_enabled
    // (DASH, BTC, LTC).
    apply_stratum_tcp_liveness(socket_.lowest_layer(), mining_interface_->get_stratum_config());
}

void apply_stratum_tcp_liveness(tcp::socket& socket, const core::stratum::StratumConfig& cfg)
{
    if (!cfg.tcp_keepalive_enabled) return;

    boost::system::error_code ec;
    socket.set_option(boost::asio::socket_base::keep_alive(true), ec);   // portable (asio)
    if (ec) {
        LOG_WARNING << "[Stratum] SO_KEEPALIVE set failed: " << ec.message();
        return;
    }
    // Per-probe tuning (idle/interval/count) and TCP_USER_TIMEOUT are Linux
    // socket options -- Windows tunes keepalive via WSAIoctl(SIO_KEEPALIVE_VALS)
    // and macOS via TCP_KEEPALIVE -- so guard exactly like sample_tcp_rtt_ms()
    // above (#ifdef __linux__). Off-Linux the portable keep_alive(true) above
    // still arms keepalive with OS defaults. This keeps core building on the
    // Windows/macOS CI lanes.
#ifdef __linux__
    const int fd = socket.native_handle();
    int idle  = static_cast<int>(cfg.tcp_keepalive_idle_sec);
    int intvl = static_cast<int>(cfg.tcp_keepalive_interval_sec);
    int cnt   = static_cast<int>(cfg.tcp_keepalive_count);
    ::setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE,  &idle,  sizeof(idle));
    ::setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
    ::setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT,   &cnt,   sizeof(cnt));
    // Keepalive probes are not sent while data is unacknowledged, and an
    // authorized rig is fed a notify every keepalive_notify_sec: bound how long
    // sent data may stay unacknowledged instead of waiting out tcp_retries2.
    unsigned int user_timeout_ms = 0;
    if (cfg.tcp_user_timeout_sec > 0) {
        user_timeout_ms = cfg.tcp_user_timeout_sec * 1000u;
        if (::setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT,
                         &user_timeout_ms, sizeof(user_timeout_ms)) != 0)
            LOG_WARNING << "[Stratum] TCP_USER_TIMEOUT set failed (errno " << errno << ")";
    }
    LOG_TRACE << "[Stratum] TCP keepalive armed (idle=" << idle
              << "s interval=" << intvl << "s count=" << cnt
              << " user_timeout=" << user_timeout_ms / 1000u << "s)";
#else
    LOG_TRACE << "[Stratum] TCP keepalive armed (OS-default probe timing; "
                 "per-probe tuning and TCP_USER_TIMEOUT are Linux-only)";
#endif
}

boost::asio::ip::address per_ip_cap_key(const boost::asio::ip::address& a)
{
    if (!a.is_v6())
        return a;
    const auto v6 = a.to_v6();
    if (v6.is_v4_mapped())
        return boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, v6);
    auto bytes = v6.to_bytes();
    for (size_t i = 8; i < bytes.size(); ++i)
        bytes[i] = 0;   // keep the /64
    return boost::asio::ip::address_v6(bytes);
}

void StratumSession::arm_handshake_timer()
{
    // Drop a session that never completes mining.authorize within the deadline
    // (a live rig authorizes in << 1 s; a half-open probe never does). Disarmed
    // by a successful authorize only (handle_authorize). No-op unless
    // configured. Member timer + weak self keepalive so a fired-after-close
    // callback is a safe no-op.
    const auto& cfg = mining_interface_->get_stratum_config();
    if (cfg.handshake_timeout_sec == 0) return;
    const auto at = std::chrono::steady_clock::now() + std::chrono::seconds(cfg.handshake_timeout_sec);
    const uint64_t generation = handshake_deadline_.arm(at);
    handshake_timer_.expires_at(at);
    std::weak_ptr<StratumSession> weak = shared_from_this();
    handshake_timer_.async_wait([weak, generation](const boost::system::error_code& ec) {
        if (ec) return;  // cancelled (authorized, or shutdown)
        auto self = weak.lock();
        if (!self) return;
        // A wait armed before a disarm or a re-arm does nothing.
        if (!self->handshake_deadline_.expire(generation)) return;
        if (!self->authorized_ && self->is_connected())
            self->drop_stale("handshake (authorize) deadline");
    });
}

void StratumSession::arm_handshake_timer_if_disarmed()
{
    // A refused authorize leaves the session unauthorized, under the authorize
    // deadline: the one armed at the accept while it runs, else (a successful
    // authorize disarmed it) one armed now.
    if (!handshake_deadline_.armed())
        arm_handshake_timer();
}

bool StratumSession::idle_reapable(uint32_t timeout, bool keepalive_on) const
{
    if (timeout == 0)
        return false;
    // last_activity_ moves on every INBOUND line only (process_message): the
    // notifies this server sends never make a dead peer look alive.
    if (seconds_since_activity() <= timeout)
        return false;   // recently active
    // KEEPALIVE-AWARE: when OS TCP keepalive is enabled it is the liveness
    // authority -- a still-open socket means keepalive has NOT declared the
    // peer dead (it force-closes dead NAT paths, which an is_connected() check
    // then catches). Do NOT reap an idle-but-keepalive-validated AUTHORIZED
    // rig: a high fixed-diff suffix (ADDR+N) can legitimately exceed the idle
    // window between submits, and reaping it would drop a LIVE, paying miner.
    // Idle-time reaping is the FALLBACK only where keepalive is unavailable;
    // unauthorized sessions (never completed handshake) are always fair game.
    return !(keepalive_on && authorized_);
}

const char* StratumSession::reclaim_reason(const core::stratum::StratumConfig& cfg) const
{
    // The authorize deadline: the time point the handshake timer
    // (arm_handshake_timer) fires at, armed at the accept and again by a
    // refused re-authorize, reached and not yet acted on by its timer.
    if (!authorized_ && cfg.handshake_timeout_sec > 0
        && handshake_deadline_.passed(std::chrono::steady_clock::now()))
        return "handshake (authorize) deadline";
    if (idle_reapable(cfg.session_idle_timeout_sec, cfg.tcp_keepalive_enabled))
        return "idle timeout (no inbound share/line)";
    return nullptr;
}

void StratumSession::drop_stale(const char* reason)
{
    LOG_INFO << "[Stratum] dropping stale session " << session_id_
             << " (" << reason << ")";
    // cancel_timers() closes the socket; the pending async_read then fails and
    // runs the standard disconnect path (unregister worker, log). Idempotent.
    cancel_timers();
}

// Parse multi-chain addresses from the login (its "/" tokens already parsed
// by stratum_username::parse_login into `slash`, its worker suffixes cut).
// The two-address form splits at `sep_pos` (stratum_username::Login::
// merged_sep: where parse_login found its separator, past index 20 of the
// login as typed; npos: one address).
// Tries multiple separator formats for maximum miner compatibility:
//   1. Slash+colon: "LTC_ADDR/98:DOGE_ADDR"  (explicit chain ID)
//   2. Comma:       "LTC_ADDR,DOGE_ADDR"      (standard)
//   3. Pipe:        "LTC_ADDR|DOGE_ADDR"       (Vnish firmware)
//   4. Semicolon:   "LTC_ADDR;DOGE_ADDR"       (alternative)
//   5. Space:       "LTC_ADDR DOGE_ADDR"        (some web UIs)
//
// Slash format populates merged_addresses_ directly.
// Simple formats extract merged_addr_raw for chain auto-detection; they are
// read whatever "/" tokens the login has ("LTC,DOGE/512", as p2pool reads it).
void StratumSession::parse_address_separators(std::string& username, std::string& merged_addr_raw,
                                              const stratum_username::SlashParse& slash,
                                              size_t sep_pos, std::set<uint32_t>* slash_chains)
{
    // Priority 1: Slash format with explicit chain IDs
    for (const auto& [chain_id, addr] : slash.merged_addresses) {
        merged_addresses_[chain_id] = addr;
        if (slash_chains)
            slash_chains->insert(chain_id);
    }

    // Priority 2-5: Simple two-address separators (comma, pipe, semicolon, space),
    // tried in order, first match wins (stratum_username::find_merged_separator),
    // where parse_login found it.
    if (sep_pos != std::string::npos && sep_pos < username.size()) {
        // (parse_login already cut the worker suffixes: neither address has a '.' or a '_')
        const char sep = username[sep_pos];
        merged_addr_raw = username.substr(sep_pos + 1);
        username = username.substr(0, sep_pos);
        if (sep != ',')
            LOG_INFO << "[Stratum] Parsed merged address using '" << sep << "' separator";
    }
}

std::string StratumSession::generate_extranonce1()
{
    static std::atomic<uint32_t> extranonce_counter{0};
    uint32_t value = extranonce_counter.fetch_add(1);
    std::stringstream ss;
    ss << std::hex << std::setw(8) << std::setfill('0') << value;
    return ss.str();
}

} // namespace core