// SPDX-License-Identifier: AGPL-3.0-or-later
//
// http_session.cpp — dashboard / REST / SSE presentation surface.
//
// Extracted verbatim from web_server.cpp as the first mechanical slice of
// issue #735 (source-dissolution of the web surface out of the mining
// engine). This translation unit holds ONLY the HTTP request router
// (core::HttpSession) and its URL/validation helpers. It is a pure consumer
// of core::MiningInterface's public rest_*() accessors — it produces no
// mining state of its own. Splitting it into its own TU narrows the seam
// between the miner-facing engine (MiningInterface + StratumServer, which
// stratum_server.cpp depends on) and the operator-facing dashboard, without
// any behaviour change: the code below is byte-identical to its former home.
//
// See docs/ (frstrtr/the) for the full dissolution plan.

#include <core/host_port.hpp>
#include "web_server.hpp"
#include "analytics_tag.hpp"       // --analytics-id: the tag in every served HTML page
#include "config_endpoint.hpp"   // #157 Slice B: check_control_token() on the submit route
#include "filesystem.hpp"
#include "static_file_path.hpp"     // the one static-file resolver (web + stratum port)
#include "log_text.hpp"            // a refused Host header in the log
#include "p2p_message_stats.hpp"
#include "inject_ledger_obs.hpp"   // S4: /api/tx-inject/ledger

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>

namespace core {

// ── /p2p_stats — read-only p2p wire observability ──────────────────────
//
// Serialises core::obs::p2p_stats() (src/core/p2p_message_stats.hpp). Pure
// reader: it loads relaxed atomics and formats them. It calls NOTHING on the
// node, takes no lock, and can never block the IO or compute thread — which is
// also why it lives here rather than behind a MiningInterface accessor.
//
// Answers, per message type and direction, "did this actually move on the
// wire?" — a question that previously had NO observable answer at any
// verbosity, so a log-grep returning zero was misread as "not implemented".
static nlohmann::json build_p2p_stats_json()
{
    const auto& s = obs::p2p_stats();

    nlohmann::json messages = nlohmann::json::object();
    for (std::size_t i = 0; i < obs::P2P_MESSAGE_COUNT; ++i) {
        const auto m = static_cast<obs::P2PMessage>(i);
        messages[std::string(obs::p2p_message_name(m))] = {
            {"in",  s.get_in(m)},
            {"out", s.get_out(m)}
        };
    }

    const auto samples   = s.ts_delta_samples.load(std::memory_order_relaxed);
    const auto saturated = s.ts_delta_saturated.load(std::memory_order_relaxed);
    const auto order_size = s.known_txs_order_size.load(std::memory_order_relaxed);

    nlohmann::json out;
    out["messages"]  = std::move(messages);
    out["totals"]    = {{"in", s.total_in()}, {"out", s.total_out()}};
    out["trace_enabled"] = s.trace_enabled.load(std::memory_order_relaxed);

    // Tx-pool visibility. known_txs_order_size is null on lanes with no
    // recency deque (DASH), NOT 0 — an absent sidecar is not an empty one.
    out["txpool"] = {
        {"known_txs_size",           s.known_txs_size.load(std::memory_order_relaxed)},
        {"known_txs_order_size",     order_size < 0 ? nlohmann::json(nullptr)
                                                    : nlohmann::json(order_size)},
        {"last_have_tx_advert_size", s.last_have_tx_advert_size.load(std::memory_order_relaxed)},
        {"last_losing_tx_advert_size", s.last_losing_tx_advert_size.load(std::memory_order_relaxed)},
        {"have_tx_adverts_sent",     s.have_tx_adverts_sent.load(std::memory_order_relaxed)},
        {"updated_at",               s.known_txs_updated_at.load(std::memory_order_relaxed)}
    };

    // Sharechain embedded-timestamp health. tip_lag_seconds and
    // saturation_fraction are the honest early-warning pair; pool_hash_rate /
    // min_difficulty are NOT (under saturation they measure floor history).
    out["sharechain_timestamps"] = {
        {"tip_embedded_timestamp", s.tip_embedded_timestamp.load(std::memory_order_relaxed)},
        {"tip_lag_seconds",        s.tip_lag_seconds.load(std::memory_order_relaxed)},
        {"clip_upper_bound",       s.ts_clip_upper_bound.load(std::memory_order_relaxed)},
        {"delta_samples",          samples},
        {"delta_saturated",        saturated},
        {"saturation_fraction",    samples ? static_cast<double>(saturated) / samples : 0.0},
        {"updated_at",             s.sharechain_updated_at.load(std::memory_order_relaxed)}
    };

    // Inbound-share accounting; null on a lane that does not publish it.
    auto opt = [](const std::atomic<std::int64_t>& v) {
        const auto n = v.load(std::memory_order_relaxed);
        return n < 0 ? nlohmann::json(nullptr) : nlohmann::json(n);
    };
    out["ingest"] = {
        {"shares_adopted",        opt(s.ingest_shares_adopted)},
        {"shares_freed",          opt(s.ingest_shares_freed)},
        {"raw_pending_entries",   opt(s.raw_share_pending_entries)},
        {"raw_pending_bytes",     opt(s.raw_share_pending_bytes)},
        {"raw_cache_entries",     opt(s.raw_share_cache_entries)},
        {"raw_cache_bytes",       opt(s.raw_share_cache_bytes)},
        {"updated_at",            s.ingest_updated_at.load(std::memory_order_relaxed)}
    };
    return out;
}

// ── /api/tx-inject-status — read-only tx-injection lane status (#157) ───
//
// Serialises core::obs::inject_status() (the DASH --embedded-tx-inject lane's
// flag + inflight-pool snapshot) alongside the tx_inject wire counters already
// tracked in core::obs::p2p_stats(). Pure reader: relaxed atomic loads only, no
// lock, no node call — same posture (and same reason for living here rather
// than behind a MiningInterface accessor) as build_p2p_stats_json().
//
// REWARD-SAFE / read-only: this SHOWS lane state; it never arms the flag,
// submits a tx, or writes config. "wired": false = the lane has never
// published (flag-OFF build, or a coin with no injection lane). The M3
// rate-limit / sandbox reject counters render as objects once the status has
// been published (updated_at != 0); while the lane has never published they
// render null (never 0-as-"unknown").
static nlohmann::json build_tx_inject_status_json()
{
    const auto& s  = obs::inject_status();
    const auto& ps = obs::p2p_stats();

    const auto updated = s.updated_at.load(std::memory_order_relaxed);

    nlohmann::json out;
    out["wired"]      = (updated != 0);
    out["enabled"]    = s.enabled.load(std::memory_order_relaxed);
    out["updated_at"] = updated;
    out["pool"] = {
        {"entries",         s.pool_entries.load(std::memory_order_relaxed)},
        {"bytes",           s.pool_bytes.load(std::memory_order_relaxed)},
        {"max_entries",     s.max_entries.load(std::memory_order_relaxed)},
        {"max_total_bytes", s.max_total_bytes.load(std::memory_order_relaxed)},
        {"max_tx_bytes",    s.max_tx_bytes.load(std::memory_order_relaxed)}
    };
    // M2: tx_inject p2p wire counters (also in /p2p_stats; mirrored here so a
    // panel reads the whole lane in one request).
    out["wire"] = {
        {"tx_inject_in",  ps.get_in(obs::P2PMessage::tx_inject)},
        {"tx_inject_out", ps.get_out(obs::P2PMessage::tx_inject)}
    };
    // M3 (#1606, Slice 2): rate-limiter / sandbox counters + caps, mirrored from
    // core::obs::inject_status() (stored by NodeCoinState::submit_inject /
    // publish_inject_status). Rendered ONLY when the lane has published at least
    // once (wired); while dormant (updated_at == 0) both stay null (not 0) so
    // "never wired" is never read as "zero refusals". Relaxed loads, no lock.
    if (updated != 0) {
        out["rate_limit"] = {
            {"local", {
                {"count_refused",   s.rl_local_count_refused.load(std::memory_order_relaxed)},
                {"bytes_refused",   s.rl_local_bytes_refused.load(std::memory_order_relaxed)},
                {"in_window",       s.rl_local_in_window.load(std::memory_order_relaxed)},
                {"bytes_in_window", s.rl_local_bytes_in_window.load(std::memory_order_relaxed)}
            }},
            {"peers", {
                {"count_refused",   s.rl_peer_count_refused.load(std::memory_order_relaxed)},
                {"bytes_refused",   s.rl_peer_bytes_refused.load(std::memory_order_relaxed)},
                {"in_window",       s.rl_peer_in_window.load(std::memory_order_relaxed)},
                {"bytes_in_window", s.rl_peer_bytes_in_window.load(std::memory_order_relaxed)}
            }},
            {"caps", {
                {"max_per_window",       s.rl_max_per_window.load(std::memory_order_relaxed)},
                {"max_bytes_per_window", s.rl_max_bytes_per_window.load(std::memory_order_relaxed)},
                {"window_sec",           s.rl_window_sec.load(std::memory_order_relaxed)}
            }}
        };
        out["sandbox"] = {
            {"refused", {
                {"total",           s.sb_refused_total.load(std::memory_order_relaxed)},
                {"inputs",          s.sb_refused_inputs.load(std::memory_order_relaxed)},
                {"outputs",         s.sb_refused_outputs.load(std::memory_order_relaxed)},
                {"scriptsig",       s.sb_refused_scriptsig.load(std::memory_order_relaxed)},
                {"total_scriptsig", s.sb_refused_total_scriptsig.load(std::memory_order_relaxed)},
                {"sigops",          s.sb_refused_sigops.load(std::memory_order_relaxed)}
            }},
            {"caps", {
                {"max_inputs",          s.sb_max_inputs.load(std::memory_order_relaxed)},
                {"max_outputs",         s.sb_max_outputs.load(std::memory_order_relaxed)},
                {"max_scriptsig",       s.sb_max_scriptsig.load(std::memory_order_relaxed)},
                {"max_total_scriptsig", s.sb_max_total_scriptsig.load(std::memory_order_relaxed)},
                {"max_sigops",          s.sb_max_sigops.load(std::memory_order_relaxed)}
            }}
        };
    } else {
        out["rate_limit"] = nullptr;
        out["sandbox"]    = nullptr;
    }
    return out;
}

// ── /api/tx-inject/ledger — read-only per-inject ledger (S4) ────────────
//
// Serialises core::obs::inject_ledger() (one entry per inject the DASH inject
// pool tracks: submit time, expiry_height, size, flags, and the last template
// build's RIDES / HELD verdict) with the pool counts from inject_status() and
// the best ChainLock the node adopted (core::obs::best_chainlock()). Pure
// reader: the ledger is copied out under its own mutex, no node lock is taken
// and no node call is made.
//
// A build that has the route always answers 200 (a wallet feature-detects the
// ledger by a 404): "wired": false with an empty entries array while the lane
// has never published. "bestchainlock" is null until an adoption is
// published; its blockhash is null when the adoption did not name one.
static nlohmann::json build_tx_inject_ledger_json()
{
    const auto& s   = obs::inject_status();
    const auto& led = obs::inject_ledger();
    const auto updated = led.updated_at();

    nlohmann::json out;
    out["wired"]      = (updated != 0);
    out["enabled"]    = s.enabled.load(std::memory_order_relaxed);
    out["updated_at"] = updated;
    out["tip_height"] = led.tip();
    out["pool"] = {
        {"entries",         s.pool_entries.load(std::memory_order_relaxed)},
        {"bytes",           s.pool_bytes.load(std::memory_order_relaxed)},
        {"max_entries",     s.max_entries.load(std::memory_order_relaxed)},
        {"max_total_bytes", s.max_total_bytes.load(std::memory_order_relaxed)}
    };
    nlohmann::json entries = nlohmann::json::array();
    for (const auto& e : led.snapshot()) {
        nlohmann::json j;
        j["txid"]          = e.txid.GetHex();
        j["submit_time"]   = e.submit_time;
        j["expiry_height"] = e.expiry_height;
        j["byte_size"]     = e.byte_size;
        j["flags"]         = e.flags;
        j["in_mempool"]    = e.in_mempool;
        if (e.last_build) {
            j["last_build"] = {
                {"height",  e.last_build->height},
                {"verdict", e.last_build->rides ? "RIDES" : "HELD"},
                {"cause",   e.last_build->cause},
                {"vin",     e.last_build->vin},
                {"fee",     e.last_build->fee}
            };
        } else {
            j["last_build"] = nullptr;
        }
        entries.push_back(std::move(j));
    }
    out["entries"] = std::move(entries);
    out["overflow_dropped"] = led.overflow_dropped();
    if (const auto cl = obs::best_chainlock().snapshot()) {
        out["bestchainlock"] = {
            {"height",     cl->height},
            {"blockhash",  cl->blockhash.IsNull() ? nlohmann::json(nullptr)
                                                  : nlohmann::json(cl->blockhash.GetHex())},
            {"provenance", cl->provenance},
            {"updated_at", cl->updated_at}
        };
    } else {
        out["bestchainlock"] = nullptr;
    }
    return out;
}


// ── Security helpers ───────────────────────────────────────────────────
// URL-decode percent-encoded strings (%20 → space, etc.)
static std::string url_decode(const std::string& str)
{
    std::string result;
    result.reserve(str.size());
    for (size_t i = 0; i < str.size(); ++i) {
        if (str[i] == '%' && i + 2 < str.size()) {
            int hi = 0, lo = 0;
            auto hexval = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            hi = hexval(str[i + 1]);
            lo = hexval(str[i + 2]);
            if (hi >= 0 && lo >= 0) {
                result += static_cast<char>((hi << 4) | lo);
                i += 2;
                continue;
            }
        } else if (str[i] == '+') {
            result += ' ';
            continue;
        }
        result += str[i];
    }
    return result;
}

// The URL-decoded value of the first `key=value` in the target's query whose
// key is exactly `key`; "" when there is none.
static std::string query_param(const std::string& raw_target, const std::string& key)
{
    const auto q = raw_target.find('?');
    if (q == std::string::npos)
        return {};
    for (std::size_t pos = q + 1; pos <= raw_target.size();) {
        auto end = raw_target.find('&', pos);
        if (end == std::string::npos)
            end = raw_target.size();
        const auto eq = raw_target.find('=', pos);
        if (eq < end && raw_target.compare(pos, eq - pos, key) == 0)
            return url_decode(raw_target.substr(eq + 1, end - eq - 1));
        pos = end + 1;
    }
    return {};
}

// A target (without its query) that only local requests are answered on
// (HttpSession::admin_ok): it carries no CORS header, whatever the answer.
static bool is_local_only_path(std::string_view path)
{
    for (std::string_view prefix : {"/control/", "/api/admin/", "/api/explorer/", "/api/tx-inject/"})
        if (path.substr(0, prefix.size()) == prefix)
            return true;
    for (std::string_view p : {"/web/log", "/logs/export", "/mempool_entry", "/api/tx-inject-status",
                               "/api/utxo/scan", "/api/config", "/api/config/schema", "/api/config/apply"})
        if (path == p)
            return true;
    return false;
}

// The /api/admin/* routes that change node state: they answer POST only.
static bool is_state_changing_admin_path(std::string_view path)
{
    for (std::string_view p : {"/api/admin/pool/bans/add", "/api/admin/pool/bans/remove",
                               "/api/admin/pool/whitelist/add", "/api/admin/pool/whitelist/remove",
                               "/api/admin/pool/peers/drop", "/api/admin/pool/peers/dial",
                               "/api/admin/coin/peer/add"})
        if (path == p)
            return true;
    return false;
}

// Validate that a string is a hex hash (exactly 64 hex chars)
static bool is_valid_hex_hash(const std::string& s)
{
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return false;
    }
    return true;
}

// Validate that a string looks like a cryptocurrency address (base58/bech32 charset, reasonable length)
static bool is_valid_address_chars(const std::string& s)
{
    if (s.empty() || s.size() > 128) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')))
            return false;
    }
    return true;
}

// Validate graph source/view against allowed charset (alphanumeric + underscore, max 64 chars)
static bool is_valid_graph_param(const std::string& s)
{
    if (s.empty() || s.size() > 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'))
            return false;
    }
    return true;
}

/// HttpSession Implementation
HttpSession::HttpSession(tcp::socket socket, std::shared_ptr<MiningInterface> mining_interface,
                         std::shared_ptr<void> slot, std::chrono::milliseconds idle_timeout,
                         std::chrono::milliseconds request_timeout, HttpSessionOptions options)
    : slot_(std::move(slot))
    , socket_(std::move(socket))
    , mining_interface_(mining_interface)
    , opts_(std::move(options))
    , write_deadline_(socket_.get_executor())
    , deadline_(socket_.get_executor())
    , idle_timeout_(idle_timeout)
    , request_timeout_(request_timeout)
{
}

HttpSession::~HttpSession()
{
    // Before socket_ closes the descriptor.
    if (opts_.deadline_shutdown)
        opts_.deadline_shutdown->mark_closed();
}

void HttpSession::run(std::string initial)
{
    // At or after the owner's deadline: closed, nothing read or answered.
    if (opts_.deadline && std::chrono::steady_clock::now() >= *opts_.deadline)
        return close_socket();
    parser_.emplace();
    if (opts_.stratum_port)
        parser_->body_limit(kStratumPortBodyLimit);
    read_started_ = opts_.started != std::chrono::steady_clock::time_point{}
        ? opts_.started : std::chrono::steady_clock::now();
    arm_deadline();
    if (initial.empty())
        return read_request();
    // `initial` is parsed before the first read.
    auto dst = buffer_.prepare(initial.size());
    net::buffer_copy(dst, net::buffer(initial));
    buffer_.commit(initial.size());
    on_bytes(0);
}

void HttpSession::arm_deadline()
{
    // The next instant the request read gives up: idle_timeout_ after the
    // last byte, no later than request_timeout_ after the accept, and no
    // later than the owner's deadline (on every re-arm).
    using clock = std::chrono::steady_clock;
    const bool idle = idle_timeout_.count() > 0, whole = request_timeout_.count() > 0;
    if (!idle && !whole && !opts_.deadline)
        return;
    clock::time_point at = clock::time_point::max();
    if (idle)
        at = clock::now() + idle_timeout_;
    if (whole)
        at = std::min(at, read_started_ + request_timeout_);
    at = no_later_than_owner(at);
    reading_ = true;
    deadline_.expires_at(at);   // cancels the wait armed before
    deadline_.async_wait([self = shared_from_this()](beast::error_code ec) {
        // Cancelled (re-armed, or the request was read); or it expired just
        // as the deadline moved, or as the request completed.
        if (ec || !self->reading_ || self->deadline_.expiry() > clock::now())
            return;
        // Closing cancels the pending read; its handler ends the session.
        self->close_socket();
    });
}

std::chrono::steady_clock::time_point HttpSession::no_later_than_owner(
    std::chrono::steady_clock::time_point at) const
{
    return opts_.deadline ? std::min(at, *opts_.deadline) : at;
}

void HttpSession::begin_write()
{
    write_started_ = std::chrono::steady_clock::now();
    arm_write_deadline();
}

void HttpSession::arm_write_deadline()
{
    using clock = std::chrono::steady_clock;
    const bool whole = opts_.write_timeout.count() > 0;
    if (!whole && !opts_.deadline)
        return;
    clock::time_point at = clock::time_point::max();
    if (whole)
        at = write_started_ + opts_.write_timeout;
    at = no_later_than_owner(at);
    writing_ = true;
    write_deadline_.expires_at(at);   // cancels the wait armed before
    write_deadline_.async_wait([self = shared_from_this()](beast::error_code ec) {
        // Cancelled, the write is over, or the expiry has moved.
        if (ec || !self->writing_ || self->write_deadline_.expiry() > clock::now())
            return;
        // Closing fails the pending write; its handler ends the session.
        self->close_socket();
    });
}

void HttpSession::end_writing()
{
    writing_ = false;
    write_deadline_.cancel();
}

void HttpSession::close_socket()
{
    if (opts_.deadline_shutdown)
        opts_.deadline_shutdown->mark_closed();
    beast::error_code ignore;
    socket_.shutdown(tcp::socket::shutdown_both, ignore);
    socket_.close(ignore);
}

void HttpSession::abandon()
{
    reading_ = false;
    writing_ = false;
    deadline_.cancel();
    write_deadline_.cancel();
    close_socket();
    slot_.reset();   // after the socket is closed
}

void HttpSession::end_reading()
{
    reading_ = false;
    deadline_.cancel();
}

bool is_direct_local_request(const boost::asio::ip::address& peer,
                             const http::fields& headers)
{
    bool loopback = peer.is_loopback();
    if (!loopback && peer.is_v6() && peer.to_v6().is_v4_mapped())
        loopback = boost::asio::ip::make_address_v4(
            boost::asio::ip::v4_mapped, peer.to_v6()).is_loopback();
    if (!loopback)
        return false;
    // Via: RFC 9110 7.6.3, set by proxies that add none of the others.
    for (const char* name : {"X-Forwarded-For", "Forwarded", "X-Real-IP",
                             "X-Forwarded-Host", "X-Forwarded-Proto", "Via",
                             "X-Forwarded-Server", "X-Original-Forwarded-For",
                             "X-Client-IP", "True-Client-IP", "CF-Connecting-IP",
                             "Fastly-Client-IP"})
        if (headers.count(name) != 0)
            return false;
    return true;
}

bool HttpSession::is_direct_local() const
{
    // The stratum port: never direct local, whatever the peer address.
    if (opts_.stratum_port)
        return false;
    boost::system::error_code ec;
    const auto ep = socket_.remote_endpoint(ec);
    if (ec)
        return false;
    return is_direct_local_request(ep.address(), request_);
}

// The request's target without its query string.
static std::string_view target_path(const http::request<http::string_body>& request)
{
    const std::string_view target(request.target().data(), request.target().size());
    return target.substr(0, target.find('?'));
}

// Every value the request has for the header `name`.
static std::vector<std::string_view> header_values(const http::fields& headers, beast::string_view name)
{
    std::vector<std::string_view> out;
    for (const auto& f : headers)
        if (beast::iequals(f.name_string(), name))
            out.emplace_back(f.value().data(), f.value().size());
    return out;
}

LocalRefusal HttpSession::pow_refusal() const
{
    if (!is_direct_local())
        return LocalRefusal::NotDirect;
    const auto host = header_values(request_, "Host");
    if (host.size() != 1 || !is_local_host_header(host[0], mining_interface_->web_local_auth().hosts))
        return LocalRefusal::Host;
    for (const auto origin : header_values(request_, "Origin"))
        if (!is_same_http_origin(origin, host[0]))
            return LocalRefusal::Origin;
    for (const auto site : header_values(request_, "Sec-Fetch-Site"))
        if (site != "same-origin" && site != "none")
            return LocalRefusal::Origin;
    return LocalRefusal::None;
}

LocalRefusal HttpSession::admin_refusal() const
{
    if (const auto why = pow_refusal(); why != LocalRefusal::None)
        return why;
    const auto& auth = mining_interface_->web_local_auth();
    if (auth.mode == WebLocalAuthMode::Loopback)
        return LocalRefusal::None;
    if (auth.token.empty())
        return LocalRefusal::NoToken;
    const auto given = header_values(request_, "Authorization");
    return given.size() == 1 && has_basic_token(given[0], auth.token) ? LocalRefusal::None
                                                                      : LocalRefusal::Token;
}

void HttpSession::note_refused_host(LocalRefusal why) const
{
    if (why != LocalRefusal::Host)
        return;
    const auto host = header_values(request_, "Host");
    if (mining_interface_->first_refused_host(host.size()))
        LOG_WARNING << "web: refused a loopback request with "
                    << (host.empty()       ? std::string("no Host header")
                        : host.size() == 1 ? "Host " + log_text(host[0])
                                           : std::to_string(host.size()) + " Host headers")
                    << ": " << local_refusal_reason(why) << " (logged once)";
}

void HttpSession::refuse_local_only(http::response<http::string_body> response, const char* body)
{
    const LocalRefusal why = admin_refusal();
    note_refused_host(why);
    response.result(http::status::forbidden);
    response.body() = body;
    if (const auto reason = local_refusal_reason(why); !reason.empty()) {
        auto j = nlohmann::json::parse(body);
        j["reason"] = std::string(reason);
        response.body() = j.dump();
    }
    response.prepare_payload();
    send_response(std::move(response));
}

void HttpSession::read_request()
{
    auto self = shared_from_this();

    // Read what has arrived and parse it, so that every byte received
    // restarts the idle deadline (http::async_read completes only on the
    // whole message, and beast's parser takes the head only once complete).
    socket_.async_read_some(buffer_.prepare(4096),
        [self](beast::error_code ec, std::size_t bytes_transferred)
        {
            if (ec) {
                self->end_reading();
                if (ec == net::error::eof)
                    ec = http::error::end_of_stream;
                return self->handle_error(ec, "read_request");
            }
            self->buffer_.commit(bytes_transferred);
            self->on_bytes(bytes_transferred);
        });
}

void HttpSession::on_bytes(std::size_t bytes_transferred)
{
    beast::error_code pec;
    while (buffer_.size() > 0 && !parser_->is_done()) {
        const std::size_t used = parser_->put(buffer_.data(), pec);
        buffer_.consume(used);
        if (pec == http::error::need_more) {
            pec = {};
            break;
        }
        if (pec || used == 0)
            break;
    }
    if (pec == http::error::body_limit && opts_.stratum_port) {
        // A body over kStratumPortBodyLimit on the stratum port, answered
        // from the parsed head: 405 (Allow: GET, HEAD) for a method other
        // than GET and HEAD, else 413.
        end_reading();
        const auto& h = parser_->get();
        request_ = {};
        request_.method(h.method());
        request_.target(h.target());
        request_.version(h.version());
        parser_.reset();
        const bool readable = request_.method() == http::verb::get
                           || request_.method() == http::verb::head;
        head_request_ = request_.method() == http::verb::head;
        auto response = base_response(readable ? http::status::payload_too_large
                                               : http::status::method_not_allowed);
        if (!readable)
            response.set(http::field::allow, "GET, HEAD");
        response.body() = readable ? R"({"error":"Request body too large"})"
                                   : R"({"error":"Method not allowed on the stratum port"})";
        response.prepare_payload();
        return send_response(std::move(response));
    }
    if (pec) {
        end_reading();
        return handle_error(pec, "read_request");
    }
    if (!parser_->is_done()) {
        if (bytes_transferred > 0)
            arm_deadline();   // bytes arrived: the idle window restarts
        return read_request();
    }
    end_reading();
    request_ = parser_->release();
    parser_.reset();
    process_request();
}

http::response<http::string_body> HttpSession::base_response(http::status status) const
{
    http::response<http::string_body> response{status, request_.version() ? request_.version() : 11};
    response.set(http::field::server, mining_interface_->get_pool_version());
    response.set(http::field::content_type, "application/json");

    // CORS — only set if operator configured an origin, never on a local-only
    // target.
    const auto& cors_origin = mining_interface_->get_cors_origin();
    if (!cors_origin.empty() && !is_local_only_path(target_path(request_))) {
        response.set(http::field::access_control_allow_origin, cors_origin);
        // The stratum port answers GET and HEAD only.
        response.set(http::field::access_control_allow_methods,
                     opts_.stratum_port ? "GET, HEAD" : "GET, POST, OPTIONS");
        response.set(http::field::access_control_allow_headers, "Content-Type");
    }

    // Security headers
    response.set("X-Content-Type-Options", "nosniff");
    response.set("X-Frame-Options", "DENY");
    response.set("Referrer-Policy", "no-referrer");
    return response;
}

void HttpSession::process_request()
{
    // Create HTTP response
    http::response<http::string_body> response = base_response(http::status::ok);

    // HEAD is a GET whose response is sent without its body (send_response).
    head_request_ = request_.method() == http::verb::head;

    // The stratum port is read-only: GET and HEAD, nothing else (no CORS
    // preflight, no admin POST, no JSON-RPC).
    if (opts_.stratum_port && request_.method() != http::verb::get && !head_request_) {
        response.result(http::status::method_not_allowed);
        response.set(http::field::allow, "GET, HEAD");
        response.body() = R"({"error":"Method not allowed on the stratum port"})";
        response.prepare_payload();
        return send_response(std::move(response));
    }

    // Admin endpoints take POST here so CLI tools can POST mutations without
    // falling through to the JSON-RPC handler; the read-only ones take GET
    // too. Covers /api/admin/pool/* AND /api/admin/coin/*.
    bool is_admin_path = std::string(request_.target()).substr(0, 11) == "/api/admin/";

    try {
        std::string response_body;

        if (request_.method() == http::verb::options) {
            // Handle CORS preflight; a local-only target has none to answer.
            if (is_local_only_path(target_path(request_))) {
                response.result(http::status::forbidden);
                response_body = R"({"error":"local-only"})";
            }
        }
        else if (request_.method() == http::verb::get || head_request_
                 || (is_admin_path && request_.method() == http::verb::post)) {
            // Path-based REST routing for p2pool-compatible endpoints
            std::string raw_target(request_.target());
            std::string target(raw_target);
            // Strip query string
            auto qpos = target.find('?');
            if (qpos != std::string::npos) target = target.substr(0, qpos);

            auto getQueryParam = [&raw_target](const std::string& key) -> std::string {
                return query_param(raw_target, key);
            };

            // ── The logs and /control/: local-only ─────────────────────
            // The logs show peer and miner IP addresses. No route serves
            // /control/ any more; the prefix stays behind this gate. They
            // answer only local requests (admin_ok()).
            const bool local_only = (target.substr(0, 9) == "/control/"
                                  || target == "/web/log"
                                  || target == "/logs/export");
            // HEAD on /api/admin/* and on the /control/ prefix: 405 on the web
            // port; 403 on the stratum port (below).
            if (head_request_ && !opts_.stratum_port
                && (target.substr(0, 9) == "/control/" || target.substr(0, 11) == "/api/admin/")) {
                response.result(http::status::method_not_allowed);
                response.set(http::field::allow,
                             is_state_changing_admin_path(target) ? "POST"
                             : target.substr(0, 11) == "/api/admin/" ? "GET, POST" : "GET");
                response.body() = R"({"error":"Method not allowed"})";
                response.prepare_payload();
                send_response(std::move(response));
                return;
            }
            // A route that changes state answers POST only: 405, and nothing runs.
            auto refuse_unless_post = [&]() {
                if (request_.method() == http::verb::post || !is_state_changing_admin_path(target))
                    return false;
                response.result(http::status::method_not_allowed);
                response.set(http::field::allow, "POST");
                response.body() = R"({"error":"Method not allowed"})";
                response.prepare_payload();
                send_response(std::move(response));
                return true;
            };
            if (local_only && !admin_ok())
                return refuse_local_only(std::move(response), R"({"error":"Logs and control are local-only"})");

            nlohmann::json rest_result;
            // The routes are matched by four consecutive else-if chains, because
            // a single chain over all of them nests deeper than MSVC allows
            // (C1061, "blocks nested too deeply"). The first three chains end in
            // `else route_matched = false;`, and each later chain runs only while
            // no earlier one matched, so every route is still tried in the
            // original order and only the last chain's final else serves a
            // target that no route takes.
            bool route_matched = true;
            // Per-coin REST override (c2pool-dash and c2pool-v37-xmr set one):
            // the coin answers the path itself, or returns nullopt to fall through.
            std::optional<nlohmann::json> rest_override = mining_interface_->call_rest_override(target);
            if (rest_override)
                rest_result = std::move(*rest_override);
            else if (target == "/local_rate")
                rest_result = mining_interface_->rest_local_rate();
            else if (target == "/global_rate")
                rest_result = mining_interface_->rest_global_rate();
            else if (target == "/current_payouts")
                rest_result = mining_interface_->rest_current_payouts();
            else if (target == "/users")
                rest_result = mining_interface_->rest_users();
            else if (target == "/fee")
                rest_result = mining_interface_->rest_fee();
            else if (target == "/recent_blocks")
                rest_result = mining_interface_->rest_recent_blocks();
            else if (target == "/checkpoint")
                rest_result = mining_interface_->rest_checkpoint();
            else if (target == "/checkpoints")
                rest_result = mining_interface_->rest_checkpoints();
            else if (target == "/uptime")
                rest_result = mining_interface_->rest_uptime();
            else if (target == "/connected_miners")
                rest_result = mining_interface_->rest_connected_miners();
            else if (target == "/stratum_stats")
                rest_result = mining_interface_->rest_stratum_stats(admin_ok());
            else if (target == "/global_stats")
                rest_result = mining_interface_->rest_global_stats();
            else if (target == "/sharechain/stats")
                rest_result = mining_interface_->rest_sharechain_stats();
            else if (target == "/sharechain/window") {
                // Layer 1+2: cached response + ETag/304
                auto client_ip = socket_.remote_endpoint().address().to_string();
                if (!mining_interface_->rate_check(client_ip, 4)) {  // max 4/min
                    response.result(http::status::too_many_requests);
                    response_body = R"({"error":"Rate limited"})";
                } else {
                    auto [body, etag] = mining_interface_->get_cached_window_response();
                    std::string client_etag;
                    auto it = request_.find(http::field::if_none_match);
                    if (it != request_.end()) client_etag = std::string(it->value());
                    if (!etag.empty() && client_etag == "\"" + etag + "\"") {
                        response.result(http::status::not_modified);
                        response_body = "";
                    } else {
                        response.set(http::field::etag, "\"" + etag + "\"");
                        response.set(http::field::cache_control, "no-cache");
                        response_body = body;
                    }
                }
            }
            else if (target == "/sharechain/tip")
                rest_result = mining_interface_->rest_sharechain_tip();
            else if (target == "/sharechain/delta") {
                auto client_ip = socket_.remote_endpoint().address().to_string();
                if (!mining_interface_->rate_check(client_ip, 30)) {  // max 30/min
                    response.result(http::status::too_many_requests);
                    response_body = R"({"error":"Rate limited"})";
                } else {
                    rest_result = mining_interface_->rest_sharechain_delta(getQueryParam("since"));
                }
            }
            else if (target == "/sharechain/stream" && opts_.stratum_port) {
                // The stratum port: one response per connection. The event
                // stream is never handed off there: 405, empty Allow (RFC 9110
                // 10.2.1: no method is allowed on this target here).
                response.result(http::status::method_not_allowed);
                response.set(http::field::allow, "");
                response_body = R"({"error":"The event stream is served on the web port only"})";
            }
            else if (target == "/sharechain/stream" && head_request_) {
                response.result(http::status::method_not_allowed);
                response.set(http::field::allow, "GET");
                response_body = R"({"error":"Method not allowed"})";
            }
            else if (target == "/sharechain/stream") {
                // Layer 4: SSE — send headers and keep connection open
                auto client_ip = socket_.remote_endpoint().address().to_string();
                if (!mining_interface_->rate_check(client_ip, 2)) {  // max 2 SSE connections/min per IP
                    response.result(http::status::too_many_requests);
                    response_body = R"({"error":"Rate limited"})";
                } else {
                    // Send SSE headers manually, then register for push
                    std::string sse_headers =
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/event-stream\r\n"
                        "Cache-Control: no-cache\r\n"
                        "Connection: keep-alive\r\n"
                        "X-Accel-Buffering: no\r\n"
                        "\r\n"
                        "data: {\"connected\":true}\n\n";
                    auto buf = std::make_shared<std::string>(sse_headers);
                    auto self = shared_from_this();
                    // The stream is long-lived: no read deadline follows it
                    // (end_reading() ran when the request was read), and it
                    // keeps this session's place under the HTTP cap until the
                    // stream's socket is dropped (declared first: released
                    // after the socket closes).
                    struct StreamSocket {
                        std::shared_ptr<void> slot;
                        tcp::socket sock;
                        StreamSocket(std::shared_ptr<void> s, tcp::socket&& k)
                            : slot(std::move(s)), sock(std::move(k)) {}
                    };
                    auto hold = std::make_shared<StreamSocket>(slot_, std::move(socket_));
                    std::shared_ptr<tcp::socket> sock_ptr(hold, &hold->sock);
                    boost::asio::async_write(*sock_ptr, boost::asio::buffer(*buf),
                        [buf, sock_ptr, mi = mining_interface_](beast::error_code ec, std::size_t) {
                            if (!ec) mi->sse_register(sock_ptr);
                        });
                    return;  // Don't close connection
                }
            }
            else if (target == "/web/log") {
                // Return plain text log (not JSON)
                response.set(http::field::content_type, "text/plain; charset=utf-8");
                response.body() = mining_interface_->rest_web_log();
                response.prepare_payload();
                send_response(std::move(response));
                return;
            }
            else if (target == "/logs/export") {
                const std::string scope = getQueryParam("scope");
                int64_t from_ts = 0, to_ts = 0;
                try { from_ts = std::stoll(getQueryParam("from")); } catch (...) {}
                try { to_ts = std::stoll(getQueryParam("to")); } catch (...) {}
                const std::string fmt = getQueryParam("format");
                response.set(http::field::content_type,
                    (fmt == "csv") ? "text/csv; charset=utf-8" :
                    (fmt == "jsonl") ? "application/x-ndjson; charset=utf-8" :
                    "text/plain; charset=utf-8");
                response.body() = mining_interface_->rest_logs_export(scope, from_ts, to_ts, fmt);
                response.prepare_payload();
                send_response(std::move(response));
                return;
            }
            else
                route_matched = false;

            // Second route chain (see the note above the first).
            if (!route_matched) {
                route_matched = true;
                // ── p2pool legacy compatibility endpoints ──────────────────────
                if (target == "/local_stats")
                    rest_result = mining_interface_->rest_local_stats();
                else if (target == "/miner_thresholds")
                    rest_result = mining_interface_->rest_miner_thresholds();
                else if (target == "/web/version")
                    rest_result = mining_interface_->rest_web_version();
                else if (target == "/web/currency_info")
                    rest_result = mining_interface_->rest_web_currency_info();
                else if (target == "/payout_addr")
                    rest_result = mining_interface_->rest_payout_addr();
                else if (target == "/payout_addrs")
                    rest_result = mining_interface_->rest_payout_addrs();
                else if (target == "/web/best_share_hash")
                    rest_result = mining_interface_->rest_web_best_share_hash();
                else if (target == "/web/sync_status")
                    rest_result = mining_interface_->rest_sync_status();
                else if (target == "/p2pool_global_stats")
                    rest_result = mining_interface_->rest_p2pool_global_stats();

                // ── Additional p2pool-compatible REST endpoints ────────────────
                else if (target == "/rate")
                    rest_result = mining_interface_->rest_rate();
                else if (target == "/difficulty")
                    rest_result = mining_interface_->rest_difficulty();
                else if (target == "/user_stales")
                    rest_result = mining_interface_->rest_user_stales();
                else if (target == "/peer_addresses") {
                    response.set(http::field::content_type, "text/plain; charset=utf-8");
                    response.body() = mining_interface_->rest_peer_addresses(admin_ok());
                    response.prepare_payload();
                    send_response(std::move(response));
                    return;
                }
                else if (target == "/peer_versions")
                    rest_result = mining_interface_->rest_peer_versions(admin_ok());
                else if (target == "/peer_txpool_sizes")
                    rest_result = mining_interface_->rest_peer_txpool_sizes(admin_ok());
                else if (target == "/peer_list")
                    rest_result = mining_interface_->rest_peer_list(admin_ok());
                else if (target == "/pings")
                    rest_result = mining_interface_->rest_pings(admin_ok());
                else if (target == "/stale_rates")
                    rest_result = mining_interface_->rest_stale_rates();
                else if (target == "/node_info")
                    rest_result = mining_interface_->rest_node_info();
                else if (target == "/api/node_topology")
                    rest_result = mining_interface_->rest_node_topology();
                else if (target == "/embedded_oracle")
                    rest_result = mining_interface_->rest_embedded_oracle();
                else if (target == "/embedded_template")
                    rest_result = mining_interface_->rest_embedded_template();
                else if (target == "/mempool_entry") {
                    // Fee-parity shadow tooling: one mempool entry's candidacy.
                    // Direct-local only, like /api/utxo/scan.
                    auto answer = [&](int status, const nlohmann::json& j) {
                        response.result(static_cast<http::status>(status));
                        response.body() = j.dump();
                        response.prepare_payload();
                        send_response(std::move(response));
                    };
                    if (!admin_ok())
                        return refuse_local_only(std::move(response), R"({"error":"mempool-entry-local-only"})");
                    auto j = mining_interface_->rest_mempool_entry(getQueryParam("txid"));
                    int st = j.is_object() ? j.value("http_status", 200) : 200;
                    if (st < 100 || st > 599) st = 200;
                    if (j.is_object()) j.erase("http_status");
                    answer(st, j);
                    return;
                }

                // ── Control-plane M1 (SAFE half): READ-ONLY resolved-config +
                // catalog schema. Loopback-only (same posture as /api/admin/*):
                // /api/config carries the node's fee/address posture and
                // /api/config/schema is compiled constants, but both stay local
                // until the control-token lands with the write path. Exact-match
                // (schema BEFORE the bare path) so the substr dispatch cannot
                // confuse the two. Unwired (no publish / no set_config_fns) => 404.
                else if (target == "/api/tx-inject-status") {
                    // Read-only tx-injection lane status (#157). Loopback-only,
                    // same posture as /api/config: it reveals whether the injection
                    // lane is armed, which is local-operator information. SHOWS
                    // state only — never arms, submits, or writes config.
                    if (!admin_ok())
                        return refuse_local_only(std::move(response), R"({"error":"tx-inject status is local-only"})");
                    rest_result = build_tx_inject_status_json();
                }
                else if (target == "/api/utxo/scan") {
                    // c2wallet Scan & Plan (N1): read-only scan of the full UTXO
                    // set for a few scripts. Direct-local only: a loopback peer
                    // with no forwarded header, so a same-host reverse proxy
                    // (whose requests come from 127.0.0.1) never reaches it. The
                    // scan runs on the MiningInterface's scan thread; this thread
                    // waits for it (bounded, rest_utxo_scan).
                    auto answer = [&](int status, const nlohmann::json& j) {
                        response.result(static_cast<http::status>(status));
                        response.body() = j.dump();
                        response.prepare_payload();
                        send_response(std::move(response));
                    };
                    if (!admin_ok())
                        return refuse_local_only(std::move(response),
                                                 R"({"error":"utxo-scan-local-only","ok":false})");
                    if (!mining_interface_->has_utxo_scan_fn()) {
                        answer(404, {{"ok", false}, {"error", "utxo-scan-not-wired"}});
                        return;
                    }
                    const auto qp = raw_target.find('?');
                    auto j = mining_interface_->rest_utxo_scan(
                        qp == std::string::npos ? std::string() : raw_target.substr(qp + 1));
                    int st = j.is_object() ? j.value("http_status", 200) : 200;
                    if (st < 100 || st > 599) st = 200;
                    if (j.is_object()) j.erase("http_status");
                    answer(st, j);
                    return;
                }
                else if (target == "/api/tx-inject/ledger") {
                    // Read-only per-inject ledger (S4). Loopback-only, same posture
                    // as /api/tx-inject-status: it names the txids this node is
                    // injecting. SHOWS state only.
                    if (!admin_ok())
                        return refuse_local_only(std::move(response), R"({"error":"tx-inject ledger is local-only"})");
                    rest_result = build_tx_inject_ledger_json();
                }
                else if (target == "/api/config" || target == "/api/config/schema") {
                    if (!admin_ok())
                        return refuse_local_only(std::move(response), R"({"error":"Config API is local-only"})");
                    if (!mining_interface_->has_config_fns()) {
                        response.result(http::status::not_found);
                        response.body() = R"({"error":"config endpoint not wired"})";
                        response.prepare_payload();
                        send_response(std::move(response));
                        return;
                    }
                    rest_result = (target == "/api/config/schema")
                        ? mining_interface_->rest_config_schema()
                        : mining_interface_->rest_config();
                }
                else
                    route_matched = false;
            }

            // Third route chain.
            if (!route_matched) {
                route_matched = true;
                if (target == "/luck_stats")
                    rest_result = mining_interface_->rest_luck_stats();
                else if (target == "/stratum_security")
                    rest_result = mining_interface_->rest_stratum_security();
                else if (target == "/best_share")
                    rest_result = mining_interface_->rest_best_share();
                else if (target == "/version_signaling")
                    rest_result = mining_interface_->rest_version_signaling();
                else if (target == "/v36_status")
                    rest_result = mining_interface_->rest_v36_status();
                else if (target == "/tracker_debug")
                    rest_result = mining_interface_->rest_tracker_debug();
                else if (target == "/p2p_stats")
                    rest_result = build_p2p_stats_json();

                // Merged mining endpoints
                else if (target == "/merged_stats")
                    rest_result = mining_interface_->rest_merged_stats(admin_ok());
                else if (target == "/current_merged_payouts")
                    rest_result = mining_interface_->rest_current_merged_payouts();
                else if (target == "/pplns/current")
                    rest_result = mining_interface_->rest_pplns_current();
                else if (target.rfind("/pplns/miner/", 0) == 0) {
                    // /pplns/miner/<address>, URL-decoded (spec §5.2 "MUST be
                    // URL-encoded by the client").
                    const std::string addr =
                        url_decode(target.substr(std::string("/pplns/miner/").size()));
                    rest_result = mining_interface_->rest_pplns_miner(addr);
                    // #2065: a miner found in the window is 200 whatever the
                    // key's form. No miner and a well-formed address (the
                    // /miner_stats/ rule: 1..128 chars of [0-9A-Za-z]): 404,
                    // {"error":"miner_not_found","address":...}. No miner and
                    // any other address: 400, {"error":"invalid_address",
                    // "address":...}, invalid UTF-8 replaced by U+FFFD.
                    if (rest_result.is_object() && rest_result.contains("error")) {
                        if (is_valid_address_chars(addr)) {
                            response.result(http::status::not_found);
                        } else {
                            response.result(http::status::bad_request);
                            response.body() =
                                nlohmann::json{{"error", "invalid_address"}, {"address", addr}}
                                    .dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
                            response.prepare_payload();
                            send_response(std::move(response));
                            return;
                        }
                    }
                }
                else if (target == "/recent_merged_blocks")
                    rest_result = mining_interface_->rest_recent_merged_blocks();
                else if (target == "/all_merged_blocks")
                    rest_result = mining_interface_->rest_all_merged_blocks();
                else if (target == "/discovered_merged_blocks")
                    rest_result = mining_interface_->rest_discovered_merged_blocks();
                else if (target == "/broadcaster_status")
                    rest_result = mining_interface_->rest_broadcaster_status(admin_ok());
                else if (target == "/merged_broadcaster_status")
                    rest_result = mining_interface_->rest_merged_broadcaster_status(admin_ok());
                else if (target == "/network_difficulty") {
                    // #1142 item 11: honour ?period=; no period keeps the full history.
                    const std::string period = getQueryParam("period");
                    rest_result = period.empty()
                        ? mining_interface_->rest_network_difficulty()
                        : mining_interface_->rest_network_difficulty(period);
                }

                // /web/ sub-endpoints (share chain inspection)
                else if (target == "/web/heads")
                    rest_result = mining_interface_->rest_web_heads();
                else if (target == "/web/verified_heads")
                    rest_result = mining_interface_->rest_web_verified_heads();
                else if (target == "/web/tails")
                    rest_result = mining_interface_->rest_web_tails();
                else if (target == "/web/verified_tails")
                    rest_result = mining_interface_->rest_web_verified_tails();
                else if (target == "/web/my_share_hashes")
                    rest_result = mining_interface_->rest_web_my_share_hashes();
                else if (target == "/web/my_share_hashes50")
                    rest_result = mining_interface_->rest_web_my_share_hashes50();
                else if (target == "/web/log_json")
                    rest_result = mining_interface_->rest_web_log_json();
                else
                    route_matched = false;
            }

            // Fourth route chain: its final else is the admin, explorer and
            // static-file dispatch.
            if (!route_matched) {
                // Path-parameterised endpoints (starts_with matching)
                // Each path parameter is URL-decoded and validated before use.
                if (target.substr(0, 13) == "/miner_stats/") {
                    std::string addr = url_decode(target.substr(13));
                    if (!is_valid_address_chars(addr)) {
                        response.result(http::status::bad_request);
                        response.body() = R"({"error":"Invalid address parameter"})";
                        response.prepare_payload();
                        send_response(std::move(response));
                        return;
                    }
                    rest_result = mining_interface_->rest_miner_stats(addr);
                }
                else if (target.substr(0, 15) == "/miner_payouts/") {
                    std::string addr = url_decode(target.substr(15));
                    if (!is_valid_address_chars(addr)) {
                        response.result(http::status::bad_request);
                        response.body() = R"({"error":"Invalid address parameter"})";
                        response.prepare_payload();
                        send_response(std::move(response));
                        return;
                    }
                    rest_result = mining_interface_->rest_miner_payouts(addr);
                }
                else if (target.substr(0, 22) == "/merged_miner_payouts/") {
                    std::string addr = url_decode(target.substr(22));
                    if (!is_valid_address_chars(addr)) {
                        response.result(http::status::bad_request);
                        response.body() = R"({"error":"Invalid address parameter"})";
                        response.prepare_payload();
                        send_response(std::move(response));
                        return;
                    }
                    rest_result = mining_interface_->rest_merged_miner_payouts(addr);
                }
                else if (target.substr(0, 18) == "/patron_sendmany/") {
                    std::string total = url_decode(target.substr(18));
                    if (!is_valid_address_chars(total)) {
                        response.result(http::status::bad_request);
                        response.body() = R"({"error":"Invalid parameter"})";
                        response.prepare_payload();
                        send_response(std::move(response));
                        return;
                    }
                    response.set(http::field::content_type, "text/plain; charset=utf-8");
                    response.body() = mining_interface_->rest_patron_sendmany(total).dump();
                    response.prepare_payload();
                    send_response(std::move(response));
                    return;
                }
                else if (target.substr(0, 13) == "/found_block/") {
                    // #946: one found-block row (the /recent_blocks shape) by
                    // full block hash; an unknown hash is a 404, not an empty row.
                    std::string hash = url_decode(target.substr(13));
                    if (!is_valid_hex_hash(hash)) {
                        response.result(http::status::bad_request);
                        response.body() = R"({"error":"Invalid hash – expected 64 hex characters"})";
                        response.prepare_payload();
                        send_response(std::move(response));
                        return;
                    }
                    rest_result = mining_interface_->rest_found_block(hash);
                    if (rest_result.is_null()) {
                        response.result(http::status::not_found);
                        response.body() = R"({"error":"unknown found block"})";
                        response.prepare_payload();
                        send_response(std::move(response));
                        return;
                    }
                }
                else if (target.substr(0, 11) == "/web/share/") {
                    std::string hash = url_decode(target.substr(11));
                    if (!is_valid_hex_hash(hash)) {
                        response.result(http::status::bad_request);
                        response.body() = R"({"error":"Invalid hash – expected 64 hex characters"})";
                        response.prepare_payload();
                        send_response(std::move(response));
                        return;
                    }
                    rest_result = mining_interface_->rest_web_share(hash);
                }
                else if (target.substr(0, 20) == "/web/payout_address/") {
                    std::string hash = url_decode(target.substr(20));
                    if (!is_valid_hex_hash(hash)) {
                        response.result(http::status::bad_request);
                        response.body() = R"({"error":"Invalid hash – expected 64 hex characters"})";
                        response.prepare_payload();
                        send_response(std::move(response));
                        return;
                    }
                    rest_result = mining_interface_->rest_web_payout_address(hash);
                }
                else if (target.substr(0, 16) == "/web/graph_data/") {
                    // /web/graph_data/<source>/<view>
                    std::string rest_path = url_decode(target.substr(16));
                    auto slash_pos = rest_path.find('/');
                    std::string source = (slash_pos != std::string::npos) ? rest_path.substr(0, slash_pos) : rest_path;
                    std::string view   = (slash_pos != std::string::npos) ? rest_path.substr(slash_pos + 1) : "";
                    if (!is_valid_graph_param(source) || (!view.empty() && !is_valid_graph_param(view))) {
                        response.result(http::status::bad_request);
                        response.body() = R"({"error":"Invalid graph source/view parameter"})";
                        response.prepare_payload();
                        send_response(std::move(response));
                        return;
                    }
                    rest_result = mining_interface_->rest_web_graph_data(source, view);
                }

                // ── Coin peer sharing (public, rate-limited) ──────────────
                // The full feed only for a local viewer (admin_ok); any other
                // viewer (remote seed fetchers too) gets the publicly routable
                // "ip:port" entries this node does not use now
                // (core::coin_peer_seeds_for_remote_viewer).
                else if (target == "/api/coin_peers") {
                    auto remote_ip = socket_.remote_endpoint().address().to_string();
                    auto result = mining_interface_->rest_coin_peers(remote_ip, admin_ok());
                    if (result.contains("error")) {
                        response.result(http::status::too_many_requests);
                        response.set(http::field::retry_after, "10");
                    }
                    response.body() = result.dump();
                    response.prepare_payload();
                    send_response(std::move(response));
                    return;
                }

                else {
                    // ── Admin API endpoints (local-only) ──────────────────────
                    if (target.substr(0, 16) == "/api/admin/pool/") {
                        if (!admin_ok())
                            return refuse_local_only(std::move(response), R"({"error":"Admin API is local-only"})");
                        if (refuse_unless_post())
                            return;
                        if (!mining_interface_->has_admin_fns()) {
                            response.result(http::status::not_found);
                            response.body() = R"({"error":"Admin API not enabled"})";
                            response.prepare_payload();
                            send_response(std::move(response));
                            return;
                        }

                        std::string ep = target.substr(16); // after "/api/admin/pool/"
                        // strip query string
                        auto qpos = ep.find('?');
                        if (qpos != std::string::npos) ep = ep.substr(0, qpos);

                        auto parse_host_port = [&](uint16_t& port_out) -> std::string {
                            std::string host = getQueryParam("host");
                            std::string ip_q = getQueryParam("ip");
                            port_out = 0;
                            if (!host.empty()) {
                                auto hp = core::parse_host_port(host);
                                host = hp.host;
                                if (hp.port) port_out = *hp.port;
                            } else {
                                host = ip_q;
                            }
                            std::string port_q = getQueryParam("port");
                            if (!port_q.empty()) {
                                try { port_out = static_cast<uint16_t>(std::stoul(port_q)); } catch (...) {}
                            }
                            return host;
                        };

                        if (ep == "bans/list") {
                            rest_result = mining_interface_->call_admin_list_bans();
                        } else if (ep == "bans/add") {
                            std::string ip = getQueryParam("ip");
                            int dur = 0;
                            try { auto d = getQueryParam("duration"); if (!d.empty()) dur = std::stoi(d); } catch (...) {}
                            rest_result = mining_interface_->call_admin_ban_ip(ip, dur);
                        } else if (ep == "bans/remove") {
                            std::string ip = getQueryParam("ip");
                            rest_result = mining_interface_->call_admin_unban_ip(ip);
                        } else if (ep == "whitelist/list") {
                            rest_result = mining_interface_->call_admin_list_whitelist();
                        } else if (ep == "whitelist/add") {
                            uint16_t p = 0;
                            std::string h = parse_host_port(p);
                            rest_result = mining_interface_->call_admin_whitelist_add(h, p);
                        } else if (ep == "whitelist/remove") {
                            uint16_t p = 0;
                            std::string h = parse_host_port(p);
                            rest_result = mining_interface_->call_admin_whitelist_remove(h, p);
                        } else if (ep == "peers/list") {
                            rest_result = mining_interface_->call_admin_list_peers();
                        } else if (ep == "peers/drop") {
                            std::string ip = getQueryParam("ip");
                            rest_result = mining_interface_->call_admin_drop_peer(ip);
                        } else if (ep == "peers/dial") {
                            uint16_t p = 0;
                            std::string h = parse_host_port(p);
                            rest_result = mining_interface_->call_admin_dial_peer(h, p);
                        } else {
                            rest_result = nlohmann::json{{"ok", false}, {"error", "Unknown admin endpoint"}};
                        }
                    }
                    // ── Admin API: embedded-coin peer management ──────────────
                    else if (target.substr(0, 16) == "/api/admin/coin/") {
                        if (!admin_ok())
                            return refuse_local_only(std::move(response), R"({"error":"Admin API is local-only"})");
                        if (refuse_unless_post())
                            return;
                        if (!mining_interface_->has_admin_coin_fns()) {
                            response.result(http::status::not_found);
                            response.body() = R"({"error":"Coin admin API not enabled"})";
                            response.prepare_payload();
                            send_response(std::move(response));
                            return;
                        }

                        std::string ep = target.substr(16); // after "/api/admin/coin/"
                        auto qpos = ep.find('?');
                        if (qpos != std::string::npos) ep = ep.substr(0, qpos);

                        std::string chain = getQueryParam("chain");
                        if (chain.empty()) chain = mining_interface_->primary_chain_key();

                        if (ep == "peers/list") {
                            rest_result = mining_interface_->call_admin_coin_list_peers(chain);
                        } else if (ep == "peer/add") {
                            std::string host = getQueryParam("host");
                            uint16_t port = 0;
                            // Host may be "A.B.C.D:PORT" (combined) OR "A.B.C.D" with separate ?port=
                            if (!host.empty()) {
                                auto hp = core::parse_host_port(host);
                                host = hp.host;
                                if (hp.port) port = *hp.port;
                            }
                            std::string port_q = getQueryParam("port");
                            if (!port_q.empty()) {
                                try { port = static_cast<uint16_t>(std::stoul(port_q)); } catch (...) {}
                            }
                            rest_result = mining_interface_->call_admin_coin_add_peer(chain, host, port);
                        } else {
                            rest_result = nlohmann::json{{"ok", false}, {"error", "Unknown coin admin endpoint"}};
                        }
                    }
                    else
                    // ── Explorer API endpoints (local-only) ───────────────────
                    if (target.substr(0, 14) == "/api/explorer/") {
                        // Local-only (admin_ok), never on the stratum port.
                        if (!admin_ok())
                            return refuse_local_only(std::move(response), R"({"error":"Explorer API is local-only"})");

                        if (!mining_interface_->is_explorer_enabled()) {
                            response.result(http::status::not_found);
                            response.body() = R"({"error":"Explorer not enabled"})";
                            response.prepare_payload();
                            send_response(std::move(response));
                            return;
                        }

                        std::string chain = getQueryParam("chain");
                        if (chain.empty()) chain = mining_interface_->primary_chain_key();

                        std::string ep = target.substr(14);

                        // Daemonless coin-chain query hook first: when a coin
                        // backend can answer from its own validated state (DASH's
                        // header chain), its answer — including a refusal that
                        // names the blocking condition — is served verbatim.
                        //
                        // Methods a coin backend may answer from its own validated
                        // state. getblock/getblockheader/getrawtransaction joined the
                        // list when the daemonless block-data policy landed: the
                        // header chain answers getblockheader in full and getblock
                        // partially, and REFUSES the body-backed shapes with a named
                        // reason rather than letting the request fall through to a
                        // branch that would answer {} (#99).
                        const bool coin_owned_query =
                            (ep == "getblockchaininfo" || ep == "getbestblockhash"
                             || ep == "getblockhash"   || ep == "getblockheader"
                             || ep == "getblock"       || ep == "getrawtransaction");
                        if (coin_owned_query && mining_interface_->has_coin_chain_query_fn()) {
                            rest_result = [&]() -> nlohmann::json {
                                nlohmann::json qp = nlohmann::json::array();
                                if (ep == "getblockheader" || ep == "getblock") {
                                    // hash, or height resolved through the same hook.
                                    std::string hash = getQueryParam("hash");
                                    if (hash.empty()) {
                                        std::string h_str = getQueryParam("height");
                                        if (!h_str.empty()) {
                                            nlohmann::json hp = nlohmann::json::array();
                                            try { hp.push_back(static_cast<uint32_t>(std::stoul(h_str))); }
                                            catch (...) {
                                                return nlohmann::json{
                                                    {"error", ep + " withheld: height parameter '"
                                                              + h_str + "' is not a number "
                                                              "(threshold: decimal height)"},
                                                    {"code", "BAD_PARAMS"},
                                                    {"method", ep}};
                                            }
                                            auto hj = mining_interface_->call_coin_chain_query(
                                                "getblockhash", hp, chain);
                                            if (hj.is_string()) hash = hj.get<std::string>();
                                            else return hj;   // propagate the refusal verbatim
                                        }
                                    }
                                    if (hash.empty())
                                        return nlohmann::json{
                                            {"error", ep + " withheld: neither ?hash= nor ?height= "
                                                      "was supplied (threshold: one of them)"},
                                            {"code", "BAD_PARAMS"},
                                            {"method", ep}};
                                    qp.push_back(hash);
                                    if (ep == "getblock") {
                                        auto vs = getQueryParam("verbosity");
                                        if (vs.empty()) vs = getQueryParam("verbose");
                                        if (!vs.empty()) {
                                            if (vs == "true")       qp.push_back(1);
                                            else if (vs == "false") qp.push_back(0);
                                            else { try { qp.push_back(std::stoi(vs)); } catch (...) {} }
                                        }
                                    } else {
                                        auto vs = getQueryParam("verbose");
                                        if (vs == "false") qp.push_back(false);
                                    }
                                } else if (ep == "getrawtransaction") {
                                    qp.push_back(getQueryParam("txid"));
                                } else if (ep == "getblockhash") {
                                    std::string height_str = getQueryParam("height");
                                    if (height_str.empty())
                                        return nlohmann::json{
                                            {"error", "getblockhash withheld: missing height "
                                                      "parameter (threshold: ?height=<n> required)"},
                                            {"code", "BAD_PARAMS"},
                                            {"method", ep}};
                                    try { qp.push_back(static_cast<uint32_t>(std::stoul(height_str))); }
                                    catch (...) {
                                        return nlohmann::json{
                                            {"error", "getblockhash withheld: height parameter '"
                                                      + height_str + "' is not a number "
                                                      "(threshold: decimal height)"},
                                            {"code", "BAD_PARAMS"},
                                            {"method", ep}};
                                    }
                                }
                                return mining_interface_->call_coin_chain_query(ep, qp, chain);
                            }();
                        } else if (ep == "getblockchaininfo" && mining_interface_->has_explorer_chaininfo_fn()) {
                            rest_result = mining_interface_->call_explorer_chaininfo(chain);
                        } else if (ep == "getblockhash" && mining_interface_->has_explorer_blockhash_fn()) {
                            std::string height_str = getQueryParam("height");
                            uint32_t h = 0;
                            try { h = static_cast<uint32_t>(std::stoul(height_str)); } catch (...) {}
                            auto hash = mining_interface_->call_explorer_blockhash(h, chain);
                            if (hash.empty()) {
                                rest_result = nlohmann::json{{"error", "Block not found"}};
                            } else {
                                rest_result = nlohmann::json{{"result", hash}};
                            }
                        } else if (ep == "getblock" && mining_interface_->has_explorer_getblock_fn()) {
                            std::string hash = getQueryParam("hash");
                            // Also support height lookup
                            if (hash.empty()) {
                                std::string h_str = getQueryParam("height");
                                if (!h_str.empty() && mining_interface_->has_explorer_blockhash_fn()) {
                                    uint32_t h = 0;
                                    try { h = static_cast<uint32_t>(std::stoul(h_str)); } catch (...) {}
                                    hash = mining_interface_->call_explorer_blockhash(h, chain);
                                }
                            }
                            if (hash.empty()) {
                                rest_result = nlohmann::json{{"error", "Missing hash or height parameter"}};
                            } else {
                                rest_result = mining_interface_->call_explorer_getblock(hash, chain);
                            }
                        } else if (ep == "getmempoolinfo" && mining_interface_->has_explorer_mempoolinfo_fn()) {
                            rest_result = mining_interface_->call_explorer_mempoolinfo(chain);
                        } else if (ep == "getrawmempool" && mining_interface_->has_explorer_rawmempool_fn()) {
                            bool verbose = getQueryParam("verbose") == "true";
                            uint32_t limit = 500;
                            try { auto ls = getQueryParam("limit"); if (!ls.empty()) limit = std::min(5000u, static_cast<uint32_t>(std::stoul(ls))); } catch (...) {}
                            rest_result = mining_interface_->call_explorer_rawmempool(chain, verbose, limit);
                        } else if (ep == "getmempoolentry" && mining_interface_->has_explorer_mempoolentry_fn()) {
                            std::string txid_param = getQueryParam("txid");
                            if (txid_param.empty()) {
                                rest_result = nlohmann::json{{"error", "Missing txid parameter"}};
                            } else {
                                rest_result = mining_interface_->call_explorer_mempoolentry(txid_param, chain);
                            }
                        } else {
                            rest_result = nlohmann::json{{"error", "Unknown explorer endpoint"}};
                        }
                    }
                    else {
                    // ── Static file serving (dashboard gate) ───────────────────
                    const auto& dashboard_dir = mining_interface_->get_dashboard_dir();
                    if (!dashboard_dir.empty()) {
                        std::string file_path = target;
                        if (file_path == "/" || file_path.empty())
                            file_path = mining_interface_->is_node_ready()
                                ? "/dashboard.html" : "/loading.html";

                        // During startup, redirect all HTML pages to loading.html
                        // (except loading.html itself). Only loading.html + sync_status
                        // + currency_info work during early startup.
                        if (file_path != "/loading.html" && file_path.find(".html") != std::string::npos) {
                            bool node_ready = mining_interface_->is_node_ready();
                            if (!node_ready) {
                                response.result(http::status::temporary_redirect);
                                response.set(http::field::location, "/loading.html");
                                response.body() = "";
                                response.prepare_payload();
                                send_response(std::move(response));
                                return;
                            }
                        }

                        // A regular file below the dashboard directory, by path
                        // components (core/static_file_path.hpp), or a 404 below.
                        const auto static_file = core::resolve_static_file(dashboard_dir, file_path);
                        if (static_file)
                        {
                            const std::filesystem::path& resolved = *static_file;
                            // MIME type detection
                            std::string ext = resolved.extension().string();
                            std::string mime = "application/octet-stream";
                            if (ext == ".html" || ext == ".htm") mime = "text/html; charset=utf-8";
                            else if (ext == ".js" || ext == ".mjs") mime = "application/javascript; charset=utf-8";
                            else if (ext == ".css")  mime = "text/css; charset=utf-8";
                            else if (ext == ".json") mime = "application/json; charset=utf-8";
                            else if (ext == ".ico")  mime = "image/x-icon";
                            else if (ext == ".png")  mime = "image/png";
                            else if (ext == ".svg")  mime = "image/svg+xml";
                            else if (ext == ".txt")  mime = "text/plain; charset=utf-8";
                            else if (ext == ".woff2") mime = "font/woff2";
                            else if (ext == ".woff") mime = "font/woff";
                            else if (ext == ".map")  mime = "application/json";

                            std::ifstream file(resolved, std::ios::binary);
                            std::string contents((std::istreambuf_iterator<char>(file)),
                                                 std::istreambuf_iterator<char>());

                            // Analytics tag + consent bar (core/analytics_tag.hpp), when
                            // --analytics-id / web.analytics_id is set: HTML only, never
                            // under /control/, /api/, /web/log, /logs/ or with a token.
                            const auto qmark = raw_target.find('?');
                            const std::string tag_query = qmark == std::string::npos ? std::string()
                                                                                     : raw_target.substr(qmark + 1);
                            if ((ext == ".html" || ext == ".htm") && core::analytics_allowed_target(target, tag_query))
                                core::inject_analytics_tag(contents, mining_interface_->get_analytics_id());

                            // Per-coin payout-scheme label (empty on every coin but
                            // c2pool-v37-xmr, whose scheme is WRS / PPR, never PPLNS).
                            const auto& scheme_label = mining_interface_->get_payout_scheme_label();
                            if (!scheme_label.empty() &&
                                (ext == ".html" || ext == ".htm" || ext == ".js" || ext == ".mjs"))
                                core::rewrite_payout_scheme_label(contents, scheme_label);

                            // Explorer nav link injection removed — each HTML page has
                            // client-side JS that checks currency_info.explorer_enabled
                            // and injects the link dynamically. Server-side injection was
                            // fragile (depended on exact ">Classic</a>" text) and caused
                            // duplicate buttons on pages that had both mechanisms.

                            response.set(http::field::content_type, mime);
                            // HTML entry points must always revalidate. Caching the shell for an
                            // hour meant a plain browser refresh kept serving a stale dashboard
                            // after any update or redeploy. Static assets (js/css/img/map) keep
                            // the long cache; only the .html/.htm shells get no-cache.
                            if (ext == ".html" || ext == ".htm")
                                response.set(http::field::cache_control, "no-cache");
                            else
                                response.set(http::field::cache_control, "public, max-age=3600");
                            response.body() = std::move(contents);
                            response.prepare_payload();
                            send_response(std::move(response));
                            return;
                        }

                        // Dashboard IS configured, the request matched no REST
                        // endpoint above, and no such on-disk asset exists -> a real
                        // 404. Previously this fell through to getinfo() below, so
                        // unknown paths (explorer.html, blocks.html, typos, scanner
                        // probes) leaked the node-info JSON instead of Not Found.
                        response.result(http::status::not_found);
                        response.set(http::field::content_type, "text/plain; charset=utf-8");
                        response.body() = "404 Not Found";
                        response.prepare_payload();
                        send_response(std::move(response));
                        return;
                    }
                    // Fallback to getinfo JSON (API-only mode: no --dashboard-dir set)
                    rest_result = mining_interface_->getinfo();
                    }  // end static file serving else
                }  // end explorer/static dispatch
            }  // end fourth route chain

            if (!rest_result.is_null()) {
                // ── CAPABILITY REFUSALS DO NOT SHIP AS 200 ────────────────────
                // A refusal from a coin backend carries a stable `code` (see
                // dash/coin/chain_rpc.hpp). Serving it as 200 would put it in
                // the same status class as a real answer, which is precisely
                // how an empty stub passed for data on this lane for months.
                // 501 Not Implemented is a statement about THIS NODE ("we do
                // not implement that"), as distinct from 404 ("that block does
                // not exist"), which is a statement about the CHAIN. Callers
                // act on those differently, so they must not share a status.
                //
                // The status is carried in the payload by the producer, so the
                // transport can never disagree with the contract; a payload
                // that omits it defaults to 501 whenever `code` is present.
                if (rest_result.is_object() && rest_result.contains("code")) {
                    int st = rest_result.value("http_status", 501);
                    if (st < 400 || st > 599) st = 501;
                    response.result(static_cast<http::status>(st));
                }
                response_body = rest_result.dump();
            }
        }
        else if (request_.method() == http::verb::post) {
            // ── Control-plane Slice A (#157): POST /api/config/apply is the
            // LIVE, money-gated write path — but fail-closed by default. It is
            // loopback-only (same posture as the GET config endpoints), and it
            // stays an unconditional 503 {"armed":false} UNTIL a main installs
            // the apply fn AND an operator registers the loopback control token
            // (config_endpoint::apply_config re-checks the token and answers
            // 503 {"armed":false} while unset). No main wires it by default, so
            // production stays dormant; a reviewed operator-tap arming is what
            // makes it live. The apply fn itself enforces the control token +
            // two-phase money nonce (bound to the exact diff) + AddressValidator
            // + M0 tripwire for money-path keys — never a silent default.
            if (std::string(request_.target()) == "/api/config/apply") {
                if (!admin_ok())
                    return refuse_local_only(std::move(response), R"({"error":"Config API is local-only"})");
                if (!mining_interface_->has_config_apply_fn()) {
                    // Dormant: no apply fn installed => preserve the M1 posture.
                    response.result(http::status::service_unavailable);
                    response.body() = R"({"armed":false,"error":"config-apply not armed; runtime mutation is operator-gated"})";
                    response.prepare_payload();
                    send_response(std::move(response));
                    return;
                }
                auto j = mining_interface_->rest_config_apply(request_.body());
                int st = j.is_object() ? j.value("http_status", 200) : 200;
                if (st < 100 || st > 599) st = 200;
                if (j.is_object()) j.erase("http_status");
                response.result(static_cast<http::status>(st));
                response.body() = j.dump();
                response.prepare_payload();
                send_response(std::move(response));
                return;
            }

            // ── Control-plane Slice B (#157): POST /api/tx-inject/submit ──────
            // Hand a raw consensus tx to the armed M1 inject gate. Loopback-only
            // (same posture as /api/config/apply). Fail-closed: a 503
            // {"armed":false} until a main installs the submit fn, and even then
            // NodeCoinState::submit_inject refuses ("inject-disabled") while the
            // --embedded-tx-inject arm is OFF. The submit fn marshals onto the
            // node io_context (thread_safe_wrap) so the IO-confined inject state
            // is never touched from the WEB thread. Reward path untouched: an
            // inject is an ordinary block-body tx.
            if (std::string(request_.target()) == "/api/tx-inject/submit") {
                if (!admin_ok())
                    return refuse_local_only(std::move(response), R"({"error":"tx-inject API is local-only"})");
                if (!mining_interface_->has_tx_inject_submit_fn()) {
                    // Dormant: no submit fn installed => feature not wired.
                    response.result(http::status::service_unavailable);
                    response.body() = R"({"armed":false,"error":"tx-inject submit not wired"})";
                    response.prepare_payload();
                    send_response(std::move(response));
                    return;
                }
                // #157 Slice B: the submit body MUST carry the loopback control
                // token (the SAME token that arms the money gate). Even loopback-
                // only, this stops any other local process from spending the
                // operator's own reserved inject rate-budget once the lane is
                // armed. check_control_token() is fail-closed: 403 while no token
                // is registered (the default), and 403 on any mismatch.
                {
                    std::string presented;
                    auto body_j = nlohmann::json::parse(request_.body(), nullptr,
                                                        /*allow_exceptions=*/false);
                    if (body_j.is_object() && body_j.contains("control_token") &&
                        body_j["control_token"].is_string())
                        presented = body_j["control_token"].get<std::string>();
                    if (!c2pool::config_endpoint::check_control_token(presented)) {
                        response.result(http::status::forbidden);
                        response.body() = R"({"ok":false,"cause":"missing or invalid control token"})";
                        response.prepare_payload();
                        send_response(std::move(response));
                        return;
                    }
                }
                // #157 Slice B (timeout-after-5xx money-safety): the
                // submit fn marshals onto the node io_context via thread_safe_wrap,
                // which ABANDONS the wait after PRODUCER_DISPATCH_TIMEOUT (~10s)
                // and throws -- but the task it POSTED still runs submit_inject
                // when the strand recovers. So a timed-out submit MAY yet be
                // accepted: the operator must NOT blindly resubmit. Answer the
                // scoped 504 with that guidance in the body (rather than the
                // generic 500 catch below, which says nothing about it). A
                // resubmit is in any case a no-op -- NodeCoinState::submit_inject
                // -> Mempool::add_inject refuses a duplicate txid by name
                // ("inject-already-known") -- but say so on the wire so a human /
                // qt does not read the 5xx as "definitely not accepted". This is
                // scoped to THIS route only; the shared thread_safe_wrap timeout
                // behaviour is unchanged for every other caller.
                nlohmann::json j;
                try {
                    j = mining_interface_->rest_tx_inject_submit(request_.body());
                } catch (const std::exception& e) {
                    LOG_WARNING << "[tx-inject] submit dispatch failed: " << e.what();
                    response.result(http::status::gateway_timeout);   // 504
                    response.body() = R"j({"ok":false,"timed_out":true,"cause":"submit dispatch timed out; the tx MAY still have been accepted on the node strand -- do NOT blindly resubmit. A resubmit of the same tx is a no-op: the inject dedup gate refuses a duplicate txid as inject-already-known."})j";
                    response.prepare_payload();
                    send_response(std::move(response));
                    return;
                }
                int st = j.is_object() ? j.value("http_status", 200) : 200;
                if (st < 100 || st > 599) st = 200;
                if (j.is_object()) j.erase("http_status");
                response.result(static_cast<http::status>(st));
                response.body() = j.dump();
                response.prepare_payload();
                send_response(std::move(response));
                return;
            }
            // ── c2wallet Scan & Plan (N3): POST /api/tx-inject/validate ──────
            // The dry run of /api/tx-inject/submit: the same body, the same
            // direct-local and control-token rules, the same io-thread
            // dispatch; NodeCoinState::validate_inject answers the submit's
            // verdict plus per-input maturity and pool conflicts, and changes
            // nothing (no admission, no rate charge, no fee delta). A dispatch
            // timeout is a plain 504: a dry run has nothing to take back.
            if (std::string(request_.target()) == "/api/tx-inject/validate") {
                auto answer = [&](int status, const std::string& body) {
                    response.result(static_cast<http::status>(status));
                    response.body() = body;
                    response.prepare_payload();
                    send_response(std::move(response));
                };
                if (!admin_ok())
                    return refuse_local_only(std::move(response), R"({"error":"tx-inject API is local-only"})");
                if (!mining_interface_->has_tx_inject_validate_fn()) {
                    answer(503, R"({"ok":false,"error":"tx-inject validate not wired"})");
                    return;
                }
                {
                    std::string presented;
                    auto body_j = nlohmann::json::parse(request_.body(), nullptr,
                                                        /*allow_exceptions=*/false);
                    if (body_j.is_object() && body_j.contains("control_token") &&
                        body_j["control_token"].is_string())
                        presented = body_j["control_token"].get<std::string>();
                    if (!c2pool::config_endpoint::check_control_token(presented)) {
                        answer(403, R"({"ok":false,"cause":"missing or invalid control token"})");
                        return;
                    }
                }
                nlohmann::json j;
                try {
                    j = mining_interface_->rest_tx_inject_validate(request_.body());
                } catch (const std::exception& e) {
                    LOG_WARNING << "[tx-inject] validate dispatch failed: " << e.what();
                    answer(504, R"({"ok":false,"timed_out":true,"cause":"validate dispatch timed out"})");
                    return;
                }
                int st = j.is_object() ? j.value("http_status", 200) : 200;
                if (st < 100 || st > 599) st = 200;
                if (j.is_object()) j.erase("http_status");
                answer(st, j.dump());
                return;
            }
            // Handle JSON-RPC POST request.
            // Accept both 1.0 and 2.0 — upgrade 1.0 to 2.0 for the library.
            std::string request_body = request_.body();
            {
                auto pos = request_body.find("\"1.0\"");
                if (pos != std::string::npos) {
                    auto ctx = request_body.rfind("jsonrpc", pos);
                    if (ctx != std::string::npos && pos - ctx < 15)
                        request_body.replace(pos, 5, "\"2.0\"");
                }
            }

            // What the local-only methods answer to (MiningInterface::
            // t_direct_local_request, t_local_admin_request).
            // An answer that a local-only method had a part in carries no
            // CORS header.
            struct LocalScope {
                http::response<http::string_body>& response;
                LocalScope(http::response<http::string_body>& r, LocalRefusal pow, bool admin) : response(r)
                {
                    set(pow, admin);
                }
                ~LocalScope()
                {
                    if (MiningInterface::t_local_only_method)
                        for (auto h : {http::field::access_control_allow_origin,
                                       http::field::access_control_allow_methods,
                                       http::field::access_control_allow_headers})
                            response.erase(h);
                    set(LocalRefusal::NotDirect, false);
                }
                static void set(LocalRefusal pow, bool admin)
                {
                    MiningInterface::t_direct_local_request = pow == LocalRefusal::None;
                    MiningInterface::t_direct_local_refusal = pow;
                    MiningInterface::t_local_admin_request = admin;
                    MiningInterface::t_local_only_method = false;
                }
            };
            const LocalRefusal why = pow_refusal();
            LocalScope local_scope(response, why, admin_ok());
            response_body = mining_interface_->HandleRequest(request_body);
            if (MiningInterface::t_local_only_method)
                note_refused_host(why);
        }
        else {
            response.result(http::status::method_not_allowed);
            response_body = R"({"error":"Method not allowed"})";
        }
        
        response.body() = response_body;
        response.prepare_payload();
        
    } catch (const std::exception& e) {
        LOG_ERROR << "Error processing request: " << e.what();
        response.result(http::status::internal_server_error);
        response.body() = R"({"error":"Internal server error"})";
        response.prepare_payload();
    }
    
    send_response(std::move(response));
}

void HttpSession::send_response(http::response<http::string_body> response)
{
    // At or after the owner's deadline: closed, nothing written.
    if (opts_.deadline && std::chrono::steady_clock::now() >= *opts_.deadline)
        return close_socket();

    auto self = shared_from_this();

    if (opts_.on_response) {
        std::string target(request_.target());
        const auto q = target.find('?');
        if (q != std::string::npos)
            target.resize(q);   // logged without its query string
        opts_.on_response(std::string(request_.method_string()), target, response.result_int());
    }

    // We shut down the send side of this socket immediately after the write
    // completes (below), i.e. every response is the last one on its
    // connection. Advertise that on the wire. Without an explicit
    // "Connection: close", HTTP/1.1 defaults to keep-alive, so a reverse
    // proxy (Caddy) pools and reuses the upstream connection — then races the
    // server's FIN and intermittently returns 502 to the browser. Setting
    // keep_alive(false) emits the header that matches our actual behaviour and
    // eliminates that 502 class for every endpoint.
    response.keep_alive(false);

    auto response_ptr = std::make_shared<http::response<http::string_body>>(std::move(response));

    // One write path for every session, web port and stratum port alike.
    begin_write();

    auto on_written = [self, response_ptr](beast::error_code ec, std::size_t bytes_transferred)
    {
        boost::ignore_unused(bytes_transferred);
        // The write is over: the deadline's wait is cancelled at once.
        self->end_writing();

        if(ec)
            return self->handle_error(ec, "send_response");

        // Gracefully close the connection
        beast::error_code close_ec;
        self->socket_.shutdown(tcp::socket::shutdown_send, close_ec);
    };

    if (head_request_) {
        // HEAD: the status line and headers of the GET response, Content-Length
        // included, and no body (RFC 9110 9.3.2).
        auto sr = std::make_shared<http::response_serializer<http::string_body>>(*response_ptr);
        http::async_write_header(socket_, *sr,
            [sr, on_written](beast::error_code ec, std::size_t n) { on_written(ec, n); });
        return;
    }

    http::async_write(socket_, *response_ptr, std::move(on_written));
}

void HttpSession::handle_error(beast::error_code ec, char const* what)
{
    if (ec != beast::errc::operation_canceled && ec != beast::errc::broken_pipe) {
        if (opts_.on_error)   // the stratum port: its rate-limited log
            opts_.on_error(std::string(what) + ": " + ec.message());
        else
            LOG_WARNING << "HTTP Session error in " << what << ": " << ec.message();
    }
}

} // namespace core
