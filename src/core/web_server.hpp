// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <memory>
#include <optional>
#include <string>
#include <functional>
#include <thread>
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <deque>
#include <chrono>
#include <future>
#include <set>
#include <map>
#include <unordered_map>
#include <vector>
#include <array>
#include <iomanip>
#include <sstream>
#include <ctime>

#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <nlohmann/json.hpp>
#include <jsonrpccxx/server.hpp>

#include <core/accept_backoff.hpp>
#include <core/block_relays.hpp>
#include <core/log.hpp>
#include <core/uint256.hpp>
#include <core/coin_registry.hpp>
#include <core/mining_node_interface.hpp>
#include <core/address_validator.hpp>
#include <core/hashrate_ring.hpp>
#include <core/featured_node.hpp>
#include <core/stratum_types.hpp>
#include <core/stratum_http.hpp>
#include <core/stratum_tls.hpp>
#include <core/hashing_elsewhere.hpp>
#include <core/stratum_work_source.hpp>
#include <c2pool/payout/payout_manager.hpp>
#include <c2pool/hashrate/tracker.hpp>
#include <core/address_utils.hpp>
#include <core/found_block_submit.hpp>
#include <core/found_block_import.hpp>
#include <core/graph_history.hpp>
#include <core/pool_luck.hpp>
#include <core/template_refresh.hpp>
#include <core/mining_interface.hpp>   // MiningInterface, SharechainTip
#include <core/latest_event_pass.hpp>

namespace core {

namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
using tcp = net::ip::tcp;

// Forward declarations
class MiningInterface;
class StratumServer;

/// --external-ip / settings key web.external_ip of c2pool-btc, c2pool-bch and
/// c2pool-dgb ("" = not given); their web wiring passes it to
/// MiningInterface::set_external_ip.
inline std::string& external_ip_setting()
{
    static std::string value;
    return value;
}

/// How an HttpSession serves its connection. The default is the web port.
struct HttpSessionOptions {
    /// The connection came in on the stratum port (core/stratum_http.hpp):
    /// - GET and HEAD only; any other method 405 (Allow: GET, HEAD);
    /// - no request is direct local, whatever the peer address: the local-only
    ///   and loopback-only routes answer it as a remote client (403);
    /// - /sharechain/stream: 405 with an empty Allow, never handed off;
    /// - one response per connection; a body of at most kStratumPortBodyLimit
    ///   bytes.
    bool stratum_port = false;
    /// The response write is closed at write start + write_timeout, whatever
    /// it has sent: a whole-write bound counted from the write start stored
    /// once per response, not a progress window. One term of the write
    /// deadline's min(). 0: no term. On the stratum port
    /// WebServer::adopt_stratum_http sets it to the web idle timeout, and to
    /// 30 s when that is 0.
    std::chrono::milliseconds write_timeout{0};
    /// When the request started (the stratum hand-off): the read deadlines
    /// count from here. {}: from run().
    std::chrono::steady_clock::time_point started{};
    /// The owner's end of the whole exchange (the stratum handshake deadline),
    /// fixed at construction. Every expiry the session arms, reading or
    /// writing, is min(that expiry, deadline); a session that runs at or
    /// after it closes without reading. nullopt: none.
    std::optional<std::chrono::steady_clock::time_point> deadline;
    /// With `deadline`, on the stratum port: at the deadline a timer on the
    /// stratum io_context shuts the connection down (both directions); the
    /// session marks it closed before it closes the socket, and the slot is
    /// released when it does.
    std::shared_ptr<StratumHttpDeadlineShutdown> deadline_shutdown;
    /// Called once per response with the method, the target without its
    /// query string, and the status.
    std::function<void(const std::string& method, const std::string& target, unsigned status)> on_response;
    /// Called instead of the per-error warning with where and why the request
    /// failed.
    std::function<void(const std::string& what)> on_error;
};

/// HTTP Session handler for incoming connections
class HttpSession : public std::enable_shared_from_this<HttpSession>
{
    // The slot the session holds: on the web port its place under WebServer's
    // HTTP cap, on the stratum port its place under the stratum caps
    // (StratumServer::acquire_http_slot). Declared first: released after the
    // socket is closed, when the session ends.
    std::shared_ptr<void> slot_;
    tcp::socket socket_;
    beast::flat_buffer buffer_;
    http::request<http::string_body> request_;
    std::shared_ptr<MiningInterface> mining_interface_;
    HttpSessionOptions opts_;
    bool head_request_{false};   // HEAD: the GET response's header, no body
    // Writing the response: closed at the expiry arm_write_deadline() sets.
    // write_started_: set once per response, by begin_write().
    net::steady_timer write_deadline_;
    std::chrono::steady_clock::time_point write_started_{};
    bool writing_{false};
    // Reading the request: the parser (beast's default limits, as
    // http::async_read: an 8 KB head, a 1 MB body) and its deadlines. The
    // connection is closed when no byte arrives for idle_timeout_, or when
    // the request is not complete within request_timeout_ of the accept
    // (0: none). Neither applies once the request is read: a response being
    // written, or the event stream (/sharechain/stream) handed off.
    std::optional<http::request_parser<http::string_body>> parser_;
    net::steady_timer deadline_;
    std::chrono::steady_clock::time_point read_started_{};
    bool reading_{false};
    std::chrono::milliseconds idle_timeout_;
    std::chrono::milliseconds request_timeout_;

public:
    static constexpr std::chrono::milliseconds kIdleTimeout{30000};
    static constexpr std::chrono::milliseconds kRequestTimeout{120000};
    /// Request body bound on the stratum port.
    static constexpr std::uint64_t kStratumPortBodyLimit = 4096;

    explicit HttpSession(tcp::socket socket, std::shared_ptr<MiningInterface> mining_interface,
                         std::shared_ptr<void> slot = {},
                         std::chrono::milliseconds idle_timeout = kIdleTimeout,
                         std::chrono::milliseconds request_timeout = kRequestTimeout,
                         HttpSessionOptions options = {});
    ~HttpSession();
    HttpSession(const HttpSession&) = delete;
    HttpSession& operator=(const HttpSession&) = delete;
    /// Serve one request. `initial`: bytes already read from the socket (the
    /// stratum port's sniff), parsed before anything more is read.
    void run(std::string initial = {});
    /// Close the connection and release its slot now. Called only once the
    /// HTTP thread has been joined.
    void abandon();

private:
    void read_request();
    // Feed buffer_ to the parser; then answer, read more, or end on an error.
    void on_bytes(std::size_t bytes_transferred);
    void arm_deadline();
    void end_reading();
    // `at`, or opts_.deadline when that is earlier.
    std::chrono::steady_clock::time_point no_later_than_owner(
        std::chrono::steady_clock::time_point at) const;
    // Stores the write start, then arms the write deadline. Once per response.
    void begin_write();
    // The write deadline: min(opts_.deadline, write_started_ +
    // opts_.write_timeout), each term when set; none when neither is. Every
    // call gives the same expiry.
    void arm_write_deadline();
    void end_writing();
    // Mark the connection closed (opts_.deadline_shutdown), then shut down and
    // close the socket.
    void close_socket();
    void process_request();
    // The status line and headers every response carries (server, content
    // type, CORS when configured and the target is not local-only, security
    // headers).
    http::response<http::string_body> base_response(http::status status) const;
    void send_response(http::response<http::string_body> response);
    void handle_error(beast::error_code ec, char const* what);
    bool is_direct_local() const;
    // Why this request does not pass as a local one (core/web_local_auth.hpp);
    // None when it does:
    // - pow_refusal(): direct local, and Host, Origin and Sec-Fetch-Site pass.
    //   The JSON-RPC methods that hand out or take proof of work need this.
    // - admin_refusal(): the same, and the node token (unless
    //   --web-local-auth loopback). Every other local-only route and method
    //   needs this, and a viewer to see peer addresses unmasked.
    LocalRefusal pow_refusal() const;
    LocalRefusal admin_refusal() const;
    bool admin_ok() const { return admin_refusal() == LocalRefusal::None; }
    // Answer 403 with `body` (a JSON object), and "reason" for a direct local
    // client.
    void refuse_local_only(http::response<http::string_body> response, const char* body);
    // Log a direct local request refused for its Host, once per server each for
    // no, one and more Host headers.
    void note_refused_host(LocalRefusal why) const;
    // Test access (core_test).
    friend struct HttpSessionTestAccess;
};

/// True when an HTTP request came straight from this host: the peer address
/// is loopback and the request has no reverse-proxy forwarding header
/// (X-Forwarded-For, Forwarded, X-Real-IP, X-Forwarded-Host,
/// X-Forwarded-Proto, Via, X-Forwarded-Server, X-Original-Forwarded-For,
/// X-Client-IP, True-Client-IP, CF-Connecting-IP, Fastly-Client-IP). A
/// reverse proxy on the same host connects from
/// 127.0.0.1, so a loopback peer alone does not mean a local user. Caddy's
/// reverse_proxy adds X-Forwarded-For, -Proto and -Host by default; nginx
/// adds none unless configured
/// (proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for).
bool is_direct_local_request(const boost::asio::ip::address& peer,
                             const http::fields& headers);

/// Coin peer rows (/broadcaster_status "peers" and "connected_peers",
/// /merged_broadcaster_status "peers") for a viewer that is not local (HttpSession::admin_ok).
/// Every row is masked, outgoing and pinned (--coin-p2p-connect) peers
/// included: a coin peer list names the hosts this node talks to. The rule
/// holds at every depth: objects and arrays inside the rows are walked, and a
/// value that is not an array is walked from its top.
///   - The string value of an address key (addr, address, addrlocal,
///     addrbind, host, ip, endpoint, peer, remote) becomes its
///     core::mask_coin_peer_endpoint() token, a host name too.
///   - Any other string that names a peer becomes its token as well, as a
///     row, an array element or under any key: an IP endpoint, a host name
///     with a port ("seed.example.org:9999", an onion endpoint), an I2P
///     host with port 0 ("<b32>.b32.i2p:0"), or an onion or I2P host with
///     no port ("<b32>.onion", "<b32>.b32.i2p"). A host name token ignores
///     case.
///   - Under an address key a value that is not a string (a number, an
///     object such as PeerEndpoint's {"host","port"}, an array) is null.
///   - An object key that names a peer (the same rule) becomes its token.
///   - "" and the literal "private" (a row with no routable address) are kept,
///     and so are numbers, booleans, null and other strings under other keys.
/// A token is the token of the host alone (core::mask_coin_peer_endpoint()):
/// the port is dropped, an IP host is hashed in its canonical text and an
/// IPv4-mapped IPv6 address as its IPv4 address, so one host has one token in
/// every written form. NetService::to_string() writes an IPv6 peer with no
/// brackets; "2001:db8::5:9999" and "2001:db8::22:22556" are read as
/// "v6:port" and give the tokens of "[2001:db8::5]:9999" and
/// "[2001:db8::22]:22556".
void mask_coin_peer_rows(nlohmann::json& rows);

/// /api/coin_peers for a viewer that is not local. The route is also
/// the HTTP peer-seed feed remote c2pool nodes fetch
/// (CoinPeerManager::http_fetch_coin_peers). `feed` is
/// {"<coin>": ["ip:port", ...]}; `in_use` is
/// {"<coin>": {"connected": [...], "pinned": [...]}}. The result has the
/// keys of `feed`, each an array of the entries of that coin, as written,
/// that meet every rule:
///   - "ip:port" with an IP literal host (core::coin_peer_endpoint_ip()) and
///     a port in 1..65535: no host name, onion or I2P endpoint, token or "";
///   - the IP is publicly routable (::classify_address() is routable): no
///     loopback, private LAN (10/8, 172.16/12, 192.168/16, fc00::/7),
///     link-local (169.254/16, fe80::/10), CGNAT (100.64/10), unspecified,
///     multicast, reserved (240/4), documentation or benchmark address;
///   - not site-local fec0::/10 (the shared classifier counts it routable);
///   - an IPv6 form that carries an IPv4 (6to4 2002::/16, NAT64
///     64:ff9b::/96, IPv4-compatible ::/96) carries a publicly routable one;
///   - its IP, and the IPv4 it carries, is not the IP of an entry of
///     in_use["<coin>"]["connected"] (inbound peers too: the port is not
///     compared);
///   - its IP, and the IPv4 it carries, is not the IP of an entry of
///     in_use["<coin>"]["pinned"].
/// A coin with no entry left has an empty array; a coin value that is not an
/// array is an empty array; a coin with no object in `in_use` is an empty
/// array (its peers in use are not known); a feed that is not an object
/// gives {}.
nlohmann::json coin_peer_seeds_for_remote_viewer(const nlohmann::json& feed,
                                                 const nlohmann::json& in_use);


/// Main Web Server class
class WebServer
{
    net::io_context& ioc_;               // Main event loop (Stratum, timers, mining)
    net::io_context http_ioc_;           // Dedicated HTTP event loop (dashboard/REST)
    std::thread http_thread_;            // Thread driving http_ioc_
    tcp::acceptor acceptor_;
    // After a failed accept, the next one waits (core/accept_backoff.hpp).
    core::AcceptBackoff accept_backoff_;            // HTTP thread only
    std::unique_ptr<net::steady_timer> accept_retry_timer_;   // on http_ioc_
    std::shared_ptr<MiningInterface> mining_interface_;
    std::string bind_address_;
    uint16_t port_;
    uint16_t stratum_port_;  // Explicit Stratum port configuration
    std::atomic<bool> running_;   // read by the HTTP thread's loop
    bool rpc_refresh_armed_{false};
    uint256 last_parent_block_;   // refresh_on_parent_block dedup
    bool testnet_;
    Blockchain blockchain_;
    // Live HTTP sessions and their cap (0: unlimited), from the node's fd
    // plan: an accept beyond it is closed at once.
    std::shared_ptr<std::atomic<size_t>> http_live_ = std::make_shared<std::atomic<size_t>>(0);
    std::atomic<size_t> max_http_connections_{0};
    // An HTTP session's request-read deadlines (HttpSession), in ms.
    std::atomic<int64_t> http_idle_timeout_ms_{HttpSession::kIdleTimeout.count()};
    std::atomic<int64_t> http_request_timeout_ms_{HttpSession::kRequestTimeout.count()};
    std::thread server_thread_;
    std::unique_ptr<StratumServer> stratum_server_;
    // HTTP on the stratum port (core/stratum_http.hpp): the mode this
    // server's own stratum acceptor resolves (--stratum-http), whether the
    // HTTP thread is serving, and the gate a stratum server's handler goes
    // through (cleared in stop(); a cleared gate declines).
    StratumHttpMode stratum_http_mode_ = StratumHttpMode::Off;
    StratumHttpLimits stratum_http_limits_{};
    // --stratum-tls for this server's own stratum acceptor (core/stratum_tls.hpp).
    StratumTlsSettings stratum_tls_{};
    std::atomic<bool> http_serving_{false};
    struct StratumHttpGate {
        std::mutex mutex;
        WebServer* web = nullptr;
    };
    std::shared_ptr<StratumHttpGate> stratum_http_gate_ = std::make_shared<StratumHttpGate>();
    // The stratum-port sessions handed to the HTTP thread (weak): stop()
    // closes the ones still open and releases their slots.
    std::mutex stratum_http_sessions_mutex_;
    std::vector<std::weak_ptr<HttpSession>> stratum_http_sessions_;

    // Solo mining configuration
    bool solo_mode_;
    std::string solo_address_;

    // Debounce state for trigger_work_refresh_debounced() (interim hardening fix
    // #3). Leading-edge-immediate + ~300 ms trailing-coalesce; the trailing
    // refresh is event-gated on a REAL work change (sharechain tip moved since
    // the last executed refresh). All state is touched only from the main
    // ioc_ thread (callers + timer handler run there) — no extra locking.
    std::shared_ptr<net::steady_timer> m_work_refresh_timer;
    bool m_work_refresh_pending = false;
    std::chrono::steady_clock::time_point m_last_work_refresh{};  // last executed refresh
    std::string m_last_refresh_tip_hash;  // sharechain tip at last executed refresh
    core::RefreshCause m_work_refresh_pending_cause = core::RefreshCause::share;  // the trailing refresh's
    // The tip-cache pass of the latest refresh (post_tip_caches), on ioc_.
    // Reset first in the destructor: a pass still queued, or waiting to retry,
    // then runs nothing.
    std::unique_ptr<core::LatestEventPass> m_tip_caches =
        std::make_unique<core::LatestEventPass>(ioc_);

    // Transaction-triggered refresh (trigger_work_refresh_mempool, #2137 S1):
    // the pacer (core/template_refresh.hpp) and its timer. Every rebuild,
    // whatever its cause, reports to the pacer (it covers the mempool changes
    // before it). The mutex guards the pacer only, never a rebuild.
    std::mutex m_tx_refresh_mutex;
    core::TxRefreshPacer m_tx_refresh;
    std::shared_ptr<net::steady_timer> m_tx_refresh_timer;
    std::atomic<uint64_t> m_tx_refresh_unchanged{0};  // tx rebuilds whose template did not change

    // Payout system integration
    c2pool::payout::PayoutManager* payout_manager_ptr_ = nullptr;

    // Per-coin node behind the agnostic seam (enables getblocktemplate + submitblock)
    core::coin::ICoinNode* m_coin_node_ = nullptr;
    
public:
    WebServer(net::io_context& ioc, const std::string& address, uint16_t port, bool testnet = false);
    WebServer(net::io_context& ioc, const std::string& address, uint16_t port, bool testnet, std::shared_ptr<IMiningNode> node);
    WebServer(net::io_context& ioc, const std::string& address, uint16_t port, bool testnet, std::shared_ptr<IMiningNode> node, Blockchain blockchain);
    ~WebServer();

    // Start/stop the server
    bool start();
    bool start_solo();  // Start in solo mining mode (Stratum only)
    void stop();
    
    // Solo mining configuration
    void set_solo_mode(bool enabled) { solo_mode_ = enabled; }
    void set_solo_address(const std::string& address) { solo_address_ = address; }
    bool is_solo_mode() const { return solo_mode_; }
    const std::string& get_solo_address() const { return solo_address_; }

    // Payout system integration
    void set_payout_manager(c2pool::payout::PayoutManager* manager) { payout_manager_ptr_ = manager; }
    c2pool::payout::PayoutManager* get_payout_manager_ptr() const { return payout_manager_ptr_; }

    /// Per-address hashrate aggregation from stratum.
    /// Matches p2pool: get_local_addr_rates() (work.py:1975-1990).
    /// Returns {pubkey_hash → hashrate (H/s)} for all connected miners.
    std::map<std::array<uint8_t, 20>, double> get_local_addr_rates() const;
    /// Per-login hashrate (p2pool get_local_rates' first map). The login is
    /// the miner's payout address (worker and merged parts stripped), of any
    /// script type: --solo pays it by its own script.
    std::map<std::string, double> get_local_user_rates() const;

    // Stratum server control methods
    bool start_stratum_server();
    void stop_stratum_server();
    bool is_stratum_running() const;
    void set_stratum_port(uint16_t port);
    uint16_t get_stratum_port() const;
    /// At most n HTTP sessions at once (0: unlimited); one beyond is closed
    /// on accept.
    void set_max_http_connections(size_t n) { max_http_connections_ = n; }
    /// A session's request-read deadlines (defaults 30 s without a byte, 120 s
    /// for the whole request; 0 disables either), for sessions accepted after.
    void set_http_timeouts(std::chrono::milliseconds idle, std::chrono::milliseconds request)
    {
        http_idle_timeout_ms_ = idle.count();
        http_request_timeout_ms_ = request.count();
    }
    size_t http_sessions() const { return http_live_->load(); }
    const core::AcceptBackoff& accept_backoff() const { return accept_backoff_; }

    /// --stratum-http for the stratum acceptor this server starts itself
    /// (start() / start_solo(): the LTC lane). Set before start().
    void set_stratum_http_mode(StratumHttpMode mode) { stratum_http_mode_ = mode; }
    /// --stratum-http-budget / --stratum-http-per-ip for that acceptor. Set
    /// before start().
    void set_stratum_http_limits(StratumHttpLimits limits) { stratum_http_limits_ = limits; }
    StratumHttpMode get_stratum_http_mode() const { return stratum_http_mode_; }
    /// --stratum-tls / --stratum-tls-cert / --stratum-tls-key for that
    /// acceptor: its TLS listener is opened when it starts (unset: none). Set
    /// before start().
    void set_stratum_tls(StratumTlsSettings tls) { stratum_tls_ = std::move(tls); }
    /// The HTTP listener is up and its thread is serving.
    bool is_http_serving() const { return http_serving_.load(); }
    const std::string& get_bind_address() const { return bind_address_; }
    /// The handler a StratumServer hands HTTP connections to: each is served
    /// by an HttpSession on this server's HTTP thread, in stratum-port mode
    /// (HttpSessionOptions::stratum_port). It declines (false) while this
    /// server is not serving or after it stopped.
    StratumHttpHandler stratum_http_handler();
    /// The stratum server's own StratumServer (null when not started).
    StratumServer* get_stratum_server() const { return stratum_server_.get(); }

    /// The local-only routes: `settings` as the command line and the settings
    /// file gave them (web_local_auth_setting()). Reads the node token from
    /// `data_dir`, creating it on the first start (core/web_local_auth.hpp),
    /// and logs where it is. Call before start(). A server it was not called
    /// for has no token: its local-only routes answer 403.
    void set_local_auth(const WebLocalAuthSettings& settings, const std::filesystem::path& data_dir);

    // Dashboard directory for static file serving
    void set_dashboard_dir(const std::string& dir);
    void set_analytics_id(const std::string& id);

    // Explorer API — forward to MiningInterface
    void set_explorer_enabled(bool enabled);
    void set_explorer_url(const std::string& url);
    void set_explorer_local_only(bool local_only);

    // Wire the per-coin node (embedded and/or RPC) behind the agnostic seam
    void set_coin_node(core::coin::ICoinNode* node);
    // Forward block-found callback to the underlying MiningInterface
    void set_on_block_submitted(std::function<void(const std::string&, int)> fn);
    // Forward P2P block relay callback to the underlying MiningInterface
    void set_on_block_relay(std::function<void(const std::string&)> fn);
    // Immediately refresh the cached block template and push to all miners.
    // Use for time-critical events (new LTC block). `cause` is what
    // /local_stats template_refresh.by_cause counts it under.
    void trigger_work_refresh(core::RefreshCause cause = core::RefreshCause::block);
    // The coin daemon template refresh over RPC: a one-shot fetch and, in
    // --no-embedded mode, a 2 s getblocktemplate poll. Armed once, by
    // start() or by set_coin_node() when the node is attached later.
    void arm_rpc_template_refresh();
    // A new block from the parent coin daemon's own P2P link (RPC mode,
    // coin_node.new_block): refresh the template at once, once per block hash
    // (the link announces a block by inv and again by the block itself).
    void refresh_on_parent_block(const uint256& block_hash);
    // Debounced variant: coalesces rapid-fire calls (share arrivals) into one
    // refresh after 300 ms, gated on a sharechain tip change. Matches
    // p2pool's Twisted reactor tick coalescing.
    void trigger_work_refresh_debounced(core::RefreshCause cause = core::RefreshCause::share);
    // The mempool changed (a tx was priced): rebuild the template, at most
    // once a second and once per 4 rebuild costs (<= 25 % of the io thread),
    // counted from the last rebuild of any cause; gated on a mempool-change
    // counter, not on the sharechain tip, so a change no rebuild has covered
    // always gets one (core::TxRefreshPacer). Main ioc thread. A rebuild whose
    // template did not change notifies nobody.
    void trigger_work_refresh_mempool();
    // Wire the share tracker's best hash into MiningInterface
    void set_best_share_hash_fn(std::function<uint256()> fn);
    // Wire the PPLNS computation from the share tracker
    void set_pplns_fn(MiningInterface::pplns_fn_t fn);
    // Set the integrated merged mining manager
    void set_merged_mining_manager(c2pool::merged::MergedMiningManager* mgr);

    // Access the underlying MiningInterface (e.g. for record_found_block)
    MiningInterface* get_mining_interface() const { return mining_interface_.get(); }

    // Actual bound TCP port after start() (resolves an ephemeral port-0 bind to
    // the OS-assigned port). Used by the in-process HTTP present-check test to
    // issue a real loopback request; falls back to the requested port_ before
    // the acceptor is open. Read-only; touches no node state.
    uint16_t bound_port() const {
        boost::system::error_code ec;
        if (acceptor_.is_open()) {
            auto ep = acceptor_.local_endpoint(ec);
            if (!ec) return ep.port();
        }
        return port_;
    }

private:
    void accept_connections();
    void handle_accept(beast::error_code ec, tcp::socket socket);
    // Move a stratum-port HTTP connection onto the HTTP thread and serve it.
    bool adopt_stratum_http(StratumHttpRequest& req);
    // Body of a debounced work refresh (capture prev tip → refresh → post the
    // caches + SSE). Runs on the leading edge and on the trailing coalesced timer.
    void execute_debounced_work_refresh(core::RefreshCause cause);
    // Queue one event's tip caches (window, PPLNS, delta, SSE) as their own
    // handler on ioc_, after the refresh that notified the miners. Only the
    // latest event's pass runs.
    void post_tip_caches(std::string prev_tip_hash);
    // False: the tip feed was busy at the probe before or after the pass.
    // Run it again.
    bool run_tip_caches(const std::string& prev_tip_hash);
    // Arm the transaction-triggered refresh timer for `at`.
    void arm_tx_refresh_timer(core::TxRefreshPacer::clock::time_point at);
};

// StratumSession and StratumServer — see stratum_server.hpp

/// Turn HTTP on the stratum port on or off for `stratum` (core/stratum_http.hpp)
/// and log the resolved state ("stratum HTTP: ON (web bound to 0.0.0.0)"):
/// `web` is the node's web server (null when it has none); auto follows its
/// bind address and the stratum server's (resolve_stratum_http). Returns the
/// decision. Call once both are set up (after web->start()); until then the
/// stratum port keeps the legacy behaviour. `limits`: --stratum-http-budget
/// and --stratum-http-per-ip (stratum_http_budget).
StratumHttpDecision configure_stratum_http(StratumServer& stratum, WebServer* web,
                                           StratumHttpMode mode,
                                           StratumHttpLimits limits = StratumHttpLimits{});

/// A timer on `stratum_executor` that calls shutdown->fire() at `at`;
/// shutdown->mark_closed() cancels it.
void arm_stratum_http_deadline_shutdown(const net::any_io_executor& stratum_executor,
                                        std::chrono::steady_clock::time_point at,
                                        std::shared_ptr<StratumHttpDeadlineShutdown> shutdown);

/// Per-coin payout-scheme relabel of one served static text asset (used only
/// when MiningInterface::get_payout_scheme_label() is non-empty). Every literal
/// "PPLNS" becomes `label` where it stands as a word (visible text, titles,
/// string literals, comments) and `ident` where it is glued to an identifier
/// character [A-Za-z0-9_$] (loadMainPPLNS -> loadMainWRS), so the rewrite is
/// the same everywhere it is applied and the served JS keeps linking.
/// Returns the number of replacements.
std::size_t rewrite_payout_scheme_label(std::string& text, const std::string& label,
                                        const std::string& ident = "WRS");

} // namespace core