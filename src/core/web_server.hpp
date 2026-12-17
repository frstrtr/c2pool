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
#include <core/latest_event_pass.hpp>

// Forward declaration for merged mining integration
namespace c2pool { namespace merged { class MergedMiningManager; } }

// Bring the address validation types into the core namespace for convenience
using Blockchain = c2pool::address::Blockchain;
using Network = c2pool::address::Network;
using AddressValidationResult = c2pool::address::AddressValidationResult;
using BlockchainAddressValidator = c2pool::address::BlockchainAddressValidator;

// Forward declarations for optional coin daemon integration (avoid layering violation)
namespace core { namespace coin { struct ICoinNode; } }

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
    // type, CORS when configured, security headers).
    http::response<http::string_body> base_response(http::status status) const;
    void send_response(http::response<http::string_body> response);
    void handle_error(beast::error_code ec, char const* what);
    bool is_direct_local() const;
    // Test access (core_test).
    friend struct HttpSessionTestAccess;
};

/// True when an HTTP request came straight from this host: the peer address
/// is loopback and the request has no reverse-proxy forwarding header
/// (X-Forwarded-For, Forwarded, X-Real-IP, X-Forwarded-Host,
/// X-Forwarded-Proto). A reverse proxy on the same host connects from
/// 127.0.0.1, so a loopback peer alone does not mean a local user. Caddy's
/// reverse_proxy adds X-Forwarded-For, -Proto and -Host by default; nginx
/// adds none unless configured
/// (proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for).
bool is_direct_local_request(const boost::asio::ip::address& peer,
                             const http::fields& headers);

/// Coin peer rows (/broadcaster_status "peers" and "connected_peers",
/// /merged_broadcaster_status "peers") for a viewer that is not direct local.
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

/// /api/coin_peers for a viewer that is not direct local. The route is also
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

/// Best-tip snapshot of the sharechain.
///
/// Producer is internal (share tracker). Consumers are both internal
/// (work refresh, delta precompute) and external (REST `/sharechain/tip`,
/// SSE push). The struct is the authoritative representation; JSON is
/// produced only at the external edge via `to_json()`.
///
/// `std::optional<SharechainTip>` — preferred over a sentinel value — is
/// the canonical "no tip yet" signal. Callers that dereference without
/// checking are a compile error, eliminating the whole class of null-JSON
/// `.value()` crashes that arise when consuming an uninitialized cache.
struct SharechainTip {
    std::string hash;       // short-hex (16 chars) of the best head
    int64_t     height = 0;
    int32_t     total  = 0; // total shares known to the tracker
};

/// Serialize an optional tip to the wire JSON.  Absent tip preserves the
/// legacy REST shape `{"hash":"","height":-1,"total":0}` so existing
/// clients (dashboards, SSE subscribers) keep working unchanged.
inline nlohmann::json to_json(const std::optional<SharechainTip>& tip)
{
    if (!tip)
        return nlohmann::json::object({{"hash", ""}, {"height", -1}, {"total", 0}});
    return nlohmann::json::object({
        {"hash",   tip->hash},
        {"height", tip->height},
        {"total",  tip->total},
    });
}

/// Stratum mining configuration — tuneable from CLI, YAML, or API.
// Hoisted to core::stratum (see core/stratum_types.hpp). Alias kept here
// so existing references to `core::StratumConfig` resolve transparently.
using StratumConfig = core::stratum::StratumConfig;

/// Mining interface that provides RPC methods for miners.
///
/// Implements `core::stratum::IWorkSource` so the same `core::StratumServer`
/// can drive both LTC's `MiningInterface` and BTC's `btc::stratum::
/// BTCWorkSource`. The IWorkSource methods on this class are annotated
/// `override`. See `core/stratum_work_source.hpp` for the contract.
class MiningInterface : public jsonrpccxx::JsonRpc2Server,
                        public core::stratum::IWorkSource
{
public:
    MiningInterface(bool testnet = false, std::shared_ptr<IMiningNode> node = nullptr, Blockchain blockchain = Blockchain::LITECOIN);
    ~MiningInterface();

    /// Stop and join the background threads (the PPLNS pre-computation, the
    /// graph-view seed). Their work runs the owner's callbacks: the owner
    /// calls this before those go away (main_ltc's ordered shutdown). Also
    /// run by the destructor; idempotent. Drains the block relays first
    /// (drain_block_relays).
    void stop_background();

    /// The threads relaying a block taken on an embedded node: none starts
    /// from here on; waits up to `limit` for the P2P relay of those running,
    /// then joins them (core/block_relays.hpp). An RPC submit result that
    /// comes later is not logged. False, logged, when a P2P relay is still
    /// running at the limit. Idempotent.
    bool drain_block_relays(std::chrono::milliseconds limit = BlockRelays::kDrainLimit);

    // Core mining methods that miners expect
    nlohmann::json getwork(const std::string& request_id = "");
    nlohmann::json submitwork(const std::string& nonce, const std::string& header, const std::string& mix, const std::string& request_id = "");
    // params [{"chain": "<aux symbol>"}] (e.g. "DOGE"): the merged chain's
    // current block template instead (MergedMiningManager::aux_template_json),
    // read-only, for local cross-checks; over JSON-RPC only to a direct local
    // request (t_direct_local_request). Any other chain: the node's own.
    nlohmann::json getblocktemplate(const nlohmann::json& params = nlohmann::json::array(), const std::string& request_id = "");
    // Set by the HTTP session around a JSON-RPC call from a direct local
    // client (loopback, no proxy headers).
    // Inline with its constant initializer: every TU accesses it directly,
    // with no thread_local wrapper (_ZTW/_ZTH). Through the wrapper, GCC 13's
    // -fsanitize=null check read the flags of an `add x@gottpoff(%rip)` that
    // ld relaxes to a flagless `lea`, and UBSan reported a store to null.
    inline static thread_local bool t_direct_local_request = false;
    // The aux chain a getblocktemplate params names, if not the node's own.
    std::optional<std::string> aux_template_chain(const nlohmann::json& params) const;
    // `solved_header_hex`: the 80-byte header (hex) whose proof of work the
    // caller has verified (mining_submit). With no daemon to judge the block
    // (embedded node), any other header is checked first (block_work_ok).
    nlohmann::json submitblock(const std::string& hex_data, const std::string& request_id = "",
                               const std::string& solved_header_hex = "");

    // Whether an 80-byte block header meets the network's proof-of-work target:
    // the cached template's, when the header is built on the template's parent;
    // else four times that target, the most one retarget moves it. False with
    // no template to take the bits from.
    bool block_work_ok(const std::vector<unsigned char>& header80) const;

    // Recent-won-block dedup (#886). Keyed on the BLOCK HASH (SHA256d of the
    // 80-byte header), NOT the prev-hash: many distinct valid blocks share one
    // prev, so a prev-hash key drops real winnable blocks. Membership is
    // recorded ONLY on a SUCCESSFUL submit, so a failed submit leaves the block
    // eligible for resubmission by the next share. Bounded FIFO, own mutex
    // (mining_submit runs on many stratum session threads). Public for KATs.
    bool already_submitted_block(const uint256& block_hash) const;
    void mark_block_submitted(const uint256& block_hash);
    
    // Pool stats and info methods
    nlohmann::json getinfo(const std::string& request_id = "");
    nlohmann::json getstats(const std::string& request_id = "");
    nlohmann::json getpeerinfo(const std::string& request_id = "");

    // p2pool-compatible REST endpoints (return plain JSON, not JSON-RPC)
    nlohmann::json rest_local_rate();
    nlohmann::json rest_global_rate();
    nlohmann::json rest_current_payouts();
    nlohmann::json rest_users();
    nlohmann::json rest_fee();
    nlohmann::json rest_recent_blocks();
    /// /recent_blocks as of `now` (the first row's pool luck includes the
    /// open round up to there).
    nlohmann::json rest_recent_blocks_at(double now);
    // GET /found_block/<hash> (#946): one row in the /recent_blocks shape, or
    // JSON null when the hash is not a recorded found block (route answers 404).
    nlohmann::json rest_found_block(const std::string& hash);
    // Coin-generic block-explorer URL prefix (block deep link, DASH first-class).
    // Honors an operator custom explorer, else the per-coin default; empty when
    // the coin is unknown so callers emit null rather than a wrong-coin link.
    std::string block_explorer_prefix() const;
    // Block page of the node's bundled explorer (explorer/explorer.py
    // /block?q=<hash|height>) under the explorer URL, default "/explorer".
    // "" when the explorer is disabled.
    std::string own_explorer_block_prefix() const;

    // THE checkpoint endpoints
    nlohmann::json rest_checkpoint();    // latest verified checkpoint
    nlohmann::json rest_checkpoints();   // all checkpoints

    // Current work state for THE checkpoint creation
    struct CurrentTheState {
        uint256 the_state_root;
        uint32_t sharechain_height{0};
        uint16_t miner_count{0};
        double pool_hashrate{0};
    };
    CurrentTheState get_current_work() const {
        CurrentTheState s;
        s.the_state_root = m_cached_the_state_root;
        s.sharechain_height = m_cached_sharechain_height;
        s.miner_count = m_cached_miner_count;
        s.pool_hashrate = m_cached_pool_hashrate;
        return s;
    }

    // THE checkpoint management
    using checkpoint_store_fn_t = std::function<nlohmann::json()>;                  // get latest
    using checkpoints_all_fn_t = std::function<nlohmann::json()>;                   // get all
    using checkpoint_verify_fn_t = std::function<bool(const uint256&, uint32_t)>;   // verify state_root
    using checkpoint_create_fn_t = std::function<void(const std::string& chain, uint64_t height,
                                                       const std::string& hash, uint64_t ts)>;
    void set_checkpoint_fns(checkpoint_store_fn_t latest, checkpoints_all_fn_t all_fn,
                            checkpoint_verify_fn_t verify_fn,
                            checkpoint_create_fn_t create_fn = {}) {
        m_checkpoint_latest_fn = std::move(latest);
        m_checkpoints_all_fn = std::move(all_fn);
        m_checkpoint_verify_fn = std::move(verify_fn);
        m_checkpoint_create_fn = std::move(create_fn);
    }

    // Monitoring endpoints for Qt control panel
    nlohmann::json rest_uptime();
    nlohmann::json rest_connected_miners();
    // reveal_ips: raw miner IPs only for a direct local viewer (#1985);
    // otherwise each address is a core::mask_ip_endpoint() token.
    nlohmann::json rest_stratum_stats(bool reveal_ips = false);
    nlohmann::json rest_miner_thresholds();
    nlohmann::json rest_global_stats();
    nlohmann::json rest_sharechain_stats();
    nlohmann::json rest_sharechain_window();
    // Returns cached+serialized window JSON string (for ETag/cache layer)
    std::pair<std::string, std::string> get_cached_window_response(); // {json_body, etag}
    nlohmann::json rest_sharechain_tip();
    // Typed accessor for internal consumers.  Preferred over
    // rest_sharechain_tip() inside the server — no stringly-typed field
    // lookups, and the optional forces the caller to handle "no tip".
    std::optional<SharechainTip> get_sharechain_tip();
    /// The tip feed's answer, read past the HTTP cache: get_sharechain_tip()
    /// on the main thread stores its answer for /sharechain/tip, this stores
    /// nothing. Main thread only (the feed reads the tracker).
    std::optional<SharechainTip> sharechain_tip_uncached() {
        if (!m_sharechain_tip_fn_raw)
            return std::nullopt;
        return m_sharechain_tip_fn_raw();
    }
    /// A tip without a hash is the answer for a busy sharechain (the LTC /
    /// DASH feeds' tracker try-lock miss; the other tip-driven feeds then
    /// answer {}). No tip at all is an empty sharechain, not a busy one.
    static bool tip_is_busy(const std::optional<SharechainTip>& tip) {
        return tip && tip->hash.empty();
    }
    /// The busy probe. It leaves every HTTP cache as it is: a probe that
    /// stored its answer would publish the hashless tip on /sharechain/tip.
    bool tip_feed_busy() { return tip_is_busy(sharechain_tip_uncached()); }
    nlohmann::json rest_sharechain_delta(const std::string& since_hash);

    // p2pool-compatible legacy REST endpoints (enable original p2pool dashboards)
    nlohmann::json rest_local_stats();
    // Samples the best share hash at now_steady_s and answers whether the
    // share chain moved within kShareChainLiveWindowS. True when no
    // best-share provider is wired (the pool rate alone decides then).
    bool observe_share_chain_live(int64_t now_steady_s);
    nlohmann::json rest_p2pool_global_stats();
    nlohmann::json rest_web_version();
    nlohmann::json rest_web_currency_info();
    nlohmann::json rest_payout_addr();
    nlohmann::json rest_payout_addrs();
    nlohmann::json rest_web_best_share_hash();
    nlohmann::json rest_sync_status();
    bool is_node_ready();  // true when dashboard data is fully available

    // Additional p2pool-compatible REST endpoints (peer network, stale rates, mining details)
    nlohmann::json rest_rate();                     // /rate — pool hashrate (single number)
    nlohmann::json rest_difficulty();               // /difficulty — share difficulty (single number)
    nlohmann::json rest_user_stales();              // /user_stales — per-user stale proportions
    // reveal_ips on the peer views below: incoming peer addresses are raw only
    // for a direct local viewer (#1985); outgoing peers are shown as before.
    // /peer_addresses drops incoming peers instead of masking them.
    std::string    rest_peer_addresses(bool reveal_ips = false);  // /peer_addresses — space-separated peer list (text)
    nlohmann::json rest_peer_versions(bool reveal_ips = false);      // /peer_versions — p2pool version per peer
    nlohmann::json rest_peer_txpool_sizes(bool reveal_ips = false);  // /peer_txpool_sizes — txpool size per peer
    nlohmann::json rest_peer_list(bool reveal_ips = false);          // /peer_list — detailed peer list [{address,version,incoming,uptime,...}]
    nlohmann::json rest_pings(bool reveal_ips = false);              // /pings — ping latency per peer (stub)
    nlohmann::json rest_stale_rates();              // /stale_rates — {good,orphan,dead} rate breakdown
    nlohmann::json rest_node_info();                // /node_info — {external_ip,worker_port,p2p_port,network,symbol}
    nlohmann::json rest_luck_stats();               // /luck_stats — pool luck statistics
    /// /luck_stats as of `now` (unix seconds): the open round and the period
    /// windows end there. rest_luck_stats() is this at the wall clock.
    nlohmann::json rest_luck_stats_at(double now);
    nlohmann::json rest_stratum_security();         // /stratum_security — DDoS detection metrics (stub)
    nlohmann::json rest_miner_stats(const std::string& address);  // /miner_stats/<addr> — detailed per-miner stats
    nlohmann::json rest_best_share();               // /best_share — node-wide best share (BitAxe style)
    nlohmann::json rest_miner_payouts(const std::string& address); // /miner_payouts/<addr> — payout history per miner
    nlohmann::json rest_merged_miner_payouts(const std::string& address); // /merged_miner_payouts/<addr> — merged (aux) blocks per miner
    nlohmann::json rest_version_signaling(const nlohmann::json* cached_sc = nullptr); // /version_signaling — V36 version tracking
    nlohmann::json rest_v36_status();                // /v36_status — V36 diagnostic
    nlohmann::json rest_patron_sendmany(const std::string& total); // /patron_sendmany/<total> — sendmany text
    nlohmann::json rest_tracker_debug();             // /tracker_debug — debug sharechain info

    // Merged mining endpoints
    // /merged_stats — merged mining statistics. reveal_ips: networks.<SYM>
    // carries "rpc_host" (the merged daemon's configured host name or IP)
    // only for a direct local viewer; for any other viewer the key is absent.
    // The default is the view without it.
    nlohmann::json rest_merged_stats(bool reveal_ips = false);
    nlohmann::json rest_current_merged_payouts();    // /current_merged_payouts — cached wrapper (legacy shape)
    nlohmann::json rest_pplns_current();             // /pplns/current — spec §5.1 shape
    nlohmann::json rest_pplns_miner(const std::string& address);  // /pplns/miner/<addr> — spec §5.2
    nlohmann::json compute_current_merged_payouts(); // full computation (main thread only)
    // Cold-cache fallback: wrap the live /current_payouts seam in the merged
    // {addr:{amount,merged:[]}} shape WITHOUT touching the main-thread-owned
    // m_cached_merged_payouts. Lets lanes that never run the tip cache pump
    // (e.g. bip110 — MI stratum off, no fire_share_tip_refresh) still serve
    // populated /current_merged_payouts + /pplns/current. Returns {} when the
    // primary seam itself is empty. Safe on any thread (no merged-child walk,
    // no mm_manager access). See rest_current_merged_payouts.
    nlohmann::json wrap_primary_payouts_as_merged();
    nlohmann::json rest_recent_merged_blocks();      // /recent_merged_blocks — recent merged blocks
    nlohmann::json rest_all_merged_blocks();         // /all_merged_blocks — all merged blocks
    nlohmann::json rest_discovered_merged_blocks();  // /discovered_merged_blocks — merged block proofs
    // /broadcaster_status — parent chain broadcaster, and
    // /merged_broadcaster_status — merged broadcaster. reveal_ips: raw coin
    // peer addresses only for a direct local viewer; otherwise every peer row
    // goes through core::mask_coin_peer_rows(). The default is the masked view.
    nlohmann::json rest_broadcaster_status(bool reveal_ips = false);
    nlohmann::json rest_merged_broadcaster_status(bool reveal_ips = false);
    nlohmann::json rest_network_difficulty();         // /network_difficulty — historical network diff
    /// /network_difficulty?period=hour|day|week|month|year (#1142 item 11,
    /// p2pool-dash web.py get_network_difficulty_samples parity). An empty
    /// period keeps the legacy whole-history answer above.
    nlohmann::json rest_network_difficulty(const std::string& period);
    /// Pure windowing used by the period overload: samples are (ts, diff)
    /// oldest-first. Unknown period reads as "day". Anchors the window start
    /// with the last pre-window sample, appends the live diff at `now`,
    /// downsamples long windows, and interpolates a sparse window to a fixed
    /// point count. Display-only.
    static nlohmann::json window_network_difficulty(
        const std::vector<std::pair<double, double>>& samples,
        double now, const std::string& period, double current_diff);

    // /web/ sub-endpoints (share chain inspection)
    nlohmann::json rest_web_heads();                 // /web/heads
    nlohmann::json rest_web_verified_heads();        // /web/verified_heads
    nlohmann::json rest_web_tails();                 // /web/tails
    nlohmann::json rest_web_verified_tails();        // /web/verified_tails
    nlohmann::json rest_web_my_share_hashes();       // /web/my_share_hashes
    nlohmann::json rest_web_my_share_hashes50();     // /web/my_share_hashes50
    nlohmann::json rest_web_share(const std::string& hash); // /web/share/<hash>
    nlohmann::json rest_web_payout_address(const std::string& hash); // /web/payout_address/<hash>
    nlohmann::json rest_web_log_json();              // /web/log — JSON array (p2pool stat_log format)
    nlohmann::json rest_web_graph_data(const std::string& source, const std::string& view); // /web/graph_data/<source>/<view>

    // Log endpoints for Qt PageLogs — read directly from debug.log
    std::string rest_web_log();
    std::string rest_logs_export(const std::string& scope, int64_t from_ts, int64_t to_ts, const std::string& format);

    // WHO FOUND THE BLOCK. Three states, not two: a coin lane that has not
    // been taught to label its call sites must say so, not inherit a default
    // that reads as a claim. A two-valued bool defaulting to "not us" would
    // make every LTC/DGB/BTC/BCH block announce a sharechain peer as its
    // finder — the same false certainty this whole field exists to retire.
    // Ordering is deliberate: the values increase with how much is known, so
    // an enrichment pass can only ever raise the record (see the merge in
    // record_found_block), never quietly downgrade a known finder.
    enum class BlockAuthorship : uint8_t {
        unknown         = 0,  // this coin lane does not label its call sites
        sharechain_peer = 1,  // another node's template won
        this_node       = 2,  // we built the template and dispatched it
    };

    // Track a found block for the /recent_blocks endpoint.
    // Extended overload captures dashboard-enriched fields at record time.
    void record_found_block(uint64_t height, const uint256& hash, uint64_t ts = 0,
                            const std::string& chain = "LTC",
                            const std::string& miner = "",
                            const std::string& share_hash = "",
                            double network_difficulty = 0,
                            double share_difficulty = 0,
                            double pool_hashrate = 0,
                            uint64_t subsidy = 0,
                            // WHO FOUND IT — set at the call site that knows.
                            // `this_node` from the local won-block dispatch;
                            // `sharechain_peer` from the gossiped-share path
                            // (another node's template won, so nothing this
                            // node pins or serves is in it). A coin lane that
                            // has not labelled its sites leaves `unknown`,
                            // which reports as unknown and never as a claim.
                            BlockAuthorship authorship =
                                BlockAuthorship::unknown,
                            // The height is the block's OWN: its coinbase
                            // BIP34 push, or the header chain's height of its
                            // prev + 1 -- not a template or sharechain value.
                            // Such a height corrects a stored one it
                            // contradicts (a pre-fix LTC peer row holds the
                            // share absheight); any other only fills a 0.
                            bool height_from_block = false);
    
    // Boundary types hoisted to core::stratum (see core/stratum_types.hpp).
    // Aliases kept here so existing references like `MiningInterface::JobSnapshot`
    // continue to resolve. Not needed for IWorkSource extraction itself —
    // these are convenience aliases for the existing call sites.
    using RefHashResult = core::stratum::RefHashResult;
    using JobSnapshot   = core::stratum::JobSnapshot;
    nlohmann::json mining_subscribe(const std::string& user_agent = "", const std::string& request_id = "");
    nlohmann::json mining_authorize(const std::string& username, const std::string& password, const std::string& request_id = "");
    nlohmann::json mining_submit(const std::string& username, const std::string& job_id, const std::string& extranonce1, const std::string& extranonce2, const std::string& ntime, const std::string& nonce, const std::string& request_id = "",
        const std::map<uint32_t, std::vector<unsigned char>>& merged_addresses = {},
        const JobSnapshot* job = nullptr) override;

    // Enhanced coinbase and validation methods
    nlohmann::json validate_address(const std::string& address);
    nlohmann::json build_coinbase(const nlohmann::json& params);
    nlohmann::json validate_coinbase(const std::string& coinbase_hex);
    nlohmann::json getblockcandidate(const nlohmann::json& params = nlohmann::json::object());

    // Address validation
    bool is_valid_address(const std::string& address) const;
    
    // Get current blockchain and network configuration
    Blockchain get_blockchain() const { return m_blockchain; }
    Network get_network() const { return m_testnet ? Network::TESTNET : Network::MAINNET; }
    
    // Access to address validator (for Stratum sessions)
    const BlockchainAddressValidator& get_address_validator() const { return m_address_validator; }
    
    // Access to payout manager (for Stratum sessions)
    c2pool::payout::PayoutManager* get_payout_manager() const { return m_payout_manager.get(); }
    
    // Difficulty calculation utilities
    double calculate_share_difficulty(const std::string& job_id, const std::string& extranonce1,
                                     const std::string& extranonce2, 
                                     const std::string& ntime, const std::string& nonce) const;
    double calculate_share_difficulty(const std::string& coinb1, const std::string& coinb2,
                                     const std::string& extranonce1, const std::string& extranonce2,
                                     const std::string& ntime, const std::string& nonce) const;

    // Fully self-contained difficulty calculation: all template data passed in.
    // Does NOT acquire m_work_mutex — safe to call from any thread.
    // pow_out (optional): receives the 80-byte header hashed and its scrypt
    // digest (not valid when the header could not be built).
    static double calculate_share_difficulty(
        const std::string& coinb1, const std::string& coinb2,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        uint32_t version, const std::string& prevhash_hex,
        const std::string& nbits_hex,
        const std::vector<std::string>& merkle_branches,
        core::stratum::SharePow* pow_out = nullptr);

    /// Scrypt computations over a block header in this file's code, since
    /// process start: the KAT seam that counts the submit path's hashes.
    static uint64_t header_scrypt_count();

    /// IWorkSource virtual override: LTC uses scrypt, so delegate to the
    /// existing scrypt-based static `calculate_share_difficulty` directly.
    /// (BTC's BTCWorkSource overrides with a SHA256d implementation.)
    double compute_share_difficulty(
        const std::string& coinb1, const std::string& coinb2,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        uint32_t version, const std::string& prevhash_hex,
        const std::string& nbits_hex,
        const std::vector<std::string>& merkle_branches) const override
    {
        return calculate_share_difficulty(coinb1, coinb2, extranonce1, extranonce2,
                                          ntime, nonce, version, prevhash_hex,
                                          nbits_hex, merkle_branches);
    }

    /// The same, handing back the header and its scrypt digest, which the
    /// stratum session passes to mining_submit (JobSnapshot::gate_pow).
    double compute_share_difficulty_pow(
        const std::string& coinb1, const std::string& coinb2,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        uint32_t version, const std::string& prevhash_hex,
        const std::string& nbits_hex,
        const std::vector<std::string>& merkle_branches,
        core::stratum::SharePow& pow) const override
    {
        return calculate_share_difficulty(coinb1, coinb2, extranonce1, extranonce2,
                                          ntime, nonce, version, prevhash_hex,
                                          nbits_hex, merkle_branches, &pow);
    }

    // Hook: returns the best share hash from the share tracker (for prev_hash wiring)
    void set_best_share_hash_fn(std::function<uint256()> fn) { m_best_share_hash_fn = thread_safe_wrap(std::move(fn)); }
    std::function<uint256()> get_best_share_hash_fn() const override { return m_best_share_hash_fn; }

    // Hook: walk back from best_share to find nearest peer share for work template.
    // Ensures c2pool shares extend the main chain, not local forks.
    using find_peer_prev_fn_t = std::function<uint256(const uint256&)>;
    void set_find_peer_prev_fn(find_peer_prev_fn_t fn) { m_find_peer_prev_fn = std::move(fn); }
    find_peer_prev_fn_t get_find_peer_prev_fn() const { return m_find_peer_prev_fn; }

    // Hook: computes PPLNS expected payouts from the share tracker
    using pplns_fn_t = std::function<std::map<std::vector<unsigned char>, double>(
        const uint256& best_hash, const uint256& block_target,
        uint64_t subsidy, const std::vector<unsigned char>& donation_script)>;
    void set_pplns_fn(pplns_fn_t fn) { m_pplns_fn = thread_safe_wrap(std::move(fn)); }
    // Direct current-payouts source (#939). Coins whose payout set is NOT
    // derivable from the web coinbase-builder PPLNS cache (e.g. DASH, which
    // wires no set_payout_manager feed) inject it here; when set and non-empty
    // it is the authoritative source for /current_payouts. Unset -> unchanged
    // (cache, then PayoutManager fallback). Contract owned by the web layer;
    // the per-coin feed is wired by that coin's node (cross-steward).
    void set_current_payouts_fn(std::function<nlohmann::json()> fn) { m_current_payouts_fn = thread_safe_wrap(std::move(fn)); }

    // Hook: computes the p2pool ref_hash for a given coinbase scriptSig.
    // Returns (ref_hash, last_txout_nonce) pair.  The ref_hash depends on
    // the share tracker state (prev_share, absheight, abswork, etc.) and
    // the miner's payout address (implicit via existing connection state).
    // Called per-connection during work generation. `rate_key` is the key
    // whose local hash rate sizes the job's share target: the stratum
    // connection's login key (IWorkSource::build_connection_coinbase_for),
    // also on a job whose payout decide_job_payout gave to the node operator.
    using ref_hash_fn_t = std::function<RefHashResult(
        const uint256& prev_share_hash,
        const std::vector<unsigned char>& coinbase_scriptSig,
        const std::vector<unsigned char>& payout_script,
        const core::stratum::PayoutKey& rate_key,
        uint64_t subsidy, uint32_t bits, uint32_t timestamp,
        bool segwit_active, const std::string& witness_commitment_hex,
        const uint256& witness_root,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
        const std::vector<uint256>& merkle_branches,
        // The job's share donation (decide_job_payout: a split job); none:
        // the node's own. The ref_hash commits to the one the share carries.
        const std::optional<uint16_t>& share_donation,
        // The login's "/N" (IWorkSource::build_connection_coinbase_for
        // desired_share_difficulty); none: no "/N".
        const std::optional<double>& desired_share_difficulty)>;
    void set_ref_hash_fn(ref_hash_fn_t fn) { m_ref_hash_fn = std::move(fn); }

    // One share-version pair per job (pair mode: the three hooks of
    // set_pair_hooks set).
    // A job's share version, the version it votes for and the donation script
    // of that version are taken ONCE, at the start of the job build, and the
    // job's PPLNS split, V35 finder fee and ref_hash all use that one pair.
    // share_version is the job's effective version (the coin's own rules,
    // e.g. a flag day at the job's timestamp, already applied).
    struct JobSharePair {
        int64_t share_version{0};
        int64_t desired_version{0};
        std::vector<unsigned char> donation_script;
        bool operator==(const JobSharePair&) const = default;
    };
    // The pair for a job on `prev_share_hash` with header time `job_timestamp`
    // (the template's curtime, 0 when it has none: the value ref_hash_job_fn
    // gets). nullopt: no pair (the sharechain is busy); the job is held.
    using job_pair_fn_t = std::function<std::optional<JobSharePair>(
        const uint256& prev_share_hash, uint32_t job_timestamp)>;
    // pplns_fn_t for the given pair (its version's split, its donation script).
    using pplns_job_fn_t = std::function<std::map<std::vector<unsigned char>, double>(
        const JobSharePair& pair, const uint256& best_hash, const uint256& block_target,
        uint64_t subsidy)>;
    // ref_hash_fn_t for the given pair: the ref_hash commits to its version,
    // vote and donation, and RefHashResult carries them.
    using ref_hash_job_fn_t = std::function<RefHashResult(
        const JobSharePair& pair,
        const uint256& prev_share_hash,
        const std::vector<unsigned char>& coinbase_scriptSig,
        const std::vector<unsigned char>& payout_script,
        const core::stratum::PayoutKey& rate_key,
        uint64_t subsidy, uint32_t bits, uint32_t timestamp,
        bool segwit_active, const std::string& witness_commitment_hex,
        const uint256& witness_root,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
        const std::vector<uint256>& merkle_branches,
        const std::optional<uint16_t>& share_donation,
        const std::optional<double>& desired_share_difficulty)>;
    // The three are set together, at start-up, before work is served. With
    // one or two of them empty every job is held and refresh_work builds no
    // PPLNS split. job_pair_fn and ref_hash_job_fn run on the caller's thread
    // (each takes its own non-blocking tracker guard; job_pair_fn is called
    // with no MiningInterface mutex held); pplns_job_fn runs on the node's
    // io_context, as pplns_fn does.
    void set_pair_hooks(job_pair_fn_t job_pair_fn, pplns_job_fn_t pplns_job_fn,
                        ref_hash_job_fn_t ref_hash_job_fn)
    {
        m_job_pair_fn = std::move(job_pair_fn);
        m_pplns_job_fn = thread_safe_wrap(std::move(pplns_job_fn));
        m_ref_hash_job_fn = std::move(ref_hash_job_fn);
    }
    // How many of the three pair hooks are set: 0 (no pair mode), 3 (pair
    // mode), else a partial set.
    int pair_hook_count() const
    {
        return static_cast<int>(static_cast<bool>(m_job_pair_fn)) + static_cast<int>(static_cast<bool>(m_pplns_job_fn))
             + static_cast<int>(static_cast<bool>(m_ref_hash_job_fn));
    }

    // Atomically snapshot work-related fields under m_work_mutex.
    // Used by StratumSession to freeze consistent state matching the coinbase.
    // (Hoisted to core::stratum::WorkSnapshot — see core/stratum_types.hpp.)
    using WorkSnapshot = core::stratum::WorkSnapshot;

    // Build per-connection coinbase parts: computes ref_hash using the ref_hash callback,
    // then generates coinb1/coinb2 with full output set including OP_RETURN.
    // prev_share_hash is frozen at the caller and passed in to avoid race conditions.
    // Also returns work snapshot atomically (under same lock) to prevent race with refresh_work.
    // Returns (coinb1, coinb2) or empty strings if not possible.
    // Without a login key (callers that are no stratum connection) the share
    // target is sized by the payout's key.
    using CoinbaseResult = core::stratum::CoinbaseResult;
    CoinbaseResult build_connection_coinbase(
        const uint256& prev_share_hash,
        const std::string& extranonce1_hex,
        const std::vector<unsigned char>& payout_script,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs) const override;
    // The same for the stratum connection whose login key is `login_key`:
    // the share target is sized by the local rate of `login_key`, or by the
    // login's "/N" (`desired_share_difficulty`), and the shares carry
    // `share_donation` (decide_job_payout's; none: the node's).
    CoinbaseResult build_connection_coinbase_for(
        const core::stratum::PayoutKey& login_key,
        const uint256& prev_share_hash,
        const std::string& extranonce1_hex,
        const std::vector<unsigned char>& payout_script,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
        const std::optional<uint16_t>& share_donation = std::nullopt,
        const std::optional<double>& desired_share_difficulty = std::nullopt) const override;

    // Hook: called by mining_submit() pool path to create a share in the tracker.
    // All block template data needed by create_local_share() is passed through.
    struct ShareCreationParams {
        std::string miner_address;  // Stratum username (human-readable address)
        std::vector<unsigned char> payout_script;
        std::map<uint32_t, std::vector<unsigned char>> merged_addresses;
        uint32_t block_version{0};
        uint256  prev_block_hash;
        uint32_t timestamp{0};
        uint32_t bits{0};          // share chain target bits (share.m_bits)
        uint32_t block_bits{0};   // GBT block difficulty (min_header.m_bits in the 80-byte header)
        uint32_t nonce{0};
        std::vector<unsigned char> coinbase_scriptSig;  // BIP34 height + pool tag
        uint64_t subsidy{0};
        std::vector<uint256> merkle_branches;
        int stale_info{0};  // 0=none, 253=orphan, 254=doa
        bool segwit_active{false};
        std::string witness_commitment_hex;  // P2Pool witness commitment script hex
        uint256 witness_root;                // raw wtxid merkle root (for SegwitData)
        std::vector<unsigned char> full_coinbase_bytes;  // actual mined coinbase TX for hash_link
        std::vector<unsigned char> message_data;         // optional V36 authority message blob
        uint256 prev_share_hash;  // share chain tip at work-generation time

        // Frozen share fields from ref_hash_fn (template creation time).
        // These MUST match what was used to compute the ref_hash in the coinbase.
        // If create_local_share recomputes them from current tracker state,
        // they may differ → ref_hash mismatch → peer rejection.
        uint32_t frozen_absheight{0};
        uint128  frozen_abswork;
        uint256  frozen_far_share_hash;
        uint32_t frozen_max_bits{0};
        uint32_t frozen_bits{0};     // share target at template time
        uint32_t frozen_timestamp{0};
        uint256  frozen_merged_payout_hash;
        std::vector<uint256> frozen_merkle_branches;  // segwit txid_merkle_link branches at template time
        uint256  frozen_witness_root;                  // wtxid_merkle_root at template time
        std::vector<unsigned char> frozen_merged_coinbase_info;  // pre-serialized MergedCoinbaseEntry vector
        bool     has_frozen_fields{false};  // true if the above are valid

        // AutoRatchet share version (V35 or V36) — determined at template time
        int64_t  share_version{36};
        uint64_t desired_version{36};

        // The share's donation when its job set one (decide_job_payout: a
        // split job, core::kSplitShareDonation); none: the node's own
        // (--give-author). The ref_hash of the job committed to it.
        std::optional<uint16_t> share_donation;
    };
    /// Returns the hash of the share it minted, or a null hash when none was
    /// (#946: an own-find DOGE row names the share its submit produced).
    using create_share_fn_t = std::function<uint256(const ShareCreationParams& params)>;
    void set_create_share_fn(create_share_fn_t fn) { m_create_share_fn = std::move(fn); }

    // Operator-controlled V36 message blob to embed into locally created shares.
    // Empty means no message_data in locally produced shares.
    void set_operator_message_blob(const std::vector<unsigned char>& blob);
    std::vector<unsigned char> get_operator_message_blob() const;

    // Coinbase scriptSig customization (--coinbase-text)
    void set_coinbase_text(const std::string& text) { m_coinbase_text = text; }
    const std::string& get_coinbase_text() const { return m_coinbase_text; }

    // Load transition message blobs from a directory (*.hex files).
    // Decrypts and caches messages for display in the transition banner.
    void load_transition_blobs(const std::string& dir_path);

    // ── Featured developer-node banner (signed authority subtype 0x06) ──
    // Consensus-neutral service/presentation feature: freshest-wins over a
    // monotonic signed seq, replay-protected, persisted across restarts.
    // All ingestion is downstream of authority verification; deleting this
    // block cannot affect a single share, target, or payout.
    void set_featured_node_state_path(const std::string& path) { m_featured_node.set_path(path); }
    void load_featured_node_state() { m_featured_node.load(); }
    bool apply_featured_node_message(uint64_t seq, uint32_t timestamp,
                                     const std::string& payload_json,
                                     const std::string& signer_pubkey_hex) {
        return m_featured_node.apply(seq, timestamp, payload_json, signer_pubkey_hex);
    }
    // Verify (MAC+ECDSA+pinned-pubkey) an authority blob, then apply any
    // MSG_FEATURED_NODE messages it carries. Forged/unsigned/wrong-key/
    // tampered blobs are rejected here and never reach the seq comparator.
    void scan_blob_for_featured_node(const std::vector<unsigned char>& blob);
    nlohmann::json featured_node_json() const { return m_featured_node.emit(); }

    // Hook: expose decoded protocol messages (e.g. from current best share)
    // through API methods for dashboard/monitoring clients.
    using protocol_messages_fn_t = std::function<nlohmann::json()>;
    void set_protocol_messages_fn(protocol_messages_fn_t fn) { m_protocol_messages_fn = thread_safe_wrap(std::move(fn)); }

    // Integrated merged mining manager
    void set_merged_mining_manager(c2pool::merged::MergedMiningManager* mgr) { m_mm_manager = mgr; }
    c2pool::merged::MergedMiningManager* get_mm_manager() const { return m_mm_manager; }

    // Cached merged header info — built atomically with mm_commitment
    struct CachedMergedHeaderInfo {
        uint32_t chain_id{0};
        uint64_t coinbase_value{0};
        uint32_t block_height{0};
        std::vector<unsigned char> block_header;
        std::vector<uint256> coinbase_merkle_branches;
        std::vector<unsigned char> coinbase_script;
        std::string coinbase_hex;
        uint256 payout_basis;   // best share the merged payouts were split at (null: not sharechain)
    };
    const std::vector<CachedMergedHeaderInfo>& get_last_merged_header_infos() const { return m_last_merged_header_infos; }
    /// Jobs built without the merged block because its payouts were split at
    /// another best share than the job's prev share.
    uint64_t get_merged_basis_mismatch_jobs() const { return m_merged_basis_mismatch_jobs.load(); }
    double get_local_hashrate() const { return m_cached_pool_hashrate; }
    void set_local_hashrate(double hr) { m_cached_pool_hashrate = hr; }
    double get_network_difficulty() const { return m_network_difficulty.load(); }

    // SPV sync progress callback — returns {ltc_blocks, ltc_need, doge_blocks, doge_need}
    using spv_progress_fn_t = std::function<nlohmann::json()>;
    void set_spv_progress_fn(spv_progress_fn_t fn) { m_spv_progress_fn = std::move(fn); }

    // Coin peer sharing — returns verified LTC/DOGE peers for new node bootstrap.
    // Rate-limited per IP (6 req/min), returns random subset of tried peers.
    using coin_peers_fn_t = std::function<nlohmann::json()>;
    void set_coin_peers_fn(coin_peers_fn_t fn) { m_coin_peers_fn = std::move(fn); }
    // The coin peers this node uses now, per feed key:
    //   {"<coin>": {"connected": ["host:port", ...], "pinned": [...]}}
    // "connected": every coin peer connected now, inbound or outbound (on BCH
    // daemon.connected_peer() too); "pinned": the pinned and connect targets
    // (the local daemon, connect-only peers, --peer / --coin-daemon, and a
    // host-name pin as the IPs it resolved to). A feed key with no entry here
    // is served empty to a viewer that is not direct local.
    void set_coin_peers_in_use_fn(coin_peers_fn_t fn) { m_coin_peers_in_use_fn = std::move(fn); }
    // /api/coin_peers, also the HTTP peer-seed feed other c2pool nodes fetch
    // (CoinPeerManager::http_fetch_coin_peers). reveal_ips (a direct local
    // viewer): the lane's feed as it is. Any other viewer:
    // core::coin_peer_seeds_for_remote_viewer() of the feed and the in-use
    // sets; with no in-use hook wired, a hook that throws or one that returns
    // no object, every list is empty. The default is the filtered view.
    nlohmann::json rest_coin_peers(const std::string& remote_ip, bool reveal_ips = false);

    // D0.3 per-coin stats seam + D0.2 auto-detect. node_topology_fn, when set
    // by the wiring layer, feeds the real per-coin embedded-daemon topology
    // (coin label, embedded/has_rpc/synced, peers, hashrate). When unset,
    // rest_node_topology() auto-detects the node's real coin set from the live
    // coin-peer map + m_blockchain -- never a hardcoded {ltc,doge} shape.
    using node_topology_fn_t = std::function<nlohmann::json()>;
    void set_node_topology_fn(node_topology_fn_t fn) { m_node_topology_fn = std::move(fn); }
    nlohmann::json rest_node_topology();              // /api/node_topology

    // Embedded ORACLE-SHADOW validator stats seam (/embedded_oracle). When set
    // by a wiring layer (main_dash.cpp), returns the per-block dashd cross-check
    // coverage ledger + objective GRADUATION verdict. OBSERVE-only reporting;
    // touches no serving/consensus state. Unset -> a {mode:disabled} shape.
    using embedded_oracle_fn_t = std::function<nlohmann::json()>;
    void set_embedded_oracle_fn(embedded_oracle_fn_t fn) { m_embedded_oracle_fn = thread_safe_wrap(std::move(fn)); }
    nlohmann::json rest_embedded_oracle();            // /embedded_oracle

    // ── /embedded_template — READ-ONLY snapshot of the LAST embedded template
    // this node SERVED to miners (height/coinbase/txs[txid,raw,fee]/cbtx/
    // superblock-placeholder + the served stratum merkle_branch). Serialized on
    // request only, touches no serving/consensus state, zero cost when unpolled.
    // Bound by the coin target (main_dash.cpp) to DASHWorkSource::
    // embedded_template_json(). Unset -> a {state:unavailable} shape.
    using embedded_template_fn_t = std::function<nlohmann::json()>;
    void set_embedded_template_fn(embedded_template_fn_t fn) { m_embedded_template_fn = thread_safe_wrap(std::move(fn)); }
    nlohmann::json rest_embedded_template();          // /embedded_template

    // ── /mempool_entry?txid=HEX — READ-ONLY diagnosis of one mempool entry
    // (fee-parity shadow tooling): in pool or not, when it arrived, whether
    // its fee is known and fold-proven (the template selector's gate), and the
    // first input no coin source could price. Direct-local only. The coin
    // target binds it (main_dash.cpp); it runs on the producer thread.
    using mempool_entry_fn_t = std::function<nlohmann::json(std::string)>;
    void set_mempool_entry_fn(mempool_entry_fn_t fn) { m_mempool_entry_fn = thread_safe_wrap(std::move(fn)); }
    bool has_mempool_entry_fn() const { return static_cast<bool>(m_mempool_entry_fn); }
    nlohmann::json rest_mempool_entry(const std::string& txid_hex);   // /mempool_entry

    // ── Control-plane M1 (SAFE half): READ-ONLY resolved-config + catalog
    // schema, served over the existing web server via the same set-fn injection
    // pattern as /embedded_template. Both are pure reads of compiled-in /
    // startup-resolved data (no node-state coupling, no locks). The two GETs
    // are loopback-gated in http_session.cpp (like /api/admin/*); a main that
    // does not install the fns leaves the endpoints unwired -> 404 (harmless).
    // POST /api/config/apply is answered with an unconditional 503 in
    // http_session.cpp — runtime mutation is operator-gated and NOT armed here.
    using config_json_fn_t = std::function<nlohmann::json()>;
    void set_config_fns(config_json_fn_t config_fn, config_json_fn_t schema_fn) {
        m_config_fn        = thread_safe_wrap(std::move(config_fn));
        m_config_schema_fn = thread_safe_wrap(std::move(schema_fn));
    }
    bool has_config_fns() const { return static_cast<bool>(m_config_fn)
                                      && static_cast<bool>(m_config_schema_fn); }
    nlohmann::json rest_config();          // GET /api/config
    nlohmann::json rest_config_schema();   // GET /api/config/schema

    // Slice A (#157): the LIVE apply path for POST /api/config/apply. Takes the
    // raw request body and returns a JSON response that carries an
    // "http_status" hint the HTTP layer maps to the wire status. UNWIRED by
    // default: no main installs it, so the POST route stays 503 {"armed":false}
    // (dormant). A main/test that wants the live gated apply installs a fn that
    // routes through config_endpoint::apply_config (control token + two-phase
    // money nonce + AddressValidator + tripwire). Never wired in production
    // without an operator arming the control token.
    using config_apply_fn_t = std::function<nlohmann::json(const std::string& body)>;
    void set_config_apply_fn(config_apply_fn_t fn) { m_config_apply_fn = thread_safe_wrap(std::move(fn)); }
    bool has_config_apply_fn() const { return static_cast<bool>(m_config_apply_fn); }
    nlohmann::json rest_config_apply(const std::string& body);  // POST /api/config/apply

    // Slice B (#157): POST /api/tx-inject/submit -- hand a raw consensus tx to
    // the armed M1 inject gate (NodeCoinState::submit_inject). Wrapped in
    // thread_safe_wrap so the submit runs on the node io_context (the same
    // strand the node runs on), never on the WEB thread -- submit_inject /
    // m_inject_pool are IO-thread-confined (no locks). UNWIRED by default: no
    // main installs it, so the POST route stays 503 {"armed":false}. When
    // wired, submit_inject itself refuses ("inject-disabled") while the
    // --embedded-tx-inject arm is OFF, so a disarmed node never injects. It
    // NEVER touches coinbase/subsidy/PPLNS/payee -- an inject is an ordinary
    // block-body tx (a 0-fee inject adds 0 to fees).
    using tx_inject_submit_fn_t = std::function<nlohmann::json(const std::string& body)>;
    void set_tx_inject_submit_fn(tx_inject_submit_fn_t fn) { m_tx_inject_submit_fn = thread_safe_wrap(std::move(fn)); }
    bool has_tx_inject_submit_fn() const { return static_cast<bool>(m_tx_inject_submit_fn); }
    nlohmann::json rest_tx_inject_submit(const std::string& body);  // POST /api/tx-inject/submit

    // POST /api/tx-inject/validate (c2wallet Scan & Plan, N3): the dry run of
    // the submit — same body, same control-token rule, same io-thread
    // marshalling (thread_safe_wrap) — answered without admitting anything
    // (NodeCoinState::validate_inject). UNWIRED by default: 503.
    using tx_inject_validate_fn_t = std::function<nlohmann::json(const std::string& body)>;
    void set_tx_inject_validate_fn(tx_inject_validate_fn_t fn) { m_tx_inject_validate_fn = thread_safe_wrap(std::move(fn)); }
    bool has_tx_inject_validate_fn() const { return static_cast<bool>(m_tx_inject_validate_fn); }
    nlohmann::json rest_tx_inject_validate(const std::string& body);  // POST /api/tx-inject/validate

    // GET /api/utxo/scan (c2wallet Scan & Plan, N1): a read-only scan of the
    // coin's full UTXO set for a few scripts. The fn takes the raw query
    // string and answers the reply JSON with an "http_status" hint; `cancel`
    // turns true when the scan must stop (shutdown). It runs on a DEDICATED
    // scan thread owned here — never on the node io thread (a multi-second
    // pass there would delay block connection and template serving) and
    // never through thread_safe_wrap (its 10 s dispatch timeout cannot carry
    // a multi-million-row pass). rest_utxo_scan waits for it up to the scan
    // timeout (120 s, then 504 utxo-scan-timeout; the pass still finishes and
    // its result is dropped). One scan at a time (409 utxo-scan-busy) and one
    // started per kUtxoScanMinInterval (429 utxo-scan-rate); a reply without
    // "scanned" (refused before the pass: bad request, set not serving) does
    // not use the interval. UNWIRED by default: the route answers 404.
    using utxo_scan_fn_t = std::function<nlohmann::json(const std::string& query,
                                                        const std::atomic<bool>& cancel)>;
    static constexpr std::chrono::seconds kUtxoScanMinInterval{10};
    void set_utxo_scan_fn(utxo_scan_fn_t fn);
    bool has_utxo_scan_fn() const;
    nlohmann::json rest_utxo_scan(const std::string& query);   // GET /api/utxo/scan
    /// Refuse new scans, cancel a running one and join the scan thread
    /// (idempotent; the destructor calls it).
    void stop_utxo_scan();
    /// The wait cap of rest_utxo_scan (tests shorten it).
    void set_utxo_scan_timeout(std::chrono::milliseconds t);

    // Sharechain stats callback — returns live tracker data for the /sharechain/stats endpoint
    using sharechain_stats_fn_t = std::function<nlohmann::json()>;
    void set_sharechain_stats_fn(sharechain_stats_fn_t fn) { m_sharechain_stats_fn = thread_safe_wrap(std::move(fn)); }

    // Sharechain window callback — returns per-share data for the defragmenter grid
    using sharechain_window_fn_t = std::function<nlohmann::json()>;
    void set_sharechain_window_fn(sharechain_window_fn_t fn) { m_sharechain_window_fn = thread_safe_wrap(std::move(fn)); }

    // Sharechain tip callback — strongly-typed "maybe no tip yet".
    // Returning std::nullopt is the explicit, compile-enforced signal for
    // "sharechain empty, bootstrap in progress"; CacheEntry's default
    // value for this type is also std::nullopt, so the pre-first-refresh
    // race window produces a safe absent state instead of a null JSON
    // that would explode in a downstream `.value()` call.
    using sharechain_tip_fn_t = std::function<std::optional<SharechainTip>()>;
    void set_sharechain_tip_fn(sharechain_tip_fn_t fn) {
        m_sharechain_tip_fn_raw = fn;     // raw copy for the main-thread busy probe
        m_sharechain_tip_fn = thread_safe_wrap(std::move(fn));
    }

    // Sharechain delta callback — returns shares newer than given hash
    using sharechain_delta_fn_t = std::function<nlohmann::json(const std::string&)>;
    void set_sharechain_delta_fn(sharechain_delta_fn_t fn) {
        m_sharechain_delta_fn_raw = fn;   // raw copy for main-thread precompute
        m_sharechain_delta_fn = thread_safe_wrap(std::move(fn));
    }

    // Individual share lookup — returns full p2pool-compatible share JSON by hash
    using share_lookup_fn_t = std::function<nlohmann::json(const std::string&)>;
    void set_share_lookup_fn(share_lookup_fn_t fn) { m_share_lookup_fn = thread_safe_wrap(std::move(fn)); }

    // Network difficulty callback — invoked from refresh_work() with real value
    using network_difficulty_fn_t = std::function<void(double)>;
    void set_on_network_difficulty(network_difficulty_fn_t fn) { m_on_network_difficulty_fn = std::move(fn); }
    
    // Payout management methods
    nlohmann::json getpayoutinfo(const std::string& request_id = "");
    nlohmann::json getminerstats(const std::string& request_id = "");
    nlohmann::json setmessageblob(const std::string& message_blob_hex, const std::string& request_id = "");
    nlohmann::json getmessageblob(const std::string& request_id = "");
    void set_pool_payout_address(const std::string& address);
    void set_pool_fee_percent(double fee_percent);
    // The author fee (--give-author) of the shares this node mints, kept as
    // the share's donation field: core::donation_percent_to_u16(pct); a
    // --redistribute split share carries its own (kSplitShareDonation,
    // author_fee.hpp:39). Display only: /local_stats author_fee_percent,
    // donation_percent and donation_proportion. Unset: 0.
    void set_author_fee_percent(double pct);

    // /local_stats pool-stats-site fields (p2pool forks' network_height,
    // payment_scheme, last_block_found, miner_count, min_payout_threshold).
    // The payout scheme this node runs: "PPLNS" (default), "SOLO" when all
    // of the coinbase goes to one address. The smallest payout the coinbase
    // carries, in the coin's base unit (CoinParams::dust_threshold); unset:
    // min_payout_threshold is null.
    void set_payment_scheme(std::string scheme) {
        std::lock_guard<std::mutex> lk(m_local_stats_meta_mutex);
        m_payment_scheme = std::move(scheme);
    }
    void set_min_payout_threshold_sat(uint64_t sat) {
        m_min_payout_threshold_sat.store(static_cast<int64_t>(sat), std::memory_order_relaxed);
    }

    // V36-compatible probabilistic node fee: at share creation time,
    // with probability fee%, the share's payout address is replaced with
    // the node operator's address.  This flows through PPLNS naturally.
    void set_node_fee(double percent, const std::vector<unsigned char>& script) {
        m_node_fee_percent = percent;
        m_node_fee_script  = script;
        m_pool_fee_percent = percent;  // keep /fee endpoint in sync
    }
    // String-based overload: converts Base58Check address to P2PKH scriptPubKey
    void set_node_fee_from_address(double percent, const std::string& address);
    // The merged scripts written into the operator's own shares (the node-fee
    // shares, and redistributed shares landing on the operator's key with no
    // merged address), per merged chain id: p2pool's --merged-operator-address
    // cascade (c2pool::merged::resolve_operator_merged_script). Empty: those
    // shares keep the merged addresses they had.
    void set_operator_merged_scripts(std::map<uint32_t, std::vector<unsigned char>> scripts) {
        m_operator_merged_scripts = std::move(scripts);
    }
    // --redistribute: the (hash160 hex, V36 pubkey type) a share without a
    // payout address a share can carry is given to (decide_job_payout).
    void set_redistribute_fn(std::function<std::pair<std::string, uint8_t>()> fn) {
        std::lock_guard<std::mutex> l(m_redistribute_mu);
        m_redistribute_fn = std::move(fn);
    }
    // --redistribute split: work the node cannot attribute to a payout
    // address (no usable login address, a payout a share cannot carry, the
    // job built before the login) pays the node owner and the donation half
    // and half. decide_job_payout gives such a job the owner's `script`
    // (P2PKH / P2SH / P2WPKH) with core::kSplitShareDonation as its shares'
    // donation, and, for every merged chain the job names no address for,
    // the owner's script there (`merged_scripts` by chain id, else the
    // owner's key converted: P2PKH and P2WPKH as P2PKH; a P2SH owner's key
    // is not converted, that chain's half goes to `merged_donation_script`).
    // It replaces set_redistribute_fn for those jobs. An empty or unusable
    // `script`, or a P2SH one without a merged donation script, turns it off
    // (returns false).
    bool set_split_owner(const std::vector<unsigned char>& script,
                         std::map<uint32_t, std::vector<unsigned char>> merged_scripts,
                         std::vector<unsigned char> merged_donation_script);
    bool has_split_owner() const {
        std::lock_guard<std::mutex> l(m_redistribute_mu);
        return !m_split_owner_script.empty();
    }
    // Donation script used by get_expected_payouts (p2pool protocol)
    void set_donation_script(const std::vector<unsigned char>& script) {
        m_donation_script = script;
    }
    const std::vector<unsigned char>& get_donation_script() const { return m_donation_script; }
    // Cached share version (v35/v36) — updated by PPLNS hook from AutoRatchet
    void set_cached_share_version(int64_t v) { m_cached_share_version = v; }
    int64_t get_cached_share_version() const { return m_cached_share_version; }
    // Native share version: the coin's genesis/minimum share version already
    // EQUALS the target (v36) — there is no lower predecessor, so there is no
    // crossing and no voting. Display-only flag consumed by rest_v36_status()
    // so the dashboard reports a truthful 'native' state instead of fabricating
    // a VOTING/V36->V36 crossing. bip110 mints v36 from genesis; DASH/LTC
    // crossed v35->v36 and leave this false to keep the real ratchet display.
    void set_native_share_version(bool v) { m_native_share_version = v; }
    bool get_native_share_version() const { return m_native_share_version; }
    // Local stratum hashrate (H/s) — set via callback from WebServer
    void set_stratum_hashrate_fn(std::function<double()> fn) { m_stratum_hashrate_fn = thread_safe_wrap(std::move(fn)); }
    double get_stratum_total_hashrate() const { return m_stratum_hashrate_fn ? m_stratum_hashrate_fn() : 0.0; }

    // Pool hashrate (H/s) — from P2P node's get_pool_attempts_per_second
    void set_pool_hashrate_fn(std::function<double()> fn) { m_pool_hashrate_fn = thread_safe_wrap(std::move(fn)); }
    /// Optional network hashrate (H/s) from the coin's own chain, e.g. chain
    /// work over a window (Dash Core getnetworkhashps). When it returns > 0 it
    /// replaces the tip-difficulty estimate (difficulty * 2^32 / 150) in
    /// /global_stats and /rate. Unset (every coin but DASH today) => unchanged.
    void set_network_hashrate_fn(std::function<double()> fn) { m_network_hashrate_fn = thread_safe_wrap(std::move(fn)); }

    // Bypass the is_node_ready() + has_work gating. Used by coin targets
    // (e.g. c2pool-dash) that drive their own work pipeline and don't rely
    // on WebServer's internal refresh_work()/m_cached_template. When true,
    // is_node_ready() returns true immediately and sync_status reports
    // has_work=true regardless of the cached template.
    void set_dashboard_always_ready(bool v) { m_dashboard_always_ready.store(v, std::memory_order_relaxed); }
    bool is_dashboard_always_ready() const { return m_dashboard_always_ready.load(std::memory_order_relaxed); }

    // Override the p2pool-compat protocol_version reported by /local_stats.
    // Default 3600 matches LTC/V36; Dash uses 1700.
    void set_protocol_version(int v) { m_protocol_version.store(v, std::memory_order_relaxed); }
    int  get_protocol_version() const { return m_protocol_version.load(std::memory_order_relaxed); }
    double get_pool_hashrate() const { return m_pool_hashrate_fn ? m_pool_hashrate_fn() : 0.0; }

    // Rate monitor stats for p2pool-style status (DOA%, time window)
    struct RateStats {
        double hashrate = 0;
        double effective_dt = 0;
        int total_datums = 0;
        int dead_datums = 0;
    };
    void set_stratum_rate_stats_fn(std::function<RateStats()> fn) { m_stratum_rate_stats_fn = thread_safe_wrap(std::move(fn)); }
    RateStats get_stratum_rate_stats() const { return m_stratum_rate_stats_fn ? m_stratum_rate_stats_fn() : RateStats{}; }

    // Per-user hashrate + dead-hashrate from the stratum RateMonitor (p2pool
    // get_local_rates, work.py:1965-1973). The stat-log graph series reads from
    // THIS, not per-session WorkerInfo.hashrate: the latter is refreshed only on
    // pseudoshare-accept and always carries dead=0, which flattened the local
    // hashrate history graph to zero on live prod (founding-bug class).
    using local_rates_fn_t = std::function<std::pair<
        std::unordered_map<std::string, double>,
        std::unordered_map<std::string, double>>()>;
    void set_local_rates_fn(local_rates_fn_t fn) { m_local_rates_fn = std::move(fn); }

    // Per-worker stratum registry provider (display only). On the LTC path the
    // dashboard's OWN core::StratumServer registers workers straight into
    // m_stratum_workers (register_stratum_worker). Coin targets that run their
    // own stratum acceptor bound to a separate IWorkSource (c2pool-dash ->
    // DASHWorkSource) leave m_stratum_workers empty; they wire THIS provider so
    // /local_stats + /stratum_stats read the live per-connection registry from
    // that acceptor. effective_stratum_workers() prefers the local registry and
    // falls back to this provider, so LTC behavior is byte-unchanged.
    void set_stratum_workers_fn(std::function<std::map<std::string, core::stratum::WorkerInfo>()> fn) {
        m_stratum_workers_fn = thread_safe_wrap(std::move(fn));
    }

    // Per-address sharechain evidence for the failback state (display only):
    // newest share per payout address minted on ANOTHER node, the same
    // snapshot the coin's alert relay reads (core/hashing_elsewhere.hpp). A
    // session that shared here, went silent, and whose address keeps hashing
    // through another node reads standby ("hashing elsewhere"), not stalled.
    // Unset: no evidence, states as before. Install before start(); the HTTP
    // thread reads the cached snapshot (the read runs on the main thread).
    using address_activity_fn_t = std::function<core::stratum::AddressActivity()>;
    void set_address_activity_fn(address_activity_fn_t fn) {
        m_address_activity_fn = thread_safe_wrap(std::move(fn));
    }

    // Live coin-template summary provider (display only; NEVER drives coinbase
    // or consensus). Coin targets that drive their own work pipeline
    // (c2pool-dash -> DASHWorkSource) leave WebServer's internal
    // refresh_work()/m_cached_template unpopulated, so block_value / masternode
    // payment split / network difficulty read 0 on /local_stats. They wire this
    // to expose the last-sourced template's coinbase value, payment split,
    // height and network difficulty. Unset on the LTC path (m_cached_template
    // is populated there), so LTC behavior is byte-unchanged.
    struct CoinWorkInfo {
        bool     valid = false;
        double   network_difficulty = 0.0;   // from template nbits
        uint64_t coinbase_value_sat = 0;      // "coinbasevalue"
        uint64_t payment_amount_sat = 0;      // masternode+treasury share
        uint64_t height = 0;                  // template height
        // TOTAL of every coinbase output that does NOT go to miners, in
        // template order: masternode payee + operator split + superblock +
        // the DIP-0027 platform OP_RETURN burn. Measured on the production node
        // (2026-08-05, DASH mainnet h=2516911): payment_amount_sat carried
        // only the MN payee (0.8298), so the dashboard's "miner" share read
        // 53% of the block when the ACCEPTED coinbase paid miners 25% -- the
        // 0.4979 platform burn was silently counted as miner money. 0 =
        // producer did not fill it; consumers then fall back to
        // payment_amount_sat (pre-existing behaviour, LTC unchanged).
        uint64_t payments_total_sat = 0;
        // Of payments_total_sat, the OP_RETURN burn portion (display split).
        uint64_t burn_sat = 0;
        // Wall-clock seconds since this template was sourced (0 = unknown).
        // A stale template renders as a legitimate-looking block_value; the
        // age is what lets the dashboard say "this number is N minutes old".
        int64_t  template_age_sec = -1;
        // TRUE when these values were PROJECTED from the header follower's
        // published tip + the pure subsidy formulas rather than read off a
        // sourced work template. Happens on a fully-daemonless zero-rig relay
        // where no stratum work demand ever built a template: the miner share
        // (subsidy/4) and MN split are exact, but there is no wall-clock age
        // and superblock/fee extras are not reflected. Surfaced as
        // block_value_basis so the card can label a projection honestly.
        bool     projected = false;
        // TRUE when `height` is a DASH governance superblock height. At such a
        // height the real coinbase ALSO pays the voted treasury budget as
        // extra outputs, but a daemonless node cannot know the voted total
        // (needs governance objects) — so coinbase_value_sat / payments here
        // EXCLUDE that lane. The miner share is unaffected (superblock payouts
        // come from the 20% carve-out already deducted from every block's
        // subsidy). Surfaced as block_value_superblock so the card can say the
        // treasury-payout lane is not reflected, WITHOUT fabricating an amount.
        bool     superblock = false;
    };
    void set_coin_work_fn(std::function<CoinWorkInfo()> fn) { m_coin_work_fn = thread_safe_wrap(std::move(fn)); }

    // Truthful RPC availability for coin targets whose daemon RPC is not
    // exposed through m_coin_node (c2pool-dash uses an external dashd NodeRPC
    // arm, not an ICoinNode). OR'd into the /api/node_topology has_rpc flag.
    void set_coin_rpc_available(bool v) { m_coin_rpc_available.store(v, std::memory_order_relaxed); }

    // Display-only override for the /api/node_topology + currency_info "embedded"
    // flag. The default source is (m_coin_node && m_coin_node->is_embedded()),
    // but lanes that run daemonless on a NULL IMiningNode dashboard (e.g. BIP-110,
    // whose bip110::coin::Node is NOT a core::coin::ICoinNode) have no m_coin_node
    // yet ARE embedded. Mirrors the m_coin_rpc_available precedent: additive,
    // consulted only when set, byte-identical on every lane that never calls it.
    // Stored as an atomic tri-state (-1 unset, 0 false, 1 true): a set false is
    // distinct from unset, and a write takes no lock.
    void set_embedded_display(bool v)
    {
        m_embedded_display_override.store(v ? 1 : 0, std::memory_order_relaxed);
    }

    // The arm that sourced this node's current template, for coin targets that
    // attach no ICoinNode (c2pool-dash). The work source publishes it once per
    // template re-source, the re-sources that serve nothing included, from the
    // stratum or rpc_pool thread while the HTTP thread reads it: an atomic int8,
    // no lock. Unset on every lane that never calls set_served_arm, and on
    // c2pool-dash before its first re-source; the readers then use the embedded
    // override and the coin node exactly as before. When set it decides
    // template_source, the node_role basis and the "embedded" flag. A configured
    // daemon RPC (m_coin_rpc_available) never decides it.
    enum class ServedArm : int8_t { Unset = -1, None = 0, Embedded = 1, DashdFallback = 2 };
    void set_served_arm(ServedArm a)
    {
        m_served_arm.store(static_cast<int8_t>(a), std::memory_order_relaxed);
    }
    ServedArm served_arm() const
    {
        return static_cast<ServedArm>(m_served_arm.load(std::memory_order_relaxed));
    }

    // The "embedded" flag /web/currency_info and /api/node_topology show: with a
    // published served arm, true only while the embedded arm serves; otherwise
    // the override when set, else the coin node. c2pool-dash's own topology
    // hook reads it too, so every surface shows the same fact.
    bool embedded_display() const;

    // Current PPLNS outputs for payout display
    // Coin targets (c2pool-dash) that compute PPLNS outside the
    // refresh_work() path can push the current distribution here so
    // /current_payouts reflects the live sharechain.
    void set_cached_pplns_outputs(std::vector<std::pair<std::string, uint64_t>> v) {
        note_pplns_payees(v);
        std::lock_guard<std::mutex> lock(m_work_mutex);
        m_cached_pplns_outputs = std::move(v);
    }

    std::vector<std::pair<std::string, uint64_t>> get_cached_pplns_outputs() const {
        std::lock_guard<std::mutex> l(m_work_mutex);
        return m_cached_pplns_outputs;
    }

    // Exact-match lookup (no fallback). Returns empty object if missing.
    // Used by coins that want to know "did we actually cache PPLNS for this
    // share?" rather than always falling back to an arbitrary entry.
    nlohmann::json get_pplns_for_tip_exact(const std::string& tip_key) {
        std::lock_guard<std::mutex> lock(m_pplns_cache_mutex);
        auto it = m_pplns_per_tip.find(tip_key);
        return (it != m_pplns_per_tip.end()) ? it->second : nlohmann::json::object();
    }

    // Store a per-share PPLNS snapshot under the given key (full or short
    // share hash — the sharechain_window_fn must look up by the same form).
    // Used by coins that drive their own PPLNS precomputation loop instead of
    // going through start_pplns_precompute / refresh_work.
    void store_pplns_for_tip(const std::string& tip_key, nlohmann::json pplns) {
        std::lock_guard<std::mutex> lock(m_pplns_cache_mutex);
        m_pplns_per_tip[tip_key] = std::move(pplns);
        constexpr size_t MAX_PPLNS_CACHE = 5000;
        if (m_pplns_per_tip.size() > MAX_PPLNS_CACHE * 2) {
            auto keep = std::move(m_pplns_per_tip[tip_key]);
            m_pplns_per_tip.clear();
            m_pplns_per_tip[tip_key] = std::move(keep);
        }
    }
    // THE state root for sharechain anchoring (used by merged coinbase too)
    uint256 get_the_state_root() const { std::lock_guard<std::mutex> l(m_work_mutex); return m_cached_the_state_root; }
    // String-based overload for donation script
    void set_donation_script_from_address(const std::string& address);

    // Solo mining configuration
    void set_solo_mode(bool enabled) { m_solo_mode = enabled; }
    void set_solo_address(const std::string& address) { m_solo_address = address; }
    bool is_solo_mode() const { return m_solo_mode; }
    const std::string& get_solo_address() const { return m_solo_address; }

    // Payout system integration
    void set_payout_manager(c2pool::payout::PayoutManager* manager) { m_payout_manager_ptr = manager; }
    c2pool::payout::PayoutManager* get_payout_manager_ptr() const { return m_payout_manager_ptr; }

    // Wire the per-coin node (embedded and/or RPC) behind the agnostic seam.
    // refresh_work() calls get_work_view(); submissions go via submit_block_hex().
    void set_coin_node(core::coin::ICoinNode* node);
    // Fetch a fresh block template from the coin daemon and cache it
    void refresh_work();
    // Return the most recently cached block template (empty json if unavailable)
    nlohmann::json get_current_work_template() const override;
    // Return Stratum-ready merkle branch hashes
    std::vector<std::string> get_stratum_merkle_branches() const override;
    // Return coinb1 and coinb2 (coinbase parts split around extranonce)
    std::pair<std::string, std::string> get_coinbase_parts() const override;

    // Return whether segwit is active in the current template
    bool get_segwit_active() const;
    // Return the cached MWEB extension data (empty if none)
    std::string get_cached_mweb() const;
    // Return whether the cached template's rules name MWEB
    bool get_cached_mweb_active() const;

    // MWEB / merged-mining submit-path counters (also in /local_stats).
    //   aux_checks             — shares offered to the merged-mining check
    //   mweb_refusals          — blocks refused at assembly on the MWEB shape check
    //   mweb_template_refusals — templates failing the shape check at ingress
    //                            (held off, or served degraded)
    //   mweb_hold_seconds      — total time spent holding the previous template
    uint64_t get_aux_checks() const { return m_aux_checks.load(std::memory_order_relaxed); }
    uint64_t get_mweb_refusals() const { return m_mweb_block_refusals.load(std::memory_order_relaxed); }

    // Template budget (LTC): the weight a template must leave free for the
    // coinbase. The last coinbase's weight (the largest built for the
    // current template) plus kCoinbaseWeightMargin, which also covers the
    // header, the tx count, the HogEx appended after selection, extranonces
    // and a few new payees; before the first coinbase, the largest one
    // max_coinbase_outputs allows. The embedded template builder selects
    // transactions within MAX_BLOCK_WEIGHT minus this.
    static constexpr uint32_t kCoinbaseWeightMargin = 4000;
    static constexpr uint32_t kCoinbaseExtranonceBytes = 16;
    uint32_t coinbase_weight_reserve() const;
    static uint32_t coinbase_weight(const std::string& coinb1, const std::string& coinb2, bool segwit);

    // Sigop budget (LTC): the legacy sigops (GetLegacySigOpCount; a coinbase
    // has no other kind) the template's coinbase can carry -- the bound
    // (coinbase_sigop_bound) of the largest coinbase built for the current
    // template plus kCoinbaseSigopMargin for a few new payees; before the
    // first coinbase, one per output max_coinbase_outputs allows plus the
    // scriptSig's worst case. The embedded template builder keeps the block's
    // sigop cost within the limit with this reserved.
    static constexpr uint32_t kCoinbaseSigopMargin = 20;
    // The per-connection coinbase's scriptSig ends with the 32-byte state
    // root, not pushed: its bytes parse as opcodes and change with every
    // template.
    static constexpr size_t kCoinbaseRawScriptSigTail = 32;
    uint32_t coinbase_sigop_reserve() const;
    /// The legacy sigops of coinb1 | extranonce1 | extranonce2 | coinb2
    /// (the extranonces, 8 bytes in the OP_RETURN push, as zeros: no
    /// opcode); nullopt when that does not parse as a transaction.
    static std::optional<uint32_t> coinbase_sigops(const std::string& coinb1, const std::string& coinb2);
    /// The same with the state root at its worst case, 20 per byte: an upper
    /// bound for this coinbase whatever its root. With has_state_root the
    /// scriptSig's last 32 bytes are the root; without (the template's own
    /// coinbase) the 32 x 20 are added for the root its connections append.
    static std::optional<uint32_t> coinbase_sigop_bound(const std::string& coinb1, const std::string& coinb2,
                                                        bool has_state_root);
    uint64_t get_mweb_template_refusals() const { return m_mweb_template_refusals.load(std::memory_order_relaxed); }
    double get_mweb_hold_seconds() const;
    // True while the cached template failed the MWEB shape check and was
    // served only because there was no valid template to hold (degraded start).
    bool is_work_degraded() const { return m_work_degraded.load(std::memory_order_relaxed); }
    // True while refresh_work holds the previous template (MWEB HOLD).
    bool is_mweb_holding() const { return m_mweb_hold_since_ms.load(std::memory_order_relaxed) != 0; }

    // Structural check of a Litecoin template's transactions
    // (core::coin::check_template_txs) at ingress and, rules 1-5, at block
    // assembly. Strict (default): a refusal HOLDs at ingress like the MWEB
    // shape check and refuses the block at assembly. Warn: both log and
    // count only (rollback, should litecoind's own template ever trip a
    // rule in RPC mode).
    //   template_tx_refusals  — ingress refusals by code (also the coin
    //                           node's own refusals marked on its template),
    //                           the total and the last one
    //   template_fee_outliers — templates with a tx fee above 1 coin
    //   mweb_refusals_by_code — blocks refused at assembly, by code
    void set_template_tx_check_strict(bool strict) { m_template_tx_check_strict.store(strict, std::memory_order_relaxed); }
    bool template_tx_check_strict() const { return m_template_tx_check_strict.load(std::memory_order_relaxed); }
    nlohmann::json get_template_tx_refusals_json() const;
    nlohmann::json get_mweb_refusals_by_code_json() const;
    uint64_t get_template_fee_outliers() const { return m_template_fee_outliers.load(std::memory_order_relaxed); }

    // Template rebuilds (/local_stats "template_refresh", #2137 S1): executed
    // rebuilds by cause (tx, share, block, mweb), the last one's duration,
    // the mempool changes reported and the tx-triggered pacing interval.
    // WebServer::trigger_work_refresh records each rebuild here.
    void note_template_refresh(core::RefreshCause cause, uint64_t took_ms,
                               uint64_t tx_changes, uint64_t tx_interval_ms,
                               uint64_t tx_unchanged = 0);
    nlohmann::json get_template_refresh_json() const;

    // Coin-side metrics merged into /local_stats next to the MWEB counters
    // above: the function returns a JSON object whose keys are copied into
    // the payload (LTC embedded: {"ltc_mweb": {...}}). Called from whichever
    // thread serves the request, so it must read thread-safe state only.
    // May be set while the HTTP server is already serving: the hook itself
    // is swapped and read under a lock.
    using coin_metrics_fn_t = std::function<nlohmann::json()>;
    void set_coin_metrics_fn(coin_metrics_fn_t fn) {
        std::lock_guard<std::mutex> lock(m_coin_metrics_mutex);
        m_coin_metrics_fn = std::move(fn);
    }
    // The hook set so far, so a later coin (embedded DOGE) can add its keys
    // next to it.
    coin_metrics_fn_t coin_metrics_fn() const {
        std::lock_guard<std::mutex> lock(m_coin_metrics_mutex);
        return m_coin_metrics_fn;
    }
    // Return the P2Pool witness commitment hex (computed in refresh_work)
    std::string get_cached_witness_commitment() const;
    // Return the raw wtxid merkle root (computed in refresh_work)
    uint256 get_cached_witness_root() const;

    WorkSnapshot get_work_snapshot() const;

    // Returns current GBT previousblockhash (for stale block template detection)
    std::string get_current_gbt_prevhash() const override;

    // Found block status and record (Layer +2 — blockchain-accepted blocks)
    enum class BlockStatus : uint8_t {
        pending   = 0,  // submitted, awaiting confirmation
        confirmed = 1,  // in best chain (confirmations > 0)
        orphaned  = 2,  // replaced by another block at same height
        stale     = 3,  // submitted with stale prev_block
    };
    /// Where a found block's pool rate "at find" comes from (FoundBlock::
    /// rate_at_find; served as pool_hashrate_source).
    enum class RateAtFindSource : uint8_t {
        none = 0,   // no usable rate at find
        recorded,   // the stored value
        history,    // the rate history's reading at the block's own time
    };
    struct RateAtFind {
        double value{0.0};
        RateAtFindSource source{RateAtFindSource::none};
    };
    struct FoundBlock {
        uint64_t    height;
        std::string hash;
        uint64_t    ts;
        BlockStatus status{BlockStatus::pending};
        uint8_t     check_count{0};   // how many verification attempts
        std::string chain;            // "LTC"/"tLTC"/"DOGE" etc — for log display
        uint32_t    confirmations{0}; // last known confirmation count
        // Dashboard-enriched fields (populated at record time)
        std::string miner;                 // payout address of the share that found the block
        std::string share_hash;            // share hash that produced the block
        double      network_difficulty{0}; // network difficulty at time of find
        double      share_difficulty{0};   // share difficulty at time of find
        double      pool_hashrate{0};      // pool hashrate at time of find
        uint64_t    subsidy{0};            // block reward in satoshis
        double      expected_time{0};      // expected seconds to find at current rate
        double      time_to_find{0};       // actual seconds since previous block
        double      luck{0};              // expected_time / time_to_find * 100
        // WHO FOUND IT. On a p2pool sharechain the coinbase pays EVERY
        // participant proportionally, so our payout address appearing in a
        // block's coinbase means we earned a SHARE of it — never that we found
        // it. Reading the coinbase for authorship is the mistake this field
        // exists to make impossible: it is set at the call site that knows,
        // and the log states it in words. Unlabelled stays `unknown`, which
        // the log reports as unknown rather than guessing.
        BlockAuthorship authorship{BlockAuthorship::unknown};
        // Explorer fields (#946). Empty string / nullopt = not known, emitted
        // as JSON null — never "" or 0. parent_* are set on merged (DOGE) rows
        // only: the LTC block the aux solve rode, and the LTC height it was
        // mined at. tx_count stays unset on peer-found rows until the full
        // block is seen (v34+ shares carry no tx list).
        std::string             parent_hash;
        std::optional<uint64_t> parent_height;
        std::string             coinbase_txid;
        std::optional<uint32_t> tx_count;
        // Provenance for the dashboard (#57 oracle parity). true when this row
        // was restored from persistent storage at startup rather than recorded
        // live this session. DISPLAY-ONLY, never persisted (a restored row is
        // by definition from history), so it stays last in the struct and out
        // of every positional aggregate-init above.
        bool from_history{false};
        // Transient, never persisted: the height this row was stored under
        // before a height correction moved it (0 = none). The key of a stored
        // row carries its height, so the persistence callback passes this to
        // FoundBlockStore::store to drop the record at the old key.
        uint64_t replaced_height{0};
        // Merged (aux) rows: network_difficulty is the AUX chain's own, read
        // off the aux block's bits at find. A row stored before this flag
        // existed holds the PARENT's difficulty there (#1738) and has it
        // false: its difficulty is unknown until the aux header chain names
        // it. Persisted (fblk extension byte). Meaningless on a parent row.
        bool aux_difficulty_known{false};
        // The row came from an import of another node's history
        // (import_found_blocks), not from this node's own observation of
        // the block: served as provenance "imported", found_locally false.
        // A later record of the block by this node clears it. Persisted (fblk
        // extension byte).
        bool imported{false};
        // Another node's measured effort of the round that ends in this block
        // (import_found_blocks: the source row's effort / history_coverage /
        // prev_block_hash; taken only where it was integrated, the source was
        // watching when the block was found, it is plausibly the pool's, and
        // it covered more of the same round than this node's own history
        // did). An INPUT, kept when the node later records the block itself:
        // luck uses it while it still covers more of the round than this
        // node's own integral and the round still runs from
        // imported_prev_hash (core::luck::imported_effort_wins). 0 = none.
        // Persisted (fblk extension tail, behind an extension-byte bit).
        double      imported_effort{0};
        double      imported_coverage{0};   // the source's history_coverage, (0, 1]
        std::string imported_prev_hash;     // the block the source timed the round from
        // ── Luck (core/pool_luck.hpp). DERIVED, never persisted: recomputed
        // from the inputs above and the pool rate history on every insert,
        // load, input repair and read, so a stored bad input heals. effort is
        // the blocks the pool expected to find over the round (1.0 on
        // average); luck above is 100 / effort; time_to_find runs from the
        // previous MAIN-CHAIN block of the chain by time (prev_block_hash).
        double      effort{0};             // 0 = not computable
        core::luck::EffortMethod effort_method{core::luck::EffortMethod::none};
        core::luck::MissingInput luck_missing{core::luck::MissingInput::nothing};
        double      history_coverage{0};   // share of the round the rate history covers
        std::string prev_block_hash;       // "" = none (first block)
        double      rate_used{0};          // mean gross pool rate behind effort
        double      difficulty_used{0};    // mean network difficulty behind effort
        uint32_t    luck_samples{0};       // history segments behind effort (1 = find sample)
        // The row counts as a block of the main chain for luck: it ends a
        // round, is a predecessor, and is a block found. False when orphaned
        // or stale -- and when still pending while the chain itself says the
        // block is not on it (not_on_chain; found_block_luck_main_chain).
        bool        luck_main_chain{true};
        // What a PERIOD counts of the row (core::luck::period_effort /
        // counts_in_period): the round's contribution to blocks_expected --
        // the integral over the time the rate history covers, not scaled up
        // to the whole round like `effort` -- and whether its block counts
        // in k.
        double      effort_covered{0};
        bool        luck_measured{false};
        // The pool rate at find as luck uses it and the row shows it: the
        // stored pool_hashrate when that is plausibly a pool rate, else the
        // rate history's reading at the block's time (in memory only), else
        // nothing.
        RateAtFind  rate_at_find;
        // IN MEMORY ONLY, set by the confirm lane (verify_found_block) while
        // the row is pending: positive evidence that the block is not on the
        // chain -- the node's header chain demonstrably spans the block's
        // time and does not hold its hash. Never set because a verdict is
        // merely missing. Re-derived at every check; gone with the process.
        bool        not_on_chain{false};
        // IN MEMORY ONLY: how many checks of the row have started. A check
        // reads the chain with the ledger unlocked and applies what it found
        // only if no later check has started meanwhile (verify_found_block).
        uint64_t    verify_pass{0};
    };

    // Block acceptance verification: schedule async checks at +10s, +30s, +120s.
    // The verify callback returns: >0=confirmed, <0=orphaned, 0=pending.
    using block_verify_fn_t = std::function<int(const std::string& hash)>;
    using block_store_fn_t = std::function<bool(const FoundBlock& blk)>;
    using block_load_fn_t  = std::function<std::vector<FoundBlock>()>;
    void set_block_verify_fn(block_verify_fn_t fn);
    void set_io_context(boost::asio::io_context* ctx) { m_context = ctx;
        m_main_thread_id = std::this_thread::get_id();
        LOG_INFO << "MiningInterface::set_io_context this=" << this << " ctx=" << ctx;
        start_cache_refresh_pump(); }
    // #157 Slice B (brief item 6): true once set_io_context() has run, so a
    // main can assert the node producer strand is wired BEFORE it installs a
    // dispatch-and-wait callback (e.g. the tx-inject submit fn) that must
    // marshal onto it. set_io_context is called at web-server standup, before
    // web_server->start(); this getter makes that ordering assertable.
    bool has_io_context() const { return m_context != nullptr; }

    /// Thread-safe cached callback entry.  Main thread computes + publishes;
    /// HTTP thread reads a shared_ptr snapshot (mutex-guarded for portability).
    template<typename R>
    struct CacheEntry {
        std::function<R()> fn;

        explicit CacheEntry(std::function<R()> f) : fn(std::move(f)),
            cached_(std::make_shared<const R>()) {}

        R refresh() {
            auto result = std::make_shared<const R>(fn());
            {
                std::lock_guard<std::mutex> lk(mtx_);
                cached_ = result;
            }
            return *result;
        }

        R get() const {
            std::shared_ptr<const R> snap;
            {
                std::lock_guard<std::mutex> lk(mtx_);
                snap = cached_;
            }
            return *snap;
        }

    private:
        mutable std::mutex mtx_;
        std::shared_ptr<const R> cached_;
    };

    /// Zero-arg overload: RCU cache pattern.
    /// Main thread calls → computes result, updates cache, returns result.
    /// HTTP thread calls → returns cached result instantly (zero blocking).
    /// Cache is also refreshed periodically via refresh_http_caches().
    template<typename R>
    std::function<R()> thread_safe_wrap(std::function<R()> fn) {
        if (!fn) return fn;
        auto entry = std::make_shared<CacheEntry<R>>(fn);
        m_cache_refresh_fns.push_back([entry]() { entry->refresh(); });
        return [this, entry, fn = std::move(fn)]() -> R {
            if (!m_context || std::this_thread::get_id() == m_main_thread_id) {
                return entry->refresh();   // main thread: compute + cache
            }
            return entry->get();           // HTTP thread: instant cached read
        };
    }

    /// Max time an io_context worker (e.g. the HTTP thread) may wait on the
    /// producer io_context before giving up. Kept well under the 40s liveness
    /// watchdog so a wedged/oversubscribed producer degrades to a 5xx instead
    /// of freezing the worker into the io_context-freeze abort seen in prod.
    static constexpr std::chrono::seconds PRODUCER_DISPATCH_TIMEOUT{10};

    /// Parameterized overload: dispatch-and-wait (used for delta, lookup, etc.).
    /// An io_context worker must NEVER block on the producer unboundedly, so we
    /// (a) own the promise via shared_ptr — the posted task then stays valid
    /// even after we stop waiting (the old [&]-capture would UAF a destroyed
    /// promise if the wait was ever abandoned), and (b) bound the wait to
    /// PRODUCER_DISPATCH_TIMEOUT, throwing a std::runtime_error the REST router
    /// turns into a 5xx rather than hanging the HTTP thread past the watchdog.
    template<typename R, typename Arg0, typename... Args>
    std::function<R(Arg0, Args...)> thread_safe_wrap(std::function<R(Arg0, Args...)> fn) {
        if (!fn) return fn;
        return [this, fn = std::move(fn)](Arg0 arg0, Args... args) -> R {
            if (!m_context || std::this_thread::get_id() == m_main_thread_id) {
                return fn(arg0, args...);
            }
            auto prom = std::make_shared<std::promise<R>>();
            auto fut  = prom->get_future();
            boost::asio::post(*m_context, [prom, fn, arg0, args...]() mutable {
                try {
                    prom->set_value(fn(arg0, args...));
                } catch (...) {
                    try { prom->set_exception(std::current_exception()); } catch (...) {}
                }
            });
            if (fut.wait_for(PRODUCER_DISPATCH_TIMEOUT) != std::future_status::ready) {
                throw std::runtime_error(
                    "thread_safe_wrap: producer io_context did not service dispatch "
                    "within timeout (io_context-freeze guard)");
            }
            return fut.get();
        };
    }

    /// Void-returning overload (parameterized). Same io_context-freeze guard as
    /// the value-returning overload above: shared_ptr-owned promise + bounded
    /// wait, never an unbounded block on an io_context worker.
    template<typename... Args>
    std::function<void(Args...)> thread_safe_wrap(std::function<void(Args...)> fn) {
        if (!fn) return fn;
        return [this, fn = std::move(fn)](Args... args) {
            if (!m_context || std::this_thread::get_id() == m_main_thread_id) {
                fn(args...);
                return;
            }
            auto prom = std::make_shared<std::promise<void>>();
            auto fut  = prom->get_future();
            boost::asio::post(*m_context, [prom, fn, args...]() mutable {
                try {
                    fn(args...);
                    prom->set_value();
                } catch (...) {
                    try { prom->set_exception(std::current_exception()); } catch (...) {}
                }
            });
            if (fut.wait_for(PRODUCER_DISPATCH_TIMEOUT) != std::future_status::ready) {
                throw std::runtime_error(
                    "thread_safe_wrap: producer io_context did not service dispatch "
                    "within timeout (io_context-freeze guard)");
            }
            fut.get();
        };
    }

    /// Refresh all zero-arg callback caches.  Call from main thread periodically.
    ///
    /// Tip-driven entries (opted in via mark_last_cache_tip_driven()) are NOT
    /// fired here unless their group hasn't been refreshed for
    /// TIP_CACHE_FALLBACK_SEC — that's a safety net for pathological cases
    /// (dead chain, no peers) where on_best_share_changed would otherwise
    /// never fire.  Normally they're refreshed only when a new share lands,
    /// which is ~6×/min at SHARE_PERIOD=10s vs the 1 Hz periodic — the
    /// difference is what keeps the HTTP-cache allocator churn down.
    static constexpr int64_t TIP_CACHE_FALLBACK_SEC = 30;
    void refresh_http_caches() {
        for (auto& fn : m_cache_refresh_fns) {
            try { fn(); } catch (...) {}
        }
        auto now_ts = static_cast<int64_t>(std::time(nullptr));
        if (now_ts - m_last_tip_refresh_ts.load() >= TIP_CACHE_FALLBACK_SEC) {
            for (auto& fn : m_tip_cache_refresh_fns) {
                try { fn(); } catch (...) {}
            }
            m_last_tip_refresh_ts.store(now_ts);
        }
    }

    /// Fired from on_best_share_changed — refresh only tip-driven caches.
    /// Cheap: matches sharechain tip event cadence (~6×/min), not 1 Hz.
    void refresh_tip_sensitive_caches() {
        for (auto& fn : m_tip_cache_refresh_fns) {
            try { fn(); } catch (...) {}
        }
        m_last_tip_refresh_ts.store(static_cast<int64_t>(std::time(nullptr)));
    }

    /// Opt-in: move the most-recently-registered cache entry from the
    /// periodic (1 Hz) list to the tip-driven list.  Call immediately after
    /// set_<whatever>_fn() for callbacks whose payload depends on the
    /// sharechain tip (stats histograms, PPLNS, version signaling, etc.).
    void mark_last_cache_tip_driven() {
        if (m_cache_refresh_fns.empty()) return;
        m_tip_cache_refresh_fns.push_back(std::move(m_cache_refresh_fns.back()));
        m_cache_refresh_fns.pop_back();
    }
    void schedule_block_verification(const std::string& block_hash);

    // Per-chain verify function: register additional verifiers for merged chains
    void add_chain_verify_fn(const std::string& chain, block_verify_fn_t fn);

    // Test/introspection seam: run ONE verification pass for a recorded found
    // block synchronously (no io_context timer) and return the resulting
    // verdict — >0 confirmations (confirmed), <0 orphaned, 0 pending,
    // INT_MIN if the hash is not a recorded found block. This drives the exact
    // production status-transition code (verify_found_block); the async
    // schedule_block_verification() above is the live driver, and its timers
    // call this so each check finds the row by hash when it fires. Added for
    // the DASH orphan-lane tests so the pending→confirmed / pending→orphaned
    // flips can be asserted deterministically without waiting on real timers.
    int run_block_verification_now(const std::string& block_hash);

    /// Read-only access to found blocks (for sharechain window grid).
    std::vector<FoundBlock> get_found_blocks() const {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        return m_found_blocks;
    }

    /// Set persistence callbacks for found blocks (Layer +2).
    void set_found_block_persistence(block_store_fn_t persist_fn, block_load_fn_t load_fn);

    /// Load persisted found blocks from storage (call once after persistence is set)
    void load_persisted_found_blocks();

    /// #159 (G6): rebuild the network-difficulty series from persisted
    /// found-block rows so the long-horizon diff curve is reconstructable even
    /// after a wiped stat/.views file. Rebuilds the volatile block-sampled
    /// m_netdiff_history unconditionally, and folds pre-flat-window rows into
    /// the binned 'network_difficulty' stream ONLY when the views were freshly
    /// seeded this boot (idempotent across restarts with a healthy .views
    /// sidecar). Display-only; crash-safe (empty/missing source degrades to a
    /// no-op). Call AFTER load_persisted_found_blocks so the rows are in memory.
    void seed_netdiff_history_from_found_blocks();

    /// #159 (G2): schedule confirm/orphan verification for every restored row
    /// still marked pending. load_persisted_found_blocks() only rebuilds the
    /// rows; without this a row that was pending at shutdown stays "pending"
    /// forever because the live verification schedulers only fire on freshly
    /// recorded blocks. Call once AFTER the block-verify callback and io_context
    /// are wired. Safe to call with no verifier/io_context (it no-ops per row).
    void reverify_pending_found_blocks();

    /// Backfill network_difficulty on loaded blocks using a block hash → difficulty lookup.
    /// Called after embedded header chain is available.
    using block_diff_lookup_fn = std::function<double(const std::string& block_hash)>;
    using block_ts_lookup_fn = std::function<uint32_t(const std::string& block_hash)>;
    void backfill_block_fields(block_diff_lookup_fn diff_fn, block_ts_lookup_fn ts_fn);

    /// Give every found block still at height 0 (unknown) the height the
    /// lookup knows for its hash (0 = still unknown), through the same path a
    /// later record carrying a real height takes: re-sort, re-derive luck,
    /// persist. One-shot at startup, beside backfill_block_fields. A height-0
    /// row is a stale-job block recorded before the work source read the
    /// job's own height; the confirm/orphan lane cannot resolve it at 0.
    using block_height_lookup_fn = std::function<uint64_t(const std::string& block_hash)>;
    void backfill_found_block_heights(const block_height_lookup_fn& height_fn);

    /// Correct a primary-chain row whose stored height the coin header chain
    /// CONTRADICTS: the lookup knows this exact block hash at another height
    /// (0 = not known, row untouched). The header of a hash fixes its height,
    /// so the stored value is the wrong one -- the LTC peer path recorded the
    /// SHARE absheight (27707625 for LTC block 3211872), which also kept the
    /// row "pending" forever (the verdict waited for the chain to reach that
    /// height). Re-sorts, re-derives luck, persists. Merged (aux) rows are
    /// skipped: the parent header chain does not know them. One-shot at
    /// startup, after load_persisted_found_blocks.
    /// Only a stored height ABOVE `tip_height` (the parent chain's tip; no
    /// block of the chain can sit there) is replaced: a header chain built on
    /// a wrong checkpoint must not rewrite correct heights. A corrected row
    /// that was orphaned at the wrong height is pending again and its
    /// verification is scheduled.
    void correct_found_block_heights(const block_height_lookup_fn& height_fn,
                                     uint64_t tip_height);

    /// Import found-block history from another node (core/found_block_import.hpp):
    /// ONE pass. A row gets in only when the source's header chain for its
    /// chain holds its hash on the best chain; height, time and difficulty
    /// are then the header's. A block the ledger holds is merged fill-only.
    /// Rows whose header chain is not ready, or whose hash it does not hold
    /// at a height above its tip (fbi::kAboveTipMaxWaits), come back in
    /// Report::deferred.
    /// New rows are provenance "imported", confirmed when 6 deep (pending and
    /// verified like a find before), and take part in luck like any row; an
    /// at-find pool rate that is not plausibly the pool's is not stored.
    /// Persists what it changes; records no checkpoint and ends no round.
    /// NO LOCK MAY BE HELD (the lookups run with the ledger unlocked).
    /// `file_median_hint`: the median rate at find of the file's earlier
    /// pass (Report::file_median), the yardstick where this pass's own rows
    /// are fewer than 3 and the rate history does not reach.
    core::found_block_import::Report import_found_blocks(
        const std::vector<core::found_block_import::Row>& rows,
        const core::found_block_import::Source& source,
        double file_median_hint = 0.0);

    /// The startup one-shot (--import-found-blocks): the files in the order
    /// given, each to the end before the next -- import_found_blocks now,
    /// then every `retry` on the io_context for the rows still waiting for a
    /// header chain to be ready or to reach their height, until none wait;
    /// a later pass takes the file's earlier median rate at find. Logs a
    /// summary line per file and the total; `on_done` (optional) gets the
    /// total.
    void start_found_block_import(
        std::vector<core::found_block_import::File> files,
        core::found_block_import::Source source,
        std::chrono::milliseconds retry = std::chrono::seconds(30),
        std::function<void(const core::found_block_import::Report&)> on_done = {});
    /// One file.
    void start_found_block_import(
        core::found_block_import::Parsed parsed,
        core::found_block_import::Source source,
        std::chrono::milliseconds retry = std::chrono::seconds(30),
        std::function<void(const core::found_block_import::Report&)> on_done = {});

    /// A found-block row of THIS node's own (parent) chain, as opposed to a
    /// merged/aux child (DOGE on an LTC node) that rides the same ledger. A
    /// merged row carries its parent block (#946 parent_hash) or a chain
    /// label other than this node's (the testnet "t" prefix allowed: tLTC is
    /// LTC). With no node symbol configured every unparented row counts.
    bool is_primary_found_block(const FoundBlock& b) const;
    static bool found_block_chain_is_primary(const std::string& chain_label,
                                             const std::string& parent_hash,
                                             const std::string& node_symbol);
    /// The share a row names, as every node can agree on it. On a parent-chain
    /// row the winning share's hash IS the block hash (p2pool: share hash ==
    /// header hash); a stored value that differs is the pre-fix finder record
    /// (the sharechain best share at submit time, i.e. the winner's PARENT) and
    /// reads "" (unknown). Merged rows keep theirs: the parent share that
    /// carried the aux solve.
    std::string found_block_share_hash(const FoundBlock& b) const;
    /// The miner as the dashboard shows it. A pre-fix LTC peer row stored raw
    /// hex instead of an address: HexStr of the address STRING (v34/v35
    /// shares) decodes back to that address; a bare 20-byte pubkey hash
    /// (v36) cannot be rendered without its script type and reads "".
    static std::string found_block_miner_display(const std::string& stored);
    /// A row's miner is this address's payee: the same address, another
    /// spelling of the same script, or a pre-fix raw 20-byte pubkey hash
    /// (uint160::GetHex, byte-reversed) that is the hash of the address's
    /// P2PKH, P2WPKH or P2SH script. An empty address matches every row.
    static bool found_block_miner_pays(const std::string& stored,
                                       const std::string& address);
    /// The miner a found-block row is shown and counted under: the stored
    /// miner when it renders; for a pre-fix raw pubkey-hash row, the payee
    /// address this node has seen in a PPLNS distribution whose script pays
    /// that hash; otherwise (no miner known) the parent coinbase's donation
    /// address. "" on a coin with no address form for it.
    /// *unknown (optional) is set when no miner is known and the donation
    /// address stands in for it (API: "miner_unknown": true).
    std::string found_block_row_miner(const std::string& stored, bool* unknown = nullptr) const;
    /// Remember the payee addresses of a PPLNS distribution (bounded) so a
    /// pre-fix pubkey-hash row can be shown under its address.
    void note_pplns_payees(const std::vector<std::pair<std::string, uint64_t>>& outputs);
    /// /global_stats pool_author_fee_percent: the donation script's share of
    /// the outputs /current_payouts serves, in percent. null when there are
    /// no outputs, or no donation script to find among them.
    nlohmann::json pool_author_fee_percent();
    /// Block-explorer prefix for a merged (aux) chain label ("" = none known,
    /// emitted as null). The parent prefix (block_explorer_prefix) must never
    /// link an aux hash: blockchair/litecoin answers "not found" for a DOGE id.
    /// Testnet: none (aux rows carry the mainnet label, e.g. "DOGE", on
    /// testnet too, so the label alone cannot tell).
    static std::string merged_block_explorer_prefix(const std::string& chain_label,
                                                    bool testnet);

    /// #946: fill the explorer body fields (coinbase_txid, tx_count) on the
    /// already-recorded row(s) for this block hash. Fill-only: a known value
    /// is never overwritten, and an unknown hash is a no-op (no new row).
    /// Persists any row it changes.
    void set_found_block_body(const std::string& block_hash,
                              const std::string& coinbase_txid,
                              std::optional<uint32_t> tx_count);

    /// #946: fill parent_hash / parent_height on the already-recorded merged
    /// (DOGE) row(s) for this block hash. Same fill-only rules as
    /// set_found_block_body; parent_height 0 means unknown and is ignored.
    void set_found_block_parent(const std::string& block_hash,
                                const std::string& parent_hash,
                                std::optional<uint64_t> parent_height);

    /// #946: what the stratum submit knows about an aux (DOGE) solve that
    /// MergedMiningManager does not -- the parent LTC block id (SHA256d of
    /// the header; the manager only ever sees the scrypt PoW hash), the LTC
    /// template height it was mined at, and the miner's address. Installed on
    /// the submitting thread for the duration of check_merged_mining; the
    /// merged-found callback fires synchronously inside it.
    struct MergedSubmitContext {
        std::string             parent_hash;
        std::optional<uint64_t> parent_height;
        std::string             miner;
        // The job's template previousblockhash. When parent_height is unset,
        // the height is read from the live template only if it still builds
        // on this prev (rare path: runs only for a found aux block).
        std::string             parent_prev_hash;
        // The share this submit minted; empty when it missed the share
        // target, so the row's "share" stays null.
        std::string             share_hash;
        // The minted share's payout script (LTC lane). When set, the row's
        // miner is this script rendered as an address -- what every peer
        // reads off the gossiped share -- and takes precedence over `miner`.
        // Rendered only when an aux block is found, never per share.
        std::vector<unsigned char> miner_script;
    };
    class MergedSubmitScope {
    public:
        explicit MergedSubmitScope(MergedSubmitContext ctx);
        ~MergedSubmitScope();
        MergedSubmitScope(const MergedSubmitScope&) = delete;
        MergedSubmitScope& operator=(const MergedSubmitScope&) = delete;
    private:
        MergedSubmitContext        m_ctx;
        const MergedSubmitContext* m_prev;
    };

    /// The parent-chain twin of MergedSubmitScope: what the stratum submit
    /// knows about the block it is about to hand to submitblock() -- the share
    /// it minted, that share's payout, BIP34 height and committed coinbase
    /// value (core/found_block_submit.hpp). Installed on the submitting thread
    /// around submitblock(); the block-submitted callback fires synchronously
    /// inside it and reads it with found_block_submit_context(). Null outside
    /// a stratum submit (e.g. a JSON-RPC submitblock from a GBT miner).
    class FoundBlockSubmitScope {
    public:
        explicit FoundBlockSubmitScope(core::FoundBlockSubmitContext ctx);
        ~FoundBlockSubmitScope();
        FoundBlockSubmitScope(const FoundBlockSubmitScope&) = delete;
        FoundBlockSubmitScope& operator=(const FoundBlockSubmitScope&) = delete;
    private:
        core::FoundBlockSubmitContext        m_ctx;
        const core::FoundBlockSubmitContext* m_prev;
    };
    static const core::FoundBlockSubmitContext* found_block_submit_context();

    /// #946: record a merged (DOGE) block this node submitted. Fills miner,
    /// subsidy and parent_* from the active MergedSubmitScope when there is
    /// one; outside a scope the miner falls back to the node payout address
    /// and parent_* stay null (unknown), never "" or 0.
    void record_merged_found_block(const std::string& symbol, int height,
                                   const std::string& block_hash, bool accepted,
                                   uint64_t coinbase_value);

    /// Retain the block-header field lookups so paths OTHER than the one-shot
    /// startup backfill can re-derive a missing network_difficulty from the
    /// header chain. backfill_block_fields runs exactly once, before the
    /// sharechain-replay / relay hooks record blocks won during the process's
    /// own uptime, so a block learned AFTER backfill (e.g. a peer-relayed win
    /// replayed 37s into boot) never gets its difficulty filled and its luck is
    /// lost for the life of the process. record_found_block and the confirm
    /// lane consult these to close that window. Coin-generic; wire once beside
    /// backfill_block_fields (same header chain, same lambdas).
    void set_block_field_lookups(block_diff_lookup_fn diff_fn, block_ts_lookup_fn ts_fn);

    /// Retain the by-hash HEIGHT lookup too. backfill_found_block_heights
    /// runs once, at startup; a row recorded at height 0 during the process's
    /// own uptime (a lane whose work source does not know the height of the
    /// block it found) kept 0 until the next restart. The confirm lane asks
    /// this when it finds such a row's block in the chain. Coin-generic.
    void set_block_height_lookup(block_height_lookup_fn height_fn);

    /// The stretch of time the header chain's best chain holds: (time of its
    /// oldest header, time of its tip), unix seconds; {0, 0} = not known.
    /// With it the confirm lane can tell a pending block the chain does NOT
    /// hold (its hash is unknown although the chain spans its time) from one
    /// nobody can judge (found_block_absent_from_chain). Optional: without
    /// it only a confirmed pool block on each side of the row proves the span.
    using block_chain_span_fn = std::function<std::pair<uint64_t, uint64_t>()>;
    void set_block_chain_span_fn(block_chain_span_fn span_fn);

    /// The difficulty lookup of a MERGED (aux) chain, keyed by its
    /// found-block chain label ("DOGE", "NMC"): the aux chain's own header
    /// chain answers for an aux block hash, the parent's never does. Fills
    /// the aux difficulty of the rows already held (a row recorded before the
    /// aux difficulty was stored holds the parent's) and is kept for blocks
    /// recorded later. Wire once the aux header chain exists.
    void add_chain_block_difficulty_lookup(const std::string& chain,
                                           block_diff_lookup_fn diff_fn);

    // ── Pool luck (core/pool_luck.hpp) ───────────────────────────────────
    /// One sample of the pool rate history luck is integrated over: the
    /// estimator's NON-STALE rate, the stale proportion and the network
    /// difficulty read at `t`. update_stat_log feeds one a minute; the stat
    /// log and the year-scale graph bins seed it at start.
    void add_luck_rate_sample(double t, double nonstale_rate, double stale_prop,
                              double network_difficulty);
    /// How many segments the luck rate history holds (diagnostics): minute
    /// samples for the last kLuckFineSeconds, hourly bins before that, the
    /// year-scale graph bins before those.
    size_t luck_rate_history_size() const;
    /// Rebuild the luck rate history from the stat log (and, for the time
    /// before it, the year-scale graph bins), repair found-block inputs it
    /// contradicts, and re-derive every row's luck.
    void rebuild_luck_history();
    /// This coin's target block interval, seconds (network hashrate =
    /// difficulty * 2^32 / block period).
    double coin_block_period() const;
    /// The gross pool rate right now: the estimator's non-stale rate over
    /// (1 - the newest sampled stale proportion). 0 = no estimator reading.
    double gross_pool_hashrate() const;
    /// The gross pool rate as a reading AT `block_ts`: gross_pool_hashrate()
    /// when the block is no more than kLiveRateAtFindMaxLag from `now` (a
    /// peer's share relayed as it is found), else 0 -- a block learned long
    /// after it was found (the startup scan of the share chain) is not
    /// measured at today's rate. What a merged block learned from a peer is
    /// stored with (DiscoveredMergedBlock::pool_hashrate), and what
    /// record_found_block stores for a row recorded with pool_hashrate 0.
    /// KNOWN LIMIT: on a FRESH node's first share-chain sync a block whose
    /// share is under kLiveRateAtFindMaxLag old gets the estimator's reading
    /// over a chain still filling its lookbehind; nothing checks it when it
    /// is stored, and without rate history the display lets it stand (one
    /// row, display only; a restart never re-stores a held block).
    double gross_pool_hashrate_at(double block_ts, double now) const;
    /// How far a block's time may be from now for the live rate to stand as
    /// its rate at find.
    static constexpr double kLiveRateAtFindMaxLag = 600.0;

private:
    /// The luck rate history is bounded like the year-scale graph store that
    /// seeds it (older rounds fall back to the sample taken at find).
    static constexpr double kLuckHistorySeconds = 400.0 * 86400.0;
    /// Minute samples are kept at full resolution for as long as the
    /// persisted stat log holds them; older ones are folded into bins of
    /// kLuckBinSeconds, kLuckCoarsenSlack worth at a time.
    static constexpr double kLuckFineSeconds = 31.0 * 86400.0;
    static constexpr double kLuckBinSeconds = 3600.0;
    static constexpr double kLuckCoarsenSlack = 86400.0;
    /// How far the header chain must reach on EACH side of a block's time
    /// before "it does not hold the hash" means "the block is not on the
    /// chain". A header's time may sit up to 2 h ahead of real time and
    /// lag it by the median-time-past window; 4 h clears both.
    static constexpr double kChainSpanMargin = 4.0 * 3600.0;
    /// How long the newest sampled rate stands in for a silent estimator.
    static constexpr double kLuckLiveRateMaxAge = 900.0;
    /// A rate stored at find within this share of the minute sample taken at
    /// the block's own time is left as recorded; beyond it the sample's
    /// replaces it (repair_found_block_inputs_locked).
    static constexpr double kLuckRateRepairTolerance = 0.25;
    /// The longest stretch a history reading may speak for and still vouch
    /// for a rewrite of a stored rate: five stat-log periods. A sample taken
    /// after a restart reaches back up to an hour; it is a reading of the
    /// estimator, not of that minute.
    static constexpr double kLuckRepairSampleSpan = 300.0;
    /// How far from a block's time the history may be and still serve as the
    /// yardstick for its recorded rate (core::luck::rate_at_find_plausible):
    /// a pool does not change a hundredfold within a month.
    static constexpr double kLuckYardstickSeconds = 31.0 * 86400.0;
    /// The stat-log cadence (WebServer's stat timer).
    static constexpr double kStatLogPeriodSeconds = 60.0;

    /// The rows of ONE chain as luck inputs, with the index of each in
    /// m_found_blocks. CALLER MUST HOLD m_blocks_mutex.
    struct LuckRows {
        std::vector<core::luck::RoundInput> rows;
        std::vector<size_t> index;          // rows[i] is m_found_blocks[index[i]]
        std::vector<RateAtFind> rates;      // the rate at find behind rows[i]
        core::luck::RoundOptions options;
    };
    /// primary: every row of the node's own chain. Otherwise the merged rows
    /// labelled `aux_chain`. CALLER MUST HOLD m_blocks_mutex AND
    /// m_luck_history_mutex (the rate at find is checked against the history).
    LuckRows luck_rows_locked(bool primary, const std::string& aux_chain) const;
    /// The pool rate at find a row's luck may use: the recorded one if it is
    /// plausibly a pool rate, else the history's at the block's own time,
    /// else none. CALLER MUST HOLD m_luck_history_mutex.
    RateAtFind rate_at_find_locked(const FoundBlock& b) const;
    /// The same for a rate `recorded` with a block of time `ts` whose
    /// winning share had `share_difficulty` (0 = not known): a merged block
    /// the merged manager holds. CALLER MUST HOLD m_luck_history_mutex.
    RateAtFind rate_at_find_locked(double recorded, double share_difficulty, double ts) const;
    /// The aux header chain's difficulty for a merged block (0 = no lookup
    /// wired for the chain, or it does not hold the header). Takes
    /// m_blocks_mutex for the lookup, calls it with the lock released.
    double chain_block_difficulty(const std::string& chain, const std::string& block_hash);
    /// A row with no verdict against it: not orphaned, not stale.
    static bool found_block_is_main_chain(const FoundBlock& b) {
        return b.status != BlockStatus::orphaned && b.status != BlockStatus::stale;
    }
    /// A row counts as a main-chain block for luck. Not orphaned, not stale
    /// -- and not a PENDING row with positive evidence against it
    /// (FoundBlock::not_on_chain). On the LTC nodes such rows are finds that
    /// never reached the chain, stored at the share absheight (27,588,573),
    /// which the verdict lane waits for the chain to reach: counting them
    /// made two of six "blocks" on one node phantoms, each the predecessor
    /// of a real one. A row that is pending only because nobody can judge it
    /// (no lookup, a header chain rooted later, an RPC or header outage
    /// however long) is KEPT.
    static bool found_block_luck_main_chain(const FoundBlock& b);
    /// The height of the block the parent-chain template builds (the tip
    /// + 1): the cached template's "height", else the coin-work summary's
    /// (`coin_work` when the caller has read it, else m_coin_work_fn); 0 =
    /// not known. /local_stats serves it as network_height.
    /// NO LOCK MAY BE HELD: it takes m_work_mutex, and m_coin_work_fn
    /// takes its own locks.
    uint64_t parent_template_height(const CoinWorkInfo* coin_work = nullptr);
    /// The newest block of the node's own chain in the found-block ledger:
    /// the highest-height row that is
    ///   - of the parent chain (is_primary_found_block; never a merged row),
    ///   - a main-chain row (found_block_luck_main_chain: the rows
    ///     /recent_blocks lists as main_chain: confirmed rows, and pending
    ///     rows with no evidence against them),
    ///   - at a height that is not 0 and, when `parent_height` (the
    ///     parent_template_height; 0 = not known) is known, at most it.
    /// One rule for /global_stats last_block / last_block_ts and
    /// /local_stats last_block_found. {0, 0} = no such row.
    /// CALLER MUST HOLD m_blocks_mutex.
    struct LastParentBlock {
        uint64_t height{0};
        uint64_t ts{0};
    };
    LastParentBlock last_parent_block_locked(uint64_t parent_height) const;
    /// Positive evidence that a pending block is not on the chain: the
    /// by-hash header lookup does not hold `hash`, AND the chain it reads
    /// demonstrably spans the block's time `ts` by kChainSpanMargin on each
    /// side -- by the chain-span lookup, or because the same by-hash lookup
    /// holds a confirmed block of the pool from before (`earlier_hash`) and
    /// from after (`later_hash`). False when it cannot be shown.
    /// NO LOCK MAY BE HELD: the lookups can be RPCs.
    bool found_block_absent_from_chain(const std::string& hash, uint64_t ts,
                                       const std::string& earlier_hash,
                                       const std::string& later_hash) const;
    /// The difficulty a row's luck runs against: its own chain's (a merged
    /// row that only holds the parent's has none).
    double found_block_luck_difficulty(const FoundBlock& b) const;
    /// Rewrite the rate a row stored at find where a sample of the block's
    /// OWN MINUTE says it is wrong: missing, not plausibly a pool rate, or
    /// more than kLuckRateRepairTolerance away. Own minute: a sample (never
    /// a bin) that speaks for at most kLuckRepairSampleSpan, was taken no
    /// more than a stat period after the block's time, and is borne out by
    /// the samples next to it. Returns the rows changed, to persist.
    /// CALLER MUST HOLD m_blocks_mutex.
    std::vector<FoundBlock> repair_found_block_inputs_locked();
    /// Period luck of the node's own chain.
    struct PoolLuck {
        bool any{false};                          // a main-chain block exists
        core::luck::OpenRound open;
        std::string since_block_hash;
        core::luck::PeriodLuck d1, d7, d30, d90, all;
    };
    /// ONE pass over the ledger: every derived field of every row and, with
    /// `pool`, the pool luck of the node's own chain as of `now` -- out of
    /// the same rounds, so a read computes them once.
    /// CALLER MUST HOLD m_blocks_mutex.
    void derive_found_block_luck_locked(PoolLuck* pool, double now);
    /// Recompute EVERY derived found-block field (time_to_find, effort,
    /// expected_time, luck, prev_block_hash, history_coverage, ...) from the
    /// inputs that are stored (ts, status, network_difficulty, the pool rate
    /// sampled at find) and the pool rate history. Nothing derived survives
    /// from an earlier pass: a row whose stored inputs were bad, or whose
    /// predecessor changed (a block orphaned, a block learned late), heals on
    /// the next call. Each chain separately; the predecessor of a row is the
    /// previous MAIN-CHAIN row of its chain by time.
    /// CALLER MUST HOLD m_blocks_mutex. Coin-generic; run on every insert,
    /// load, input repair, verdict and read (derive_found_block_luck_locked
    /// without the pool luck).
    void recompute_found_block_luck_locked();
    /// Give the row (hash, chain) `height` if it is still at 0 (unknown).
    /// Height only ever climbs out of 0; a known height is never changed --
    /// except by `replace_known`, which only correct_found_block_heights
    /// passes, with the header chain's own height for that exact hash.
    /// Re-sorts the list (references into it are invalid afterwards) and
    /// re-derives the luck series. Returns the updated row, to persist.
    /// CALLER MUST HOLD m_blocks_mutex.
    std::optional<FoundBlock> learn_found_block_height_locked(
        const std::string& hash, const std::string& chain, uint64_t height,
        bool replace_known = false);
    /// One /recent_blocks row. Shared by rest_recent_blocks and
    /// rest_found_block so the two can never drift apart.
    /// CALLER MUST HOLD m_blocks_mutex.
    nlohmann::json found_block_row_locked(const FoundBlock& b) const;
public:

    /// Merged block persistence — opaque store pointer, cast in .cpp.
    void set_merged_block_store(std::shared_ptr<void> store);
    std::shared_ptr<void> get_merged_block_store() const { return m_merged_block_store; }

    /// Coin P2P peer info callbacks (daemon-style getpeerinfo).
    using coin_peer_info_fn = std::function<nlohmann::json()>;
    void set_ltc_peer_info_fn(coin_peer_info_fn fn) { m_ltc_peer_info_fn = thread_safe_wrap(std::move(fn)); }
    void set_doge_peer_info_fn(coin_peer_info_fn fn) { m_doge_peer_info_fn = thread_safe_wrap(std::move(fn)); }
    // Generic coin peer-info for non-LTC paths (e.g. Dash SPV). Consumed by
    // rest_broadcaster_status when m_mm_manager is null (no merged mining).
    // The dashboard's "Parent Chain Peers" panel expects an array of
    // {addr, subver, startingheight, conntime, connected} objects plus a
    // running=true top-level flag.
    void set_coin_peer_info_fn(coin_peer_info_fn fn) { m_coin_peer_info_fn = thread_safe_wrap(std::move(fn)); }

    // Embedded coin header-sync status provider (dashboard telemetry ONLY).
    // Wired at standup by EACH coin lane (main_btc / main_dash / main_ltc /
    // main_dgb + bch pool_entrypoint) so /broadcaster_status can report the
    // REAL embedded coin header-chain sync state coin-generically -- the coin
    // header tip, NOT the sharechain height. Provider contract (JSON object,
    // every field optional; omit rather than fabricate):
    //   { "header_height": <embedded coin header-chain tip height>,
    //     "target_height": <best network-tip estimate, e.g. best peer
    //                       startingheight / advertised tip>,
    //     "synced":        <bool, the lane's own verdict (optional)>,
    //     "peers": [ {addr?, subver?, startingheight, conntime?, connected}.. ] }
    // rest_broadcaster_status() merges the snapshot ADDITIVELY as
    // header_height / current_height / target_height / sync_percent / synced /
    // syncing / connected_peers (last_broadcast + running are untouched), and
    // rest_node_topology() enriches the primary coin row from the same
    // provider. Display-only: no share-validity / reward / consensus reads.
    void set_coin_sync_status_fn(coin_peer_info_fn fn) { m_coin_sync_status_fn = thread_safe_wrap(std::move(fn)); }

    // Callback fired whenever a block submission is attempted.
    // Arguments: header hex (first 80 bytes), stale_info (none=accepted, orphan=stale prev, doa=daemon rejected).
    void set_on_block_submitted(std::function<void(const std::string& header_hex, int stale_info)> fn);

    // Callback for P2P block relay — receives full block hex for direct daemon P2P broadcast.
    void set_on_block_relay(std::function<void(const std::string& full_block_hex)> fn);
    // Optional RPC submitblock fallback for embedded mode (returns error string, empty = ok).
    void set_rpc_submit_fallback(std::function<std::string(const std::string&)> fn);
    // Redistribute / address-fallback callback.
    // Called when a share's primary address cannot be resolved to a valid hash160.
    // Receives the bad address string; returns the recipient as a 40-char hex
    // hash160 and its V36 pubkey type (0 P2PKH, 1 P2WPKH, 2 P2SH), or "" for
    // none. The type is the recipient's own: its hash under another script
    // type pays another address, or nobody (a script hash as P2PKH).
    using address_fallback_fn_t = std::function<std::pair<std::string, uint8_t>(const std::string&)>;
    // Set while the stratum thread may already build jobs: under m_redistribute_mu.
    void set_address_fallback_fn(address_fallback_fn_t fn)
    {
        std::lock_guard<std::mutex> l(m_redistribute_mu);
        m_address_fallback_fn = std::move(fn);
    }

    // Return true if the merged-mining manager has a configured chain with chain_id.
    bool has_merged_chain(uint32_t chain_id) const override;
    bool is_testnet() const override { return m_testnet; }

    // Extract the 40-char hex hash160 from the node fee scriptPubKey (P2PKH bytes 3-22).
    // Returns "" if the fee script is not a 25-byte P2PKH.
    std::string get_node_fee_hash160() const;
private:
    // The primary coin's address of a scriptPubKey, the form /current_payouts
    // keys its rows by: DASH and DOGE version bytes, else the LTC / BTC ones.
    // "" for a script with no address form.
    std::string primary_script_to_address(const std::vector<unsigned char>& script) const;
    void setup_methods();
    // Build Stratum-compatible coinb1/coinb2 from a live block template
    // Output ordering matches generate_share_transaction():
    //   segwit_commitment(first) → PPLNS payouts → donation → OP_RETURN(last)
    /// Compute THE state root: Merkle(L-1, L0_pplns, L+1, epoch_meta).
    /// L-1 and L+1 are zero (placeholders until THE activates).
    /// L0 = SHA256d of sorted PPLNS output table. Epoch = SHA256d of metadata.
    static uint256 compute_the_state_root(
        const std::vector<std::pair<std::string,uint64_t>>& pplns_outputs,
        uint32_t chain_length, uint32_t block_height, uint32_t bits);

    static std::pair<std::string, std::string> build_coinbase_parts(
        const nlohmann::json& tmpl, uint64_t coinbase_value,
        const std::vector<std::pair<std::string,uint64_t>>& outputs,
        bool raw_scripts = false,
        const std::vector<uint8_t>& mm_commitment = {},
        const std::string& witness_commitment_hex = {},
        const std::string& ref_hash_hex = {},
        const uint256& the_state_root = uint256(),
        const std::string& coinbase_text = {});
    public:  // pure, stateless stratum-merkle utilities (contract-pinned in core_merkle_branches_test)
    // Compute Stratum merkle branches from a list of tx hashes (excl. coinbase)
    static std::vector<std::string> compute_merkle_branches(std::vector<std::string> tx_hashes);
    // Reconstruct merkle root from coinbase hex + Stratum merkle branches
    static uint256 reconstruct_merkle_root(const std::string& coinbase_hex,
                                           const std::vector<std::string>& merkle_branches);
    // Serialize the 80-byte block header from Stratum/GBT fields. prevhash_hex
    // is BE display hex; ntime, nbits and nonce are 8-char BE hex as sent by
    // the miner / GBT. Returns an empty vector when any field has the wrong
    // length. The one header serializer for block assembly, the submit-path
    // PoW check and the scrypt share-difficulty calculation.
    static std::vector<unsigned char> build_header_bytes(uint32_t version,
                                                         const std::string& prevhash_hex,
                                                         const uint256& merkle_root,
                                                         const std::string& ntime,
                                                         const std::string& nbits,
                                                         const std::string& nonce);
    private:
    // Build full block hex from Stratum submit parameters.
    // When job is provided, uses its frozen template data instead of the live m_cached_template.
    std::string build_block_from_stratum(const std::string& extranonce1,
                                         const std::string& extranonce2,
                                         const std::string& ntime,
                                         const std::string& nonce,
                                         const JobSnapshot* job = nullptr) const;

    // Header hex (160 chars) for a submitted share, built from the job snapshot
    // (or the live cache when job is null) with the same field defaults as
    // build_block_from_stratum. Takes m_work_mutex for the read only.
    // Returns "" when no header can be derived.
    std::string derive_block_header_hex(const std::string& extranonce1,
                                        const std::string& extranonce2,
                                        const std::string& ntime,
                                        const std::string& nonce,
                                        const JobSnapshot* job) const;
    // Same, for callers that already hold m_work_mutex.
    std::string block_header_hex_locked(const std::string& extranonce1,
                                        const std::string& extranonce2,
                                        const std::string& ntime,
                                        const std::string& nonce,
                                        const JobSnapshot* job) const;
    // Full block hex for a share whose header_hex met the block target
    // (build_block_from_stratum). If the live cache moved under a job-less
    // share, the rebuilt block is judged by its own header instead.
    // Returns "" when assembly is refused or that block misses its target.
    std::string assemble_block_for_header(const std::string& header_hex,
                                          const std::string& extranonce1,
                                          const std::string& extranonce2,
                                          const std::string& ntime,
                                          const std::string& nonce,
                                          const JobSnapshot* job) const;

    // Template-ingress MWEB HOLD / degraded-start bookkeeping (refresh_work only).
    void note_mweb_template_refusal(const std::string& why);
    void note_mweb_degraded_template(const std::string& why);
    void note_mweb_template_accepted();
    // A coinbase was built (refresh_work: fresh_template; per connection:
    // raises the mark): records its weight for coinbase_weight_reserve() and
    // its sigop bound for coinbase_sigop_reserve(); has_state_root when the
    // scriptSig ends with the root.
    void note_coinbase_built(const std::string& coinb1, const std::string& coinb2, bool segwit,
                             size_t branch_len, bool fresh_template, bool has_state_root) const;
    void close_mweb_hold_window(const char* reason);
    // Template-tx check bookkeeping: count `code` (ingress), one ERROR per
    // (height, code).
    void note_template_tx_refusal(const std::string& code, uint32_t height, size_t index,
                                  const std::string& txid, const std::string& detail, bool held);

    // The miner mining_submit names for a login in the node's mode (solo: the
    // solo address, else the login; pool: the login's primary address); the
    // merged check of either submit path records it on a found aux block.
    std::string submit_miner(const std::string& username) const;

    // Try submitting to merged-mined aux chains if their target is met.
    // Needs only the 80-byte parent header (first 160 hex chars of header_hex),
    // the coinbase parts and the merkle branches — never the block body.
    // Returns true if a merged block was found (for twin block detection)
    // parent_pow: the header's scrypt digest when the caller has it (used only
    // for the header bytes it was computed from); else it is computed here.
    bool check_merged_mining(const std::string& header_hex,
                             const std::string& extranonce1,
                             const std::string& extranonce2,
                             const JobSnapshot* job = nullptr,
                             const std::string& miner = "",
                             const uint256& share_hash = uint256(),
                             const std::vector<unsigned char>& miner_script = {},
                             const core::stratum::SharePow* parent_pow = nullptr);
    
    // Internal state
    uint64_t m_work_id_counter;
    bool m_testnet;  // Store testnet flag
    Blockchain m_blockchain;  // Store blockchain type
    std::string m_coin_label; // Raw configured coin string; fallback label for chains absent from the Blockchain enum
    std::function<std::optional<nlohmann::json>(const std::string&)> m_rest_override_fn;   // per-coin REST override (unset = built-in routes)
    std::string m_payout_scheme_label;       // per-coin scheme label (empty = serve static UI verbatim)
    std::shared_ptr<IMiningNode> m_node;  // Connection to c2pool node for difficulty tracking
    BlockchainAddressValidator m_address_validator;  // New address validator
    std::unique_ptr<c2pool::payout::PayoutManager> m_payout_manager;  // Payout management
    
    // Solo mining configuration
    bool m_solo_mode = false;
    std::string m_solo_address;
    
    // Payout system integration
    c2pool::payout::PayoutManager* m_payout_manager_ptr = nullptr;

    // Per-coin node behind the agnostic seam (embedded and/or RPC, decided coin-side)
    core::coin::ICoinNode*       m_coin_node      = nullptr;
    // io_context for scheduling async verification timers
    boost::asio::io_context*     m_context        = nullptr;
    std::thread::id              m_main_thread_id;          // set by set_io_context()
    std::vector<std::function<void()>> m_cache_refresh_fns; // populated by thread_safe_wrap
    std::vector<std::function<void()>> m_tip_cache_refresh_fns; // opted in via mark_last_cache_tip_driven()
    std::atomic<int64_t>               m_last_tip_refresh_ts{0};
    // Self-scheduling RCU-cache pump. Every zero-arg thread_safe_wrap() provider
    // (peers, topology, and the coin header-sync feed) publishes its snapshot on
    // the io/main thread here so the HTTP thread reads a warm cache instead of the
    // CacheEntry default (a null json). main_dash/main_ltc already drive
    // refresh_http_caches() from their own timers; BTC/DGB/BCH did NOT, which left
    // any wrapped provider cold on those lanes (the header-sync fields never
    // surfaced on /broadcaster_status). Starting the pump from set_io_context()
    // makes the behaviour coin-generic: armed exactly when a lane stands up its
    // dashboard (the only caller of set_io_context), redundant-but-harmless where
    // a lane also pumps manually. Display/telemetry only.
    std::unique_ptr<boost::asio::steady_timer> m_cache_refresh_timer;
    void start_cache_refresh_pump() {
        if (!m_context || m_cache_refresh_timer) return;   // once, dashboard lanes only
        m_cache_refresh_timer = std::make_unique<boost::asio::steady_timer>(*m_context);
        arm_cache_refresh_pump();
    }
    void arm_cache_refresh_pump() {
        if (!m_cache_refresh_timer) return;
        m_cache_refresh_timer->expires_after(std::chrono::seconds(2));
        m_cache_refresh_timer->async_wait([this](const boost::system::error_code& ec) {
            if (ec) return;   // cancelled at shutdown (timer destroyed with `this`)
            refresh_http_caches();
            arm_cache_refresh_pump();
        });
    }
    std::atomic<bool>       m_work_valid{false};
    std::atomic<uint64_t>   m_work_generation{0};       // incremented on each refresh_work()
    std::atomic<int64_t>    m_last_work_update_time{0}; // monotonic seconds since epoch
    std::atomic<double>     m_last_work_latency{0};    // template build latency (ms)
    nlohmann::json          m_cached_template;
    // The cached template and its tx hex, built once per refresh_work and
    // shared by every connection's coinbase snapshot and job of that
    // generation (#2137): a notify no longer deep-copies the template or the
    // tx hex per session (256 jobs x sessions x the template's hex).
    std::shared_ptr<const nlohmann::json>           m_cached_template_sp;
    std::shared_ptr<const std::vector<std::string>> m_cached_tx_data;
    // What the installed template commits to (prev, version, bits, value,
    // txids, mweb, degraded marks; not curtime): m_template_content_seq moves
    // only when it changes, so a tx-caused refresh that rebuilt the same
    // template (a HOLD, an empty template on the tip) notifies nobody.
    uint256                 m_template_content_key;
    std::atomic<uint64_t>   m_template_content_seq{0};

public:
    // Monotonically increasing counter — incremented on each refresh_work().
    // Used by per-miner safety timer to avoid pushing unchanged work.
    uint64_t get_work_generation() const override { return m_work_generation.load(); }
    // Moves when refresh_work installs a template whose content differs from
    // the last one's (see m_template_content_key).
    uint64_t get_template_content_seq() const { return m_template_content_seq.load(); }
    // The tx hex of the installed template (shared, one per generation).
    std::shared_ptr<const std::vector<std::string>> get_cached_tx_data() const {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        return m_cached_tx_data;
    }

    // IWorkSource atomic-state getters — replace direct m_share_bits.load()
    // member access from stratum_server (post-extraction).
    uint32_t get_share_bits() const override { return m_share_bits.load(); }
    uint32_t get_share_max_bits() const override { return m_share_max_bits.load(); }

    // Share target from compute_share_target() — set by ref_hash_fn, used by
    // mining.notify (nbits) and share creation (params.bits).
    // These are consensus-level share difficulty, NOT the block difficulty.
    std::atomic<uint32_t>   m_share_bits{0};
    std::atomic<uint32_t>   m_share_max_bits{0};
private:
    std::vector<std::string> m_cached_merkle_branches;   // Stratum merkle branches
    std::string             m_cached_coinb1;
    std::string             m_cached_coinb2;
    mutable std::mutex      m_work_mutex;
    // Payee addresses seen in PPLNS distributions (note_pplns_payees). Leaf
    // lock: nothing else is taken while it is held.
    mutable std::mutex      m_pplns_payees_mutex;
    std::set<std::string>   m_pplns_payees;

    // Recent-won-block dedup state (#886) — see already_submitted_block().
    mutable std::mutex      m_recent_submit_mutex;
    std::deque<uint256>     m_recent_submitted_blocks;
    static constexpr size_t kRecentSubmitCap = 256;

    // Block-found callback (header_hex, stale_info: 0=none, 253=orphan, 254=doa)
    std::function<void(const std::string&, int)> m_on_block_submitted;

    find_peer_prev_fn_t m_find_peer_prev_fn;

    // P2P block relay callback — receives the full block hex for direct P2P broadcast.
    // Only called for accepted blocks (not stale/orphan/doa).
    std::function<void(const std::string&)> m_on_block_relay;

    // Optional RPC submitblock fallback — called BEFORE P2P relay in embedded mode.
    // Returns the error string from litecoind (empty = accepted).
    std::function<std::string(const std::string&)> m_rpc_submit_fallback;

    // The threads that relay a block taken on an embedded node.
    BlockRelays m_block_relays;

    // Share tracker hook
    std::function<uint256()> m_best_share_hash_fn;

    // Sharechain stats callback
    sharechain_stats_fn_t m_sharechain_stats_fn;
    std::function<nlohmann::json()> m_current_payouts_fn;  // #939 direct source seam
    spv_progress_fn_t m_spv_progress_fn;
    coin_peers_fn_t m_coin_peers_fn;
    coin_peers_fn_t m_coin_peers_in_use_fn;   // the coin peers in use now (/api/coin_peers)
    node_topology_fn_t m_node_topology_fn;  // D0.3 per-coin stats provider (optional)
    embedded_oracle_fn_t m_embedded_oracle_fn;  // /embedded_oracle shadow-validator stats (optional)
    embedded_template_fn_t m_embedded_template_fn;  // /embedded_template last-served snapshot (optional)
    mempool_entry_fn_t     m_mempool_entry_fn;      // /mempool_entry one-entry diagnosis (optional)
    config_json_fn_t m_config_fn;         // GET /api/config — resolved launch config (optional)
    config_json_fn_t m_config_schema_fn;  // GET /api/config/schema — catalog schema (optional)
    config_apply_fn_t m_config_apply_fn;  // POST /api/config/apply — Slice A gated apply (optional; unwired => 503)
    tx_inject_submit_fn_t m_tx_inject_submit_fn;  // POST /api/tx-inject/submit — Slice B raw-tx submit (optional; unwired => 503)
    tx_inject_validate_fn_t m_tx_inject_validate_fn;  // POST /api/tx-inject/validate — N3 dry run (optional; unwired => 503)
    // GET /api/utxo/scan: the scan fn, its thread and the one job slot.
    struct UtxoScanJob {
        std::string query;
        std::shared_ptr<std::promise<nlohmann::json>> done;
    };
    void utxo_scan_worker();
    mutable std::mutex                          m_utxo_scan_mu;
    std::condition_variable                     m_utxo_scan_cv;
    utxo_scan_fn_t                              m_utxo_scan_fn;
    std::optional<UtxoScanJob>                  m_utxo_scan_job;
    bool                                        m_utxo_scan_busy{false};
    bool                                        m_utxo_scan_stopping{false};
    std::atomic<bool>                           m_utxo_scan_cancel{false};
    std::optional<std::chrono::steady_clock::time_point> m_utxo_scan_last_start;
    std::chrono::milliseconds                   m_utxo_scan_timeout{std::chrono::seconds(120)};
    std::thread                                 m_utxo_scan_thread;
    // Rate limiter for /api/coin_peers: IP → last request time
    std::map<std::string, std::chrono::steady_clock::time_point> m_coin_peers_rate_limit;
    sharechain_window_fn_t m_sharechain_window_fn;
    sharechain_tip_fn_t m_sharechain_tip_fn;
    sharechain_tip_fn_t m_sharechain_tip_fn_raw;      // unwrapped, stores nothing (tip_feed_busy)
    sharechain_delta_fn_t m_sharechain_delta_fn;
    sharechain_delta_fn_t m_sharechain_delta_fn_raw;  // unwrapped, for main-thread precompute
    share_lookup_fn_t m_share_lookup_fn;

public:
    // ── Sharechain window response cache (Layer 1 + 2) ──
    void invalidate_window_cache() {
        std::lock_guard<std::mutex> lock(m_window_cache_mutex);
        m_window_cache_etag.clear();
    }
    // ── Pre-computed delta cache (called from main thread on new share) ──
    void precompute_delta(const std::string& prev_tip_hash);

    // ── Per-share PPLNS cache ──
    void cache_pplns_at_tip();
    nlohmann::json get_pplns_for_tip(const std::string& tip_hash);
    // Background pre-computation: walks all verified shares after sync
    void start_pplns_precompute();
    bool pplns_precompute_done() const { return m_pplns_precompute_done.load(); }
    // ── Per-IP rate limiting (Layer 3) ──
    bool rate_check(const std::string& ip, int max_per_min);
    // ── SSE subscribers (Layer 4) ──
    void sse_push(const std::string& event_data);
    void sse_register(std::shared_ptr<tcp::socket> socket);
    size_t sse_subscriber_count() const;
private:
    std::mutex m_window_cache_mutex;
    std::string m_window_cache_json;
    std::string m_window_cache_etag;
    // Single-entry delta cache: pre-computed on main thread when tip changes.
    // SSE clients all request the same since_hash (previous tip) → ~100% hit rate.
    mutable std::mutex m_delta_cache_mutex;
    std::string m_delta_cache_since;         // since_hash this delta was computed for
    nlohmann::json m_delta_cache_result;     // the cached delta JSON
    struct RateBucket {
        int tokens{0};
        std::chrono::steady_clock::time_point last_refill;
    };
    std::mutex m_rate_mutex;
    std::unordered_map<std::string, RateBucket> m_rate_buckets;
    // Per-share PPLNS snapshots: share_short_hash → {addr: amount}
    std::mutex m_pplns_cache_mutex;
    std::unordered_map<std::string, nlohmann::json> m_pplns_per_tip;
    std::atomic<bool> m_pplns_precompute_done{false};
    std::atomic<bool> m_pplns_precompute_started{false};  // spawned once
    std::atomic<bool> m_pplns_precompute_stop{false};     // stop_background(): end the thread
    // Cached full merged payouts (LTC + DOGE) — updated by cache_pplns_at_tip()
    mutable std::mutex m_merged_payouts_mutex;
    nlohmann::json m_cached_merged_payouts;
    std::thread m_pplns_precompute_thread;
    struct SSESubscriber {
        std::shared_ptr<tcp::socket> socket;
        std::string last_tip;
    };
    std::mutex m_sse_mutex;
    std::vector<SSESubscriber> m_sse_subscribers;

    // PPLNS computation hook
    pplns_fn_t m_pplns_fn;

    // Ref hash computation hook (per-connection work generation)
    ref_hash_fn_t m_ref_hash_fn;

    // Pair mode hooks (set_pair_hooks).
    job_pair_fn_t m_job_pair_fn;
    pplns_job_fn_t m_pplns_job_fn;
    ref_hash_job_fn_t m_ref_hash_job_fn;

    // Cached PPLNS outputs for per-connection coinbase generation
    // (populated in refresh_work, consumed in build_connection_coinbase)
    // m_cached_pplns_best_share records which share the PPLNS was computed from.
    // If build_connection_coinbase's frozen_prev_share differs, PPLNS is recomputed.
    std::vector<std::pair<std::string, uint64_t>> m_cached_pplns_outputs;
    uint256 m_cached_pplns_best_share;
    bool m_cached_raw_scripts{false};
    // The cached (best share, outputs) pair is a real PPLNS split for that
    // share. False while none could be computed (the tracker was busy at a new
    // best share): jobs then recompute, and never build on the cached outputs.
    bool m_cached_pplns_valid{false};
    // What the cached split was computed for besides the best share: its
    // amounts depend on the template's coinbase value and bits and on the
    // donation script, so it is only reused for the same best share AND the
    // same three (a new block or a fee change at the same best share needs a
    // new split). Guarded by m_work_mutex.
    uint64_t m_cached_pplns_value{0};
    std::string m_cached_pplns_bits;
    std::vector<unsigned char> m_cached_pplns_donation;
    // In pair mode a split is also keyed by the pair it was computed for
    // (nullopt outside pair mode, and for a split from no pair): it is reused
    // only for that same pair. Guarded by m_work_mutex.
    std::optional<JobSharePair> m_cached_pplns_pair;
    // The pair refresh_work last took (pair mode), the one m_donation_script
    // and m_cached_share_version were written from. Guarded by m_work_mutex.
    std::optional<JobSharePair> m_refresh_pair;
    // The cache key, copied as one under m_work_mutex (a job compares it
    // with its pair once the pair is known, after the mutex is released).
    struct PplnsCacheKey {
        bool valid{false};
        uint256 best;
        uint64_t value{0};
        std::string bits;
        std::vector<unsigned char> donation;
        std::optional<JobSharePair> pair;
        // `pair`: the pair the caller needs the split for (pair mode), or
        // null (no pair mode: the key has no pair part).
        bool matches(const uint256& b, uint64_t v, const std::string& bi,
                     const std::vector<unsigned char>& d, const JobSharePair* p) const
        {
            return valid && best == b && value == v && bits == bi && donation == d
                && (p == nullptr || (pair && *pair == *p));
        }
    };
    PplnsCacheKey pplns_cache_key() const
    {
        return {m_cached_pplns_valid, m_cached_pplns_best_share, m_cached_pplns_value, m_cached_pplns_bits,
                m_cached_pplns_donation, m_cached_pplns_pair};
    }
    bool cached_pplns_matches(const uint256& best, uint64_t value, const std::string& bits,
                              const std::vector<unsigned char>& donation,
                              const JobSharePair* pair = nullptr) const
    {
        return m_cached_pplns_valid && m_cached_pplns_best_share == best && m_cached_pplns_value == value
            && m_cached_pplns_bits == bits && m_cached_pplns_donation == donation
            && (pair == nullptr || (m_cached_pplns_pair && *m_cached_pplns_pair == *pair));
    }
    // Jobs not built because the sharechain was busy (CoinbaseResult::held),
    // and refreshes that found no valid PPLNS: /local_stats-free counters, logged.
    mutable std::atomic<uint64_t> m_jobs_held{0};
    // Jobs held and refreshes without a split because one or two of the
    // three pair hooks are set (pair_hook_count()).
    mutable std::atomic<uint64_t> m_partial_pair_jobs{0};
    std::atomic<uint64_t> m_partial_pair_refreshes{0};
    std::atomic<uint64_t> m_refresh_without_pplns{0};
    void note_job_held(const char* why) const;
    // build_connection_coinbase(_for): the job's share target is sized by the
    // local hash rate of `rate_key`, or by the login's "/N"
    // (`desired_share_difficulty`), both passed to ref_hash_fn.
    CoinbaseResult build_job_coinbase(const uint256& prev_share_hash, const std::string& extranonce1_hex,
                                      const std::vector<unsigned char>& payout_script,
                                      const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
                                      const core::stratum::PayoutKey& rate_key,
                                      const std::optional<uint16_t>& share_donation,
                                      const std::optional<double>& desired_share_difficulty) const;
public:
    uint64_t jobs_held() const { return m_jobs_held.load(std::memory_order_relaxed); }
    uint64_t refreshes_without_pplns() const { return m_refresh_without_pplns.load(std::memory_order_relaxed); }
    bool cached_pplns_valid() const
    {
        std::lock_guard<std::mutex> l(m_work_mutex);
        return m_cached_pplns_valid;
    }
private:
    // V35/V36 PPLNS selection. Defaults to the v35 network floor: this is the
    // fallback rest_v36_status()/rest_version_signaling() read when a coin lane
    // has not wired set_cached_share_version() or has no on-chain vote data yet.
    // A {36} default made an unwired lane (BTC on the public v35 chain) report
    // auto_ratchet.v36_active=true purely from this header value, even though the
    // AutoRatchet state machine was VOTING and minting v35. The truthful floor is
    // v35 — the ratchet lifts it to 36 only after the chain actually votes.
    int64_t m_cached_share_version{35};
    // See set_native_share_version(): true only for a coin launched at the
    // target share version (bip110 = v36 from genesis, no crossing).
    bool m_native_share_version{false};
    std::string m_cached_witness_commitment;
    uint256 m_cached_witness_root;  // raw wtxid merkle root
    std::vector<uint8_t> m_cached_mm_commitment;
    mutable std::vector<CachedMergedHeaderInfo> m_last_merged_header_infos;
    mutable std::atomic<uint64_t> m_merged_basis_mismatch_jobs{0};
    uint256 m_cached_the_state_root;  // THE state root for sharechain anchoring
    std::string m_cached_mweb;  // MWEB extension data from GBT (Litecoin)
    bool m_cached_mweb_active{false};  // template rules named MWEB (Litecoin)

    // MWEB / merged-mining submit-path counters (see get_aux_checks()).
    std::atomic<uint64_t> m_aux_checks{0};
    mutable std::atomic<uint64_t> m_mweb_block_refusals{0};  // bumped in const build_block_from_stratum
    std::atomic<uint64_t> m_mweb_template_refusals{0};
    // Template-ingress HOLD window: steady-clock ms when the open window
    // started (0 = not holding) and the total of the closed windows.
    std::atomic<int64_t>  m_mweb_hold_since_ms{0};
    std::atomic<int64_t>  m_mweb_hold_total_ms{0};
    // The cached template failed the shape check (served degraded).
    std::atomic<bool>     m_work_degraded{false};
    // Template-tx check (see set_template_tx_check_strict).
    std::atomic<bool>     m_template_tx_check_strict{true};
    std::atomic<uint64_t> m_template_fee_outliers{0};
    std::atomic<uint64_t> m_template_refresh_by_cause[static_cast<size_t>(core::RefreshCause::count)] = {};
    std::atomic<uint64_t> m_template_refresh_ms_last{0};
    std::atomic<int8_t>   m_template_refresh_last_cause{-1};
    std::atomic<uint64_t> m_template_refresh_tx_changes{0};
    std::atomic<uint64_t> m_template_refresh_tx_interval_ms{core::TxRefreshPacer::INTERVAL.count()};
    std::atomic<uint64_t> m_template_refresh_tx_unchanged{0};  // tx rebuilds that notified nobody
    struct TemplateTxRefusalLog {
        std::map<std::string, uint64_t> by_code;
        uint64_t    total{0};
        std::string last_code;
        uint32_t    last_height{0};
        size_t      last_index{0};
        std::string last_txid;
        int64_t     last_ms{0};          // steady clock
        uint32_t    logged_height{0};    // last (height, code) given an ERROR line
        std::string logged_code;
    };
    mutable std::mutex m_template_tx_mutex;
    TemplateTxRefusalLog m_template_tx_refusals;                     // ingress
    mutable std::map<std::string, uint64_t> m_mweb_refusals_by_code; // assembly (const path)
    std::map<std::string, uint64_t> m_template_degraded_by_code;     // ingress: served without pool txs
    // Weight of the largest coinbase built for the current template (its own
    // and the per-connection ones built on it): the next template leaves room
    // for it (coinbase_weight_reserve). 0 = none built yet.
    mutable std::atomic<uint32_t> m_coinbase_weight{0};
    mutable std::atomic<uint32_t> m_coinbase_sigops{0};
    mutable std::atomic<bool>     m_coinbase_sigops_known{false};
    // Coin-side metrics for /local_stats (see set_coin_metrics_fn).
    mutable std::mutex    m_coin_metrics_mutex;
    coin_metrics_fn_t     m_coin_metrics_fn;

    // Share creation hook
    create_share_fn_t m_create_share_fn;

    // Protocol message extraction hook for API display.
    protocol_messages_fn_t m_protocol_messages_fn;

    // Operator blob injected into locally created shares (thread-safe).
    mutable std::mutex m_message_blob_mutex;
    std::vector<unsigned char> m_operator_message_blob;

    // Cached transition messages loaded from blob files at startup.
    nlohmann::json m_cached_transition_message;        // null or {msg,url,urgency,...}
    nlohmann::json m_cached_authority_announcements;   // array of announcements

    // Featured developer-node banner store (signed subtype 0x06, freshest-wins).
    // Pure presentation state — see featured_node.hpp for the consensus-neutral
    // contract. Read/written only by web_server featured-node code.
    core::FeaturedNodeStore m_featured_node;

    // Coinbase scriptSig customization
    std::string m_coinbase_text;  // empty = "/c2pool/" default tag

    // Cached THE state for checkpoint creation (state_root already at line 639)
    uint32_t m_cached_sharechain_height{0};
    uint16_t m_cached_miner_count{0};
    double m_cached_pool_hashrate{0};
    std::function<double()> m_pool_hashrate_fn;
    std::function<double()> m_network_hashrate_fn;   // optional; see set_network_hashrate_fn
    std::atomic<bool> m_dashboard_always_ready{false};
    std::atomic<int> m_protocol_version{3600};

    // THE checkpoint callbacks (set by node layer)
    checkpoint_store_fn_t m_checkpoint_latest_fn;
    checkpoints_all_fn_t m_checkpoints_all_fn;
    checkpoint_verify_fn_t m_checkpoint_verify_fn;

    // Called when a block is found — creates a THE checkpoint
    checkpoint_create_fn_t m_checkpoint_create_fn;

    // Segwit activation (from template rules)
    bool m_segwit_active{false};

    // Integrated merged mining manager (non-owning)
    c2pool::merged::MergedMiningManager* m_mm_manager{nullptr};

    // Network difficulty callback
    network_difficulty_fn_t m_on_network_difficulty_fn;

    // Pool fee percent (set via set_pool_fee_percent)
    double m_pool_fee_percent{0.0};
    // The share donation field the author fee is committed as (set via
    // set_author_fee_percent), out of 65535.
    std::atomic<uint16_t> m_author_fee_u16{0};

    // set_payment_scheme / set_min_payout_threshold_sat (-1: unset).
    mutable std::mutex m_local_stats_meta_mutex;
    std::string m_payment_scheme{"PPLNS"};
    std::atomic<int64_t> m_min_payout_threshold_sat{-1};

    // V36 probabilistic node fee
    double m_node_fee_percent{0.0};
    std::vector<unsigned char> m_node_fee_script;   // node operator scriptPubKey
    std::string m_node_fee_address;                 // node operator address (display/logging)
    std::map<uint32_t, std::vector<unsigned char>> m_operator_merged_scripts;
    std::function<std::pair<std::string, uint8_t>()> m_redistribute_fn;
    // --redistribute split: the node owner's parent script and merged scripts.
    std::vector<unsigned char> m_split_owner_script;
    std::map<uint32_t, std::vector<unsigned char>> m_split_owner_merged_scripts;
    std::vector<unsigned char> m_split_owner_merged_floor;   // a merged chain without a script above
    mutable std::mutex m_redistribute_mu;   // m_redistribute_fn, m_address_fallback_fn, m_split_owner_*
    std::vector<unsigned char> m_donation_script;   // protocol donation scriptPubKey
    std::function<double()> m_stratum_hashrate_fn;  // callback to get stratum total hashrate
    std::function<RateStats()> m_stratum_rate_stats_fn;  // callback to get rate monitor stats
    local_rates_fn_t m_local_rates_fn;  // RateMonitor per-user rates for stat-log graph series

    // Cached network difficulty (computed from bits in refresh_work)
    std::atomic<double> m_network_difficulty{0.0};

    // Found block list (persistent via Layer +2 callbacks)
    std::vector<FoundBlock> m_found_blocks;   // newest first, no cap (persistent)
    mutable std::mutex      m_blocks_mutex;

    // Persistent found block storage (Layer +2) — functional callbacks
    block_store_fn_t m_persist_block_fn;   // called on record + status change
    block_load_fn_t  m_load_blocks_fn;     // called on startup

    // Retained block-header field lookups (set_block_field_lookups). Let the
    // record + confirm paths re-derive a missing network_difficulty by block
    // hash after the one-shot startup backfill has already run. Guarded by
    // m_blocks_mutex at the call sites (same discipline as backfill_block_fields).
    block_diff_lookup_fn m_block_diff_lookup_fn;
    block_ts_lookup_fn   m_block_ts_lookup_fn;
    block_height_lookup_fn m_block_height_lookup_fn;   // set_block_height_lookup
    block_chain_span_fn    m_block_chain_span_fn;      // set_block_chain_span_fn
    // The difficulty lookups of merged (aux) chains, by chain label
    // (add_chain_block_difficulty_lookup). Guarded by m_blocks_mutex.
    std::map<std::string, block_diff_lookup_fn> m_chain_diff_lookups;

    // The pool rate history luck is integrated over (core/pool_luck.hpp).
    // m_luck_history_mutex is a LEAF lock: nothing else is taken while it is
    // held, and it may be taken under m_blocks_mutex.
    core::luck::RateHistory m_luck_history;
    mutable std::mutex m_luck_history_mutex;

    std::shared_ptr<void> m_merged_block_store;  // MergedBlockStore (opaque)
    coin_peer_info_fn m_ltc_peer_info_fn;
    coin_peer_info_fn m_doge_peer_info_fn;
    coin_peer_info_fn m_coin_peer_info_fn;
    coin_peer_info_fn m_coin_sync_status_fn;  // embedded coin header-sync provider
    // Merge the header-sync provider snapshot into a /broadcaster_status
    // response (additive fields only; running/last_broadcast untouched).
    // No-op when the provider is unwired or throws.
    void augment_with_coin_sync_status(nlohmann::json& result);
    // The /broadcaster_status and /merged_broadcaster_status bodies before
    // the viewer's masking (rest_broadcaster_status / _merged_ apply it).
    nlohmann::json broadcaster_status_body();
    nlohmann::json merged_broadcaster_status_body();
    block_verify_fn_t m_block_verify_fn;  // default (parent chain)
    std::map<std::string, block_verify_fn_t> m_chain_verify_fns; // per-chain
    // One verification pass for the row with this hash. The row is looked up
    // under m_blocks_mutex each time it is touched, never by a remembered
    // index: record_found_block re-sorts the list on every insert.
    void verify_found_block(const std::string& block_hash);

    // Pool start time for /uptime
    std::chrono::steady_clock::time_point m_start_time{std::chrono::steady_clock::now()};

    // Stratum tuning (shared with all StratumSessions via pointer)
    StratumConfig m_stratum_config;
    std::string m_cors_origin;  // empty = no CORS header; set explicitly if needed
    std::string m_auth_token;   // auth token for sensitive endpoints; empty = no auth
public:
    void set_stratum_config(const StratumConfig& cfg) { m_stratum_config = cfg; }
    bool merged_ready() const override { return !m_stratum_config.merged_chains_expected || m_mm_manager != nullptr; }
    std::optional<uint16_t> decide_job_payout(
        std::vector<unsigned char>& payout_script,
        std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged) const override;
    const StratumConfig& get_stratum_config() const override { return m_stratum_config; }
    void set_cors_origin(const std::string& origin) { m_cors_origin = origin; }
    const std::string& get_cors_origin() const { return m_cors_origin; }

    // Authentication token for sensitive endpoints (/control/*, /web/log, /logs/export)
    // Empty = no auth required (NOT recommended for production)
    void set_auth_token(const std::string& token) { m_auth_token = token; }
    bool verify_auth_token(const std::string& token) const {
        return !m_auth_token.empty() && token == m_auth_token;
    }
    bool auth_required() const { return !m_auth_token.empty(); }

    // Dashboard static file serving directory
    void set_dashboard_dir(const std::string& dir) { m_dashboard_dir = dir; }
    const std::string& get_dashboard_dir() const { return m_dashboard_dir; }

    // Google Analytics (or compatible) measurement ID injected into HTML pages
    void set_analytics_id(const std::string& id) { m_analytics_id = id; }
    const std::string& get_analytics_id() const { return m_analytics_id; }

    // Custom external block explorer link prefixes (overrides defaults)
    void set_custom_explorer_links(const std::string& addr, const std::string& block, const std::string& tx) {
        m_custom_address_explorer = addr;
        m_custom_block_explorer = block;
        m_custom_tx_explorer = tx;
    }

    // Explorer API
    using explorer_chaininfo_fn_t = std::function<nlohmann::json(const std::string& chain)>;
    using explorer_blockhash_fn_t = std::function<std::string(uint32_t height, const std::string& chain)>;
    using explorer_getblock_fn_t  = std::function<nlohmann::json(const std::string& hash, const std::string& chain)>;
    void set_explorer_enabled(bool enabled) { m_explorer_enabled = enabled; }
    bool is_explorer_enabled() const { return m_explorer_enabled; }
    void set_explorer_url(const std::string& url) { m_explorer_url = url; }
    const std::string& get_explorer_url() const { return m_explorer_url; }
    /// The explorer UI listens on this host only: the dashboard links to it
    /// for a visitor on this host, and for no other (unless explorer_url is set).
    void set_explorer_local_only(bool local_only) { m_explorer_local_only = local_only; }

    // Uppercase coin symbol for THIS node. Enum-derived for the consensus-
    // supported coins; falls back to the config-driven m_coin_label when the
    // chain has no Blockchain enum entry (BCH / NMC-aux), so topology and
    // node_info never emit a blank symbol. "" only when truly unconfigured.
    std::string node_symbol() const {
        // Enum-derived symbol for the consensus-supported coins.
        std::string enum_sym;
        switch (m_blockchain) {
            case Blockchain::LITECOIN: enum_sym = "LTC";  break;
            case Blockchain::BITCOIN:  enum_sym = "BTC";  break;
            case Blockchain::DOGECOIN: enum_sym = "DOGE"; break;
            case Blockchain::DASH:     enum_sym = "DASH"; break;
            case Blockchain::DIGIBYTE: enum_sym = "DGB";  break;
            default:                                      break;
        }
        // The configured coin label is the runtime truth: BCH / NMC / BIP110
        // share the BITCOIN enum but must NOT be labelled "BTC". Resolve the
        // label through the coin registry first, then fall back to the enum
        // symbol (then the raw uppercased label). "" only when unconfigured.
        return core::resolve_node_symbol(m_coin_label, enum_sym);
    }
    // Primary chain key for THIS node, derived from its configured blockchain
    // (lowercase symbol). Used as the default chain for explorer / coin-admin
    // endpoints instead of a hardcoded "ltc": a DGB/DASH/BTC node must not
    // silently serve Litecoin data. Empty for UNKNOWN so callers surface a
    // truthful "chain not enabled" rather than a fabricated coin identity.
    std::string primary_chain_key() const {
        switch (m_blockchain) {
            case Blockchain::LITECOIN: return "ltc";
            case Blockchain::BITCOIN:  return "btc";
            case Blockchain::DOGECOIN: return "doge";
            case Blockchain::DASH:     return "dash";
            case Blockchain::DIGIBYTE: return "dgb";
            default:                   break;
        }
        std::string s = m_coin_label;
        for (auto& ch : s) if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + 32);
        return s;  // "" only when truly unconfigured -> callers surface "not enabled"
    }
    void set_explorer_chaininfo_fn(explorer_chaininfo_fn_t fn) { m_explorer_chaininfo_fn = thread_safe_wrap(std::move(fn)); }
    void set_explorer_blockhash_fn(explorer_blockhash_fn_t fn) { m_explorer_blockhash_fn = thread_safe_wrap(std::move(fn)); }
    void set_explorer_getblock_fn(explorer_getblock_fn_t fn) { m_explorer_getblock_fn = thread_safe_wrap(std::move(fn)); }
    bool has_explorer_chaininfo_fn() const { return !!m_explorer_chaininfo_fn; }
    bool has_explorer_blockhash_fn() const { return !!m_explorer_blockhash_fn; }
    bool has_explorer_getblock_fn() const { return !!m_explorer_getblock_fn; }
    nlohmann::json call_explorer_chaininfo(const std::string& c) { return m_explorer_chaininfo_fn(c); }
    std::string call_explorer_blockhash(uint32_t h, const std::string& c) { return m_explorer_blockhash_fn(h, c); }
    nlohmann::json call_explorer_getblock(const std::string& h, const std::string& c) { return m_explorer_getblock_fn(h, c); }

    // ── Daemonless coin-chain query hook ───────────────────────────────────
    // A coin backend that can answer chain queries (getbestblockhash /
    // getblockhash / getblockchaininfo) from its OWN validated state — e.g.
    // DASH's SPV HeaderChain — installs one function here instead of three.
    // One hook for all three keeps the answers structurally consistent: a
    // bestblockhash can never disagree with the bestblockhash inside the same
    // backend's getblockchaininfo.
    //
    // The return value is the bare daemon-compatible result on success, or an
    // object carrying "error"/"unavailable_reason" naming the condition that
    // blocked the answer, with the measured value and the threshold. A backend
    // must never substitute a plausible zero for state it does not own — the
    // callers here forward the refusal verbatim rather than flattening it.
    using coin_chain_query_fn_t = std::function<nlohmann::json(
        const std::string& method, const nlohmann::json& params, const std::string& chain)>;
    void set_coin_chain_query_fn(coin_chain_query_fn_t fn) { m_coin_chain_query_fn = thread_safe_wrap(std::move(fn)); }
    bool has_coin_chain_query_fn() const { return !!m_coin_chain_query_fn; }
    nlohmann::json call_coin_chain_query(const std::string& method,
                                         const nlohmann::json& params,
                                         const std::string& chain) {
        return m_coin_chain_query_fn(method, params, chain);
    }

    // Mempool explorer callbacks
    using explorer_mempoolinfo_fn_t  = std::function<nlohmann::json(const std::string& chain)>;
    using explorer_rawmempool_fn_t   = std::function<nlohmann::json(const std::string& chain, bool verbose, uint32_t limit)>;
    using explorer_mempoolentry_fn_t = std::function<nlohmann::json(const std::string& txid, const std::string& chain)>;
    void set_explorer_mempoolinfo_fn(explorer_mempoolinfo_fn_t fn) { m_explorer_mempoolinfo_fn = thread_safe_wrap(std::move(fn)); }
    void set_explorer_rawmempool_fn(explorer_rawmempool_fn_t fn) { m_explorer_rawmempool_fn = thread_safe_wrap(std::move(fn)); }
    void set_explorer_mempoolentry_fn(explorer_mempoolentry_fn_t fn) { m_explorer_mempoolentry_fn = thread_safe_wrap(std::move(fn)); }
    bool has_explorer_mempoolinfo_fn() const { return !!m_explorer_mempoolinfo_fn; }
    bool has_explorer_rawmempool_fn() const { return !!m_explorer_rawmempool_fn; }
    bool has_explorer_mempoolentry_fn() const { return !!m_explorer_mempoolentry_fn; }
    nlohmann::json call_explorer_mempoolinfo(const std::string& c) { return m_explorer_mempoolinfo_fn(c); }
    nlohmann::json call_explorer_rawmempool(const std::string& c, bool v, uint32_t l) { return m_explorer_rawmempool_fn(c, v, l); }
    nlohmann::json call_explorer_mempoolentry(const std::string& t, const std::string& c) { return m_explorer_mempoolentry_fn(t, c); }

    // Primary payout address (for legacy /payout_addr endpoint)
    void set_payout_address(const std::string& addr) { m_payout_address = addr; }
    const std::string& get_payout_address() const { return m_payout_address; }

    // P2P peer info callback — returns JSON array of peer objects [{address,version,incoming,uptime,txpool_size}]
    using peer_info_fn_t = std::function<nlohmann::json()>;
    void set_peer_info_fn(peer_info_fn_t fn) { m_peer_info_fn = thread_safe_wrap(std::move(fn)); }

    // ── Runtime admin callbacks (pool peer bans + whitelist) ─────────────
    // Dispatched to NodeImpl on the io_context thread via thread_safe_wrap.
    // All endpoints gated by loopback-only check in process_request.
    using admin_list_bans_fn_t        = std::function<nlohmann::json()>;
    using admin_ban_ip_fn_t           = std::function<nlohmann::json(const std::string& ip, int duration_sec)>;
    using admin_unban_ip_fn_t         = std::function<nlohmann::json(const std::string& ip)>;
    using admin_list_whitelist_fn_t   = std::function<nlohmann::json()>;
    using admin_whitelist_add_fn_t    = std::function<nlohmann::json(const std::string& host, uint16_t port)>;
    using admin_whitelist_remove_fn_t = std::function<nlohmann::json(const std::string& host, uint16_t port)>;
    using admin_list_peers_fn_t       = std::function<nlohmann::json()>;
    using admin_drop_peer_fn_t        = std::function<nlohmann::json(const std::string& ip)>;
    using admin_dial_peer_fn_t        = std::function<nlohmann::json(const std::string& host, uint16_t port)>;

    void set_admin_list_bans_fn(admin_list_bans_fn_t fn)             { m_admin_list_bans_fn = thread_safe_wrap(std::move(fn)); }
    void set_admin_ban_ip_fn(admin_ban_ip_fn_t fn)                   { m_admin_ban_ip_fn = thread_safe_wrap(std::move(fn)); }
    void set_admin_unban_ip_fn(admin_unban_ip_fn_t fn)               { m_admin_unban_ip_fn = thread_safe_wrap(std::move(fn)); }
    void set_admin_list_whitelist_fn(admin_list_whitelist_fn_t fn)   { m_admin_list_whitelist_fn = thread_safe_wrap(std::move(fn)); }
    void set_admin_whitelist_add_fn(admin_whitelist_add_fn_t fn)     { m_admin_whitelist_add_fn = thread_safe_wrap(std::move(fn)); }
    void set_admin_whitelist_remove_fn(admin_whitelist_remove_fn_t fn) { m_admin_whitelist_remove_fn = thread_safe_wrap(std::move(fn)); }
    void set_admin_list_peers_fn(admin_list_peers_fn_t fn)           { m_admin_list_peers_fn = thread_safe_wrap(std::move(fn)); }
    void set_admin_drop_peer_fn(admin_drop_peer_fn_t fn)             { m_admin_drop_peer_fn = thread_safe_wrap(std::move(fn)); }
    void set_admin_dial_peer_fn(admin_dial_peer_fn_t fn)             { m_admin_dial_peer_fn = thread_safe_wrap(std::move(fn)); }

    bool has_admin_fns() const { return !!m_admin_list_bans_fn; }
    nlohmann::json call_admin_list_bans()      { return m_admin_list_bans_fn(); }
    nlohmann::json call_admin_ban_ip(const std::string& ip, int d)       { return m_admin_ban_ip_fn(ip, d); }
    nlohmann::json call_admin_unban_ip(const std::string& ip)             { return m_admin_unban_ip_fn(ip); }
    nlohmann::json call_admin_list_whitelist()                           { return m_admin_list_whitelist_fn(); }
    nlohmann::json call_admin_whitelist_add(const std::string& h, uint16_t p) { return m_admin_whitelist_add_fn(h, p); }
    nlohmann::json call_admin_whitelist_remove(const std::string& h, uint16_t p) { return m_admin_whitelist_remove_fn(h, p); }
    nlohmann::json call_admin_list_peers()                               { return m_admin_list_peers_fn(); }
    nlohmann::json call_admin_drop_peer(const std::string& ip)            { return m_admin_drop_peer_fn(ip); }
    nlohmann::json call_admin_dial_peer(const std::string& h, uint16_t p) { return m_admin_dial_peer_fn(h, p); }

    // ── Embedded-coin admin (LTC/DOGE seed peer management) ──────────────
    // Operates on the CoinPeerManager for the requested chain; adds
    // peers discovered out-of-band (config, DNS recovery, operator input).
    using admin_coin_list_peers_fn_t = std::function<nlohmann::json(const std::string& chain)>;
    using admin_coin_add_peer_fn_t   = std::function<nlohmann::json(const std::string& chain, const std::string& host, uint16_t port)>;
    void set_admin_coin_list_peers_fn(admin_coin_list_peers_fn_t fn) { m_admin_coin_list_peers_fn = thread_safe_wrap(std::move(fn)); }
    void set_admin_coin_add_peer_fn(admin_coin_add_peer_fn_t fn)     { m_admin_coin_add_peer_fn = thread_safe_wrap(std::move(fn)); }
    bool has_admin_coin_fns() const { return !!m_admin_coin_add_peer_fn; }
    nlohmann::json call_admin_coin_list_peers(const std::string& c)  { return m_admin_coin_list_peers_fn(c); }
    nlohmann::json call_admin_coin_add_peer(const std::string& c, const std::string& h, uint16_t p) { return m_admin_coin_add_peer_fn(c, h, p); }

    // Port configuration for /node_info
    void set_p2p_port(uint16_t port) { m_p2p_port = port; }
    void set_worker_port(uint16_t port) { m_worker_port = port; }
    // The configured --external-ip value: an address, or a host name that
    // auto_detect_external_info() resolves (external_ip(), external_host()).
    void set_external_ip(const std::string& ip) { m_external_ip = ip; }
    void set_pool_version(const std::string& ver) { m_pool_version = ver; }
    // Config-driven coin label (raw --blockchain/cfg string). Only consulted
    // by node_symbol()/primary_chain_key() when the consensus Blockchain enum
    // has no entry for this chain (e.g. embedded BCH / NMC-aux), so the
    // dashboard labels every node truthfully instead of going blank. Web-layer
    // only -- never feeds consensus/address-validation.
    void set_coin_label(const std::string& sym) { m_coin_label = sym; }

    // Per-coin REST override (c2pool-v37-xmr). A coin whose stats live OUTSIDE
    // this class -- the v37 XMR node: its own stratum, its own owed ledger, its
    // own chain view -- answers the p2pool-compatible GET endpoints itself.
    // Consulted FIRST for every GET path; std::nullopt = "not mine", fall
    // through to the built-in route. Unset (every other coin) = no change.
    using rest_override_fn_t = std::function<std::optional<nlohmann::json>(const std::string& path)>;
    void set_rest_override_fn(rest_override_fn_t fn) { m_rest_override_fn = std::move(fn); }
    std::optional<nlohmann::json> call_rest_override(const std::string& path) const {
        if (!m_rest_override_fn) return std::nullopt;
        return m_rest_override_fn(path);
    }
    // Per-coin payout-scheme display name. Empty (default, every coin but
    // XMR) = the static UI is served byte-for-byte. Non-empty = every served
    // .html/.htm/.js/.mjs has the literal PPLNS rewritten by
    // rewrite_payout_scheme_label() below (the v37 XMR scheme is WRS / PPR).
    void set_payout_scheme_label(const std::string& label) { m_payout_scheme_label = label; }
    const std::string& get_payout_scheme_label() const { return m_payout_scheme_label; }
    const std::string& get_pool_version() const { return m_pool_version; }

    /// One lookup on a detached thread (non-blocking): with a configured
    /// address, none; with a configured host name, that name's address
    /// (resolve_host_address); with nothing configured (or "0.0.0.0"), the
    /// public IPv4 address from ifconfig.me (an answer that is not an IPv4
    /// address is dropped). Safe to call from any thread.
    void auto_detect_external_info();
    /// The address /node_info shows: the configured address, else the
    /// address the configured host name resolved to, else (nothing
    /// configured) the one the probe found, else "0.0.0.0". A configured
    /// host name is never shown here, and never replaced by the probe's.
    std::string external_ip() const;
    /// The configured host name (/node_info external_host); "" when the
    /// configured value is an address or unset.
    std::string external_host() const;
    /// /node_info external_ip_state: "ok" (external_ip is an address),
    /// "pending" (the lookup is running), "failed" (it ended with no
    /// address), "offline" (no lookup was started and none is configured).
    std::string external_ip_state() const;
    /// The first IPv4 address `host` resolves to, else its first IPv6
    /// address, else "". Blocking.
    static std::string resolve_host_address(const std::string& host);
    /// The first IPv4 address of `addrs`, else the first IPv6 one, else "".
    static std::string pick_host_address(const std::vector<boost::asio::ip::address>& addrs);
    /// Tests: the fetch auto_detect_external_info() runs on its thread, in
    /// place of the ifconfig.me request. Returns "" when it finds none.
    void set_external_ip_probe(std::function<std::string()> fetch);
    /// Tests: the lookup of a configured host name, in place of
    /// resolve_host_address. Returns "" when the name does not resolve.
    void set_external_host_resolver(std::function<std::string(const std::string&)> resolve);

    // Best share difficulty tracking (for /best_share, /miner_stats)
    // share_hash: optional pow-hash of the record-setting share (display only;
    // DASH stratum submit path supplies it so the Best Share card can show the
    // exact hash that got closest to net difficulty).
    // update_best=false: feed only the hashrate ring, the share counter and the
    // recent-share-difficulty snapshot. LTC passes false for every verified
    // sharechain share: those carry the share TARGET difficulty of any pool
    // miner, which is not an achieved hash and must not reach the Best Share
    // card (p2pool work.py records target_to_difficulty(pow_hash) of local
    // submits only).
    // net_diff_at_share: the network difficulty the hash was checked against
    // (the job's block bits), passed to update_best_difficulty; <= 0: the
    // node's network difficulty at record time.
    void record_share_difficulty(double difficulty, const std::string& miner,
                                 const std::string& share_hash = "",
                                 bool update_best = true,
                                 double net_diff_at_share = 0.0);
    void record_merged_share_difficulty(double difficulty, const std::string& miner);
    // Best Share card legs only (no ring / counters). Raises the primary
    // all_time / session / round legs and, when update_merged, the merged
    // all_time / round legs. Python p2pool work.py update_best_difficulty.
    // Each raised leg keeps the network difficulty in effect for the hash:
    // net_diff_at_share for the primary legs (the difficulty of the job's
    // block bits; <= 0: the node's network difficulty at record time) and,
    // for the merged legs, the difficulty of the current aux work (the
    // target try_submit_merged_blocks compares against).
    void update_best_difficulty(double difficulty, const std::string& miner,
                                const std::string& pow_hash_hex = "",
                                bool update_merged = true,
                                double net_diff_at_share = 0.0);
    // Difficulty of compact block bits given as 8-char BE hex (stratum /
    // GBT "bits"): target_to_difficulty(bits_to_target(bits)), the value the
    // stratum block check and refresh_work compute. 0 on malformed input.
    static double bits_hex_to_difficulty(const std::string& nbits_hex);
    // True when update_best_difficulty(difficulty, ..., update_merged) would
    // raise a leg: the cheap gate a caller runs before it rebuilds the share's
    // hash for the card.
    bool beats_best_difficulty(double difficulty, bool update_merged = true) const;
    // Median of the per-share target difficulties in a sharechain window
    // (p2pool web.py best_share median_pct). 0 for an empty window.
    static double median_share_difficulty(std::vector<double> diffs);
    /// IWorkSource override: the LTC stratum path (this class is its work
    /// source) reports the achieved scrypt difficulty of every accepted
    /// pseudoshare here. It feeds the Best Share legs only; the pow-hash is
    /// recomputed only when the share can set a record. Display only.
    void record_best_pseudoshare(
        double share_difficulty, const std::string& miner,
        const std::string& coinb1, const std::string& coinb2,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        uint32_t version, const std::string& prevhash_hex,
        const std::string& nbits_hex,
        const std::vector<std::string>& merkle_branches) override;
    /// IWorkSource overrides: the easiest aux target's difficulty (the merged
    /// manager's check_difficulty(); 0 without one), and the merged check of
    /// a submission the stratum session does not hand to mining_submit: the
    /// header the job and the submission make, its scrypt (the gate's digest
    /// when it is of these bytes), check_merged_mining. No share is made.
    double merged_check_difficulty() const override;
    void check_merged_submission(const std::string& username,
                                 const std::string& extranonce1, const std::string& extranonce2,
                                 const std::string& ntime, const std::string& nonce,
                                 const JobSnapshot* job) override;
    // This binary fed the Best Share primary legs from its share tracker hook
    // before sidecar v3 (bip110; DASH is detected from its blockchain): a
    // v1/v2 primary all-time leg is a share target and is dropped at load.
    // Call before load_stat_log.
    void set_best_share_tracker_fed_before_v3(bool fed) { m_best_share_tracker_fed_before_v3 = fed; }
    // A pool block was won -> the sharechain round boundary moved. Reset the
    // round-level best-share tracker (all_time / session are left untouched).
    // See #922: round previously only ever raised, degenerating into a
    // permanent duplicate of all_time after the first block.
    void reset_best_difficulty_round(uint64_t ts = 0);

    // Stat log entry (appended every 5 minutes, rolling 24h window for /web/log JSON)
    void update_stat_log();
private:

    // Fallback address resolver for invalid/empty miner addresses (redistribute / DOGE→LTC)
    address_fallback_fn_t m_address_fallback_fn;

    // Dashboard static file serving directory (empty = disabled)
    std::string m_dashboard_dir;
    // Google Analytics measurement ID (e.g. "G-XXXXXXXXXX")
    std::string m_analytics_id;
    // Custom external block explorer link prefixes (empty = use Blockchair defaults)
    std::string m_custom_address_explorer;
    std::string m_custom_block_explorer;
    std::string m_custom_tx_explorer;
    // Explorer configuration
    bool m_explorer_enabled{false};
    std::string m_explorer_url;  // URL for dashboard nav link injection
    bool m_explorer_local_only = false;  // explorer UI on this host only (dashboard link)
    // Explorer data callbacks (set by c2pool_refactored.cpp)
    explorer_chaininfo_fn_t m_explorer_chaininfo_fn;
    explorer_blockhash_fn_t m_explorer_blockhash_fn;
    explorer_getblock_fn_t  m_explorer_getblock_fn;
    // Daemonless coin-chain query hook (DASH header chain; see setter above)
    coin_chain_query_fn_t   m_coin_chain_query_fn;
    // Mempool explorer callbacks
    explorer_mempoolinfo_fn_t  m_explorer_mempoolinfo_fn;
    explorer_rawmempool_fn_t   m_explorer_rawmempool_fn;
    explorer_mempoolentry_fn_t m_explorer_mempoolentry_fn;
    // Admin callbacks (runtime pool peer ban/whitelist management)
    admin_list_bans_fn_t        m_admin_list_bans_fn;
    admin_ban_ip_fn_t           m_admin_ban_ip_fn;
    admin_unban_ip_fn_t         m_admin_unban_ip_fn;
    admin_list_whitelist_fn_t   m_admin_list_whitelist_fn;
    admin_whitelist_add_fn_t    m_admin_whitelist_add_fn;
    admin_whitelist_remove_fn_t m_admin_whitelist_remove_fn;
    admin_list_peers_fn_t       m_admin_list_peers_fn;
    admin_drop_peer_fn_t        m_admin_drop_peer_fn;
    admin_dial_peer_fn_t        m_admin_dial_peer_fn;
    admin_coin_list_peers_fn_t  m_admin_coin_list_peers_fn;
    admin_coin_add_peer_fn_t    m_admin_coin_add_peer_fn;
    // Primary payout address for legacy API
    std::string m_payout_address;

    // P2P peer info callback
    peer_info_fn_t m_peer_info_fn;
    // m_peer_info_fn() with each incoming peer's "address" masked unless
    // reveal_ips (#1985). Outgoing peers are dialed public nodes, kept as-is.
    nlohmann::json peer_info_for_viewer(bool reveal_ips);

    // Port configuration. 0 = not configured / no listener bound. Each coin's
    // main wires the REAL runtime ports (stratum -> worker_port, sharechain ->
    // p2p_port); these members are consumed only by rest_node_info (/node_info),
    // so a template constant must never masquerade as this node's live port.
    uint16_t m_p2p_port{0};
    uint16_t m_worker_port{0};
    std::string m_external_ip;
    // The public-IP probe (auto_detect_external_info): its detached thread
    // holds this state, never the MiningInterface.
    struct ExternalIpProbe {
        std::mutex m;
        std::string ip;        // found: probed, or the configured host name's address
        bool started = false;  // auto_detect_external_info() started the lookup
        bool finished = false; // the lookup ended (with or without an address)
        bool closed = false;   // stop_background(): nothing written or logged after
    };
    std::shared_ptr<ExternalIpProbe> m_ip_probe = std::make_shared<ExternalIpProbe>();
    std::function<std::string()> m_ip_probe_fetch;
    std::function<std::string(const std::string&)> m_ip_host_resolver;
    std::string m_pool_version{"c2pool/0.1.0-alpha"};

    // Best share difficulty tracking
    struct BestDifficulty {
        double all_time{0.0};
        std::string all_time_miner;
        std::string all_time_hash;   // pow-hash of the record share (display only)
        uint64_t all_time_ts{0};
        double session{0.0};
        std::string session_miner;
        std::string session_hash;
        uint64_t session_ts{0};
        double round{0.0};
        std::string miner;       // round-level miner (backward compat)
        std::string hash;        // round-level pow-hash (display only)
        uint64_t timestamp{0};   // round-level timestamp (backward compat)
        uint64_t round_start{0};
        // Merged chain (DOGE) best share tracking
        double merged_all_time{0.0};
        std::string merged_all_time_miner;
        uint64_t merged_all_time_ts{0};
        double merged_round{0.0};
        std::string merged_round_miner;
        uint64_t merged_round_ts{0};
        uint64_t merged_round_start{0};
        // Network difficulty in effect for each leg's hash when it was
        // recorded (update_best_difficulty); 0 = unknown (an all-time leg
        // loaded from a sidecar older than v3). pct_of_block reads these.
        double all_time_net_diff{0.0};
        double session_net_diff{0.0};
        double round_net_diff{0.0};
        double merged_all_time_net_diff{0.0};
        double merged_round_net_diff{0.0};
    };
    BestDifficulty m_best_difficulty;
    mutable std::mutex m_best_diff_mutex;
    // Difficulty of the first aux chain's current work (2^224 / target), the
    // aux network difficulty /best_share serves; 0 without merged mining.
    // symbol (optional) receives that chain's symbol. Takes the merged
    // manager's lock: never call with m_best_diff_mutex held.
    double merged_network_difficulty_now(std::string* symbol = nullptr) const;
    // One served Best Share leg: difficulty, network_difficulty_at_share,
    // pct_of_block and pct_basis. pct_of_block is against at_share when it
    // is known (pct_basis "at_share"), else against live (pct_basis
    // "current"); 0 when neither is known.
    static nlohmann::json best_share_leg_json(double difficulty, double at_share, double live);
    // ── ALL-TIME best-share persistence ─────────────────────────────────
    // Measured (primary node, 2026-08-05, uptime 36 min): /local_stats
    // best_share showed all_time == session == round — the "all-time" leg
    // reset on every restart because it lived only in memory, so the card
    // was quietly lying about what "all time" means. Persisted as a small
    // sidecar JSON next to the stat log (all_time + merged all_time legs ONLY: session and
    // round are honestly per-process/per-round). Display only.
    std::string best_share_db_path() const {
        return m_stat_log_path.empty() ? std::string()
                                       : m_stat_log_path + ".best.json";
    }
    void save_best_share_all_time();
    void load_best_share_all_time();
    bool m_best_share_tracker_fed_before_v3{false};

    // Per-miner rolling hashrate ring populated by
    // record_share_difficulty; consumed by rest_pplns_current
    // (hashrate_hps) + rest_pplns_miner (hashrate_series).
    HashrateRing m_hashrate_ring;

    // Most-recent real recorded share difficulty (vardiff target), fed by
    // record_share_difficulty and snapshotted into the stat log to drive the
    // share-difficulty trend line. 0 == no shares seen yet (honest-absent).
    std::atomic<double> m_recent_share_difficulty{0.0};

    // #159 (G8): cumulative count of accepted local shares, incremented once
    // per accepted share in record_share_difficulty. update_stat_log diffs it
    // against m_stat_shares_prev to fill the per-interval 'shares' series that
    // was previously hardcoded to 0 (dead p2pool-compatible /web/log graph).
    // Display/telemetry only — never read by any share/consensus/reward path.
    std::atomic<uint64_t> m_stat_shares_cum{0};
    // Prev-cumulative snapshots for the per-interval diff (only touched from
    // update_stat_log, which runs single-threaded on the stat-log timer).
    uint64_t m_stat_shares_prev{0};
    // Per-session cumulative accepted-share counters from the previous
    // update_stat_log() tick; diffed to derive local_share_hash_rates
    // (share-work H/s) directly from accepted+vardiff, no proxy. Keyed by
    // stratum session id; a session that drops between ticks simply has no
    // baseline next tick and contributes 0 (same discipline as m_stat_shares_prev).
    std::map<std::string, uint64_t> m_share_accepted_prev;
    double m_share_sample_prev_time{0.0};  // wall-clock of previous tick; 0 = none yet
    uint64_t m_stat_stale_prev{0};

    // Stat log for /web/log JSON endpoint (rolling 24h window)
    struct StatLogEntry {
        double time;
        double pool_hash_rate;
        double pool_stale_prop;
        double network_difficulty{0};   // chain difficulty snapshot at sample time
        double share_difficulty{0};     // real share (vardiff) difficulty; honest-absent 0
        nlohmann::json local_hash_rates;       // {addr: hashrate}
        nlohmann::json local_share_hash_rates; // {addr: share-work H/s = accepted-delta * vardiff * 2^32 / dt}
        nlohmann::json local_dead_hash_rates;  // {addr: dead_hashrate}
        int worker_count{0};              // unique address.worker combos
        int miner_count{0};               // unique base addresses
        int connected_count{0};           // raw stratum TCP connections
        uint64_t shares;
        uint64_t stale_shares;
        double current_payout;
        nlohmann::json current_payouts;   // {addr: payout_float}
        nlohmann::json merged_current_payouts; // {ltc_addr: merged_amount}
        nlohmann::json peers;             // {incoming: N, outgoing: N}
        nlohmann::json desired_versions;  // {version_str: hashrate}
        double attempts_to_share;
        double attempts_to_block;
        double block_value;
        double memory_usage{0};           // RSS in bytes
        double work_latency{0};           // template build latency (ms)
        nlohmann::json traffic;           // {incoming: B/s, outgoing: B/s}
    };
    std::vector<StatLogEntry> m_stat_log;
    mutable std::mutex m_stat_log_mutex;
    std::string m_stat_log_path;  // persistence file path (empty = no persistence)

    // ── Frozen-estimator graph-store guard ───────────────────────────────────
    // A live pool-rate estimator recomputed every 60 s tick over a sliding
    // share window essentially never yields the same bit-identical nonzero
    // double for many consecutive ticks (empirical ceiling on live data: 4).
    // A long identical run means the estimator upstream is FROZEN (e.g. a
    // stale latched anchor carried forward by a last-good latch); recording it
    // bakes a fake flat plateau into the persisted graph_db that survives
    // restarts — the estimator-side staleness bound stops NEW pollution but
    // cannot clean what a frozen value already wrote. After
    // kMaxIdenticalPoolRateRun consecutive bit-identical nonzero samples
    // (~10 min at the 60 s cadence, matching the estimator-side 600 s
    // staleness bound) the sample is recorded honest-absent 0.0 so the graph
    // BREAKS instead of extending a fabricated rectangle. Display-only:
    // nothing here feeds vardiff/consensus. Accessed only from the
    // single-threaded stat-log timer (update_stat_log) and startup load.
    static constexpr int kMaxIdenticalPoolRateRun = 10;
    double m_phr_freeze_last{0.0};   // last RAW estimator value seen
    int m_phr_freeze_run{0};         // consecutive bit-identical raw samples
    bool m_phr_freeze_logged{false}; // one warning per freeze episode
    // Share-chain liveness for the no-local-miners banner (display only).
    // Most lanes compute the pool rate from the stored share-chain head with
    // no "now", so a share chain that stopped keeps a nonzero rate. The best
    // share hash is sampled by update_stat_log (60 s) and rest_local_stats;
    // the chain is live only if that hash changed within the window. A null
    // hash is never a change; the first non-null hash is only a baseline.
    static constexpr int64_t kShareChainLiveWindowS = 900;
    std::mutex m_tip_live_mutex;
    uint256 m_tip_live_hash;
    bool m_tip_live_seen{false};
    int64_t m_tip_live_changed_s{0};   // steady seconds of the last change; 0 = none
    // Load-time self-heal for stores polluted BEFORE the ingest guard existed:
    // zero pool_hash_rate (and the desired_versions derived from it) across any
    // persisted run longer than the ingest guard could ever write. Caller holds
    // m_stat_log_mutex. Returns the number of entries sanitized.
    std::size_t sanitize_frozen_pool_rate_runs();
    // Set when the sanitizer changed entries; load_graph_views then discards
    // the .views sidecar (its bins still carry the plateau) and re-seeds from
    // the sanitized flat log.
    bool m_flat_sanitized_on_load{false};
public:
    /// Set persistence path for stat log (call before start)
    void set_stat_log_path(const std::string& path) { m_stat_log_path = path; }
    /// Save stat log to disk (atomic write). Called periodically + on shutdown.
    void save_stat_log();
    /// Load stat log from disk. Called once at startup.
    void load_stat_log();
    /// True once the binned graph views are loaded/seeded and answering the
    /// long horizons. Until then week/month/year serve from the flat fallback.
    bool graph_views_ready() const { return m_views_ready.load(std::memory_order_acquire); }
private:
    // ── G4: year-scale binned graph history (p2pool graph.py port) ───────────
    // A coin-generic binned history DB (core::graph) that backs the long-horizon
    // graph views (last_week / last_month / last_year). last_hour / last_day are
    // still served from the flat m_stat_log above — the 60s samples are denser
    // than useful there and binning would only introduce null gaps. Fed one
    // datum per 60s update_stat_log tick; persisted to <stat_log_path>.views on
    // the existing save cadence; seeded from the flat log on first upgrade.
    core::graph::HistoryDatabase m_history;
    mutable std::mutex m_history_mutex;
    // Guards the crossover: while false, week/month/year fall back to the flat
    // path (never worse than today). Set true once bins are loaded/seeded.
    std::atomic<bool> m_views_ready{false};
    // #159 (G6): true when load_graph_views seeded the binned DB fresh this boot
    // (no usable .views sidecar). Gates the found-block network_difficulty fold
    // so a healthy sidecar is never double-counted across restarts.
    std::atomic<bool> m_views_freshly_seeded{false};
    // Background seed thread (used when the .views file is absent/corrupt/geometry-
    // mismatched and all views must be replayed from the flat log). Joined in the
    // destructor. Long views answer from the flat fallback until it completes.
    std::thread m_views_seed_thread;
    std::atomic<bool> m_views_seed_stop{false};
    double m_views_watermark{0.0};  // last binned datum time (persisted)

    std::string graph_views_path() const {
        return m_stat_log_path.empty() ? std::string()
                                       : m_stat_log_path + ".views";
    }
    // The stream schema (~21 streams). Coin-generic; identical for every coin.
    static std::vector<std::pair<std::string, core::graph::DataStreamDescription>>
        graph_stream_descriptions();
    // Fold one flat StatLogEntry into every binned stream. Caller holds
    // m_history_mutex.
    void feed_history_entry(const StatLogEntry& e);
    // Serve one long view from the bins ([] if unknown source / empty).
    nlohmann::json graph_view_data(const std::string& source, const std::string& view);
    // Persistence + one-time seed/replay migration for the .views sidecar.
    void save_graph_views();
    void load_graph_views();   // called at the tail of load_stat_log
    void seed_graph_views_from_flat();  // background replay of the whole flat log
public:

    // Network difficulty history for /network_difficulty
    struct NetDiffSample { double ts; double difficulty; std::string source; };
    std::vector<NetDiffSample> m_netdiff_history;  // oldest-first, capped at 2000
    mutable std::mutex m_netdiff_mutex;
    double m_last_netdiff_sampled{0.0};  // dedup: skip if unchanged
    void add_netdiff_sample(double difficulty, const std::string& source);

    // Push a live network difficulty into the cache atomic + the sample history
    // from a coin-tip source that does NOT run refresh_work(). refresh_work()
    // (the RPC/getblocktemplate work path, web_server.cpp ~1590) is the only
    // place that populates m_network_difficulty on the LTC family; a daemonless
    // DASH node never runs it, so netdiff stays 0 -> found-block rows carry a
    // null network_difficulty -> the dashboard's drawDiffRatioBars gate skips
    // the block trails, luck reads null, the netdiff graph is flat 0. This lets
    // the embedded coin-tip follower feed the same atomic those consumers read.
    // Display/telemetry only -- never drives coinbase or consensus. (#57)
    void update_network_difficulty(double difficulty, const std::string& source);

    // ── Stratum worker session tracking ──────────────────────────────────
public:
    using WorkerInfo = core::stratum::WorkerInfo;

    void register_stratum_worker(const std::string& session_id, const WorkerInfo& info) override;
    void unregister_stratum_worker(const std::string& session_id) override;
    void update_stratum_worker(const std::string& session_id,
                               double hashrate, double dead_hashrate, double difficulty,
                               uint64_t accepted, uint64_t rejected, uint64_t stale) override;
    void update_stratum_worker_rtt(const std::string& session_id, double rtt_ms) override;
    void update_stratum_worker_payout_warning(const std::string& session_id, const std::string& warning) override;
    std::map<std::string, WorkerInfo> get_stratum_workers() const;

    // #959 worker liveness. An authorized Stratum session that stops sending
    // shares is SILENT -- distinct from both connected and disconnected -- so a
    // dead rig holding a session is not counted as live capacity. Silence is
    // measured from the session's last accepted share (or from connect if it
    // never shared). The threshold is a 15-minute floor, raised to 6 expected
    // share intervals at the session's own vardiff so a slow rig is not called
    // silent between honest shares (Poisson: P(no share in 6 intervals) ~0.25%).
    struct WorkerLiveness {
        bool silent{false};
        bool has_shared{false};          // an accepted share was seen this session
        int64_t silent_seconds{0};       // since last share, else since connect
        int64_t threshold_seconds{0};
        // Not hashing here, and its payout address hashes through another
        // node (core/hashing_elsewhere.hpp); set by mark_hashing_elsewhere().
        bool hashing_elsewhere{false};
    };
    // Session state for display and alerting, derived from WorkerLiveness.
    // All nodes are peers: a rig may hold a failover connection to this node
    // while it hashes on another one, so "never shared on this connection" is
    // a normal state of its own, not a fault.
    //   hashing  -- has shared on this connection and is not silent
    //   standby  -- authorized and connected, never shared on this connection;
    //               or (failback) shared here, went silent, and is hashing on
    //               another node (hashing_elsewhere)
    //   stalled  -- shared on this connection, then went silent, and no
    //               evidence that it hashes elsewhere
    static const char* session_state(const WorkerLiveness& lv);
    // Local hash rate counts only sessions that are currently submitting, i.e.
    // in the "hashing" state above. A session's registry hashrate is updated
    // only on an accepted share, so it stays frozen when the rig stops
    // submitting; standby (failover, failback) and stalled sessions therefore
    // contribute nothing. Returns {miner_hash_rates, miner_dead_hash_rates},
    // keyed by the full stratum username (ADDRESS.worker, else ADDRESS).
    static bool is_submitting(const WorkerLiveness& lv) { return lv.has_shared && !lv.silent; }
    static std::pair<nlohmann::json, nlohmann::json> submitting_miner_rates(
        const std::map<std::string, WorkerInfo>& workers,
        const std::map<std::string, WorkerLiveness>& liveness);
    // Failback: set hashing_elsewhere on every session that is not hashing
    // here when the shared rule (core/hashing_elsewhere.hpp) holds for its
    // payout address: a share minted on another node newer than the session's
    // last share here (by the margin) and within the horizon, while no session
    // of that address is hashing here. An invalid or stale snapshot marks
    // nothing (no evidence: a stalled session stays stalled).
    static void mark_hashing_elsewhere(const std::map<std::string, WorkerInfo>& workers,
                                       std::map<std::string, WorkerLiveness>& liveness,
                                       const core::stratum::AddressActivity& activity,
                                       int64_t now_unix);
    static constexpr int64_t kSilentFloorSeconds = 900;
    static constexpr int64_t kSilentCapSeconds = 7 * 24 * 3600;
    static constexpr double kSilentExpectedIntervals = 6.0;
    static WorkerLiveness classify_worker_liveness(
        const WorkerInfo& w,
        std::optional<std::chrono::steady_clock::time_point> last_share_at,
        std::chrono::steady_clock::time_point now);
    // Track when each session's accepted count last moved and classify every
    // session in `workers`. Coin-agnostic: works on the effective registry
    // (LTC's own or a coin target's), so no per-coin work source changes. The
    // first sighting of a session that already has shares is stamped `now`
    // (silence is never overstated); resolution is the gap between polls.
    // A registry that stamps WorkerInfo::last_accepted_at (core, DASH) gives
    // the exact age instead. With an address-activity provider installed, the
    // result also carries the failback mark (mark_hashing_elsewhere).
    std::map<std::string, WorkerLiveness> observe_worker_liveness(
        const std::map<std::string, WorkerInfo>& workers,
        std::chrono::steady_clock::time_point now) const;
    // #959 workers_silent: one entry per worker ("ADDRESS.worker", grouped as
    // /stratum_stats groups them) whose every connection is SILENT, longest
    // silence first. A worker with one live connection is not listed. Its
    // silent_seconds is the freshest connection's, so silence is never
    // overstated. Its state is "stalled" when it shared here, unless every
    // connection is hashing elsewhere (failback), then "standby".
    static nlohmann::json silent_workers_list(
        const std::map<std::string, WorkerInfo>& workers,
        const std::map<std::string, WorkerLiveness>& liveness);

private:
    struct ShareSeen {
        uint64_t accepted{0};
        std::optional<std::chrono::steady_clock::time_point> last_share_at;
    };
    mutable std::map<std::string, ShareSeen> m_share_seen;   // keyed by session_id
    mutable std::mutex m_share_seen_mutex;

    // Effective per-worker registry for the stats/display path: the locally
    // registered workers (LTC dashboard-owned acceptor) when present, else the
    // external provider (coin-target acceptor bound to its own IWorkSource).
    std::map<std::string, WorkerInfo> effective_stratum_workers() const;

    // One read of the coin-work summary (m_coin_work_fn; empty when not
    // wired), whose network difficulty, when above 0, is stored in
    // m_network_difficulty. /local_stats, /global_stats and /global_rate
    // each call it once, so none reads a difficulty only another has
    // refreshed; the first two pass the result to parent_template_height.
    // NO LOCK MAY BE HELD: m_coin_work_fn takes its own locks.
    CoinWorkInfo refresh_coin_work();

    std::map<std::string, WorkerInfo> m_stratum_workers;
    mutable std::mutex m_stratum_workers_mutex;
    std::function<std::map<std::string, WorkerInfo>()> m_stratum_workers_fn;  // external provider (coin targets)
    address_activity_fn_t m_address_activity_fn;                              // failback evidence (coin targets)
    std::function<CoinWorkInfo()> m_coin_work_fn;                             // live template summary (coin targets)
    std::atomic<bool> m_coin_rpc_available{false};                           // external daemon RPC present
    std::atomic<int8_t> m_embedded_display_override{-1};                      // display-only embedded flag (NULL-node lanes): -1 unset, 0 false, 1 true
    std::atomic<int8_t> m_served_arm{-1};                                     // ServedArm of the current template (c2pool-dash): -1 unset
    bool embedded_display_or(bool fallback) const
    {
        const int8_t v = m_embedded_display_override.load(std::memory_order_relaxed);
        return v < 0 ? fallback : v != 0;
    }
    std::chrono::steady_clock::time_point m_stratum_start_time{std::chrono::steady_clock::now()};
};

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