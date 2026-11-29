// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// GbtPoller: digibyted's getblocktemplate, fetched on a thread of its own
// over a connection of its own, so the stratum IO thread never waits on
// digibyted. Every poll_interval it asks for the template (rules "segwit",
// algo "scrypt" as params[1]: make_gbt_params) and publishes {previousblockhash, bits,
// height, transactions[], coinbasevalue} through the callback, as one
// immutable value. Connect and each request are bounded (connect_timeout,
// io_timeout); a failure closes the connection and the next try waits a
// backoff that doubles up to max_backoff. stop() returns promptly, also
// while a request hangs (the pending operation is cancelled).
// ---------------------------------------------------------------------------

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <nlohmann/json.hpp>

namespace dgb {
namespace coin {

struct GbtBody {
    std::string previousblockhash;   // big-endian display hex (64)
    std::string bits;                // compact hex
    uint32_t height = 0;             // the next block's
    nlohmann::json transactions = nlohmann::json::array();   // {data, txid, hash, fee}
    std::optional<uint64_t> coinbasevalue;
};

/// The largest getblocktemplate reply read (bytes): a full 4 MB block of
/// transactions, hex-encoded, with their fields.
inline constexpr std::uint64_t kGbtResponseLimit = 64ull * 1024 * 1024;

struct GbtPollerConfig {
    std::string host = "127.0.0.1";
    uint16_t port = 0;
    std::string userpass;            // "user:pass" (HTTP basic)
    std::vector<std::string> rules{"segwit"};
    std::chrono::milliseconds poll_interval{2000};
    std::chrono::milliseconds connect_timeout{5000};
    std::chrono::milliseconds io_timeout{10000};
    std::chrono::milliseconds max_backoff{30000};
};

/// The template fields of a getblocktemplate result; none when the reply
/// lacks a 64-hex previousblockhash or a bits string.
std::optional<GbtBody> parse_gbt_result(const nlohmann::json& result);

class GbtPoller {
public:
    using Publish = std::function<void(std::shared_ptr<const GbtBody>)>;

    GbtPoller(GbtPollerConfig cfg, Publish publish);
    ~GbtPoller();
    GbtPoller(const GbtPoller&) = delete;
    GbtPoller& operator=(const GbtPoller&) = delete;

    void start();
    void stop();

    /// One request, on the calling thread (the poll loop's step; a test
    /// seam): the body, or none on any failure (the connection is closed).
    std::optional<GbtBody> fetch_once();

    uint64_t failures() const { return failures_.load(); }
    uint64_t successes() const { return successes_.load(); }

private:
    bool ensure_connected();
    void close_stream();
    void run_loop();

    GbtPollerConfig cfg_;
    Publish publish_;
    std::string authorization_;
    boost::asio::io_context ioc_;
    // Shared with the operations started on it: a connect, write or read
    // that stop() interrupts (ioc_.stop()) completes later, on the next
    // run, aborted; its handler holds the stream and the request's own
    // state (GbtPoller.cpp Exchange), never the stack of the call that
    // started it.
    std::shared_ptr<boost::beast::tcp_stream> stream_;
    std::mutex stream_mutex_;        // stream_ against stop()'s cancel
    std::thread thread_;
    std::mutex wait_mutex_;
    std::condition_variable wait_cv_;
    std::atomic<bool> stopping_{false};
    std::atomic<uint64_t> failures_{0};
    std::atomic<uint64_t> successes_{0};
    uint64_t request_id_ = 0;
};

} // namespace coin
} // namespace dgb
