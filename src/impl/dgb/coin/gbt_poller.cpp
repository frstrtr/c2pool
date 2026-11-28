// SPDX-License-Identifier: AGPL-3.0-or-later
#include "gbt_poller.hpp"

#include "rpc_request.hpp"   // make_gbt_request

#include <core/log.hpp>

#include <algorithm>

namespace dgb {
namespace coin {

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;

std::optional<GbtBody> parse_gbt_result(const nlohmann::json& r)
{
    if (!r.is_object())
        return std::nullopt;
    auto ph = r.find("previousblockhash");
    auto bt = r.find("bits");
    if (ph == r.end() || !ph->is_string() || ph->get<std::string>().size() != 64 || bt == r.end() || !bt->is_string())
        return std::nullopt;
    GbtBody b;
    b.previousblockhash = ph->get<std::string>();
    b.bits = bt->get<std::string>();
    if (auto h = r.find("height"); h != r.end() && h->is_number_unsigned())
        b.height = h->get<uint32_t>();
    if (auto t = r.find("transactions"); t != r.end() && t->is_array())
        b.transactions = *t;
    if (auto v = r.find("coinbasevalue"); v != r.end() && v->is_number_unsigned())
        b.coinbasevalue = v->get<uint64_t>();
    return b;
}

GbtPoller::GbtPoller(GbtPollerConfig cfg, Publish publish) : cfg_(std::move(cfg)), publish_(std::move(publish))
{
    std::string enc;
    enc.resize(beast::detail::base64::encoded_size(cfg_.userpass.size()));
    enc.resize(beast::detail::base64::encode(enc.data(), cfg_.userpass.data(), cfg_.userpass.size()));
    authorization_ = "Basic " + enc;
}

GbtPoller::~GbtPoller()
{
    stop();
}

void GbtPoller::start()
{
    if (thread_.joinable())
        return;
    stopping_ = false;
    // A cancel a previous stop() posted runs here, before the loop's first
    // request: no stream is open then, so it touches nothing.
    ioc_.restart();
    ioc_.poll();
    thread_ = std::thread([this] { run_loop(); });
}

void GbtPoller::stop()
{
    stopping_ = true;
    {
        std::lock_guard<std::mutex> lk(wait_mutex_);
    }
    wait_cv_.notify_all();
    {
        // A pending connect / write / read is cancelled: run() returns. The
        // handler cancels whatever stream is current when it runs (under the
        // lock): a stream closed since is never touched, and one posted to a
        // stopped context finds none after the loop closed it.
        std::lock_guard<std::mutex> lk(stream_mutex_);
        asio::post(ioc_, [this] {
            std::lock_guard<std::mutex> lk2(stream_mutex_);
            if (stream_)
                stream_->cancel();
        });
        ioc_.stop();
    }
    if (thread_.joinable())
        thread_.join();
}

void GbtPoller::close_stream()
{
    std::lock_guard<std::mutex> lk(stream_mutex_);
    if (stream_) {
        beast::error_code ec;
        stream_->socket().shutdown(asio::ip::tcp::socket::shutdown_both, ec);
        stream_->close();
        stream_.reset();
    }
}

bool GbtPoller::ensure_connected()
{
    {
        std::lock_guard<std::mutex> lk(stream_mutex_);
        if (stream_ && stream_->socket().is_open())
            return true;
    }
    beast::error_code ec;
    asio::ip::tcp::resolver resolver(ioc_);
    const auto results = resolver.resolve(cfg_.host, std::to_string(cfg_.port), ec);
    if (ec || results.empty())
        return false;
    auto stream = std::make_unique<beast::tcp_stream>(ioc_);
    beast::tcp_stream* s = stream.get();
    {
        std::lock_guard<std::mutex> lk(stream_mutex_);
        stream_ = std::move(stream);
    }
    s->expires_after(cfg_.connect_timeout);
    bool ok = false;
    s->async_connect(results, [&ok](beast::error_code e, const asio::ip::tcp::endpoint&) { ok = !e; });
    ioc_.restart();
    ioc_.run();
    if (!ok || stopping_) {
        close_stream();
        return false;
    }
    return true;
}

std::optional<GbtBody> GbtPoller::fetch_once()
{
    if (stopping_ || !ensure_connected()) {
        ++failures_;
        return std::nullopt;
    }
    beast::tcp_stream* s = nullptr;
    {
        std::lock_guard<std::mutex> lk(stream_mutex_);
        s = stream_.get();
    }
    nlohmann::json req_body = {{"jsonrpc", "1.0"},
                               {"id", ++request_id_},
                               {"method", "getblocktemplate"},
                               {"params", make_gbt_params(cfg_.rules)}};
    http::request<http::string_body> req{http::verb::post, "/", 11};
    req.set(http::field::host, cfg_.host);
    req.set(http::field::content_type, "application/json");
    req.set(http::field::authorization, authorization_);
    req.keep_alive(true);
    req.body() = req_body.dump();
    req.prepare_payload();

    beast::flat_buffer buf;
    // A full template is up to 4 MB of transactions, hex-encoded with their
    // fields: the body limit is kGbtResponseLimit (beast's default is 8 MB).
    http::response_parser<http::string_body> parser;
    parser.body_limit(kGbtResponseLimit);
    bool wrote = false, read = false;
    s->expires_after(cfg_.io_timeout);
    http::async_write(*s, req, [&](beast::error_code e, std::size_t) {
        if (e)
            return;
        wrote = true;
        s->expires_after(cfg_.io_timeout);
        http::async_read(*s, buf, parser, [&](beast::error_code e2, std::size_t) { read = !e2; });
    });
    ioc_.restart();
    ioc_.run();
    if (!wrote || !read || stopping_) {
        close_stream();
        ++failures_;
        return std::nullopt;
    }
    s->expires_never();
    http::response<http::string_body> res = parser.release();
    nlohmann::json reply = nlohmann::json::parse(res.body(), nullptr, false);
    std::optional<GbtBody> body;
    if (reply.is_object() && reply.contains("result") && (!reply.contains("error") || reply["error"].is_null()))
        body = parse_gbt_result(reply["result"]);
    if (!body) {
        ++failures_;
        return std::nullopt;
    }
    if (!res.keep_alive())
        close_stream();
    ++successes_;
    return body;
}

void GbtPoller::run_loop()
{
    std::chrono::milliseconds backoff = std::chrono::milliseconds(1000);
    bool was_ok = true;
    while (!stopping_) {
        auto body = fetch_once();
        std::chrono::milliseconds wait = cfg_.poll_interval;
        if (body) {
            if (!was_ok)
                LOG_INFO << "[DGB-GBT] digibyted getblocktemplate answers again";
            was_ok = true;
            backoff = std::chrono::milliseconds(1000);
            if (publish_)
                publish_(std::make_shared<const GbtBody>(std::move(*body)));
        } else if (!stopping_) {
            if (was_ok)
                LOG_WARNING << "[DGB-GBT] digibyted getblocktemplate failed (" << cfg_.host << ":" << cfg_.port
                            << "): retrying with backoff";
            was_ok = false;
            wait = std::min(backoff, cfg_.max_backoff);
            backoff = std::min(backoff * 2, cfg_.max_backoff);
        }
        std::unique_lock<std::mutex> lk(wait_mutex_);
        wait_cv_.wait_for(lk, wait, [this] { return stopping_.load(); });
    }
    close_stream();   // stopped: no stream is left for a later start()
}

} // namespace coin
} // namespace dgb
