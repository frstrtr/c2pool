// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The stratum won-block arm (the submit function main_dgb gives
// DGBWorkSource): the block goes to the coin P2P peer(s) and to digibyted's
// submitblock at once, neither waiting on the other. The P2P relay
// (post_p2p, made by make_io_relay) goes through boost::asio::dispatch to the
// io thread that owns the coin P2P driver: inline when the caller is on that
// thread (the stratum session is), so the block is in the peer's write queue
// before the caller returns; queued to that thread otherwise. submitblock,
// which blocks for as long as the daemon takes, runs on its own thread
// (post_rpc). The caller returns at once, so the share mint and the merged
// (DOGE) check that follow it in the work source wait on neither. main_dgb's
// sharechain arm (broadcast_won_block) relays through make_io_relay too and
// hands its submitblock to the same thread.

#include <exception>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/thread_pool.hpp>
#include <mutex>

#include <btclibs/span.h>
#include <btclibs/util/strencodings.h>
#include <core/coin/won_block_drain.hpp>   // WonBlockPosts: relays still queued at the stop
#include <core/log.hpp>

#include "block_broadcast.hpp"   // won_block_lost_count
#include "won_block_hash.hpp"    // the won block's name in those lines

namespace dgb
{
namespace coin
{

/// The won-block relay to the coin P2P driver owned by `ioc`'s thread:
/// `driver->submit_block_p2p_raw(bytes)` runs through
/// boost::asio::dispatch(ioc, ...), inline when the caller runs on `ioc`'s
/// thread, else queued to it. `driver` is the caller's pointer variable (a
/// shared_ptr or raw pointer), read at each call and again in the relay, so
/// it may be set after this is made; it must outlive the returned function.
/// Each relay handed over holds a count in `posts` (a copy shares the count)
/// until its handler is destroyed: the stop's drain runs ioc until none is
/// left. A handler destroyed without running, or one whose driver took the
/// block to no coin peer (submit_block_p2p_raw's count), names the block in
/// an ERROR (core/coin/won_block_drain.hpp).
/// The function returns true when the relay was handed over, false (and
/// relays nothing) when the relay is off (--no-p2p-relay) or there is no
/// driver.
template <class DriverPtr>
std::function<bool(const std::vector<unsigned char>&)>
make_io_relay(boost::asio::io_context& ioc, const DriverPtr& driver, bool no_p2p_relay,
              const core::coin::WonBlockPosts& posts)
{
    return [&ioc, &driver, no_p2p_relay, posts](const std::vector<unsigned char>& bytes) -> bool {
        if (no_p2p_relay || !driver)
            return false;
        boost::asio::dispatch(ioc, [&driver, bytes, held = posts.hold(won_block_hash_hex(bytes))]() {
            held->ran();
            if (driver)
                held->reached(driver->submit_block_p2p_raw(bytes));
        });
        return true;
    };
}
/// `driver` is read at each call: a temporary would be gone by then.
template <class DriverPtr>
void make_io_relay(boost::asio::io_context&, const DriverPtr&&, bool, const core::coin::WonBlockPosts&) = delete;

/// submitblock's own thread for both won-block arms. post() and
/// post_report() hand a job to it until close(); from then on they take
/// nothing and return false. Jobs run one at a time, in the order handed.
/// Held by shared_ptr in the arms' functions, so a call after close() (a share
/// found during teardown) never reaches a pool that is gone.
class WonBlockRpcThread
{
public:
    /// A submitblock job: it runs, also when close() comes before its turn.
    bool post(std::function<void()> job)
    {
        std::lock_guard<std::mutex> l(m_);
        if (!open_)
            return false;
        boost::asio::post(pool_, std::move(job));
        return true;
    }
    /// A found-block report job (telemetry): it runs unless close() was
    /// called before its turn came.
    bool post_report(std::function<void()> job)
    {
        std::lock_guard<std::mutex> l(m_);
        if (!open_)
            return false;
        boost::asio::post(pool_, [this, job = std::move(job)]() {
            {
                std::lock_guard<std::mutex> lk(m_);
                if (!open_)
                    return;
            }
            job();
        });
        return true;
    }
    /// No new job from here on; waits for the submit jobs queued and the job
    /// running, and skips the report jobs not yet started. A second call
    /// returns at once.
    void close()
    {
        {
            std::lock_guard<std::mutex> l(m_);
            open_ = false;
        }
        pool_.join();
    }
    ~WonBlockRpcThread() { close(); }

private:
    std::mutex m_;
    bool open_ = true;
    boost::asio::thread_pool pool_{1};
};

/// Closes the thread when it goes out of scope, by a return or a throw.
class WonBlockRpcCloser
{
public:
    explicit WonBlockRpcCloser(std::shared_ptr<WonBlockRpcThread> t) : t_(std::move(t)) {}
    ~WonBlockRpcCloser()
    {
        if (t_)
            t_->close();
    }
    WonBlockRpcCloser(const WonBlockRpcCloser&) = delete;
    WonBlockRpcCloser& operator=(const WonBlockRpcCloser&) = delete;

private:
    std::shared_ptr<WonBlockRpcThread> t_;
};

struct StratumWonBlock
{
    /// Hand the block to the coin P2P relay (make_io_relay); false = no P2P sink.
    std::function<bool(const std::vector<unsigned char>&)> post_p2p;
    /// Run a job on the submitblock thread; false = not run (no digibyted RPC).
    std::function<bool(std::function<void()>)> post_rpc;
    /// submitblock (blocking), run by the job post_rpc was given.
    std::function<bool(const std::string& block_hex)> rpc_submit;
    /// On the submitblock thread, once submitblock returns: its result and
    /// whether post_p2p took the block (optional).
    std::function<void(bool ok, bool p2p_sent)> on_rpc_done;
};

struct StratumWonBlockSent
{
    bool p2p = false;   // post_p2p took the block
    bool rpc = false;   // the submitblock job was started
    bool any() const { return p2p || rpc; }
};

inline StratumWonBlockSent send_stratum_won_block(const StratumWonBlock& d,
                                                  const std::vector<unsigned char>& block_bytes)
{
    StratumWonBlockSent r;
    // The relay first; it does not wait on submitblock.
    if (d.post_p2p) {
        try {
            r.p2p = d.post_p2p(block_bytes);
        } catch (const std::exception& e) {
            LOG_ERROR << "[DGB-STRATUM-BLOCK] P2P relay threw: " << e.what();
        } catch (...) {
            LOG_ERROR << "[DGB-STRATUM-BLOCK] P2P relay threw (non-std)";
        }
    }
    if (d.post_rpc && d.rpc_submit) {
        auto job = [hex = HexStr(Span<const unsigned char>(block_bytes.data(), block_bytes.size())),
                    submit = d.rpc_submit, done = d.on_rpc_done, p2p_sent = r.p2p]() {
            bool ok = false;
            try {
                ok = submit(hex);
            } catch (const std::exception& e) {
                LOG_ERROR << "[DGB-STRATUM-BLOCK] submitblock threw: " << e.what();
            } catch (...) {
                LOG_ERROR << "[DGB-STRATUM-BLOCK] submitblock threw (non-std)";
            }
            if (!ok && !p2p_sent) {
                won_block_lost_count().fetch_add(1, std::memory_order_relaxed);
                LOG_ERROR << "[DGB-STRATUM-BLOCK] won block reached NEITHER the P2P relay NOR"
                             " submitblock -- lost subsidy!";
            }
            if (done) {
                try {
                    done(ok, p2p_sent);
                } catch (const std::exception& e) {
                    LOG_ERROR << "[DGB-STRATUM-BLOCK] submitblock result callback threw: " << e.what();
                } catch (...) {
                    LOG_ERROR << "[DGB-STRATUM-BLOCK] submitblock result callback threw (non-std)";
                }
            }
        };
        try {
            r.rpc = d.post_rpc(std::move(job));
        } catch (const std::exception& e) {
            LOG_ERROR << "[DGB-STRATUM-BLOCK] submitblock post threw: " << e.what();
        } catch (...) {
            LOG_ERROR << "[DGB-STRATUM-BLOCK] submitblock post threw (non-std)";
        }
    }
    return r;
}

} // namespace coin
} // namespace dgb
