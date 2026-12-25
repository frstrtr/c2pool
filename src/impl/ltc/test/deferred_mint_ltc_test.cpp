// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A miner's solve that finds the tracker's lock taken waits and becomes the
// share it would have been (impl/ltc/deferred_mint_ltc.hpp).
//
// Over a REAL ltc::NodeImpl, its share chain and shares with a real PoW:
//   - with the lock held by another thread the solve makes no share now and
//     on_solve() does not wait; once the lock is free the share is made, byte
//     for byte the one made at once, though its job's data are gone;
//   - the DOA verdict is the one read when the solve came in;
//   - a parent that left the chain: no share; a parent that is not the best
//     share: the share is made;
//   - the start of a chain is asked again at each try;
//   - the same solve twice: one share, stored and announced once; while it
//     waits it takes one place in the queue, however often it is sent;
//   - two waiting solves are made in their order, with one think;
//   - past the limit, a full queue, a stop: no share, counted, logged;
//   - a solve from another thread is handed to the io thread;
//   - a solve is made although the lock is taken again and again;
//   - run_think() and clean_tracker() run the drain with the lock free.
// Over scripted tries: every reason has its own counter, and each solve is
// counted in one place. main_ltc.cpp's wiring is pinned as source.
//
// Folded into the EXISTING allowlisted `share_test` target (the #769 trap).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/deferred_mint_ltc.hpp>
#include <impl/ltc/node.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_check.hpp>

#include "think_pipeline_settle.hpp"

namespace {

using namespace std::chrono_literals;
using core::MintAttempt;
using core::MintDropReason;
using core::MintOutcome;
using core::MintResult;
using ltc::mint::DeferredSolve;
using ltc::mint::MintCounts;
using ltc::mint::MintDeps;
using ltc::mint::ShareMints;
using ltc_test::settle;
using Params = core::MiningInterface::ShareCreationParams;

// Testnet share targets (1 in ~20 hashes is a share); PoolConfig is global.
struct TestnetScope {
    bool was;
    TestnetScope() : was(ltc::PoolConfig::is_testnet) { ltc::PoolConfig::is_testnet = true; }
    ~TestnetScope() { ltc::PoolConfig::is_testnet = was; }
};

// Every log line, for inspection.
class LogLines
{
public:
    LogLines() : m_was(boost::log::core::get()->get_logging_enabled()),
                 m_stream(boost::make_shared<std::ostringstream>())
    {
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(m_stream);
        backend->auto_flush(true);
        m_sink = boost::make_shared<sink_t>(backend);
        boost::log::core::get()->add_sink(m_sink);
        boost::log::core::get()->set_logging_enabled(true);
    }
    ~LogLines()
    {
        boost::log::core::get()->set_logging_enabled(m_was);
        boost::log::core::get()->remove_sink(m_sink);
    }
    size_t count(const std::string& what) const
    {
        const std::string all = m_stream->str();
        size_t n = 0;
        for (size_t p = all.find(what); p != std::string::npos; p = all.find(what, p + what.size()))
            ++n;
        return n;
    }

private:
    using sink_t = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    bool m_was;
    boost::shared_ptr<std::ostringstream> m_stream;
    boost::shared_ptr<sink_t> m_sink;
};

// The default ltc::NodeImpl ctor opens no LevelDB and starts no timers.
struct MintNode : public ltc::NodeImpl
{
    MintNode(boost::asio::io_context& ioc, bool thinks) : ltc::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_context = &ioc;
        // Without thinks a cycle is always "in flight": run_think() only
        // notes that one is owed (m_rethink_pending).
        m_think_running.store(!thinks);
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using ltc::NodeImpl::m_clean_running;
    using ltc::NodeImpl::m_rethink_pending;
    using ltc::NodeImpl::m_think_running;
    using ltc::NodeImpl::m_tracker;

    bool has(const uint256& h)
    {
        std::shared_lock<std::shared_mutex> lk(m_tracker_mutex);
        return m_tracker.chain.contains(h);
    }
    std::size_t shares()
    {
        std::shared_lock<std::shared_mutex> lk(m_tracker_mutex);
        return m_tracker.chain.size();
    }
    std::vector<std::byte> bytes_of(const uint256& h) { return share_bytes(m_tracker, h); }

    static std::vector<std::byte> share_bytes(ltc::ShareTracker& tracker, const uint256& h)
    {
        PackStream ps = pack(tracker.chain.get_share(h));
        const auto span = ps.get_span();
        return {span.begin(), span.end()};
    }
};

// Another thread holds the tracker's lock, exclusively, until release().
class HeldLock
{
public:
    explicit HeldLock(std::shared_mutex& m)
    {
        std::promise<void> taken;
        auto is_taken = taken.get_future();
        m_thread = std::thread([&m, taken = std::move(taken), go = m_go.get_future()]() mutable {
            std::unique_lock<std::shared_mutex> lk(m);
            taken.set_value();
            go.wait_for(20s);
        });
        is_taken.wait();
    }
    ~HeldLock() { release(); }
    void release()
    {
        if (!m_thread.joinable())
            return;
        m_go.set_value();
        m_thread.join();
    }

private:
    std::promise<void> m_go;
    std::thread m_thread;
};

// Run the io_context until `pred` holds.
template <typename Pred>
bool run_until(boost::asio::io_context& ioc, Pred pred, std::chrono::milliseconds limit = 30s)
{
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (!pred()) {
        if (std::chrono::steady_clock::now() > deadline)
            return false;
        ioc.restart();
        if (ioc.poll() == 0)
            std::this_thread::sleep_for(1ms);
    }
    return true;
}

void run_for(boost::asio::io_context& ioc, std::chrono::milliseconds t)
{
    const auto until = std::chrono::steady_clock::now() + t;
    (void)run_until(ioc, [&] { return std::chrono::steady_clock::now() >= until; }, t + 10s);
}

template <typename T>
void put_le(std::vector<unsigned char>& out, T v)
{
    for (size_t i = 0; i < sizeof(T); ++i)
        out.push_back(static_cast<unsigned char>(static_cast<uint64_t>(v) >> (8 * i)));
}

void put_varstr(std::vector<unsigned char>& out, const std::vector<unsigned char>& b)
{
    out.push_back(static_cast<unsigned char>(b.size()));   // < 0xfd here
    out.insert(out.end(), b.begin(), b.end());
}

// A solve as mining_submit() hands it over, and the share it makes when the
// tracker is free at once.
struct Solve {
    Params p;
    uint256 share;
    std::vector<std::byte> share_bytes;
};

constexpr uint16_t kJobDonation = 66;   // not the node's (MintDeps::dev_donation)

// The job: the ref_hash over its frozen fields, in its coinbase's OP_RETURN
// (generate_share_transaction's order); then nonces until one meets the share
// target. `salt` tells jobs apart. No parent: the first share of a chain.
// `full`: every field a job can carry has a value of its own.
Solve make_solve(MintNode& node, const uint256& parent, unsigned char salt, uint8_t stale_info = 0, bool full = false)
{
    const auto& params = node.coin_params();
    const uint32_t ts = static_cast<uint32_t>(std::time(nullptr)) - 7;   // an older job
    const int64_t ver = ltc::flag_day_share_version(36, ts);
    const uint64_t subsidy = 625000000;
    const std::vector<unsigned char> script_sig{0x03, 0x2a, 0x00, salt, 'c', '2', 'p', 'o', 'o', 'l'};
    uint160 owner;
    for (int i = 0; i < 20; ++i)
        owner.data()[i] = static_cast<unsigned char>(0x0a + salt);
    ltc::ShareTracker scratch;
    const auto [max_bits, bits] = scratch.compute_share_target(uint256(), ts, chain::bits_to_target(0x207fffff));
    const uint32_t absheight = parent.IsNull() ? 1 : 2;
    const uint128 abswork(absheight * chain::target_to_average_attempts(chain::bits_to_target(bits)).GetLow64());
    Solve out;
    Params& p = out.p;
    std::vector<ltc::MergedAddressEntry> merged_addrs;
    std::vector<ltc::MergedCoinbaseEntry> merged_info;
    if (full) {
        p.merkle_branches = {uint256(0xa1), uint256(0xa2)};
        p.segwit_active = true;
        p.witness_commitment_hex = "6a24aa21a9ed" + std::string(64, '5');
        p.witness_root = uint256(0xa3);
        p.message_data = {0xa4, 0xa5, 0xa6};
        p.merged_addresses[98] = ltc::pubkey_hash_to_script(uint160(uint64_t{0xa7}), 0);
        p.frozen_far_share_hash = uint256(0xa8);
        p.frozen_merged_payout_hash = uint256(0xa9);
        p.frozen_merkle_branches = {uint256(0xaa), uint256(0xab)};
        p.frozen_witness_root = uint256(0xac);
        merged_addrs.emplace_back();
        merged_addrs.back().m_chain_id = 98;
        merged_addrs.back().m_script.m_data = p.merged_addresses[98];
        merged_info.emplace_back();
        merged_info.back().m_chain_id = 98;
        merged_info.back().m_coinbase_value = 0xad;
        merged_info.back().m_block_height = 0xae;
        PackStream info;
        info << merged_info;
        const auto span = info.get_span();
        const auto* b = reinterpret_cast<const unsigned char*>(span.data());
        p.frozen_merged_coinbase_info.assign(b, b + span.size());
    }

    ltc::RefHashParams r;
    r.share_version = ver;
    r.prev_share = parent;
    r.coinbase_scriptSig = script_sig;
    r.share_nonce = 0;
    r.pubkey_hash = owner;
    r.pubkey_type = 0;
    r.subsidy = subsidy;
    r.donation = kJobDonation;
    r.stale_info = stale_info;
    r.desired_version = 36;
    r.has_segwit = full;
    r.segwit_data.m_txid_merkle_link.m_branch = p.frozen_merkle_branches;
    r.segwit_data.m_wtxid_merkle_root = p.frozen_witness_root;
    r.merged_addresses = merged_addrs;
    r.merged_coinbase_info = merged_info;
    r.merged_payout_hash = p.frozen_merged_payout_hash;
    r.far_share_hash = p.frozen_far_share_hash;
    r.message_data.m_data = p.message_data;
    r.max_bits = max_bits;
    r.bits = bits;
    r.timestamp = ts;
    r.absheight = absheight;
    r.abswork = abswork;
    const auto [ref, txout_nonce] = ltc::compute_ref_hash_for_work(r, params);

    std::vector<unsigned char> cb;
    put_le<uint32_t>(cb, 1);
    cb.push_back(1);
    cb.insert(cb.end(), 32, 0x00);
    put_le<uint32_t>(cb, 0xffffffffu);
    put_varstr(cb, script_sig);
    put_le<uint32_t>(cb, 0xffffffffu);
    cb.push_back(2);
    put_le<uint64_t>(cb, subsidy);
    put_varstr(cb, params.donation_script_func(36));
    put_le<uint64_t>(cb, 0);
    std::vector<unsigned char> op{0x6a, 0x28};
    op.insert(op.end(), ref.data(), ref.data() + 32);
    put_le<uint64_t>(op, txout_nonce);
    put_varstr(cb, op);
    put_le<uint32_t>(cb, 0);

    p.miner_address = "miner" + std::to_string(salt);
    p.payout_script = ltc::pubkey_hash_to_script(owner, 0);
    p.block_version = 0x20000000;
    p.prev_block_hash = uint256(0xb10cULL);
    p.timestamp = ts;
    p.bits = bits;
    p.block_bits = 0x1b0fffff;
    p.coinbase_scriptSig = script_sig;
    p.subsidy = subsidy;
    p.stale_info = stale_info;
    p.full_coinbase_bytes = cb;
    p.prev_share_hash = parent;
    p.frozen_absheight = absheight;
    p.frozen_abswork = abswork;
    p.frozen_max_bits = max_bits;
    p.frozen_bits = bits;
    p.frozen_timestamp = ts;
    p.has_frozen_fields = true;
    p.share_version = ver;
    p.desired_version = 36;
    p.share_donation = kJobDonation;

    // The share as create_share_fn made it with a free tracker: the reference
    // is the call itself, not the code under test.
    for (uint32_t n = 0; n < 5000 && out.share.IsNull(); ++n) {
        p.nonce = n;
        ltc::coin::SmallBlockHeaderType hdr;
        hdr.m_version = p.block_version;
        hdr.m_previous_block = p.prev_block_hash;
        hdr.m_timestamp = p.timestamp;
        hdr.m_bits = p.block_bits;
        hdr.m_nonce = n;
        BaseScript coinbase;
        coinbase.m_data = script_sig;
        out.share = ltc::create_local_share(
            scratch, params, hdr, coinbase, subsidy, parent, p.merkle_branches, p.payout_script,
            kJobDonation, merged_addrs, static_cast<ltc::StaleInfo>(stale_info), p.segwit_active,
            p.witness_commitment_hex, p.message_data, cb, p.witness_root, max_bits, bits,
            absheight, abswork, p.frozen_far_share_hash, ts, p.frozen_merged_payout_hash,
            /*has_frozen=*/true, p.frozen_merkle_branches, p.frozen_witness_root, p.frozen_merged_coinbase_info,
            ver, 36);
    }
    if (!out.share.IsNull())
        out.share_bytes = MintNode::share_bytes(scratch, out.share);
    return out;
}

class LtcDeferredMint : public ::testing::Test
{
protected:
    // Declaration order is destruction order reversed: the queue goes first,
    // the io_context last.
    TestnetScope testnet;
    LogLines log;
    boost::asio::io_context ioc;
    std::unique_ptr<MintNode> node;
    std::shared_ptr<ltc::mint::LocalStaleLedger> ledger = std::make_shared<ltc::mint::LocalStaleLedger>();
    int settled = 0;                 // settle_found_share calls: one per share made
    int thinks = 0;
    bool settle_fails = false;       // settle_found_share throws
    bool asked_before = false;       // a think was asked for before the pass ended
    std::vector<uint256> made;       // in the order they were made
    std::shared_ptr<ShareMints> mints;

    void start(bool with_thinks = false, std::chrono::milliseconds limit = ltc::mint::kMintWaitLimit,
               std::size_t size = ltc::mint::kMintQueueSize)
    {
        node = std::make_unique<MintNode>(ioc, with_thinks);
        MintDeps deps;
        deps.may_start_chain = true;
        deps.dev_donation = 0.5;
        deps.ledger = ledger;
        deps.settle_found_share = [this](const std::vector<uint256>&) {
            ++settled;
            if (settle_fails)
                throw std::runtime_error("settle");
        };
        mints = std::make_shared<ShareMints>(
            ioc,
            [this, deps](const DeferredSolve& s, const MintAttempt& a) {
                const auto out = ltc::mint::mint_solve_once(*node, deps, s, a);
                if (out.result == MintResult::Minted)
                    made.push_back(out.hash);
                return out;
            },
            [this] {
                ++thinks;
                asked_before = node->m_rethink_pending.exchange(false);
                node->kick_think();
            },
            limit, size);
    }

    // `f` as one handler of the io thread.
    template <typename F>
    void on_io(F f)
    {
        bool done = false;
        boost::asio::post(ioc, [&] {
            f();
            done = true;
        });
        ioc.restart();
        while (!done && ioc.poll_one() != 0) {}   // what was posted before runs first
        EXPECT_TRUE(done);
    }

    // On the io thread, as the stratum server calls it.
    uint256 solve(const Params& p, bool doa = false)
    {
        uint256 out;
        on_io([&] { out = mints->on_solve(DeferredSolve{p, doa}); });
        return out;
    }

    uint256 first_share()
    {
        const Solve s = make_solve(*node, uint256(), 1);
        const uint256 h = solve(s.p);
        EXPECT_FALSE(h.IsNull());
        EXPECT_EQ(h, s.share);
        ioc.poll();   // its broadcast, before a test takes the lock
        return h;
    }

    void expect_all_counted()
    {
        const MintCounts c = mints->counts();
        EXPECT_EQ(c.solves, c.settled() + c.waiting) << to_string(c);
    }

    void TearDown() override
    {
        if (!mints)
            return;
        expect_all_counted();
        mints->stop();
        mints.reset();
        ioc.restart();
        ioc.poll();
        node.reset();
    }
};

std::string slurp(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

} // namespace

TEST_F(LtcDeferredMint, AFreeTrackerMakesTheShareAtOnce)
{
    start();
    const uint256 parent = first_share();
    const Solve s = make_solve(*node, parent, 2);
    ASSERT_FALSE(s.share.IsNull());
    EXPECT_EQ(solve(s.p), s.share) << "the caller gets the share's hash";
    ASSERT_TRUE(node->has(s.share));
    EXPECT_EQ(node->bytes_of(s.share), s.share_bytes);
    const auto c = mints->counts();
    EXPECT_EQ(c.made_at_once, 2u);
    EXPECT_EQ(c.queued, 0u);
    EXPECT_EQ(settled, 2);
    EXPECT_EQ(thinks, 2);
}

// The case the queue is for.
TEST_F(LtcDeferredMint, ABusyTrackerDelaysTheShareAndChangesNothingInIt)
{
    start();
    const uint256 parent = first_share();
    const Solve s = make_solve(*node, parent, 2, /*stale_info=*/253, /*full=*/true);
    ASSERT_FALSE(s.share.IsNull());

    auto job = std::make_unique<Params>(s.p);
    HeldLock held(node->tracker_mutex());
    EXPECT_TRUE(solve(*job).IsNull()) << "no share while the tracker is held";
    // The holder lets go only below: had the call waited, it would not be back.
    EXPECT_EQ(mints->counts().waiting, 1u);
    EXPECT_EQ(log.count("the solve waits"), 1u);
    *job = Params{};   // the session, its job and the template are gone
    job.reset();
    run_for(ioc, 120ms);
    EXPECT_EQ(mints->counts().waiting, 1u);
    EXPECT_EQ(mints->counts().settled(), 1u) << "only the first share is counted so far";
    held.release();

    ASSERT_TRUE(run_until(ioc, [&] { return mints->counts().waiting == 0; }))
        << "no think and no clean runs here: the timer has to try";
    ASSERT_TRUE(node->has(s.share));
    EXPECT_EQ(node->bytes_of(s.share), s.share_bytes) << "the share is the one made at once, byte for byte";
    const auto c = mints->counts();
    EXPECT_EQ(c.made_late, 1u);
    EXPECT_EQ(c.lost(), 0u);
    EXPECT_GE(c.max_wait_ms, 120);
    EXPECT_GE(c.max_tries, 2u);
    EXPECT_EQ(settled, 2);
    EXPECT_EQ(log.count("GOT SHARE! miner2"), 1u);
    EXPECT_EQ(log.count(" made after "), 1u);
    run_for(ioc, 5ms);
    EXPECT_EQ(node->broadcast_reached_send_count(), 2u) << "both shares go to the peers";
    EXPECT_TRUE(node->m_rethink_pending.load()) << "a think is asked for: it elects the share";
}

TEST_F(LtcDeferredMint, TheDeadOnArrivalVerdictIsTheSolves)
{
    start();
    const uint256 parent = first_share();
    const Solve dead = make_solve(*node, parent, 2), alive = make_solve(*node, parent, 3);
    {
        HeldLock held(node->tracker_mutex());
        (void)solve(dead.p, /*doa=*/true);
        (void)solve(alive.p, /*doa=*/false);
    }
    ASSERT_TRUE(run_until(ioc, [&] { return mints->counts().waiting == 0; }));
    ASSERT_TRUE(node->has(dead.share));
    ASSERT_TRUE(node->has(alive.share));
    const auto t = ledger->tally(node->m_tracker.chain, alive.share);
    EXPECT_EQ(t.my_shares, 3u);
    EXPECT_EQ(t.my_doa_shares, 1u);
    EXPECT_EQ(t.my_doa_shares_in_chain, 0u);
}

TEST_F(LtcDeferredMint, AParentThatLeftTheChainMakesNoShare)
{
    start();
    const uint256 parent = first_share();
    const Solve s = make_solve(*node, parent, 2);
    HeldLock held(node->tracker_mutex());
    (void)solve(s.p);
    held.release();
    {
        std::unique_lock<std::shared_mutex> lk(node->tracker_mutex());
        ASSERT_TRUE(node->m_tracker.verified.contains(parent));
        node->m_tracker.verified.remove(parent, /*owns_data=*/false);
        node->m_tracker.chain.remove(parent);
    }
    ASSERT_TRUE(run_until(ioc, [&] { return mints->counts().waiting == 0; }));
    EXPECT_EQ(node->shares(), 0u) << "no share hangs on a parent the node does not hold";
    const auto c = mints->counts();
    EXPECT_EQ(c.parent_gone, 1u);
    EXPECT_EQ(c.lost(), 0u);
    EXPECT_EQ(log.count("its parent left the share chain"), 1u);
}

TEST_F(LtcDeferredMint, AParentThatIsNotTheBestShareStillGetsItsShare)
{
    start();
    const uint256 parent = first_share();
    const Solve other = make_solve(*node, parent, 2), late = make_solve(*node, parent, 3);
    HeldLock held(node->tracker_mutex());
    (void)solve(late.p);
    held.release();
    {
        // The chain moves on while the solve waits.
        std::unique_lock<std::shared_mutex> lk(node->tracker_mutex());
        ltc::coin::SmallBlockHeaderType hdr;
        hdr.m_version = other.p.block_version;
        hdr.m_previous_block = other.p.prev_block_hash;
        hdr.m_timestamp = other.p.timestamp;
        hdr.m_bits = other.p.block_bits;
        hdr.m_nonce = other.p.nonce;
        BaseScript coinbase;
        coinbase.m_data = other.p.coinbase_scriptSig;
        const auto& p = other.p;
        const auto h = ltc::create_local_share(
            node->m_tracker, node->coin_params(), hdr, coinbase, p.subsidy, parent, {}, p.payout_script,
            kJobDonation, {}, ltc::StaleInfo::none, false, {}, {}, p.full_coinbase_bytes,
            uint256(), p.frozen_max_bits, p.frozen_bits, p.frozen_absheight, p.frozen_abswork, uint256(),
            p.frozen_timestamp, uint256(), true, {}, uint256(), {}, p.share_version, 36);
        ASSERT_EQ(h, other.share);
    }
    ASSERT_TRUE(run_until(ioc, [&] { return mints->counts().waiting == 0; }));
    EXPECT_TRUE(node->has(late.share));
    EXPECT_EQ(mints->counts().made_late, 1u);
    EXPECT_EQ(mints->counts().parent_gone, 0u);
}

// The rule for the first share of a chain is asked at each try: a solve that
// could have started one no longer may once the node has a best share.
TEST_F(LtcDeferredMint, TheStartOfAChainIsAskedAgainAtEachTry)
{
    start();
    const Solve a = make_solve(*node, uint256(), 1), b = make_solve(*node, uint256(), 2);
    HeldLock held(node->tracker_mutex());
    (void)solve(a.p);
    (void)solve(b.p);
    held.release();
    ASSERT_TRUE(run_until(ioc, [&] { return mints->counts().waiting == 0; }));
    EXPECT_TRUE(node->has(a.share));
    EXPECT_FALSE(node->has(b.share)) << "a second chain was started";
    const auto c = mints->counts();
    EXPECT_EQ(c.made_late, 1u);
    EXPECT_EQ(c.no_parent, 1u);
    EXPECT_EQ(c.lost(), 0u) << "a job without a parent share is not a loss by the lock";
}

TEST_F(LtcDeferredMint, TheSameSolveTwiceIsOneShare)
{
    start();
    const uint256 parent = first_share();
    const Solve s = make_solve(*node, parent, 2);
    {
        HeldLock held(node->tracker_mutex());
        (void)solve(s.p);
        (void)solve(s.p);
        EXPECT_EQ(mints->counts().waiting, 1u);
        EXPECT_EQ(mints->counts().duplicate, 1u);
    }
    ASSERT_TRUE(run_until(ioc, [&] { return mints->counts().waiting == 0; }));
    EXPECT_TRUE(solve(s.p).IsNull()) << "a third time, with a free tracker";
    EXPECT_EQ(log.count("the chain already holds it"), 1u);
    {
        // Its share is made: it can wait again, in one place, for nothing.
        HeldLock held(node->tracker_mutex());
        (void)solve(s.p);
        (void)solve(s.p);
        EXPECT_EQ(mints->counts().waiting, 1u);
    }
    ASSERT_TRUE(run_until(ioc, [&] { return mints->counts().waiting == 0; }));
    EXPECT_EQ(log.count("the chain already holds it"), 2u);
    EXPECT_EQ(log.count("this solve waits already"), 2u);
    EXPECT_EQ(node->shares(), 2u);
    const auto c = mints->counts();
    EXPECT_EQ(c.made_late, 1u);
    EXPECT_EQ(c.duplicate, 4u);
    EXPECT_EQ(settled, 2) << "the first share and this one: nothing is settled or announced twice";
    run_for(ioc, 5ms);
    EXPECT_EQ(node->broadcast_reached_send_count(), 2u);
    EXPECT_EQ(log.count("GOT SHARE! miner2"), 1u);
}

// One solve sent more often than the queue has places, then another miner's.
TEST_F(LtcDeferredMint, ASolveSentAgainAndAgainLeavesRoomForTheOthers)
{
    start();
    const uint256 parent = first_share();
    const Solve again = make_solve(*node, parent, 2), other = make_solve(*node, parent, 3);
    {
        HeldLock held(node->tracker_mutex());
        for (std::size_t i = 0; i <= ltc::mint::kMintQueueSize; ++i)
            (void)solve(again.p);
        (void)solve(other.p);
        const auto c = mints->counts();
        EXPECT_EQ(c.waiting, 2u);
        EXPECT_EQ(c.queued, 2u);
        EXPECT_EQ(c.duplicate, ltc::mint::kMintQueueSize);
    }
    ASSERT_TRUE(run_until(ioc, [&] { return mints->counts().waiting == 0; }));
    EXPECT_TRUE(node->has(again.share));
    EXPECT_TRUE(node->has(other.share));
    const auto c = mints->counts();
    EXPECT_EQ(c.made_late, 2u);
    EXPECT_EQ(c.lost(), 0u);
}

TEST_F(LtcDeferredMint, WaitingSolvesAreMadeInTheirOrderWithOneThink)
{
    start();
    const uint256 parent = first_share();
    std::vector<uint256> want{parent};
    const int before = thinks;
    node->m_rethink_pending = false;
    {
        HeldLock held(node->tracker_mutex());
        for (unsigned char salt = 2; salt < 6; ++salt) {
            const Solve s = make_solve(*node, parent, salt);
            want.push_back(s.share);
            (void)solve(s.p);
        }
    }
    // One pass here. A slow machine needs more: a pass ends after kMintPassTime.
    int passes = 0;
    const auto drain_all = [&] {
        for (passes = 0; mints->counts().waiting != 0 && passes < 10; ++passes)
            on_io([&] { mints->drain(); });
    };
    drain_all();
    EXPECT_EQ(made, want);
    EXPECT_EQ(thinks, before + passes);
    EXPECT_FALSE(asked_before) << "a think after the first share would take the lock from the next ones";
    EXPECT_EQ(mints->counts().made_late, 4u);

    // A solve that comes while others wait goes behind them, tracker free or
    // not, and no mint of theirs holds up its block.
    std::vector<Solve> more;
    for (unsigned char salt = 6; salt < 8; ++salt)
        more.push_back(make_solve(*node, parent, salt));
    const size_t behind = log.count("others wait: the solve waits (2 waiting)");
    on_io([&] {   // one handler: the timer cannot try in between
        {
            HeldLock held(node->tracker_mutex());
            (void)mints->on_solve(DeferredSolve{more[0].p, false});
        }
        EXPECT_TRUE(mints->on_solve(DeferredSolve{more[1].p, false}).IsNull());
        EXPECT_EQ(made, want) << "a waiting solve was made before the new one's block could go out";
        EXPECT_EQ(mints->counts().waiting, 2u);
    });
    EXPECT_EQ(log.count("others wait: the solve waits (2 waiting)"), behind + 1);
    drain_all();
    want.push_back(more[0].share);
    want.push_back(more[1].share);
    EXPECT_EQ(made, want);
}

TEST_F(LtcDeferredMint, PastTheLimitTheShareIsLostAndTheLogSaysSo)
{
    start(false, /*limit=*/200ms);
    const uint256 parent = first_share();
    const Solve s = make_solve(*node, parent, 2);
    HeldLock held(node->tracker_mutex());
    (void)solve(s.p);
    ASSERT_TRUE(run_until(ioc, [&] { return mints->counts().waiting == 0; }));
    held.release();
    run_for(ioc, 120ms);
    EXPECT_FALSE(node->has(s.share)) << "nothing is made after the loss is logged";
    const auto c = mints->counts();
    EXPECT_EQ(c.lost_limit, 1u);
    EXPECT_EQ(c.lost(), 1u);
    EXPECT_EQ(log.count("share LOST: the tracker was busy for "), 1u);
    EXPECT_EQ(log.count("miner2 prev " + parent.GetHex().substr(0, 8) + "; lost so far 1"), 1u);
    EXPECT_EQ(solve(s.p), s.share) << "it waits no more: sent again, it is a solve like any other";
}

// The io thread was away past the limit, and the lock is free when it is back.
TEST_F(LtcDeferredMint, AFreeTrackerMakesTheShareAlsoAfterTheLimit)
{
    start(false, /*limit=*/20ms);
    const uint256 parent = first_share();
    const Solve s = make_solve(*node, parent, 2);
    {
        HeldLock held(node->tracker_mutex());
        (void)solve(s.p);
        std::this_thread::sleep_for(60ms);   // the io_context does not run
    }
    ASSERT_TRUE(run_until(ioc, [&] { return mints->counts().waiting == 0; }));
    EXPECT_TRUE(node->has(s.share));
    EXPECT_EQ(mints->counts().made_late, 1u);
    EXPECT_EQ(mints->counts().lost(), 0u);
}

// The share is in the tracker when something after it fails.
TEST_F(LtcDeferredMint, AnErrorAfterTheShareIsMadeIsNoLoss)
{
    start();
    const uint256 parent = first_share();
    const Solve s = make_solve(*node, parent, 2);
    settle_fails = true;
    EXPECT_EQ(solve(s.p), s.share);
    EXPECT_TRUE(node->has(s.share));
    EXPECT_EQ(mints->counts().made_at_once, 2u);
    EXPECT_EQ(mints->counts().lost(), 0u);
    EXPECT_EQ(thinks, 2) << "the think elects it";
    EXPECT_EQ(log.count("create_share_fn failed (the share is made): settle"), 1u);
}

TEST_F(LtcDeferredMint, AFullQueueLosesTheNewSolveNotTheWaitingOnes)
{
    start(false, ltc::mint::kMintWaitLimit, /*size=*/2);
    const uint256 parent = first_share();
    std::vector<Solve> s;
    for (unsigned char salt = 2; salt < 5; ++salt)
        s.push_back(make_solve(*node, parent, salt));
    {
        HeldLock held(node->tracker_mutex());
        for (const auto& one : s)
            (void)solve(one.p);
    }
    ASSERT_TRUE(run_until(ioc, [&] { return mints->counts().waiting == 0; }));
    EXPECT_TRUE(node->has(s[0].share));
    EXPECT_TRUE(node->has(s[1].share));
    EXPECT_FALSE(node->has(s[2].share));
    const auto c = mints->counts();
    EXPECT_EQ(c.lost_full, 1u);
    EXPECT_EQ(c.made_late, 2u);
    EXPECT_EQ(c.busy(), 3u);
    EXPECT_EQ(log.count("share LOST: 2 solves already wait"), 1u);
}

// The io_context runs again after the stop (ordered_shutdown's block relays).
TEST_F(LtcDeferredMint, WhatWaitsAtTheStopIsCountedAndNeverMade)
{
    start();
    const uint256 parent = first_share();
    const Solve a = make_solve(*node, parent, 2), b = make_solve(*node, parent, 3), c3 = make_solve(*node, parent, 4);
    HeldLock held(node->tracker_mutex());
    (void)solve(a.p);
    (void)solve(b.p);
    std::thread http([&] { (void)mints->on_solve(DeferredSolve{c3.p, false}); });
    http.join();                       // handed over, not taken up yet
    EXPECT_EQ(mints->counts().waiting, 3u);
    EXPECT_EQ(mints->stop(), 3u);
    held.release();
    run_for(ioc, 150ms);
    mints->drain();
    EXPECT_EQ(node->shares(), 1u) << "no share is made after the stop";
    const auto c = mints->counts();
    EXPECT_EQ(c.lost_stop, 3u);
    EXPECT_EQ(c.waiting, 0u);
    EXPECT_EQ(log.count("stop: 3 solve(s) still waited"), 1u);
    EXPECT_EQ(log.count("[ShareCreate] solves=4 made_at_once=1 "), 1u);
    EXPECT_EQ(mints->stop(), 0u);

    // The tracker may go before the queue: nothing left reads it.
    const std::weak_ptr<ShareMints> gone = mints;
    node.reset();
    mints.reset();
    EXPECT_TRUE(gone.expired());
    run_for(ioc, 60ms);
}

TEST_F(LtcDeferredMint, ASolveFromAnotherThreadIsHandedToTheIoThread)
{
    start();
    const uint256 parent = first_share();
    const Solve a = make_solve(*node, parent, 2), b = make_solve(*node, parent, 3);
    std::thread http([&] {
        EXPECT_TRUE(mints->on_solve(DeferredSolve{a.p, false}).IsNull());
        EXPECT_FALSE(node->has(a.share)) << "made on the caller's thread";
    });
    http.join();
    EXPECT_EQ(mints->counts().waiting, 1u);
    ioc.restart();
    ioc.poll();
    EXPECT_TRUE(node->has(a.share));
    EXPECT_EQ(mints->counts().made_at_once, 2u);

    HeldLock held(node->tracker_mutex());
    std::thread again([&] { (void)mints->on_solve(DeferredSolve{b.p, false}); });
    again.join();
    ioc.restart();
    ioc.poll();
    EXPECT_EQ(mints->counts().waiting, 1u);
    held.release();
    ASSERT_TRUE(run_until(ioc, [&] { return mints->counts().waiting == 0; }));
    EXPECT_TRUE(node->has(b.share));
}

// Another thread takes the lock for 20 ms again and again, 1 ms between two
// times. No think or clean runs.
TEST_F(LtcDeferredMint, ASolveIsMadeAlthoughTheLockIsTakenAgainAndAgain)
{
    start();
    const uint256 parent = first_share();
    const Solve s = make_solve(*node, parent, 2);
    std::atomic<bool> stop{false};
    std::promise<void> taken;
    std::thread other([&] {
        bool told = false;
        while (!stop.load()) {
            {
                std::shared_lock<std::shared_mutex> lk(node->tracker_mutex());
                if (!std::exchange(told, true))
                    taken.set_value();
                std::this_thread::sleep_for(20ms);
            }
            std::this_thread::sleep_for(1ms);
        }
    });
    taken.get_future().wait();
    const uint256 now = solve(s.p);
    const bool done = run_until(ioc, [&] { return mints->counts().waiting == 0; }, 60s);
    stop = true;
    other.join();
    ASSERT_TRUE(done);
    EXPECT_TRUE(node->has(s.share));
    EXPECT_EQ(mints->counts().lost(), 0u);
    if (now.IsNull()) {
        EXPECT_EQ(mints->counts().made_late, 1u);
    }
}

// ── the node runs the drain ─────────────────────────────────────────────────

TEST_F(LtcDeferredMint, AThinkAndACleanRunTheDrainWithTheLockFree)
{
    start(/*with_thinks=*/true);
    int calls = 0, in_clean = 0, lock_free = 0;
    bool fail = false;
    node->set_deferred_mint_drain([&] {
        ++calls;
        in_clean += node->m_clean_running.load();
        std::unique_lock<std::shared_mutex> lk(node->tracker_mutex(), std::try_to_lock);
        lock_free += lk.owns_lock();
        if (fail)
            throw std::runtime_error("drain");
    });
    node->run_think();
    ASSERT_TRUE(settle(*node, ioc));
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(in_clean, 0);
    node->clean_tracker();
    ASSERT_TRUE(settle(*node, ioc));
    EXPECT_EQ(in_clean, 1) << "the clean's own IO phase";
    EXPECT_EQ(lock_free, calls);

    // A failing drain costs neither the slot nor the peers' batches.
    fail = true;
    const int before = calls;
    node->run_think();
    ASSERT_TRUE(settle(*node, ioc));
    EXPECT_EQ(calls, before + 1);
    EXPECT_EQ(log.count("[ShareCreate] drain failed: drain"), 1u);
    node->set_deferred_mint_drain(nullptr);
    node->run_think();
    ASSERT_TRUE(settle(*node, ioc));
    EXPECT_EQ(calls, before + 1);
}

// The whole path: the solve comes while a think holds the lock, the share is
// made, verified and elected.
TEST_F(LtcDeferredMint, ASolveDuringAThinkIsMadeAndElected)
{
    start(/*with_thinks=*/true);
    node->set_deferred_mint_drain([this] { mints->drain(); });
    std::promise<void> holds, go;
    std::atomic<int> cycles{0};
    auto released = go.get_future().share();
    node->set_locked_best_hook([&](ltc::ShareTracker&, const uint256&) {
        if (cycles.fetch_add(1) == 0) {
            holds.set_value();
            released.wait_for(20s);
        }
    });
    const Solve s = make_solve(*node, uint256(), 1);
    node->run_think();
    holds.get_future().wait();
    EXPECT_TRUE(solve(s.p).IsNull());
    EXPECT_EQ(mints->counts().waiting, 1u);
    go.set_value();
    ASSERT_TRUE(settle(*node, ioc));
    EXPECT_EQ(mints->counts().made_late, 1u);
    EXPECT_TRUE(node->has(s.share));
    EXPECT_EQ(node->best_share_hash(), s.share) << "the think after the mint elects it";
    EXPECT_GE(cycles.load(), 2);
    node->set_locked_best_hook({});
}

// ── where each solve is counted ─────────────────────────────────────────────

TEST(LtcShareMintCounts, EveryReasonHasItsOwnCounterAndEverySolveOnePlace)
{
    LogLines log;
    boost::asio::io_context ioc;
    std::function<MintOutcome()> next;
    int thinks = 0;
    bool think_throws = false;
    auto mints = std::make_shared<ShareMints>(
        ioc, [&](const DeferredSolve&, const MintAttempt&) { return next(); },
        [&] {
            ++thinks;
            if (think_throws)
                throw std::runtime_error("think");
        });
    const auto solve = [&] {
        uint256 out;
        bool done = false;
        boost::asio::post(ioc, [&] {
            out = mints->on_solve(DeferredSolve{});
            done = true;
        });
        ioc.restart();
        while (!done && ioc.poll_one() != 0) {}   // what was posted before runs first
        EXPECT_TRUE(done);
        const auto c = mints->counts();
        EXPECT_EQ(c.solves, c.settled() + c.waiting) << to_string(c);
        return out;
    };
    const auto drops = [](MintDropReason why) {
        return [why] { return MintOutcome{MintResult::Dropped, why, uint256()}; };
    };
    const uint256 h(7);
    const auto mint = [h] { return MintOutcome{MintResult::Minted, MintDropReason::none, h}; };
    const auto busy = [] { return MintOutcome{MintResult::Busy, MintDropReason::none, uint256()}; };

    struct Case { MintDropReason why; uint64_t MintCounts::*counter; const char* name; };
    const Case cases[] = {
        {MintDropReason::gate, &MintCounts::no_parent, "no_parent"},
        {MintDropReason::stale_parent, &MintCounts::parent_gone, "parent_gone"},
        {MintDropReason::duplicate, &MintCounts::duplicate, "duplicate"},
        {MintDropReason::other, &MintCounts::refused, "refused"},
        {MintDropReason::threw, &MintCounts::lost_error, "lost_error"},
    };
    // At once, and out of the queue: the same counter, by one.
    for (const bool waits : {false, true}) {
        for (const auto& c : cases) {
            SCOPED_TRACE(std::string(c.name) + (waits ? " after waiting" : " at once"));
            const MintCounts was = mints->counts();
            if (waits) {
                next = busy;
                EXPECT_TRUE(solve().IsNull());
                EXPECT_EQ(mints->counts().waiting, 1u);
                next = drops(c.why);
                mints->drain();
            } else {
                next = drops(c.why);
                EXPECT_TRUE(solve().IsNull());
            }
            MintCounts want = was;
            ++want.solves;
            ++(want.*(c.counter));
            want.queued += waits;
            EXPECT_EQ(mints->counts(), want) << to_string(mints->counts()) << "\nwant " << to_string(want);
        }
    }
    EXPECT_EQ(thinks, 0) << "a think follows a share, nothing else";
    EXPECT_EQ(mints->counts().lost(), 2u) << "only the errors are losses";

    // An exception out of a try, and out of the think, stays inside: the
    // caller still has the solve's block to submit.
    next = []() -> MintOutcome { throw std::runtime_error("mint"); };
    EXPECT_NO_THROW((void)solve());
    EXPECT_EQ(mints->counts().lost_error, 3u);
    think_throws = true;
    next = mint;
    EXPECT_EQ(solve(), h);
    EXPECT_EQ(mints->counts().made_at_once, 1u);
    EXPECT_EQ(thinks, 1);

    // The periodic line: only when something changed.
    mints->log_counts();
    const size_t lines = log.count("[ShareCreate] solves=");
    EXPECT_EQ(lines, 1u);
    mints->log_counts();
    EXPECT_EQ(log.count("[ShareCreate] solves="), lines);
    next = busy;
    (void)solve();
    mints->log_counts();
    EXPECT_EQ(log.count("[ShareCreate] solves="), lines + 1);
    EXPECT_EQ(log.count("made_at_once=1 made_late=0 waiting=1 lost=3 (limit=0 full=0 stop=0 error=3)"
                        " no_parent=2 parent_gone=2 duplicate=2 refused=2 | busy=6"), 1u);

    // These solves have no coinbase bytes, so no header hash: one place for all.
    (void)solve();
    EXPECT_EQ(mints->counts().waiting, 1u);
    EXPECT_EQ(mints->counts().duplicate, 3u);

    EXPECT_EQ(mints->stop(), 1u);
    EXPECT_TRUE(solve().IsNull()) << "a solve after the stop";
    EXPECT_EQ(mints->counts().lost_stop, 2u);
}

// The queue holds what a pool-wide find rate can bring within the limit.
TEST(LtcShareMintCounts, TheLimitCoversTheLongestHoldAndTheQueueTheLimit)
{
    EXPECT_GE(ltc::mint::kMintWaitLimit, 20s) << "the longest hold measured is 19.8 s";
    const auto shares_in_limit = ltc::mint::kMintWaitLimit / std::chrono::seconds(ltc::PoolConfig::SHARE_PERIOD);
    EXPECT_GE(ltc::mint::kMintQueueSize, static_cast<std::size_t>(16 * shares_in_limit));
    EXPECT_LE(ltc::mint::kMintPassTime, 50ms) << "the io thread serves every miner and peer";
}

// ── main_ltc.cpp ────────────────────────────────────────────────────────────

TEST(LtcDeferredMintMain, EverySolveGoesThroughTheQueueAndTheStopEndsIt)
{
    std::string src;
    {
        std::istringstream in(slurp(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp"));
        std::string line;
        while (std::getline(in, line)) {
            if (const auto c = line.find("//"); c != std::string::npos && (c == 0 || line[c - 1] != ':'))
                line.resize(c);
            for (const char ch : line)
                if (!std::isspace(static_cast<unsigned char>(ch)))
                    src += ch;
        }
    }
    ASSERT_GT(src.size(), 100'000u);
    const auto count = [&](const std::string& what) {
        size_t n = 0;
        for (size_t p = src.find(what); p != std::string::npos; p = src.find(what, p + what.size()))
            ++n;
        return n;
    };
    EXPECT_EQ(count("ltc::create_local_share("), 0u) << "a share made beside the queue";
    EXPECT_EQ(count("set_create_share_fn("), 1u);
    EXPECT_EQ(count("returnshare_mints->on_solve(ltc::mint::DeferredSolve{p,solve_doa});"), 1u);
    EXPECT_EQ(count("returnltc::mint::mint_solve_once(*p2p_node,mint_deps,s,a);"), 1u);
    EXPECT_EQ(count("mint_deps.may_start_chain=may_start_chain;"), 1u);
    EXPECT_EQ(count("mint_deps.dev_donation=dev_donation;"), 1u);
    EXPECT_EQ(count("mint_deps.ledger=stale_ledger;"), 1u);
    EXPECT_EQ(count("[&p2p_node](){p2p_node->kick_think();}"), 1u);
    EXPECT_EQ(count("share_mints->bind_owner_thread();"), 1u);
    EXPECT_EQ(count("p2p_node->set_deferred_mint_drain([w=std::weak_ptr<ltc::mint::ShareMints>(share_mints)]()"
                    "{if(autom=w.lock())m->drain();});"), 1u);
    EXPECT_EQ(count("share_mints->log_counts();"), 1u);

    // The stop: after the last solve can come in, before ioc runs again for
    // the block relays, before the tracker's own stop.
    const auto web = src.find("web_server.stop();if(share_mints)share_mints->stop();");
    ASSERT_NE(web, std::string::npos);
    const auto relays = src.find("drain_block_relays", web);
    ASSERT_NE(relays, std::string::npos);
    const auto compute = src.find("shutdown_join_compute(", web);
    ASSERT_NE(compute, std::string::npos);
}
