// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A miner's solve that finds the tracker's lock taken waits and becomes the
// share it would have been (impl/btc/deferred_mint_btc.hpp over
// core/share_mints.hpp, whose own cases are core/test/share_mints_test.cpp).
//
// Over a REAL btc::NodeImpl, its share chain and shares with a real PoW:
//   - with the lock held by another thread the solve makes no share now and
//     on_solve() does not wait; once the lock is free the share is made, byte
//     for byte the one made at once, V35 and V36, though its job is gone;
//   - a parent that left the chain: no share; a parent that is not the best
//     share: the share is made;
//   - the start of a chain, and a verified tip far behind the raw one, are
//     asked again at each try;
//   - the same solve twice: one share, stored and announced once;
//   - several waiting solves: one think, after the last of them;
//   - a solve is made although the lock is taken again and again;
//   - run_think() and clean_tracker() run the drain with the lock free,
//     before the peers' queued batches.
// main_btc.cpp's wiring is pinned as source.
//
// Folded into the EXISTING allowlisted `btc_share_test` target (the #769 trap).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <core/hash.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <btclibs/util/strencodings.h>
#include <core/version_gate.hpp>
#include <impl/btc/coin/merged_backend.hpp>
#include <impl/btc/config_pool.hpp>
#include <impl/btc/deferred_mint_btc.hpp>
#include <impl/btc/node.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/share_check.hpp>
#include <impl/btc/v35_address.hpp>

#ifndef BTC_MAIN_SRC
#error "BTC_MAIN_SRC must be defined to the path of src/c2pool/main_btc.cpp"
#endif

namespace {

using namespace std::chrono_literals;
using btc::mint::MintDeps;
using btc::mint::ShareMints;
using core::MintAttempt;
using core::MintResult;
using Script = std::vector<unsigned char>;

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

// The default btc::NodeImpl ctor opens no LevelDB and starts no timers.
struct MintNode : public btc::NodeImpl
{
    MintNode(boost::asio::io_context& ioc, bool thinks) : btc::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_context = &ioc;
        // Without thinks a cycle is always "in flight": run_think() only
        // notes that one is owed (m_rethink_pending).
        m_think_running.store(!thinks);
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    // On the deciding thread, with the exclusive tracker lock held.
    std::function<void()> on_decision;
    void on_locked_best_decision() override
    {
        if (on_decision)
            on_decision();
    }

    using btc::NodeImpl::m_clean_running;
    using btc::NodeImpl::m_rethink_pending;
    using btc::NodeImpl::m_think_running;
    using btc::NodeImpl::m_tracker;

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
    // A peer's batch that came while a cycle held the lock.
    void park_batch()
    {
        m_pending_adds.push_back(PendingShareBatch{std::make_unique<btc::HandleSharesData>(), NetService()});
    }
    std::size_t parked() const { return m_pending_adds.size(); }
    std::vector<std::byte> bytes_of(const uint256& h) { return share_bytes(m_tracker, h); }

    static std::vector<std::byte> share_bytes(btc::ShareTracker& tracker, const uint256& h)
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

// Until no cycle is in flight and nothing was left to run for a while.
::testing::AssertionResult settle(MintNode& node, boost::asio::io_context& ioc)
{
    int quiet = 0;
    const bool idle = run_until(ioc, [&] {
        const bool now = ioc.poll() == 0 && !node.m_think_running.load() && !node.m_clean_running.load();
        quiet = now ? quiet + 1 : 0;
        std::this_thread::sleep_for(5ms);
        return quiet >= 40;
    }, 60s);
    return idle ? ::testing::AssertionSuccess() : ::testing::AssertionFailure() << "no idle node in 60 s";
}

// A share of `from` and its ancestors, copied.
void copy_shares(btc::ShareTracker& from, btc::ShareTracker& to, const uint256& tip)
{
    if (tip.IsNull() || to.chain.contains(tip))
        return;
    from.chain.get(tip).share.invoke([&](auto* s) {
        copy_shares(from, to, s->m_prev_hash);
        to.add(new std::remove_pointer_t<decltype(s)>(*s));
    });
}

constexpr uint32_t kShareBits = 0x207fffffu;   // about half the nonces pass
constexpr uint32_t kBlockBits = 0x1d00ffffu;
constexpr uint32_t kAuxChain  = 1;
constexpr double   kGiveAuthor = 0.3;          // MintDeps::dev_donation

Script p2pkh(unsigned char fill)
{
    Script s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.insert(s.end(), {0x88, 0xac});
    return s;
}

std::vector<c2pool::merged::AuxChainConfig> aux_configs()
{
    std::vector<c2pool::merged::AuxChainConfig> cfgs(1);
    cfgs[0].chain_id = kAuxChain;
    return cfgs;
}

// A solve as mining_submit() hands it over, and the share it makes when the
// tracker is free at once.
struct Mined {
    btc::mint::Solve solve;
    uint256 share;
    std::vector<std::byte> share_bytes;
};

uint256 root_of(const std::vector<unsigned char>& coinbase, const std::vector<uint256>& branches)
{
    uint256 h = Hash(std::span<const unsigned char>(coinbase.data(), coinbase.size()));
    for (const auto& b : branches) {
        std::vector<unsigned char> both(h.data(), h.data() + 32);
        both.insert(both.end(), b.data(), b.data() + 32);
        h = Hash(std::span<const unsigned char>(both.data(), both.size()));
    }
    return h;
}

// The job on `parent` (null: the first share of a chain) with the coinbase its
// share commits, then nonces until one meets the share target. `salt` tells
// jobs apart. `full`: every field a job can carry has a value of its own.
template <typename ShareT>
Mined mine(MintNode& node, const uint256& parent, unsigned char salt, bool full = false)
{
    constexpr int64_t ver = ShareT::version;
    Mined out;
    auto& s = out.solve;
    auto& job = s.job;
    auto& ref = job.frozen_ref;

    const std::vector<uint256> branches = full ? std::vector<uint256>{uint256(0xa1), uint256(0xa2)}
                                               : std::vector<uint256>{};
    job.prev_share_hash = parent;
    job.subsidy = 5000000000ULL + salt;
    for (const auto& b : branches)
        job.merkle_branches.push_back(HexStr(std::span<const unsigned char>(b.data(), 32)));
    s.payout_script = p2pkh(static_cast<unsigned char>(0x0a + salt));
    ref.share_version = ver;
    ref.desired_version = 36;
    ref.max_bits = kShareBits;
    ref.bits = kShareBits;
    ref.absheight = parent.IsNull() ? 1 : 2;
    ref.abswork = uint128(ref.absheight * 2);
    ref.timestamp = 1700000000u + salt;
    if (full) {
        job.segwit_active = true;
        job.witness_commitment_hex = "6a24aa21a9ed" + std::string(64, '5');
        job.witness_root = uint256(0xa3);
        job.tx_data = std::make_shared<const std::vector<std::string>>(std::vector<std::string>{
            "0100000001" + std::string(64, '1') + "0000000000ffffffff01010000000000000001510000" "0000"});
        s.merged_scripts = {{kAuxChain, p2pkh(0xa7)}};
        ref.desired_version = 37;
        ref.far_share_hash = uint256(0xa8);
        ref.frozen_merkle_branches = {uint256(0xaa), uint256(0xab)};
        ref.frozen_witness_root = uint256(0xac);
        if constexpr (ver >= 36) {
            ref.merged_payout_hash = uint256(0xa9);
            std::vector<btc::MergedCoinbaseEntry> info(1);
            info[0].m_chain_id = kAuxChain;
            info[0].m_coinbase_value = 0xad;
            info[0].m_block_height = 0xae;
            info[0].m_block_header.m_data.assign(80, 0xaf);
            PackStream ps;
            ps << info;
            const auto span = ps.get_span();
            const auto* b = reinterpret_cast<const unsigned char*>(span.data());
            ref.frozen_merged_coinbase_info.assign(b, b + span.size());
        }
    }
    const uint16_t donation = core::author_fee_u16(kGiveAuthor, ver);

    // The share as the job commits it: its coinbase.
    ShareT m(uint256(), parent);
    m.m_min_header.m_bits = kBlockBits;
    m.m_coinbase.m_data = {0x03, 0x01, 0x02, salt};
    m.m_nonce = 0;
    m.m_subsidy = job.subsidy;
    m.m_donation = donation;
    m.m_stale_info = btc::StaleInfo::none;
    m.m_desired_version = ref.desired_version;
    m.m_far_share_hash = ref.far_share_hash;
    m.m_max_bits = ref.max_bits;
    m.m_bits = ref.bits;
    m.m_timestamp = ref.timestamp;
    m.m_absheight = ref.absheight;
    m.m_abswork = ref.abswork;
    m.m_ref_merkle_link.m_index = 0;
    m.m_last_txout_nonce = 0x0102030405060700ULL + salt;
    if (full) {
        btc::SegwitData sd;
        sd.m_txid_merkle_link.m_branch = ref.frozen_merkle_branches;
        sd.m_txid_merkle_link.m_index = 0;
        sd.m_wtxid_merkle_root = ref.frozen_witness_root;
        m.m_segwit_data = sd;
    }
    std::vector<btc::MergedAddressEntry> merged_addrs;
    if constexpr (ver >= 36) {
        std::copy_n(s.payout_script.begin() + 3, 20, m.m_pubkey_hash.data());
        m.m_pubkey_type = 0;
        merged_addrs = btc::merged_addr_entries(aux_configs(), s.payout_script, s.merged_scripts);
        m.m_merged_addresses = merged_addrs;
        m.m_merged_payout_hash = ref.merged_payout_hash;
        if (full) {
            PackStream ps;
            ps.write(std::as_bytes(std::span(ref.frozen_merged_coinbase_info)));
            ps >> m.m_merged_coinbase_info;
        }
    } else {
        const std::string address = btc::v35_share_address_for_script(
            s.payout_script, btc::v35_address_net(btc::PoolConfig::is_testnet));
        m.m_address.m_data.assign(address.begin(), address.end());
    }
    btc::generate_share_transaction(m, node.m_tracker, false, core::version_gate::is_v36_active(ver), &s.coinbase);

    btc::coin::SmallBlockHeaderType hdr;
    hdr.m_version = 0x20000000;
    hdr.m_previous_block = uint256(0xb10cULL);
    hdr.m_timestamp = 1700002000u;
    hdr.m_bits = kBlockBits;
    const uint256 root = root_of(s.coinbase, branches);
    btc::ShareTracker scratch;
    copy_shares(node.m_tracker, scratch, parent);
    // The share made by the coin's own function called directly: the
    // reference is that call, not the code under test.
    for (uint32_t n = 0; n < 200 && out.share.IsNull(); ++n) {
        hdr.m_nonce = n;
        PackStream ps;
        ps << static_cast<uint32_t>(hdr.m_version) << hdr.m_previous_block << root
           << hdr.m_timestamp << hdr.m_bits << hdr.m_nonce;
        const auto span = ps.get_span();
        const auto* b = reinterpret_cast<const uint8_t*>(span.data());
        s.header.assign(b, b + span.size());
        if (s.share_hash() > chain::bits_to_target(kShareBits))
            continue;
        out.share = btc::create_local_share(
            scratch, hdr, m.m_coinbase, job.subsidy, parent, branches, s.payout_script, donation, merged_addrs,
            btc::StaleInfo::none, job.segwit_active, job.witness_commitment_hex, {}, s.coinbase, job.witness_root,
            ref.max_bits, ref.bits, ref.absheight, ref.abswork, ref.far_share_hash, ref.timestamp,
            ref.merged_payout_hash, /*has_frozen=*/true, ref.frozen_merkle_branches, ref.frozen_witness_root,
            ref.frozen_merged_coinbase_info, ver, ref.desired_version);
    }
    EXPECT_FALSE(out.share.IsNull()) << "the test's own share";
    EXPECT_EQ(s.header.size(), 80u);
    EXPECT_EQ(out.share, s.share_hash()) << "the share's hash is known before it is made";
    if (!out.share.IsNull())
        out.share_bytes = MintNode::share_bytes(scratch, out.share);
    return out;
}

class BtcDeferredMint : public ::testing::Test
{
protected:
    // Declaration order is destruction order reversed: the queue goes first,
    // the io_context last.
    LogLines log;
    boost::asio::io_context ioc;
    std::unique_ptr<MintNode> node;
    std::vector<std::pair<uint256, nlohmann::json>> kept;   // keep_template_txs: once per share made
    bool keep_fails = false;
    bool verified_at_once = false;   // see ASolveDuringAThinkIsMadeAndElected
    int thinks = 0;
    bool asked_before = false;       // a think was asked for before the pass ended
    std::shared_ptr<ShareMints> mints;

    void start(bool with_thinks = false)
    {
        btc::PoolConfig::is_testnet = false;
        node = std::make_unique<MintNode>(ioc, with_thinks);
        MintDeps deps;
        deps.dev_donation = kGiveAuthor;
        deps.merged_addrs = [](const Script& payout, const btc::mint::MergedScripts& merged) {
            return btc::merged_addr_entries(aux_configs(), payout, merged);
        };
        deps.keep_template_txs = [this](const uint256& h, nlohmann::json txs) {
            kept.emplace_back(h, std::move(txs));
            if (keep_fails)
                throw std::runtime_error("keep");
        };
        mints = std::make_shared<ShareMints>(
            ioc, "BTC-CREATE-SHARE",
            [this, deps](const btc::mint::Solve& s, const MintAttempt& a) {
                const auto out = btc::mint::mint_solve_once(*node, deps, s, a);
                if (verified_at_once && out.result == MintResult::Minted) {
                    std::unique_lock<std::shared_mutex> lk(node->tracker_mutex());
                    node->m_tracker.verified.add(node->m_tracker.chain.get_share(out.hash));
                }
                return out;
            },
            [this] {
                ++thinks;
                asked_before = node->m_rethink_pending.exchange(false);
                node->kick_think();
            });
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
    uint256 solve(const Mined& m)
    {
        uint256 out;
        on_io([&] { out = mints->on_solve(m.solve); });
        return out;
    }

    template <typename ShareT = btc::MergedMiningShare>
    uint256 first_share()
    {
        const Mined m = mine<ShareT>(*node, uint256(), 1);
        const uint256 h = solve(m);
        EXPECT_FALSE(h.IsNull());
        EXPECT_EQ(h, m.share);
        ioc.poll();
        return h;
    }

    bool none_waits()
    {
        return run_until(ioc, [&] { return mints->counts().waiting == 0; });
    }

    void TearDown() override
    {
        if (!mints)
            return;
        const auto c = mints->counts();
        EXPECT_EQ(c.solves, c.settled() + c.waiting) << to_string(c);
        mints->stop();
        mints.reset();
        ioc.restart();
        ioc.poll();
        node.reset();
    }

    template <typename ShareT>
    void a_busy_tracker_delays_the_share()
    {
        start();
        const uint256 parent = first_share<ShareT>();
        const Mined m = mine<ShareT>(*node, parent, 2, /*full=*/true);
        ASSERT_FALSE(m.share.IsNull());

        auto miner = std::make_unique<Mined>(m);
        HeldLock held(node->tracker_mutex());
        EXPECT_TRUE(solve(*miner).IsNull()) << "no share while the tracker is held";
        // The holder lets go only below: had the call waited, it would not be back.
        EXPECT_EQ(mints->counts().waiting, 1u);
        EXPECT_EQ(log.count("the solve waits"), 1u);
        *miner = Mined{};   // the session, its job and the template are gone
        miner.reset();
        run_for(ioc, 120ms);
        EXPECT_EQ(mints->counts().waiting, 1u);
        EXPECT_EQ(mints->counts().settled(), 1u) << "only the first share is counted so far";
        held.release();

        ASSERT_TRUE(none_waits()) << "no think and no clean runs here: the timer has to try";
        ASSERT_TRUE(node->has(m.share));
        EXPECT_EQ(node->bytes_of(m.share), m.share_bytes) << "the share is the one made at once, byte for byte";
        const auto c = mints->counts();
        EXPECT_EQ(c.made_late, 1u);
        EXPECT_EQ(c.lost(), 0u);
        EXPECT_GE(c.max_wait_ms, 120);
        EXPECT_EQ(log.count(" made after "), 1u);
        EXPECT_EQ(node->broadcast_reached_send_count(), 2u) << "both shares go to the peers";
        EXPECT_TRUE(node->m_rethink_pending.load()) << "a think is asked for: it elects the share";
        ASSERT_EQ(kept.size(), 2u);
        EXPECT_EQ(kept[1].first, m.share);
        ASSERT_EQ(kept[1].second.size(), 1u) << "the template's transactions, for a won block";
        EXPECT_EQ(kept[1].second[0].at("data").template get<std::string>(), m.solve.job.tx_data->at(0));
    }
};

} // namespace

TEST_F(BtcDeferredMint, AFreeTrackerMakesTheShareAtOnce)
{
    start();
    const uint256 parent = first_share();
    const Mined m = mine<btc::MergedMiningShare>(*node, parent, 2, /*full=*/true);
    EXPECT_EQ(solve(m), m.share) << "the caller gets the share's hash";
    ASSERT_TRUE(node->has(m.share));
    EXPECT_EQ(node->bytes_of(m.share), m.share_bytes);
    const auto c = mints->counts();
    EXPECT_EQ(c.made_at_once, 2u);
    EXPECT_EQ(c.queued, 0u);
    EXPECT_EQ(kept.size(), 2u);
    EXPECT_EQ(node->broadcast_reached_send_count(), 2u);
    EXPECT_EQ(log.count("[BTC-CREATE-SHARE] OK + broadcast: hash="), 2u);
    // Easier than BTC's easiest target: the verification refuses it, and says so.
    EXPECT_EQ(log.count("attempt_verify FAILED (1) for " + m.share.GetHex().substr(0, 16)), 1u)
        << "the mint asks for the share's verification";
}

// The case the queue is for.
TEST_F(BtcDeferredMint, ABusyTrackerDelaysAV36ShareAndChangesNothingInIt)
{
    a_busy_tracker_delays_the_share<btc::MergedMiningShare>();
}

TEST_F(BtcDeferredMint, ABusyTrackerDelaysAV35ShareAndChangesNothingInIt)
{
    a_busy_tracker_delays_the_share<btc::PaddingBugfixShare>();
}

TEST_F(BtcDeferredMint, WaitingSolvesAreMadeWithOneThink)
{
    start();
    const uint256 parent = first_share();
    std::vector<Mined> mined;
    for (unsigned char salt = 2; salt < 5; ++salt)
        mined.push_back(mine<btc::MergedMiningShare>(*node, parent, salt));
    node->m_rethink_pending = false;
    asked_before = false;
    {
        HeldLock held(node->tracker_mutex());
        for (const auto& m : mined)
            (void)solve(m);
    }
    // One pass here. A slow machine needs more: a pass ends after kMintPassTime.
    // One handler: the timer cannot try in between.
    int before = 0, passes = 0;
    bool asked = false;
    on_io([&] {
        before = thinks;
        asked = asked_before;
        for (; mints->counts().waiting != 0 && passes < 10; ++passes) {
            node->m_rethink_pending = false;   // the think after the last pass
            mints->drain();
            asked = asked || asked_before;
        }
    });
    EXPECT_EQ(thinks, before + passes);
    EXPECT_FALSE(asked) << "a think after the first share would take the lock from the next ones";
    // Nor was one posted for later.
    node->m_rethink_pending = false;
    on_io([] {});
    EXPECT_FALSE(node->m_rethink_pending.load()) << "a think that no pass asked for";
    ASSERT_EQ(kept.size(), 4u);
    for (std::size_t i = 0; i < mined.size(); ++i)
        EXPECT_EQ(kept[i + 1].first, mined[i].share) << "in the order they came";
}

TEST_F(BtcDeferredMint, AParentThatLeftTheChainMakesNoShare)
{
    start();
    const uint256 parent = first_share<btc::PaddingBugfixShare>();
    const Mined m = mine<btc::PaddingBugfixShare>(*node, parent, 2);
    HeldLock held(node->tracker_mutex());
    (void)solve(m);
    held.release();
    {
        std::unique_lock<std::shared_mutex> lk(node->tracker_mutex());
        if (node->m_tracker.verified.contains(parent))
            node->m_tracker.verified.remove(parent, /*owns_data=*/false);
        node->m_tracker.chain.remove(parent);
    }
    ASSERT_TRUE(none_waits());
    EXPECT_EQ(node->shares(), 0u) << "no share hangs on a parent the node does not hold";
    const auto c = mints->counts();
    EXPECT_EQ(c.parent_gone, 1u);
    EXPECT_EQ(c.lost(), 0u);
    EXPECT_EQ(log.count("its parent left the share chain"), 1u);
}

TEST_F(BtcDeferredMint, AParentThatIsNotTheBestShareStillGetsItsShare)
{
    start();
    const uint256 parent = first_share();
    const Mined other = mine<btc::MergedMiningShare>(*node, parent, 2);
    const Mined late = mine<btc::MergedMiningShare>(*node, parent, 3);
    HeldLock held(node->tracker_mutex());
    (void)solve(late);
    held.release();
    {
        // The chain moves on while the solve waits.
        std::unique_lock<std::shared_mutex> lk(node->tracker_mutex());
        auto* s = new btc::MergedMiningShare(other.share, parent);
        s->m_bits = s->m_max_bits = kShareBits;
        s->m_min_header.m_bits = kBlockBits;
        s->m_absheight = 2;
        node->m_tracker.add(s);
    }
    ASSERT_TRUE(none_waits());
    EXPECT_TRUE(node->has(late.share));
    EXPECT_EQ(mints->counts().made_late, 1u);
    EXPECT_EQ(mints->counts().parent_gone, 0u);
}

// The rule for the first share of a chain is asked at each try: a solve that
// could have started one no longer may once the node has a best share.
TEST_F(BtcDeferredMint, TheStartOfAChainIsAskedAgainAtEachTry)
{
    start();
    const Mined a = mine<btc::MergedMiningShare>(*node, uint256(), 1);
    const Mined b = mine<btc::MergedMiningShare>(*node, uint256(), 2);
    HeldLock held(node->tracker_mutex());
    (void)solve(a);
    (void)solve(b);
    held.release();
    ASSERT_TRUE(none_waits());
    EXPECT_TRUE(node->has(a.share));
    EXPECT_FALSE(node->has(b.share)) << "a second chain was started";
    const auto c = mints->counts();
    EXPECT_EQ(c.made_late, 1u);
    EXPECT_EQ(c.gate, 1u);
    EXPECT_EQ(c.lost(), 0u) << "a job without a parent share is not a loss by the lock";
}

// More than 30 shares lie on the parent when the solve gets its turn: no
// share on it, in the queue as at once.
TEST_F(BtcDeferredMint, AParentFarBehindTheTallestShareMakesNoShare)
{
    start();
    const uint256 parent = first_share();
    const Mined at_30 = mine<btc::MergedMiningShare>(*node, parent, 2);
    const Mined late = mine<btc::MergedMiningShare>(*node, parent, 3);
    const Mined at_once = mine<btc::MergedMiningShare>(*node, parent, 4);
    uint256 tip = parent;
    const auto grow = [&](int n) {
        std::unique_lock<std::shared_mutex> lk(node->tracker_mutex());
        for (int i = 0; i < n; ++i) {
            const uint256 h(0xc0000000ULL + node->m_tracker.chain.size());
            auto* s = new btc::MergedMiningShare(h, tip);
            s->m_bits = s->m_max_bits = kShareBits;
            s->m_min_header.m_bits = kBlockBits;
            node->m_tracker.add(s);
            tip = h;
        }
    };
    grow(30);
    EXPECT_EQ(solve(at_30), at_30.share);
    HeldLock held(node->tracker_mutex());
    (void)solve(late);
    held.release();
    grow(1);
    ASSERT_TRUE(none_waits());
    EXPECT_FALSE(node->has(late.share));
    EXPECT_TRUE(solve(at_once).IsNull());
    const auto c = mints->counts();
    EXPECT_EQ(c.gate, 2u);
    EXPECT_EQ(c.made_at_once, 2u);
    EXPECT_EQ(c.made_late, 0u);
    EXPECT_EQ(c.lost(), 0u);
}

TEST_F(BtcDeferredMint, TheSameSolveTwiceIsOneShare)
{
    start();
    const uint256 parent = first_share();
    const Mined m = mine<btc::MergedMiningShare>(*node, parent, 2);
    {
        HeldLock held(node->tracker_mutex());
        (void)solve(m);
        (void)solve(m);
        EXPECT_EQ(mints->counts().waiting, 1u);
        EXPECT_EQ(mints->counts().duplicate, 1u);
    }
    ASSERT_TRUE(none_waits());
    EXPECT_TRUE(solve(m).IsNull()) << "a third time, with a free tracker";
    EXPECT_EQ(log.count("the chain already holds it"), 1u);
    {
        // Its share is made: it can wait again, in one place, for nothing.
        HeldLock held(node->tracker_mutex());
        (void)solve(m);
        (void)solve(m);
        EXPECT_EQ(mints->counts().waiting, 1u);
    }
    ASSERT_TRUE(none_waits());
    EXPECT_EQ(log.count("the chain already holds it"), 2u);
    EXPECT_EQ(log.count("this solve waits already"), 2u);
    EXPECT_EQ(node->shares(), 2u);
    const auto c = mints->counts();
    EXPECT_EQ(c.made_late, 1u);
    EXPECT_EQ(c.duplicate, 4u);
    EXPECT_EQ(kept.size(), 2u) << "the first share and this one: nothing is kept or announced twice";
    EXPECT_EQ(node->broadcast_reached_send_count(), 2u);
}

// The share is in the tracker when something after it fails.
TEST_F(BtcDeferredMint, AnErrorAfterTheShareIsMadeIsNoLoss)
{
    start();
    const uint256 parent = first_share();
    const Mined m = mine<btc::MergedMiningShare>(*node, parent, 2);
    keep_fails = true;
    const int before = thinks;
    EXPECT_EQ(solve(m), m.share);
    EXPECT_TRUE(node->has(m.share));
    EXPECT_EQ(mints->counts().made_at_once, 2u);
    EXPECT_EQ(mints->counts().lost(), 0u);
    EXPECT_EQ(thinks, before + 1) << "the think elects it";
    EXPECT_EQ(log.count("[BTC-CREATE-SHARE] threw (the share is made): keep"), 1u);
}

// What create_local_share refuses, and a header of a wrong size, wait for
// nothing.
TEST_F(BtcDeferredMint, ARefusedSolveIsCountedAndDoesNotWait)
{
    start();
    const uint256 parent = first_share();
    Mined cut = mine<btc::MergedMiningShare>(*node, parent, 2);
    cut.solve.header.pop_back();
    EXPECT_TRUE(solve(cut).IsNull());
    EXPECT_EQ(log.count("[BTC-CREATE-SHARE] precondition fail: header_size=79"), 1u);
    Mined hard = mine<btc::PaddingBugfixShare>(*node, parent, 3);
    hard.solve.job.frozen_ref.bits = 0x1d00ffff;   // above its share target
    EXPECT_TRUE(solve(hard).IsNull());
    const auto c = mints->counts();
    EXPECT_EQ(c.refused, 2u);
    EXPECT_EQ(c.waiting, 0u);
    EXPECT_EQ(node->shares(), 1u);
}

// Another thread takes the lock for 20 ms again and again, 1 ms between two
// times. No think or clean runs.
TEST_F(BtcDeferredMint, ASolveIsMadeAlthoughTheLockIsTakenAgainAndAgain)
{
    start();
    const uint256 parent = first_share();
    const Mined m = mine<btc::MergedMiningShare>(*node, parent, 2);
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
    const uint256 now = solve(m);
    const bool done = none_waits();
    stop = true;
    other.join();
    ASSERT_TRUE(done);
    EXPECT_TRUE(node->has(m.share));
    EXPECT_EQ(mints->counts().lost(), 0u);
    if (now.IsNull()) {
        EXPECT_EQ(mints->counts().made_late, 1u);
    }
}

// The limit covers a hold of 20 s, and the queue what a node that finds every
// share of the chain can bring within it, 16 times over.
TEST(BtcShareMintLimits, TheLimitCoversAHoldAndTheQueueTheLimit)
{
    EXPECT_GE(core::kMintWaitLimit, 20s);
    const auto shares_in_limit = core::kMintWaitLimit / std::chrono::seconds(btc::PoolConfig::SHARE_PERIOD);
    EXPECT_GE(core::kMintQueueSize, static_cast<std::size_t>(16 * shares_in_limit));
    EXPECT_LE(core::kMintPassTime, 50ms) << "the io thread serves every miner and peer";
}

// ── the node runs the drain ─────────────────────────────────────────────────

TEST_F(BtcDeferredMint, AThinkAndACleanRunTheDrainWithTheLockFree)
{
    start(/*with_thinks=*/true);
    int calls = 0, in_clean = 0, lock_free = 0, before_peers = 0;
    bool fail = false;
    node->set_deferred_mint_drain([&] {
        ++calls;
        in_clean += node->m_clean_running.load();
        std::unique_lock<std::shared_mutex> lk(node->tracker_mutex(), std::try_to_lock);
        lock_free += lk.owns_lock();
        before_peers += node->parked() == 1;
        if (fail)
            throw std::runtime_error("drain");
    });
    node->park_batch();
    node->run_think();
    ASSERT_TRUE(settle(*node, ioc));
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(in_clean, 0);
    EXPECT_EQ(node->parked(), 0u);
    node->park_batch();
    node->clean_tracker();
    ASSERT_TRUE(settle(*node, ioc));
    EXPECT_EQ(in_clean, 1) << "the clean's own IO phase";
    EXPECT_EQ(lock_free, calls);
    EXPECT_EQ(before_peers, 2) << "a peers' batch may start the next think, which takes the lock";

    // A failing drain costs neither the slot nor the peers' batches.
    fail = true;
    node->park_batch();
    const int before = calls;
    node->run_think();
    ASSERT_TRUE(settle(*node, ioc));
    EXPECT_EQ(calls, before + 1);
    EXPECT_EQ(node->parked(), 0u);
    EXPECT_EQ(log.count("[BTC-CREATE-SHARE] drain failed: drain"), 1u);
    node->set_deferred_mint_drain(nullptr);
    node->run_think();
    ASSERT_TRUE(settle(*node, ioc));
    EXPECT_EQ(calls, before + 1);
}

// The whole path: the solve comes while a think holds the lock, the share is
// made and the think after it elects it. The share target of these shares is
// easier than BTC's easiest (4 billion hashes), so a verification would refuse
// them: the test marks them verified.
TEST_F(BtcDeferredMint, ASolveDuringAThinkIsMadeAndElected)
{
    start(/*with_thinks=*/true);
    verified_at_once = true;
    node->set_deferred_mint_drain([this] { mints->drain(); });
    std::promise<void> holds, go;
    std::atomic<int> decisions{0};
    auto released = go.get_future().share();
    const Mined m = mine<btc::MergedMiningShare>(*node, uint256(), 1);
    int elected = 0;   // by a think: the mint's own check decides too, but calls no hook
    node->set_on_best_share_changed([&] { ++elected; });
    node->on_decision = [&] {
        if (decisions.fetch_add(1) == 0) {
            holds.set_value();
            released.wait_for(20s);
        }
    };
    node->run_think();
    holds.get_future().wait();
    EXPECT_TRUE(solve(m).IsNull());
    EXPECT_EQ(mints->counts().waiting, 1u);
    go.set_value();
    ASSERT_TRUE(settle(*node, ioc));
    EXPECT_EQ(mints->counts().made_late, 1u);
    EXPECT_TRUE(node->has(m.share));
    EXPECT_EQ(node->best_share_hash(), m.share);
    EXPECT_EQ(elected, 1) << "the think after the mint elects it";
    node->on_decision = nullptr;
    node->set_on_best_share_changed({});
}

// ── main_btc.cpp ────────────────────────────────────────────────────────────

TEST(BtcDeferredMintMain, EverySolveGoesThroughTheQueueAndTheStopEndsIt)
{
    std::string src;
    {
        std::ifstream in(BTC_MAIN_SRC);
        std::string line;
        while (std::getline(in, line)) {
            if (const auto c = line.find("//"); c != std::string::npos && (c == 0 || line[c - 1] != ':'))
                line.resize(c);
            for (const char ch : line)
                if (!std::isspace(static_cast<unsigned char>(ch)))
                    src += ch;
        }
    }
    ASSERT_GT(src.size(), 50'000u);
    const auto count = [&](const std::string& what) {
        size_t n = 0;
        for (size_t p = src.find(what); p != std::string::npos; p = src.find(what, p + what.size()))
            ++n;
        return n;
    };
    EXPECT_EQ(count("btc::create_local_share("), 0u) << "a share made beside the queue";
    EXPECT_EQ(count("set_create_share_fn("), 1u);
    EXPECT_EQ(count("returnshare_mints->on_solve(btc::mint::Solve{full_coinbase,header_80b,job,payout_script,"
                    "merged_scripts});"), 1u);
    EXPECT_EQ(count("returnbtc::mint::mint_solve_once(*p2p_node_raw,mint_deps,s,a);"), 1u);
    EXPECT_EQ(count("mint_deps.dev_donation=dev_donation;"), 1u);
    EXPECT_EQ(count("returnbtc::merged_addr_entries(merged_configs,payout_script,merged_scripts);"), 1u);
    EXPECT_EQ(count("template_capture.capture(share_hash,std::move(txs));"), 1u);
    EXPECT_EQ(count("[p2p_node_raw](){p2p_node_raw->kick_think();}"), 1u);
    EXPECT_EQ(count("share_mints->bind_owner_thread();"), 1u);
    EXPECT_EQ(count("p2p_node->set_deferred_mint_drain([w=std::weak_ptr<btc::mint::ShareMints>(share_mints)]()"
                    "{if(autom=w.lock())m->drain();});"), 1u);
    EXPECT_EQ(count("share_mints->log_counts();"), 1u);

    // The stop: after the loop that runs the stratum sessions, before ioc runs
    // again for the block relays and before the tracker's own stop.
    const auto loop = src.find("ioc.run_for(");
    const auto stop = src.find("share_mints->stop();");
    ASSERT_NE(loop, std::string::npos);
    ASSERT_NE(stop, std::string::npos);
    EXPECT_LT(loop, stop);
    EXPECT_EQ(count("share_mints->stop();"), 1u);
    const auto node_stop = src.find("p2p_node->stop_for_teardown(");
    ASSERT_NE(node_stop, std::string::npos);
    EXPECT_LT(stop, node_stop);
    const auto relays = src.find("drain_won_block_posts(", loop);
    ASSERT_NE(relays, std::string::npos);
    EXPECT_LT(stop, relays);
}
