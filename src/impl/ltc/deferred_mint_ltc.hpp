// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// LTC's shares from miners' solves, over the queue of core/deferred_mint.hpp.
///
/// A solve that meets the share target becomes a share under the tracker's
/// exclusive lock, which the io thread only tries for (it never waits). When
/// the lock is taken the solve waits in the queue and is tried again: after
/// each think and clean (NodeImpl's IO phase), and every kMintRetryGap while
/// something waits. A solve that waits already takes no second place.
///
/// mint_solve_once() is one try. Only a busy lock is tried again:
///
///   lock taken                       -> Busy
///   job without a parent share, and
///     the share gate starts no chain -> Dropped(gate)
///   parent share left the tracker    -> Dropped(stale_parent)
///   the tracker holds this share     -> Dropped(duplicate)
///   above the share target, or not
///     what peers would accept        -> Dropped(other)
///   an exception                     -> Dropped(threw)
///   in the tracker                   -> Minted(hash)
///
/// A parent that is no longer the best share is no reason to refuse: the share
/// is made, as p2pool makes it.

#include <core/author_fee.hpp>
#include <core/deferred_mint.hpp>
#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/mining_interface.hpp>
#include <core/share_gate.hpp>
#include <core/uint256.hpp>

#include <impl/ltc/share_check.hpp>
#include <impl/ltc/stale_report.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iomanip>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <span>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace ltc::mint {

/// A solve that finds the lock taken after this wait is given up. The longest
/// hold of the tracker lock measured is 19.8 s (a lab run: a clean that removes
/// shares from a busy disk); on three nodes, 258,000 holds, it is 6.7 s, and
/// 99.8 % of them stay under 1 s.
inline constexpr std::chrono::milliseconds kMintWaitLimit{30000};
/// Different solves waiting at most. A node that finds every share of the pool
/// finds two in kMintWaitLimit (one per SHARE_PERIOD, 15 s).
inline constexpr std::size_t kMintQueueSize = 64;
/// Between two tries while something waits.
inline constexpr std::chrono::milliseconds kMintRetryGap{50};
/// One pass over the queue: the io thread goes on after this many shares or
/// this much time (checked after each share). With a full chain a mint checks
/// its share twice, at 0.1 to 0.45 s each on three nodes: a pass is one share
/// there, and the think it asks for runs before the next one.
inline constexpr std::size_t kMintsPerPass = 16;
inline constexpr std::chrono::microseconds kMintPassTime{20000};

/// One solve, complete: nothing in it is read again from the job, the template
/// or the stratum session when a later try makes the share.
struct DeferredSolve {
    core::MiningInterface::ShareCreationParams p;   ///< own copy
    /// Dead on arrival (solve_is_doa), read when the solve came in: the
    /// template may have moved on by a later try.
    bool doa{false};
    std::chrono::steady_clock::time_point arrived{std::chrono::steady_clock::now()};
    mutable uint32_t tries{0};
    uint256 header;             ///< solve_share_hash(p), set as the solve comes in
};

/// What a try needs besides the node.
struct MintDeps {
    bool   may_start_chain{false};
    double dev_donation{0.0};   ///< --give-author, percent
    std::shared_ptr<LocalStaleLedger> ledger;
    /// The fill budget's debit for a found share (embedded node only; optional).
    std::function<void(const std::vector<uint256>& branch)> settle_found_share;
};

/// The hash of the share this solve makes: its block header's double SHA-256.
/// Null without the mined coinbase's bytes (create_local_share builds one then).
inline uint256 solve_share_hash(const core::MiningInterface::ShareCreationParams& p)
{
    if (p.full_coinbase_bytes.empty())
        return uint256();
    MerkleLink link;
    link.m_branch = p.merkle_branches;
    link.m_index  = 0;
    const uint256 root = check_merkle_link(
        Hash(std::span<const unsigned char>(p.full_coinbase_bytes.data(), p.full_coinbase_bytes.size())), link);
    PackStream header;
    header << p.block_version;
    header << p.prev_block_hash;
    header << root;
    header << p.timestamp;
    const uint32_t bits = p.block_bits ? p.block_bits : p.bits;
    header << bits;
    header << p.nonce;
    return Hash(std::span<const unsigned char>(
        reinterpret_cast<const unsigned char*>(header.data()), header.size()));
}

/// One try. Io thread; never waits for the lock.
template <typename NodeT>
core::MintOutcome mint_solve_once(NodeT& node, const MintDeps& deps,
                                  const DeferredSolve& s, const core::MintAttempt& a)
{
    using core::MintDropReason;
    using core::MintOutcome;
    using core::MintResult;
    const auto dropped = [](MintDropReason why) {
        return MintOutcome{MintResult::Dropped, why, uint256()};
    };
    const auto& p = s.p;
    uint256 share_hash;   // set once the share is in the tracker

    try {
        // create_local_share() below calls tracker.add(), a WRITE of the chain
        // the compute thread also writes: the exclusive lock. Tried, not
        // waited for: a think or clean holds it for seconds, and the io thread
        // serves every miner and peer.
        std::unique_lock<std::shared_mutex> tracker_lock(node.tracker_mutex(), std::try_to_lock);
        if (!tracker_lock.owns_lock())
            return MintOutcome{MintResult::Busy, MintDropReason::none, uint256()};
        // A job that builds on no share makes one only while the
        // share gate serves and there is no best share. A block
        // solved by it is submitted by the caller either way.
        if (p.prev_share_hash.IsNull()
            && !core::share_gate::solve_makes_share(
                   true, node.share_gate_inputs(deps.may_start_chain, tracker_lock))) {
            static std::atomic<int64_t> s_last_warn{0};
            auto now = std::chrono::steady_clock::now().time_since_epoch().count();
            if (now - s_last_warn.load() > 30'000'000'000LL) {
                s_last_warn.store(now);
                LOG_WARNING << "[Pool] Skipping share: null prev_share_hash"
                            << " (chain=" << node.tracker().chain.size()
                            << " verified=" << node.tracker().verified.size() << ")";
            }
            return dropped(MintDropReason::gate);
        }
        // The parent left the tracker since the job was made (pruned): the
        // share would hang on nothing. create_local_share() would fill it as
        // the first share of a chain.
        if (!p.prev_share_hash.IsNull() && !node.tracker().chain.contains(p.prev_share_hash))
            return dropped(MintDropReason::stale_parent);
        // tracker.add() skips a share it holds, and the rest below would store
        // and announce it once more.
        if (const uint256 made = solve_share_hash(p); !made.IsNull() && node.tracker().chain.contains(made))
            return dropped(MintDropReason::duplicate);
        if (p.prev_share_hash.IsNull()) {
            const auto& tracker = node.tracker();
            const auto stored = tracker.chain.size() - tracker.verified.size();
            if (stored > 0)
                LOG_WARNING << "[Pool] Starting a share chain of this node: " << stored
                            << " stored share(s) could not be verified, no peer gave their parents."
                            << " They are verified as usual if the parents arrive.";
        }

        // Log chain depth for diagnostics (no guard — p2pool creates
        // shares immediately with whatever depth it has)
        {
            auto& tracker = node.tracker();
            // The first 5 mints only: the depth walk runs for them.
            static int depth_log = 0;
            if (depth_log < 5 && tracker.chain.contains(p.prev_share_hash)) {
                ++depth_log;
                auto depth = tracker.chain.get_height(p.prev_share_hash);
                LOG_INFO << "[Pool] Creating share at chain depth " << depth
                         << " prev=" << p.prev_share_hash.GetHex().substr(0, 16);
            }
        }

        // Build SmallBlockHeaderType from Stratum params.
        // min_header.m_bits = GBT BLOCK difficulty (the nBits the miner put
        // in the 80-byte header). This is different from share.m_bits (share
        // chain target). p2pool stores block_bits in min_header.
        ltc::coin::SmallBlockHeaderType min_header;
        min_header.m_version        = p.block_version;
        min_header.m_previous_block  = p.prev_block_hash;
        min_header.m_timestamp       = p.timestamp;
        min_header.m_bits            = p.block_bits ? p.block_bits : p.bits;
        min_header.m_nonce           = p.nonce;

        // Coinbase scriptSig (BIP34 height + pool identifier)
        BaseScript coinbase;
        coinbase.m_data = p.coinbase_scriptSig;

        // Always use the frozen share chain tip from job creation time.
        // The ref_hash in the coinbase was computed with this prev_share,
        // so create_local_share must use the same value (even if null).
        uint256 prev_share = p.prev_share_hash;

        // Convert merged_addresses map → vector<MergedAddressEntry>
        std::vector<ltc::MergedAddressEntry> merged_addrs;
        for (const auto& [chain_id, script] : p.merged_addresses) {
            ltc::MergedAddressEntry entry;
            entry.m_chain_id = chain_id;
            entry.m_script.m_data = script;
            merged_addrs.push_back(std::move(entry));
        }

        // Determine stale_info
        ltc::StaleInfo stale = ltc::StaleInfo::none;
        if (p.stale_info == 253)      stale = ltc::StaleInfo::orphan;
        else if (p.stale_info == 254)  stale = ltc::StaleInfo::doa;

        // Pass frozen fields from template time so ref_hash matches coinbase.
        share_hash = ltc::create_local_share(
            node.tracker(),
            node.coin_params(),
            min_header,
            coinbase,
            p.subsidy,
            prev_share,
            p.merkle_branches,
            p.payout_script,
            // The job's donation (a split job), else --give-author's:
            // the one its ref_hash committed to.
            core::job_share_donation(p.share_donation, deps.dev_donation),
            merged_addrs,
            stale,
            p.segwit_active,
            p.witness_commitment_hex,
            p.message_data,
            p.full_coinbase_bytes,
            p.witness_root,
            p.has_frozen_fields ? p.frozen_max_bits : 0,
            p.has_frozen_fields ? p.frozen_bits : 0,
            p.frozen_absheight,
            p.frozen_abswork,
            p.frozen_far_share_hash,
            p.frozen_timestamp,
            p.frozen_merged_payout_hash,
            p.has_frozen_fields,
            p.frozen_merkle_branches,
            p.frozen_witness_root,
            p.frozen_merged_coinbase_info,
            p.share_version,
            p.desired_version);

        // Only broadcast if self-validation passed (non-null hash)
        if (share_hash.IsNull())
            return dropped(MintDropReason::other);  // share failed PoW or validation; don't broadcast
        // #2250: remember the mint (p2pool work.py my_share_hashes,
        // my_doa_share_hashes) with the byte it announces.
        deps.ledger->record_mint(share_hash, s.doa, stale);
        // Into LevelDB like a received share (a restart then
        // reloads our own shares too).
        if (!node.persist_local_share(share_hash))
            LOG_DEBUG_POOL << "[Pool] local share " << share_hash.GetHex().substr(0, 16)
                           << " not stored (no LevelDB)";

        // Compute the GOT SHARE! prev-age WHILE we still hold the
        // exclusive tracker_lock: chain.get(prev_share) dereferences a
        // node the compute-thread clean_tracker() could otherwise prune
        // mid-read. Log is emitted after unlock.
        std::string age_str;
        if (!prev_share.IsNull() && node.tracker().chain.contains(prev_share)) {
            try {
                uint32_t prev_ts = 0;
                node.tracker().chain.get(prev_share).share.invoke([&](auto* sh) {
                    prev_ts = sh->m_timestamp;
                });
                if (prev_ts > 0) {
                    double age = static_cast<double>(p.timestamp) - static_cast<double>(prev_ts);
                    std::ostringstream os;
                    os << std::fixed << std::setprecision(2) << age << "s";
                    age_str = os.str();
                }
            } catch (...) {}
        }

        // #878/#881: DROP the exclusive tracker_lock BEFORE calling
        // broadcast_share / notify_local_share. Both re-acquire the
        // tracker mutex via std::try_to_lock (shared and unique
        // respectively); while THIS thread still holds it exclusively
        // that try_to_lock ALWAYS fails, so broadcast_share silently
        // deferred every local share and notify_local_share skipped
        // its inline attempt_verify — both were permanently dead code.
        // Mirrors the release-order fix in main_btc.cpp. All chain
        // reads/mutations above are complete at this point.
        tracker_lock.unlock();

        // G2 fill-budget settle: the one debit, when a share is
        // FOUND (DOA/orphan too). Before the think so
        // the refresh it triggers already sees the advanced ramp.
        // Embedded only; RPC mode has no budget (deferred).
        if (deps.settle_found_share)
            deps.settle_found_share(p.merkle_branches);

        // Broadcast to all connected peers
        try {
            node.post_broadcast_share(share_hash);
        } catch (const std::exception& e) {
            LOG_ERROR << "post_broadcast_share failed: " << e.what();
        }

        // CRITICAL: Update best share immediately so refresh_work()
        // sends new mining.notify to miners. Without this, the miner
        // keeps working on the old chain tip and creates duplicate
        // shares at the same height (self-orphaning).
        // p2pool does this via set_best_share() → work_event.
        // notify_local_share() verifies the minted share inline
        // (tracker try-lock); the think() cycle that elects it is one for
        // all shares of a pass (ShareMints), else kicked here.
        node.notify_local_share(share_hash, /*think=*/a.think_after);

        // p2pool format: GOT SHARE! addr.worker hash prev age
        LOG_INFO << "GOT SHARE! " << p.miner_address
                 << " " << share_hash.GetHex().substr(0, 8)
                 << " prev " << prev_share.GetHex().substr(0, 8)
                 << (age_str.empty() ? "" : " age " + age_str);
        return MintOutcome{MintResult::Minted, MintDropReason::none, share_hash};
    } catch (const std::exception& e) {
        LOG_ERROR << "create_share_fn failed ("
                  << (share_hash.IsNull() ? "no share" : "the share is made") << "): " << e.what();
    }
    // An error after the share went into the tracker loses no share: it is
    // counted as made, and the think that follows elects it.
    if (!share_hash.IsNull())
        return MintOutcome{MintResult::Minted, MintDropReason::none, share_hash};
    return dropped(MintDropReason::threw);
}

/// What became of every solve that met the share target. A solve is in
/// exactly one place: solves == settled() + waiting.
struct MintCounts {
    uint64_t solves{0};
    uint64_t made_at_once{0};
    uint64_t made_late{0};       ///< made after waiting for the lock
    uint64_t waiting{0};
    uint64_t queued{0};          ///< had to wait (also counted where they ended)
    uint64_t lost_limit{0};      ///< the lock still taken after kMintWaitLimit
    uint64_t lost_full{0};       ///< kMintQueueSize solves waited already
    uint64_t lost_stop{0};       ///< still waiting when the node stopped
    uint64_t lost_error{0};      ///< an exception
    uint64_t no_parent{0};       ///< job without a parent share, no chain to start
    uint64_t parent_gone{0};     ///< the parent left the tracker
    uint64_t duplicate{0};       ///< waits already, or the chain holds its share
    uint64_t refused{0};         ///< above the share target, or peers would refuse it
    int64_t  max_wait_ms{0};     ///< of a share made late
    uint32_t max_tries{0};       ///< of a share made late

    uint64_t lost() const { return lost_limit + lost_full + lost_stop + lost_error; }
    /// Solves that met a taken lock (or others waiting for it).
    uint64_t busy() const { return queued + lost_full; }
    uint64_t settled() const
    {
        return made_at_once + made_late + lost() + no_parent + parent_gone + duplicate + refused;
    }
    bool operator==(const MintCounts&) const = default;
};

inline std::string to_string(const MintCounts& c)
{
    std::ostringstream os;
    os << "solves=" << c.solves << " made_at_once=" << c.made_at_once << " made_late=" << c.made_late
       << " waiting=" << c.waiting << " lost=" << c.lost() << " (limit=" << c.lost_limit
       << " full=" << c.lost_full << " stop=" << c.lost_stop << " error=" << c.lost_error << ")"
       << " no_parent=" << c.no_parent << " parent_gone=" << c.parent_gone
       << " duplicate=" << c.duplicate << " refused=" << c.refused
       << " | busy=" << c.busy() << " max_wait_ms=" << c.max_wait_ms << " max_tries=" << c.max_tries;
    return os.str();
}

/// The queue on LTC's io thread: hands every solve to core::DeferredMinter,
/// tries what waits every kMintRetryGap, counts where each solve ended.
///
/// on_solve() may be called from any thread. Everything else runs on the io
/// thread, or after it has stopped running the io_context. Held by shared_ptr:
/// posted work keeps only a weak reference.
class ShareMints : public std::enable_shared_from_this<ShareMints>
{
public:
    using clock    = std::chrono::steady_clock;
    using MintOnce = core::DeferredMinter<DeferredSolve>::MintOnce;
    using Think    = core::DeferredMinter<DeferredSolve>::Think;

    /// `think`: one think cycle, after each pass that made a share. Neither
    /// callback's exception leaves this class: the caller has the solve's
    /// block to submit.
    ShareMints(boost::asio::io_context& ioc, MintOnce mint_once, Think think,
               std::chrono::milliseconds limit = kMintWaitLimit, std::size_t size = kMintQueueSize)
        : m_ioc(ioc), m_timer(ioc), m_limit(limit), m_mint_once(std::move(mint_once)),
          m_minter(/*enabled=*/true,
                   [this](const DeferredSolve& s, const core::MintAttempt& a) { return try_once(s, a); },
                   [t = std::move(think)] {
                       try {
                           t();
                       } catch (const std::exception& e) {
                           LOG_ERROR << "[ShareCreate] think after a share failed: " << e.what();
                       } catch (...) {
                           LOG_ERROR << "[ShareCreate] think after a share failed: unknown error";
                       }
                   },
                   [this](const DeferredSolve& s, core::MintDropReason why) { ended(s, why); },
                   size, /*ttl=*/std::chrono::hours(24), kMintsPerPass, kMintPassTime)
    {
    }

    /// The io thread, when it is not the constructing one.
    void bind_owner_thread() { m_minter.bind_owner_thread(); }

    /// The share's hash, or null when none was made now: it waits, or it is
    /// counted with its reason. Off the io thread the solve is handed over to
    /// it, and the answer is null.
    uint256 on_solve(DeferredSolve s)
    {
        m_solves.fetch_add(1);
        if (m_ioc.get_executor().running_in_this_thread())
            return take(std::move(s));
        m_handed.fetch_add(1);
        boost::asio::post(m_ioc, [w = weak_from_this(), s = std::move(s)]() mutable {
            auto self = w.lock();
            if (!self || self->m_stopped)
                return;   // counted by stop()
            self->m_handed.fetch_sub(1);
            self->take(std::move(s));
        });
        return uint256();
    }

    /// Try what waits (the end of a think or clean, the timer).
    void drain()
    {
        m_minter.drain_point();
        arm();
    }

    /// No share is made from here on. What still waits is counted and named;
    /// returns how many.
    std::size_t stop()
    {
        if (m_stopped)
            return 0;
        m_stopped = true;
        m_timer.cancel();
        const uint64_t before = m_counts.lost_stop;
        m_minter.shutdown();
        m_counts.lost_stop += m_handed.exchange(0);
        const uint64_t left = m_counts.lost_stop - before;
        if (left > 0)
            LOG_WARNING << "[ShareCreate] stop: " << left << " solve(s) still waited for the tracker,"
                        << " no share is made of them";
        if (m_solves.load() > 0)
            LOG_INFO << "[ShareCreate] " << to_string(counts());
        return static_cast<std::size_t>(left);
    }

    MintCounts counts() const
    {
        MintCounts c = m_counts;
        c.solves  = m_solves.load();
        c.waiting = m_minter.depth() + m_handed.load();
        return c;
    }

    /// The counters' line, when they changed since the last one.
    void log_counts()
    {
        const MintCounts c = counts();
        if (c == m_reported)
            return;
        m_reported = c;
        LOG_INFO << "[ShareCreate] " << to_string(c);
    }

private:
    uint256 take(DeferredSolve s)
    {
        if (m_stopped) {
            ++m_counts.lost_stop;
            return uint256();
        }
        const std::string who = name(s);
        // One solve, one place, however often it is sent. Without coinbase
        // bytes (no stratum job) the hash is null: such solves share one place.
        const uint256 header = s.header = solve_share_hash(s.p);
        if (m_waiting.contains(header)) {
            ++m_counts.duplicate;
            LOG_INFO << "[ShareCreate] no share: this solve waits already, " << who;
            return uint256();
        }
        m_taking = true;
        const std::unique_ptr<bool, void (*)(bool*)> taken(&m_taking, [](bool* t) { *t = false; });
        const auto r = m_minter.on_solve(std::move(s), /*won_block=*/false);
        if (r.queued) {
            m_waiting.insert(header);
            ++m_counts.queued;
            LOG_INFO << "[ShareCreate] " << (r.behind_queue ? "others wait" : "tracker busy")
                     << ": the solve waits (" << m_minter.depth() << " waiting), " << who;
        } else if (r.outcome.result == core::MintResult::Dropped) {
            count(r.outcome.why, who, 0, 1);
        }
        arm();
        return r.outcome.result == core::MintResult::Minted ? r.outcome.hash : uint256();
    }

    core::MintOutcome try_once(const DeferredSolve& s, const core::MintAttempt& a)
    {
        // on_solve() of the queue tries what waits before it takes a new solve.
        // Not here: the caller submits the new solve's block afterwards, and a
        // mint can take most of a second. The new solve goes behind the others.
        if (a.from_queue && m_taking)
            return core::MintOutcome{core::MintResult::Busy, core::MintDropReason::none, uint256()};
        ++s.tries;
        core::MintOutcome out;
        try {
            out = m_mint_once(s, a);
        } catch (...) {
            out = core::MintOutcome{core::MintResult::Dropped, core::MintDropReason::threw, uint256()};
        }
        // The limit counts only while the lock is taken: a solve that finds it
        // free gets its share, however long the io thread was away.
        if (out.result == core::MintResult::Busy && a.from_queue && waited_ms(s) > m_limit.count())
            return core::MintOutcome{core::MintResult::Dropped, core::MintDropReason::ttl, uint256()};
        if (out.result != core::MintResult::Minted)
            return out;
        if (!a.from_queue) {
            ++m_counts.made_at_once;
            return out;
        }
        m_waiting.erase(s.header);
        ++m_counts.made_late;
        const auto waited = waited_ms(s);
        m_counts.max_wait_ms = std::max(m_counts.max_wait_ms, waited);
        m_counts.max_tries   = std::max(m_counts.max_tries, s.tries);
        LOG_INFO << "[ShareCreate] share " << out.hash.GetHex().substr(0, 8) << " made after "
                 << waited << " ms, " << s.tries << " tries";
        return out;
    }

    /// A solve that reached the queue and left it without a share, or found no
    /// room in it.
    void ended(const DeferredSolve& s, core::MintDropReason why)
    {
        m_waiting.erase(s.header);
        count(why, name(s), waited_ms(s), s.tries);
    }

    void count(core::MintDropReason why, const std::string& who, int64_t waited, uint32_t tries)
    {
        using R = core::MintDropReason;
        switch (why) {
        case R::ttl:
            ++m_counts.lost_limit;
            LOG_WARNING << "[ShareCreate] share LOST: the tracker was busy for " << waited << " ms, "
                        << tries << " tries (limit " << m_limit.count() << " ms), " << who
                        << "; lost so far " << m_counts.lost();
            break;
        case R::queue_full:
            ++m_counts.lost_full;
            LOG_WARNING << "[ShareCreate] share LOST: " << m_minter.depth()
                        << " solves already wait for the tracker, " << who
                        << "; lost so far " << m_counts.lost();
            break;
        case R::shutdown:
            ++m_counts.lost_stop;      // stop() logs the number
            break;
        case R::gate:
            ++m_counts.no_parent;      // mint_solve_once logs it
            break;
        case R::stale_parent:
            ++m_counts.parent_gone;
            LOG_WARNING << "[ShareCreate] no share: its parent left the share chain, " << who;
            break;
        case R::duplicate:
            ++m_counts.duplicate;
            LOG_INFO << "[ShareCreate] no share: the chain already holds it, " << who;
            break;
        case R::threw:
            ++m_counts.lost_error;
            LOG_WARNING << "[ShareCreate] share LOST: an error stopped it, " << who
                        << "; lost so far " << m_counts.lost();
            break;
        default:
            ++m_counts.refused;
            break;
        }
    }

    void arm()
    {
        if (m_stopped || m_armed || m_minter.depth() == 0)
            return;
        m_armed = true;
        m_timer.expires_after(kMintRetryGap);
        m_timer.async_wait([w = weak_from_this()](const boost::system::error_code& ec) {
            auto self = w.lock();
            if (!self)
                return;
            self->m_armed = false;
            if (!ec)
                self->drain();
        });
    }

    static int64_t waited_ms(const DeferredSolve& s)
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - s.arrived).count();
    }

    static std::string name(const DeferredSolve& s)
    {
        return s.p.miner_address + " prev " + s.p.prev_share_hash.GetHex().substr(0, 8);
    }

    boost::asio::io_context&            m_ioc;
    boost::asio::steady_timer           m_timer;
    const std::chrono::milliseconds     m_limit;
    MintOnce                            m_mint_once;
    MintCounts                          m_counts;      ///< without solves and waiting
    MintCounts                          m_reported;
    std::atomic<uint64_t>               m_solves{0};
    std::atomic<uint64_t>               m_handed{0};   ///< posted to the io thread, not there yet
    bool                                m_armed{false};
    bool                                m_stopped{false};
    bool                                m_taking{false};  ///< inside take()
    std::set<uint256>                   m_waiting;     ///< header hash of each solve in the queue
    core::DeferredMinter<DeferredSolve> m_minter;      ///< last: its callbacks use the members above
};

} // namespace ltc::mint
