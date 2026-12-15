// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <atomic>
#include <functional>
#include <mutex>

// AutoRatchet: autonomous share version transition state machine.
//
// Manages V35 → V36 (and future) share format transitions without manual
// operator coordination. Persists state to JSON file so restarts don't
// regress once the network has confirmed a new version.
//
// State machine:
//
//   VOTING -------(95% desired_version >= target)------> ACTIVATED
//     ^                                                      |
//     |---(<50% desired_version >= target)---<                |
//                                                            |
//     (sustained 2*CHAIN_LENGTH at 95% new-format shares)    |
//                                                            v
//   VOTING <--(follows old network, keeps voting)------- CONFIRMED
//     ^                                                      |
//     |---(<50% votes, network genuinely old)---<            |
//                                                            |
//                       (permanent on restart)               |
//                       CONFIRMED <--------------------------+
//
// C++ implementation of the p2pool-v36 AutoRatchet design.

#include "config_pool.hpp"
#include "share_tracker.hpp"
#include <core/log.hpp>
#include <core/netaddress.hpp>   // NetService (share peer_addr = reception origin)

#include <nlohmann/json.hpp>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <set>
#include <string>

namespace btc
{

// Distinct-origin precondition (#920; the LTC guard, #930 + #1362, with the
// peer key DASH took in #2052). A 95% supermajority is necessary but not
// sufficient to activate: the YES-votes in the window must trace to at least
// MIN_DISTINCT_ORIGINS distinct origins. An origin is the self node (every
// YES-vote this node minted is ONE origin) plus each distinct peer IP address
// among the received YES-votes. A share restored from the database has no
// stored origin and adds none.
//
// Without it, a node alone on its sharechain (a fresh chain, a testnet, a
// partitioned segment, a node whose peers all dropped) is 100% of its own
// window and activates V36 on a supermajority it authored itself; the same
// holds when every YES-vote arrived from one peer. Counting self as one
// origin and requiring >= 2 holds activation in both cases. A crossing
// between two operators still activates: self + the other node = 2.
//
// The guard can only DELAY this node's own V36 mint. peer_addr is transient
// reception metadata, never serialized into the share hash, and the accept
// path keys V36 off each share's own version, not the ratchet state, so no
// share's validity or work changes.
//
// SCOPE: origins are counted by reception IP address. The rule raises the
// minimum from 1 origin to 2; it is not an identity check.
inline constexpr int MIN_DISTINCT_ORIGINS = 2;

// A peer origin counts only for a share stamped at or after live_since: this
// process's start plus SHARE_TIMESTAMP_LEAD_S, the most a share's timestamp
// may run ahead of the clock (share_check.hpp, "share timestamp is too far in
// the future"). BTC stores only the shares it received (node.cpp
// processing_shares), not the ones it minted, so after a restart this node's
// own earlier shares come back from a peer and carry that peer's address.
// Without this rule a node with one peer would count its own re-downloaded
// YES-votes as a second origin. A share minted before the start, by anyone,
// is stamped before live_since and adds no peer origin; the peer's shares
// after that do. Self counts whatever the timestamp. (The DGB rule, #2614.)
inline constexpr int64_t SHARE_TIMESTAMP_LEAD_S = 600;

// The state-file field a build with this guard writes on every save
// (MIN_DISTINCT_ORIGINS), the field DGB writes too. A file without it was
// written before the guard: its ACTIVATED may have come from one origin, and
// nothing after VOTING reads origins, so it would mature into CONFIRMED
// without ever meeting the guard. Such a file loads ACTIVATED as VOTING, with
// the activation fields and the count cleared (the ACTIVATED -> VOTING
// transition get_share_version makes itself); the node activates again at the
// first evaluation that sees two origins. CONFIRMED is kept: it is permanent,
// and with a full window voting below the deactivation threshold it mints
// the current version anyway. The load does not rewrite the file.
inline constexpr const char* ORIGIN_GUARD_STATE_KEY = "min_distinct_origins";

// live_since, kept monotone against a wall clock that is set forward after
// the start (a host that boots with its clock behind and is corrected by NTP
// later): the start as the wall clock now dates it (wall_now minus the steady
// time since the start) plus the lead, or `current` when that is later. It
// only moves later, so it can only delay an activation.
inline int64_t advance_live_since(int64_t current, int64_t wall_now, int64_t steady_elapsed_s)
{
    const int64_t dated = wall_now - steady_elapsed_s + SHARE_TIMESTAMP_LEAD_S;
    return dated > current ? dated : current;
}

// Self origin: minted here, peer_addr NetService{} or 0.0.0.0:0 (port 0, and
// not the restored marker). A share received from a peer carries that
// connection's remote endpoint, whose port is never 0.
inline bool is_self_origin(const NetService& peer_addr)
{
    return peer_addr.port() == 0 && !(peer_addr == restored_share_origin());
}

// The distinct origins of a window's YES-votes. Self counts once; every other
// origin is keyed by its IP address alone, so one peer seen on several ports
// (a reconnect from a new ephemeral port) is one origin, and counts only for
// a share stamped at or after live_since. A restored share adds no origin:
// BTC restores only shares it received, so it may have come from any peer,
// and counting it as self gave a node whose only YES-voter is one peer two
// origins after a restart (the reloaded votes as self plus that peer's new
// ones). The rule is the same on every lane: a restored share adds no origin.
class YesVoteOrigins
{
public:
    explicit YesVoteOrigins(int64_t live_since) : live_since_(live_since) {}

    void add(const NetService& peer_addr, int64_t share_timestamp)
    {
        if (peer_addr == restored_share_origin())
            return;
        if (is_self_origin(peer_addr))
            self_ = true;
        else if (share_timestamp >= live_since_)
            peer_ips_.insert(peer_addr.address());
    }
    int count() const { return static_cast<int>(peer_ips_.size()) + (self_ ? 1 : 0); }

private:
    int64_t live_since_;
    bool self_ = false;
    std::set<std::string> peer_ips_;
};

enum class RatchetState : uint8_t
{
    VOTING    = 0,  // producing old-format shares, voting for upgrade
    ACTIVATED = 1,  // producing new-format shares, monitoring support
    CONFIRMED = 2   // permanent: new format confirmed, survives restart
};

inline const char* ratchet_state_str(RatchetState s)
{
    switch (s) {
    case RatchetState::VOTING:    return "VOTING";
    case RatchetState::ACTIVATED: return "ACTIVATED";
    case RatchetState::CONFIRMED: return "CONFIRMED";
    }
    return "UNKNOWN";
}

class AutoRatchet
{
public:
    // Thresholds (matching Python reference)
    static constexpr int ACTIVATION_THRESHOLD   = 95;  // % votes to activate
    static constexpr int DEACTIVATION_THRESHOLD = 50;  // % below which to revert
    static constexpr int CONFIRMATION_MULTIPLIER = 2;  // confirm after 2x CHAIN_LENGTH
    static constexpr int SWITCH_THRESHOLD = 60;        // % required for format switch in validation

    /// wall_clock: the wall-clock seconds the ratchet reads (null = the system
    /// clock); tests set it to step the clock after the start.
    explicit AutoRatchet(const std::string& state_file_path = "",
                         int64_t target_version = 36,
                         int64_t (*wall_clock)() = nullptr)
        : state_file_(state_file_path)
        , target_version_(target_version)
        , wall_clock_(wall_clock ? wall_clock : &system_seconds)
        , live_since_(wall_clock_() + SHARE_TIMESTAMP_LEAD_S)
    {
        load();
        // Before the first get_share_version: what the state mints.
        last_minted_version_.store(state_ == RatchetState::VOTING ? target_version_ - 1 : target_version_);
    }

    RatchetState state() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return state_;
    }
    int64_t target_version() const { return target_version_; }

    /// The heights counted toward confirmation, and the height of the
    /// activation (0 when not activated).
    int32_t confirm_count() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return confirm_count_;
    }
    int32_t activated_height() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return activated_height_;
    }

    /// The earliest share timestamp whose peer counts as a ratchet origin:
    /// the start plus SHARE_TIMESTAMP_LEAD_S, moved later if the wall clock
    /// was set forward since (advance_live_since).
    int64_t live_since() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return live_since_;
    }

    /// The share version this node mints now, read without stepping the
    /// ratchet and safe from any thread: the version get_share_version last
    /// returned for a best share in the chain (it is called for every job
    /// and every mint); before the first such call, what the loaded state
    /// mints. A call with a null best share or one not in the chain (the
    /// start-up warm-up) leaves it unchanged. Not the state alone: CONFIRMED
    /// mints the current version while a full window votes below the
    /// deactivation threshold.
    int64_t mint_version_peek() const
    {
        return last_minted_version_.load(std::memory_order_relaxed);
    }

    /// Determine which share version to produce based on network state.
    /// Returns (share_version, desired_version_to_vote).
    ///
    /// current_version: the version we're currently producing (e.g. 36)
    /// target_version: the version we want to upgrade to (e.g. 37)
    std::pair<int64_t, int64_t> get_share_version(
        ShareTracker& tracker,
        const uint256& best_share_hash)
    {
        // One caller at a time: the job builds call this under the SHARED
        // tracker lock (several threads at once), the mint under the
        // exclusive one; the state transitions and counters it writes are
        // guarded here, not by the tracker lock.
        std::lock_guard<std::mutex> lk(mu_);
        auto v = compute_share_version(tracker, best_share_hash);
        // A call with no best share in the chain (start-up warm-up, an empty
        // chain) mints nothing: it leaves the peek at what the state or the
        // last real mint says.
        if (!best_share_hash.IsNull() && tracker.chain.contains(best_share_hash)) {
            const int64_t before = last_minted_version_.exchange(v.first, std::memory_order_relaxed);
            if (before != v.first && on_mint_version_changed_)
                on_mint_version_changed_();
        }
        return v;
    }

    /// Called when the version stored for mint_version_peek changes, under
    /// the ratchet's lock, on the thread of whichever get_share_version call
    /// stored it (a job build, the mint, or a dashboard read): main_btc marks
    /// the NMC payouts dirty (a relaxed atomic store), so a flip reaches the
    /// NMC split at the next merged-mining poll, not at the next best-share
    /// change. Must not call back into the ratchet.
    void set_on_mint_version_changed(std::function<void()> fn)
    {
        std::lock_guard<std::mutex> lk(mu_);
        on_mint_version_changed_ = std::move(fn);
    }

private:
    std::pair<int64_t, int64_t> compute_share_version(
        ShareTracker& tracker,
        const uint256& best_share_hash)
    {
        const int64_t current_version = target_version_ - 1; // e.g. 36
        const uint32_t chain_length = PoolConfig::chain_length();
        const uint32_t confirmation_window = chain_length * CONFIRMATION_MULTIPLIER;

        // No chain — use persisted state for bootstrap
        if (best_share_hash.IsNull() ||
            !tracker.chain.contains(best_share_hash) ||
            tracker.chain.get_height(best_share_hash) < 1)
        {
            if (state_ == RatchetState::CONFIRMED)
                return {target_version_, target_version_};
            return {current_version, target_version_};
        }

        // Count votes and actual new-format shares in window.
        // p2pool uses tracker.get_height() (chain depth) for both sampling
        // and confirmation counting. This matches data.py:2488,2576.
        int32_t height = tracker.chain.get_height(best_share_hash);
        int32_t sample = std::min(height, static_cast<int32_t>(chain_length));

        int32_t target_votes = 0;   // shares voting desired_version >= target
        int32_t target_shares = 0;  // shares actually IN target format
        int32_t total = 0;
        if (state_ == RatchetState::VOTING)   // the one state that reads origins
            live_since_ = advance_live_since(live_since_, now_seconds(), steady_elapsed_seconds());
        YesVoteOrigins yes_origins(live_since_); // #920: the origins of those YES-votes

        auto chain_view = tracker.chain.get_chain(best_share_hash, sample);
        for (auto [hash, data] : chain_view)
        {
            ++total;
            data.share.invoke([&](auto* obj) {
                if (static_cast<int64_t>(obj->m_desired_version) >= target_version_) {
                    ++target_votes;
                    if (state_ == RatchetState::VOTING)   // read only there
                        yes_origins.add(obj->peer_addr, static_cast<int64_t>(obj->m_timestamp));
                }
                if (static_cast<int64_t>(std::remove_pointer_t<decltype(obj)>::version) >= target_version_)
                    ++target_shares;
            });
        }

        if (total == 0)
        {
            if (state_ == RatchetState::CONFIRMED)
                return {target_version_, target_version_};
            return {current_version, target_version_};
        }

        int vote_pct = (target_votes * 100) / total;
        int share_pct = (target_shares * 100) / total;
        bool full_window = (total >= static_cast<int32_t>(chain_length));

        // --- State transitions ---
        auto old_state = state_;

        if (state_ == RatchetState::VOTING)
        {
            if (full_window && vote_pct >= ACTIVATION_THRESHOLD)
            {
                // Tail guard: oldest 10% of window must have >= 60% signaling
                // (jtoomim rule). Prevents activation before the entire PPLNS
                // window has transitioned — p2pool check() rejects V36 shares
                // when the oldest 10% has < 60% signaling.
                // WORK-WEIGHTED tail guard (mint<->accept coupling). The
                // consensus accept gate (share_check step 2 / p2pool check()
                // data.py:1399) keys the 60% switch rule off
                // get_desired_version_counts, which in canonical p2pool
                // (data.py:2651) weights each share by
                // target_to_average_attempts(target) -- i.e. WORK, not a flat
                // head-count. AutoRatchet must evaluate the SAME work-weighted
                // 60% rule over the SAME [9/10*CL, CL] window before it
                // activates; otherwise a 95%-by-COUNT activation can outrun the
                // 60%-by-WORK accept gate under heterogeneous hashrate, the node
                // mints a V36 boundary share that every peer rejects, and the
                // crossing wedges. The weighted tally makes activation strictly
                // imply the accept gate, so a minted boundary share can never be
                // rejected.
                uint32_t tail_start = (chain_length * 9) / 10;
                uint32_t tail_size  = chain_length / 10;
                auto tail_ancestor = tracker.chain.get_nth_parent_key(best_share_hash, tail_start);
                auto tail_weights = tracker.get_desired_version_weights(tail_ancestor, tail_size);

                // mapped_type is the work-weight accumulator (uint288); default 0.
                decltype(tail_weights)::mapped_type tail_target{}, tail_total{};
                for (auto& [ver, w] : tail_weights) {
                    tail_total = tail_total + w;
                    if (static_cast<int64_t>(ver) >= target_version_)
                        tail_target = tail_target + w;
                }
                // Canonical FLOOR (p2pool data.py share-acceptance):
                //   valid iff target >= floor(total * SWITCH_THRESHOLD / 100)
                //   i.e. counts.get(VERSION,0) >= sum(counts)*60//100.
                // The prior cross-multiplied form (target*100 >= total*60) is the
                // algebraic CEIL: at a non-integral boundary (total*60 % 100 != 0)
                // it latched up to one work-unit LATER than the network oracle.
                // Adopting FLOOR removes that c2pool-only late-latch divergence so
                // our accept gate is byte-identical to every p2pool peer's.
                bool tail_ok = !(tail_target <
                                 (tail_total * uint32_t(SWITCH_THRESHOLD)) / uint32_t(100));

                // #920: no activation on a supermajority whose YES-votes trace
                // to a single origin (see MIN_DISTINCT_ORIGINS).
                const int distinct_origins = yes_origins.count();

                if (!tail_ok) {
                    static int tail_log = 0;
                    if (tail_log++ % 20 == 0)
                        LOG_INFO << "[AutoRatchet] VOTING: full window " << vote_pct
                                 << "% >= " << ACTIVATION_THRESHOLD << "% but oldest 10% work-weighted V"
                                 << target_version_ << " desire < " << SWITCH_THRESHOLD << "%) — waiting";
                    // Don't transition yet
                }
                else if (distinct_origins < MIN_DISTINCT_ORIGINS) {
                    static int origin_log = 0;
                    if (origin_log++ % 20 == 0)
                        LOG_INFO << "[AutoRatchet] VOTING: blocked-by=single-origin: full window "
                                 << vote_pct << "% >= " << ACTIVATION_THRESHOLD << "% vote V"
                                 << target_version_ << " but distinct_origins=" << distinct_origins
                                 << " (need " << MIN_DISTINCT_ORIGINS << "; peer shares count from "
                                 << live_since_ << ") — waiting";
                    // Don't transition yet
                }
                else
                {
                state_ = RatchetState::ACTIVATED;
                activated_at_ = now_seconds();
                activated_height_ = height;
                // Credit retroactive shares for late-joining nodes
                // p2pool data.py:2535: retroactive = max(0, height - net.CHAIN_LENGTH)
                int32_t retroactive = std::max(0, height - static_cast<int32_t>(chain_length));
                confirm_count_ = retroactive;
                last_seen_height_ = height;

                LOG_INFO << "[AutoRatchet] VOTING -> ACTIVATED ("
                         << vote_pct << "% of " << total << " shares vote V"
                         << target_version_ << ", window=" << chain_length
                         << ", retroactive=" << retroactive << ")";

                // Skip to CONFIRMED if chain is already deep enough
                if (retroactive >= static_cast<int32_t>(confirmation_window) &&
                    share_pct >= ACTIVATION_THRESHOLD)
                {
                    state_ = RatchetState::CONFIRMED;
                    confirmed_at_ = now_seconds();
                    LOG_INFO << "[AutoRatchet] VOTING -> CONFIRMED (retroactive: "
                             << retroactive << " >= " << confirmation_window << ")";
                }
                save();
                } // else (tail guard and origin guard passed)
            }
        }
        else if (state_ == RatchetState::ACTIVATED)
        {
            if (full_window && vote_pct < DEACTIVATION_THRESHOLD)
            {
                // Network genuinely reverted
                state_ = RatchetState::VOTING;
                activated_at_ = 0;
                activated_height_ = 0;
                confirm_count_ = 0;
                last_seen_height_ = 0;
                LOG_INFO << "[AutoRatchet] ACTIVATED -> VOTING ("
                         << vote_pct << "% < " << DEACTIVATION_THRESHOLD << "% threshold)";
                save();
            }
            else if (activated_height_ > 0)
            {
                // Track cumulative height increases using chain depth.
                // p2pool data.py:2576: uses tracker.get_height() (chain depth).
                if (last_seen_height_ > 0 && height > last_seen_height_)
                    confirm_count_ += (height - last_seen_height_);
                last_seen_height_ = height;

                {
                    static int ac_log = 0;
                    if (ac_log++ % 20 == 0)
                        LOG_INFO << "[AutoRatchet] ACTIVATED: vote=" << vote_pct
                                 << "% share=" << share_pct << "% full=" << (full_window ? "True" : "False")
                                 << " height=" << height
                                 << " confirm=" << confirm_count_ << "/" << confirmation_window;
                }

                if (confirm_count_ >= static_cast<int32_t>(confirmation_window) &&
                    share_pct >= ACTIVATION_THRESHOLD)
                {
                    state_ = RatchetState::CONFIRMED;
                    confirmed_at_ = now_seconds();
                    LOG_INFO << "[AutoRatchet] ACTIVATED -> CONFIRMED ("
                             << confirm_count_ << " cumulative shares, "
                             << share_pct << "% V" << target_version_ << ")";
                    save();
                }
            }
        }
        else if (state_ == RatchetState::CONFIRMED)
        {
            // CONFIRMED is permanent, but respect network consensus
            if (full_window && vote_pct < DEACTIVATION_THRESHOLD)
            {
                LOG_WARNING << "[AutoRatchet] CONFIRMED but network is "
                            << (100 - vote_pct) << "% old version — following consensus";
                return {current_version, target_version_};
            }
        }

        if (old_state != state_)
        {
            LOG_INFO << "[AutoRatchet] State: " << ratchet_state_str(old_state)
                     << " -> " << ratchet_state_str(state_);
        }

        // Output
        if (state_ == RatchetState::ACTIVATED || state_ == RatchetState::CONFIRMED)
            return {target_version_, target_version_};
        else
            return {current_version, target_version_};
    }

public:

    // F10 (per ltc): validate_version_switch is intentionally absent — the
    // single source of truth for the version-switch gate is share_check step 2,
    // which calls ShareTracker::get_desired_version_weights and matches p2pool
    // check() (data.py:1396-1414) exactly. The VOTING tail guard above stays
    // inline and work-weighted (mint<->accept coupling).

private:
    std::string state_file_;
    int64_t target_version_;
    std::atomic<int64_t> last_minted_version_{35};   // mint_version_peek
    mutable std::mutex mu_;                          // the state and its counters (get_share_version)
    std::function<void()> on_mint_version_changed_;   // guarded by mu_
    RatchetState state_ = RatchetState::VOTING;
    int64_t activated_at_ = 0;
    int32_t activated_height_ = 0;
    int64_t confirmed_at_ = 0;
    int32_t confirm_count_ = 0;
    int32_t last_seen_height_ = 0;
    int64_t (*wall_clock_)();                        // now_seconds
    int64_t live_since_;                             // guarded by mu_ after construction
    std::chrono::steady_clock::time_point started_ = std::chrono::steady_clock::now();

    static int64_t system_seconds()
    {
        return std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }
    int64_t now_seconds() const { return wall_clock_(); }
    int64_t steady_elapsed_seconds() const
    {
        return std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - started_).count();
    }

    void load()
    {
        if (state_file_.empty()) return;
        try {
            std::ifstream f(state_file_);
            if (!f.is_open()) return;
            nlohmann::json j;
            f >> j;
            // Every field is read before any is kept: a field that fails to
            // read leaves the ratchet as constructed (VOTING).
            const std::string s = j.value("state", "voting");
            RatchetState state = RatchetState::VOTING;
            if (s == "activated") state = RatchetState::ACTIVATED;
            else if (s == "confirmed") state = RatchetState::CONFIRMED;
            int64_t activated_at = j.value("activated_at", int64_t(0));
            int32_t activated_height = j.value("activated_height", int32_t(0));
            const int64_t confirmed_at = j.value("confirmed_at", int64_t(0));
            int32_t confirm_count = j.value("confirm_count", int32_t(0));
            const bool guarded = j.value(ORIGIN_GUARD_STATE_KEY, int64_t(0)) >= MIN_DISTINCT_ORIGINS;
            if (state == RatchetState::ACTIVATED && !guarded) {
                LOG_WARNING << "[AutoRatchet] state file written before the distinct-origin guard: "
                            << "ACTIVATED loads as VOTING (activates again on "
                            << MIN_DISTINCT_ORIGINS << " origins)";
                state = RatchetState::VOTING;
                activated_at = 0;
                activated_height = 0;
                confirm_count = 0;
            }
            state_ = state;
            activated_at_ = activated_at;
            activated_height_ = activated_height;
            confirmed_at_ = confirmed_at;
            confirm_count_ = confirm_count;
            last_seen_height_ = 0;
            LOG_INFO << "[AutoRatchet] Loaded state: " << ratchet_state_str(state_)
                     << " (target=V" << target_version_
                     << " confirmed_at=" << confirmed_at_
                     << " confirm_count=" << confirm_count_ << ")";
        } catch (const std::exception& e) {
            LOG_WARNING << "[AutoRatchet] Failed to load state: " << e.what();
        }
    }

    void save()
    {
        if (state_file_.empty()) return;
        try {
            nlohmann::json j;
            switch (state_) {
            case RatchetState::VOTING:    j["state"] = "voting"; break;
            case RatchetState::ACTIVATED: j["state"] = "activated"; break;
            case RatchetState::CONFIRMED: j["state"] = "confirmed"; break;
            }
            j["activated_at"] = activated_at_;
            j["activated_height"] = activated_height_;
            j["confirmed_at"] = confirmed_at_;
            j["confirm_count"] = confirm_count_;
            j["target_version"] = target_version_;
            j[ORIGIN_GUARD_STATE_KEY] = MIN_DISTINCT_ORIGINS;

            std::ofstream f(state_file_);
            f << j.dump(2);
        } catch (const std::exception& e) {
            LOG_WARNING << "[AutoRatchet] Failed to save state: " << e.what();
        }
    }
};

} // namespace btc