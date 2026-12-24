// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_node_rx.hpp
// The node's RandomX wiring, shared by main_v37_xmr.cpp and the KATs:
//   seed_walk        the seed of P_r's branch: from P_r by parent links over the rows the index
//                    holds (main or alternative) and the follower's kept rows, down to the seed height, at most
//                    kept_rows_cap() links, under one hold of the rows. At the seed height: the row's own id. On a
//                    main-chain row above it: the held main row at the seed height, else the index's seed table.
//                    Any other end: no seed (DEFER Seed), with the stopping id.
//                    The same walk gives the times of the 60 blocks ending at P_r: each row's as the walk leaves it, and
//                    from the main-chain row that ends the walk on down the main chain by height. A walk that stopped
//                    keeps the times it has, and goes on under a later hold from the row it stopped at. Their median goes
//                    with the seed; fewer than 60 blocks, or a row that nobody holds among them: the seed without a median.
//   SeedMemo         a seed and its median per P_r the index holds, kept while it holds it; per P_r without a seed, the
//                    walk's stopping id: one lookup per call until that id is held or kept, then the walk resumes from
//                    it.
//                    Called inside the rows hold (main: the index mutex); the row event drops the entries no longer
//                    held or no longer asked. A P_r neither held nor kept gets no entry.
//   INodeRxEngine    the node's RandomX engine (main: NodeRxVerifier, xmr_node_rx_verify.hpp)
//   RxKeyer          the keying worker: one thread, one request in flight per seed, the adoption and the failure
//                    callbacks; manual mode: the caller pumps it
//   node_hash        RandomX on the engine; a seed not keyed posts its keying request and leaves as RandomxNotKeyed
//   main_seed_pins   the main-chain seeds the open heights name: seed(t + 1), and seed(t + 1 - (F + Fresh)) when it
//                    differs, else the next epoch's once t + 1 is within the lag; at most two
//   make_node_rx_io  ONE factory: seed_of, verify, the context hash, the pins, the row event, the keyer, the memo
//   index_seed_rows  the rows of a ChainIndex (with_held_rows) and the follower's kept rows (kept_row)
// ---------------------------------------------------------------------------
#pragma once

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "impl/xmr/coin/xmr_check_hash.hpp"
#include "impl/xmr/coin/xmr_seedheight.hpp"
#include "impl/xmr/native/chain/xmr_chain_index.hpp"
#include "impl/xmr/native/consensus/xmr_timestamp.hpp"  // BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW, median_of
#include "c2pool/v37/xmr/pathb/pathb_follower_rows.hpp"
#include "c2pool/v37/xmr/pathb/pathb_node.hpp"

namespace c2pool::xmr::pathb {

// A row of the walk, every part named by its maker (no default: a row without its time would give a wrong median).
struct SeedRow {
    SeedRow(const Hash32& i, const Hash32& prev, std::uint64_t h, bool m, std::uint64_t t)
        : id(i), prev_id(prev), height(h), main(m), timestamp(t) {}
    Hash32 id;
    Hash32 prev_id;
    std::uint64_t height;
    bool main;
    std::uint64_t timestamp;
};

// The rows the walk reads, inside one hold.
class ISeedRows {
public:
    virtual ~ISeedRows() = default;
    virtual std::optional<SeedRow> held(const Hash32& id) const = 0;                          // main or alternative
    virtual std::optional<SeedRow> kept(const Hash32& id, std::uint64_t tip_h) const = 0;     // a kept row
    virtual std::optional<Hash32> main_id_at(std::uint64_t h) const = 0;                       // a held main row
    virtual std::optional<std::uint64_t> main_time_at(std::uint64_t h) const = 0;              // a held or seeded main row
    virtual std::optional<Hash32> seed_id_for(std::uint64_t h_child) const = 0;                // the seed table
    virtual std::uint64_t tip_height() const = 0;
};
// Runs fn(rows) under one hold.
using SeedRowsHold = std::function<void(const std::function<void(const ISeedRows&)>&)>;

struct SeedWalk {
    std::optional<Hash32> seed;
    Hash32 stop{};               // no seed: the first parent nobody holds, or the row the walk ended on
    std::uint64_t steps = 0;     // parent links followed
    std::uint64_t h_child = 0;   // height(P_r) + 1 (0: P_r not read)
    bool start_held = false;     // the walk's first row is a held row
    std::vector<std::uint64_t> times;  // of the 60 blocks ending at P_r, newest first, as far as the walk read them
};

inline std::optional<Hash32> main_seed_at(const ISeedRows& r, std::uint64_t seed_h, std::uint64_t h_child) {
    if (const std::optional<Hash32> id = r.main_id_at(seed_h)) return id;
    return r.seed_id_for(h_child);
}

// h_child: height(P_r) + 1 when known (a resumed walk), else 0 (read from the first row). times: those of the rows the
// walk has left before `from` (a resumed walk's entry), else none. At a stop the row it stopped at has given no time: the
// resumed walk begins at that row.
inline SeedWalk seed_walk(const ISeedRows& r, const Hash32& from, std::uint64_t h_child, std::uint64_t steps,
                          std::uint64_t bound, std::vector<std::uint64_t> times) {
    using ::c2pool::xmr::native::BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW;
    SeedWalk w;
    w.steps = steps;
    w.h_child = h_child;
    w.times = std::move(times);
    const std::uint64_t tip_h = r.tip_height();
    // The row at `height`, w.steps links below P_r, is the next one of the window: every row above it gave its time, and
    // its height is the one that follows. A row that does not follow ends the window: none below it is taken either.
    const auto next = [&w](std::uint64_t height) {
        return w.times.size() < BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW && w.times.size() == w.steps
               && height + 1 + w.steps == w.h_child;
    };
    Hash32 cur = from;
    for (bool first = true;; first = false) {
        std::optional<SeedRow> row = r.held(cur);
        if (first) w.start_held = row.has_value();
        if (!row) row = r.kept(cur, tip_h);
        if (!row) {
            w.stop = cur;
            return w;
        }
        if (w.h_child == 0) w.h_child = row->height + 1;
        const std::uint64_t seed_h = ::xmr::coin::rx_seedheight(w.h_child);
        if (row->height == seed_h) {
            if (next(row->height)) w.times.push_back(row->timestamp);
            w.seed = row->id;
            return w;
        }
        if (row->main && row->height > seed_h) {
            w.seed = main_seed_at(r, seed_h, w.h_child);
            if (!w.seed) {
                w.stop = cur;
                return w;
            }
            // the rest of the window: the main chain by height from this row (included) down to the 60th block, to height 0
            // or to the first height without a row
            if (next(row->height))
                for (std::uint64_t h = row->height;; --h) {
                    const std::optional<std::uint64_t> t = r.main_time_at(h);
                    if (!t) break;
                    w.times.push_back(*t);
                    if (h == 0 || w.times.size() == BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW) break;
                }
            return w;
        }
        if (row->height < seed_h || w.steps >= bound) {
            w.stop = cur;
            return w;
        }
        if (next(row->height)) w.times.push_back(row->timestamp);
        ++w.steps;
        cur = row->prev_id;
    }
}

// The number a share's time is judged against: Monero's own median of 60 times; none with fewer.
inline std::optional<std::uint64_t> median_of_walk(const SeedWalk& w) {
    if (w.times.size() != ::c2pool::xmr::native::BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW) return std::nullopt;
    return ::c2pool::xmr::native::median_of(w.times);
}

class SeedMemo {
public:
    struct Stats {
        std::uint64_t walks = 0;    // walks from P_r
        std::uint64_t resumes = 0;  // walks resumed from a stopping id
        std::uint64_t hits = 0;     // seeds answered from the memo
        std::uint64_t waits = 0;    // calls answered by the stopping id's one lookup
        std::uint64_t no_median = 0;  // seeds answered without a median for a P_r whose child has the time rule (height >= 60)
    };
    explicit SeedMemo(std::uint64_t bound = kept_rows_cap()) : bound_(bound) {}

    std::optional<SeedAnswer> seed_of(const ISeedRows& r, const Hash32& p_r) {
        if (const auto s = seeds_.find(p_r); s != seeds_.end()) {
            if (const std::optional<SeedRow> row = r.held(p_r)) {
                ++st_.hits;
                count_(s->second, row->height + 1);
                return s->second;
            }
            seeds_.erase(s);
        }
        SeedWalk w;
        const auto d = defers_.find(p_r);
        if (d != defers_.end()) {
            d->second.touched = epoch_;
            const Hash32 stop = d->second.stop;
            if (!r.held(stop) && !r.kept(stop, r.tip_height())) {
                ++st_.waits;
                return std::nullopt;
            }
            ++st_.resumes;
            w = seed_walk(r, stop, d->second.h_child, d->second.steps, bound_, d->second.times);
            w.start_held = r.held(p_r).has_value();
        } else {
            ++st_.walks;
            w = seed_walk(r, p_r, 0, 0, bound_, {});
        }
        if (w.seed) {
            defers_.erase(p_r);
            const SeedAnswer a(*w.seed, median_of_walk(w));
            if (w.start_held) seeds_.insert_or_assign(p_r, a);
            count_(a, w.h_child);
            return a;
        }
        if (w.h_child == 0) {  // P_r neither held nor kept
            defers_.erase(p_r);
            return std::nullopt;
        }
        defers_[p_r] = Defer{w.stop, w.steps, w.h_child, std::move(w.times), epoch_};
        return std::nullopt;
    }

    // A row event of the index: the seeds of rows no longer held go; a DEFER not asked since the previous event goes.
    void on_rows_event(const ISeedRows& r) {
        ++epoch_;
        for (auto it = seeds_.begin(); it != seeds_.end();) it = r.held(it->first) ? std::next(it) : seeds_.erase(it);
        for (auto it = defers_.begin(); it != defers_.end();)
            it = it->second.touched + 1 < epoch_ ? defers_.erase(it) : std::next(it);
    }

    std::size_t seeds() const noexcept { return seeds_.size(); }
    std::size_t defers() const noexcept { return defers_.size(); }
    std::optional<Hash32> stop_of(const Hash32& p_r) const {
        const auto it = defers_.find(p_r);
        if (it == defers_.end()) return std::nullopt;
        return it->second.stop;
    }
    const Stats& stats() const noexcept { return st_; }

private:
    void count_(const SeedAnswer& a, std::uint64_t h_child) {
        if (!a.median60 && h_child >= ::c2pool::xmr::native::BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW) ++st_.no_median;
    }

    struct Defer {
        Hash32 stop{};
        std::uint64_t steps = 0;
        std::uint64_t h_child = 0;
        std::vector<std::uint64_t> times;  // of the rows left before the stop, at most 60
        std::uint64_t touched = 0;
    };
    std::uint64_t bound_;
    std::uint64_t epoch_ = 0;
    std::map<Hash32, SeedAnswer> seeds_;
    std::map<Hash32, Defer> defers_;
    Stats st_;
};

// The node's RandomX engine.
enum class RxHash : std::uint8_t { Hashed, NotKeyed, NotReady, Fault };
class INodeRxEngine {
public:
    virtual ~INodeRxEngine() = default;
    virtual bool ready() const = 0;
    virtual std::string mode_name() const = 0;
    virtual bool resident(const Hash32& seed) const = 0;
    virtual RxHash hash(const std::vector<std::uint8_t>& bytes, const Hash32& seed, Hash32& pow) = 0;
    // Builds the seed's cache off the caller's locks and installs it (the keying thread); false: not built.
    virtual bool key(const Hash32& seed) = 0;
    // The pinned main-chain seeds, (seed height, id), at most two.
    virtual void set_pins(const std::vector<std::pair<std::uint64_t, Hash32>>& pins) = 0;
};

// The engine over a verifier with ready(), mode_name(), resident(seed), hash(bytes, seed, pow) -> V::Hashed
// {Ok, NotKeyed, NotReady, Fault}, key(seed) and set_pins(pins) (main: NodeRxVerifier).
template <class V>
class VerifierEngine final : public INodeRxEngine {
public:
    explicit VerifierEngine(V& v) : v_(v) {}
    bool ready() const override { return v_.ready(); }
    std::string mode_name() const override { return v_.mode_name(); }
    bool resident(const Hash32& seed) const override { return v_.resident(seed); }
    RxHash hash(const std::vector<std::uint8_t>& bytes, const Hash32& seed, Hash32& pow) override {
        switch (v_.hash(bytes, seed, pow)) {
            case V::Hashed::Ok: return RxHash::Hashed;
            case V::Hashed::NotKeyed: return RxHash::NotKeyed;
            case V::Hashed::NotReady: return RxHash::NotReady;
            case V::Hashed::Fault: break;
        }
        return RxHash::Fault;
    }
    bool key(const Hash32& seed) override { return v_.key(seed); }
    void set_pins(const std::vector<std::pair<std::uint64_t, Hash32>>& pins) override { v_.set_pins(pins); }

private:
    V& v_;
};

class RxKeyer {
public:
    using Adopted = std::function<void(const Hash32& seed)>;
    using Failed = std::function<void(const Hash32& seed)>;
    struct Stats {
        std::uint64_t requests = 0;
        std::uint64_t built = 0;
        std::uint64_t failed = 0;
        std::uint64_t guarded = 0;  // requests refused: the seed was built in this event's interval
        std::uint64_t fail_guarded = 0;  // requests refused: the seed's build failed in this event's interval
    };
    RxKeyer(INodeRxEngine& e, bool manual) : e_(e), manual_(manual) {}
    ~RxKeyer() { stop(); }
    RxKeyer(const RxKeyer&) = delete;
    RxKeyer& operator=(const RxKeyer&) = delete;

    void set_on_adopted(Adopted cb) {
        std::lock_guard<std::mutex> lk(mu_);
        cb_ = std::move(cb);
    }
    void set_on_failed(Failed cb) {
        std::lock_guard<std::mutex> lk(mu_);
        fail_cb_ = std::move(cb);
    }
    void start() {
        if (manual_) return;
        std::lock_guard<std::mutex> lk(mu_);
        if (th_.joinable() || stop_) return;
        th_ = std::thread([this] { run_(); });
    }
    void stop() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_.notify_all();
        idle_cv_.notify_all();
        if (th_.joinable()) th_.join();
    }
    // One request in flight per seed, and at most one build per seed per event, success or failure (on_event); true:
    // queued now.
    bool request(const Hash32& seed) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (stop_ || pending_.count(seed) != 0) return false;
            if (failed_.count(seed) != 0) {  // its build failed in this event's interval: asked again at the next event
                ++st_.fail_guarded;
                return false;
            }
            if (built_.count(seed) != 0) {  // built in this event's interval: held for the next event
                ++st_.guarded;
                return false;
            }
            pending_.insert(seed);
            q_.push_back(seed);
            ++st_.requests;
        }
        cv_.notify_one();
        return true;
    }
    // Manual mode: the queued seeds built now, on the caller's thread; the number built.
    std::size_t pump() {
        std::size_t n = 0;
        for (;;) {
            Hash32 s;
            {
                std::lock_guard<std::mutex> lk(mu_);
                if (q_.empty()) return n;
                s = q_.front();
                q_.pop_front();
                busy_ = true;
            }
            if (build_(s)) ++n;
        }
    }
    // Until the queue is empty and no build runs (manual mode: pump()); the builds that failed meanwhile.
    std::uint64_t wait_idle() {
        std::uint64_t f0 = 0;
        {
            std::lock_guard<std::mutex> lk(mu_);
            f0 = st_.failed;
        }
        if (manual_) {
            (void)pump();
        } else {
            std::unique_lock<std::mutex> lk(mu_);
            idle_cv_.wait(lk, [this] { return (q_.empty() && !busy_) || stop_; });
        }
        std::lock_guard<std::mutex> lk(mu_);
        return st_.failed - f0;
    }
    bool pending(const Hash32& seed) const {
        std::lock_guard<std::mutex> lk(mu_);
        return pending_.count(seed) != 0;
    }
    std::size_t queued() const {
        std::lock_guard<std::mutex> lk(mu_);
        return q_.size();
    }
    Stats stats() const {
        std::lock_guard<std::mutex> lk(mu_);
        return st_;
    }
    // A Monero tip event (node_rx_event): a new interval; the seeds built, or whose build failed, in the last one may
    // be built again.
    void on_event() {
        std::lock_guard<std::mutex> lk(mu_);
        ++event_;
        built_.clear();
        failed_.clear();
    }
    std::uint64_t event() const {
        std::lock_guard<std::mutex> lk(mu_);
        return event_;
    }

private:
    void run_() {
        std::unique_lock<std::mutex> lk(mu_);
        for (;;) {
            cv_.wait(lk, [this] { return stop_ || !q_.empty(); });
            if (stop_) return;
            const Hash32 s = q_.front();
            q_.pop_front();
            busy_ = true;
            lk.unlock();
            (void)build_(s);
            lk.lock();
        }
    }
    bool build_(const Hash32& s) {
        const bool ok = e_.key(s);
        Adopted cb;
        Failed fcb;
        {
            std::lock_guard<std::mutex> lk(mu_);
            pending_.erase(s);
            if (ok) {
                ++st_.built;
                built_.insert(s);
            } else {
                ++st_.failed;
                failed_.insert(s);  // a failed build is recorded: the seed is asked again at the next event
            }
            cb = cb_;
            fcb = fail_cb_;
        }
        if (ok && cb) cb(s);
        if (!ok && fcb) fcb(s);
        {
            std::lock_guard<std::mutex> lk(mu_);
            busy_ = false;  // after the callbacks: idle means their work is posted
        }
        idle_cv_.notify_all();
        return ok;
    }

    INodeRxEngine& e_;
    const bool manual_;
    mutable std::mutex mu_;
    std::condition_variable cv_, idle_cv_;
    std::deque<Hash32> q_;
    std::set<Hash32> pending_;
    std::set<Hash32> built_;  // the seeds built successfully in this event's interval
    std::set<Hash32> failed_;  // the seeds whose build failed in this event's interval
    std::uint64_t event_ = 0;
    bool busy_ = false;
    bool stop_ = false;
    Adopted cb_;
    Failed fail_cb_;
    Stats st_;
    std::thread th_;
};

// The Monero tip event (a tip move or a new RowWeights record), one function for main and the KATs: the keyer's new
// interval first, then the repin (the tip moved), the rows event and the tip step (the relay's on_monero_tip).
inline void node_rx_event(RxKeyer& k, bool tip_moved, const std::function<void()>& repin,
                          const std::function<void()>& rows_event, const std::function<void()>& tip_step) {
    k.on_event();
    if (tip_moved && repin) repin();
    if (rows_event) rows_event();
    if (tip_step) tip_step();
}

inline std::string rx_hex16(const Hash32& h) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (std::size_t i = 0; i < 8; ++i) {
        s.push_back(d[h[i] >> 4]);
        s.push_back(d[h[i] & 15]);
    }
    return s;
}

// RandomX on the node's engine: true with the hash, or false with the reason it computed none. A seed not keyed
// posts its keying request and leaves as RandomxNotKeyed (node-internal).
inline bool node_hash(INodeRxEngine& e, RxKeyer* k, const std::vector<std::uint8_t>& bytes, const Hash32& seed,
                      Hash32& pow, std::string& why) {
    switch (e.hash(bytes, seed, pow)) {
        case RxHash::Hashed: return true;
        case RxHash::NotReady: why = "the node verifier is not ready (" + e.mode_name() + ")"; return false;
        case RxHash::NotKeyed:
            if (k != nullptr) (void)k->request(seed);
            throw RandomxNotKeyed("RandomX computed no hash: the seed " + rx_hex16(seed) + " is not keyed", seed);
        case RxHash::Fault: break;
    }
    why = "the VM gave no hash with the seed " + rx_hex16(seed);
    return false;
}

// lane_floor: the lowest Monero height the frame role admits (H(base_pos) - (F - 1)); the oldest pinned height is the
// lower of it and the open heights' floor, clamped to SEEDHASH_EPOCH_BLOCKS - SEEDHASH_EPOCH_LAG - 1 heights below
// t + 1: the old pin and the next epoch's pin are never both wanted.
inline std::vector<std::pair<std::uint64_t, Hash32>> main_seed_pins(const ISeedRows& r, std::uint64_t open_heights,
                                                                    std::optional<std::uint64_t> lane_floor = std::nullopt) {
    std::vector<std::pair<std::uint64_t, Hash32>> out;
    const std::uint64_t t = r.tip_height();
    if (!r.main_id_at(t)) return out;
    const std::uint64_t h1 = t + 1;
    const auto add = [&](std::uint64_t h) {
        const std::uint64_t s = ::xmr::coin::rx_seedheight(h);
        for (const auto& p : out)
            if (p.first == s) return;
        if (const std::optional<Hash32> id = main_seed_at(r, s, h)) out.emplace_back(s, *id);
    };
    add(h1);
    std::uint64_t oldest = h1 > open_heights ? h1 - open_heights : 0;
    if (lane_floor && *lane_floor < oldest) oldest = *lane_floor;
    constexpr std::uint64_t kPinReach = ::xmr::coin::SEEDHASH_EPOCH_BLOCKS - ::xmr::coin::SEEDHASH_EPOCH_LAG - 1;
    if (h1 > kPinReach && oldest < h1 - kPinReach) oldest = h1 - kPinReach;
    if (::xmr::coin::rx_seedheight(oldest) != ::xmr::coin::rx_seedheight(h1)) add(oldest);
    else if (::xmr::coin::rx_seedheight(h1 + ::xmr::coin::SEEDHASH_EPOCH_LAG) != ::xmr::coin::rx_seedheight(h1))
        add(h1 + ::xmr::coin::SEEDHASH_EPOCH_LAG);
    return out;
}

struct NodeRxWiring {
    INodeRxEngine* engine = nullptr;
    SeedRowsHold rows;
    std::uint64_t open_heights = kRuledLaneParams.open_bins + kRuledLaneParams.fresh_max;
    std::uint64_t walk_bound = kept_rows_cap();
    bool manual = false;  // the keyer pumped by the caller
    // the lowest Monero height the frame role admits (none: the open heights alone), read off the rows hold
    std::function<std::optional<std::uint64_t>()> lane_floor;
    // the word on a hash computed (empty: check_hash at d)
    std::function<bool(const Hash32& pow, std::uint64_t d, const HashingBlob& b, const Hash32& seed)> judge;
};

// The status line of the time rule where a header row had no median: how often a time was judged after the PoW, with the
// median that came with the seed (PathbNode::late_medians), and how often a seed came without one for a parent at height 59
// or above (seeds_without_median), where the rule is not applied. No verdict and no wait depends on either count.
inline std::string medians_line(std::uint64_t judged_after_pow, std::uint64_t seeds_without) {
    return "  medians: judged-after-pow=" + std::to_string(judged_after_pow) + " seeds-without-median=" + std::to_string(seeds_without);
}

struct NodeRxIo {
    std::function<std::optional<SeedAnswer>(const Hash32& p_r)> seed_of;
    // the seeds answered without a median for a parent at height 59 or above (SeedMemo::Stats::no_median)
    std::function<std::uint64_t()> seeds_without_median;
    std::function<bool(const HashingBlob&, std::uint64_t d, const Hash32& seed)> verify;
    std::function<bool(const std::vector<std::uint8_t>& blob, const Hash32& seed, Hash32& pow)> ctx_hash;
    // the pins for the index tip (off the node lock): set on the engine, the ones not keyed requested
    std::function<std::vector<std::pair<std::uint64_t, Hash32>>()> repin;
    // the lane floor repin reads first (main sets it once the relay holds the node; unset: the open heights alone)
    std::shared_ptr<std::function<std::optional<std::uint64_t>()>> lane_floor;
    // a row event of the index (under the node lock)
    std::function<void()> on_rows_event;
    std::shared_ptr<RxKeyer> keyer;
    std::shared_ptr<SeedMemo> memo;
    INodeRxEngine* engine = nullptr;
};

inline NodeRxIo make_node_rx_io(NodeRxWiring w) {
    NodeRxIo o;
    INodeRxEngine* const e = w.engine;
    o.keyer = std::make_shared<RxKeyer>(*e, w.manual);
    o.memo = std::make_shared<SeedMemo>(w.walk_bound);
    RxKeyer* const k = o.keyer.get();
    SeedMemo* const m = o.memo.get();
    o.engine = e;
    const SeedRowsHold rows = w.rows;
    o.seed_of = [rows, m](const Hash32& p_r) {
        std::optional<SeedAnswer> out;
        rows([&](const ISeedRows& r) { out = m->seed_of(r, p_r); });
        return out;
    };
    o.seeds_without_median = [rows, m]() {
        std::uint64_t n = 0;
        rows([&](const ISeedRows&) { n = m->stats().no_median; });
        return n;
    };
    const auto hash = [e, k](const std::vector<std::uint8_t>& bytes, const Hash32& seed, Hash32& pow, std::string& why) {
        return node_hash(*e, k, bytes, seed, pow, why);
    };
    if (w.judge) {
        o.verify = [hash, judge = w.judge](const HashingBlob& b, std::uint64_t d, const Hash32& seed) {
            std::vector<std::uint8_t> bytes;
            encode_hashing_blob(b, bytes);
            Hash32 pow{};
            rx_hash_or_fail(hash, bytes, seed, pow);
            return judge(pow, d, b, seed);
        };
    } else {
        o.verify = [hash](const HashingBlob& b, std::uint64_t d, const Hash32& seed) {
            return verify_rx_at_d(hash, b, d, seed);
        };
    }
    o.ctx_hash = [hash](const std::vector<std::uint8_t>& blob, const Hash32& seed, Hash32& pow) {
        rx_hash_or_fail(hash, blob, seed, pow);
        return true;
    };
    o.lane_floor = std::make_shared<std::function<std::optional<std::uint64_t>()>>(w.lane_floor);
    o.repin = [rows, e, k, open = w.open_heights, lf = o.lane_floor]() {
        std::vector<std::pair<std::uint64_t, Hash32>> pins;
        const std::optional<std::uint64_t> floor = (lf && *lf) ? (*lf)() : std::nullopt;  // before the rows hold
        rows([&](const ISeedRows& r) { pins = main_seed_pins(r, open, floor); });
        e->set_pins(pins);
        for (const auto& p : pins)
            if (!e->resident(p.second)) (void)k->request(p.second);
        return pins;
    };
    o.on_rows_event = [rows, m]() { rows([&](const ISeedRows& r) { m->on_rows_event(r); }); };
    return o;
}

// The rows of a ChainIndex and the follower's kept rows.
class IndexSeedRows final : public ISeedRows {
public:
    IndexSeedRows(const ::c2pool::xmr::native::ChainIndex::HeldRowsReader& r, const PathbFollowerRows& fr)
        : r_(r), fr_(fr) {}
    std::optional<SeedRow> held(const Hash32& id) const override {
        const auto h = r_.held_row(id);
        if (!h) return std::nullopt;
        return SeedRow{h->id, h->prev_id, h->height, h->main, h->timestamp};
    }
    std::optional<SeedRow> kept(const Hash32& id, std::uint64_t tip_h) const override {
        const std::optional<BranchBlock> b = fr_.kept_row(id, tip_h);
        if (!b) return std::nullopt;
        return SeedRow{b->id, b->prev_id, b->height, false, b->timestamp};
    }
    std::optional<Hash32> main_id_at(std::uint64_t h) const override { return r_.main_row_at(h); }
    std::optional<std::uint64_t> main_time_at(std::uint64_t h) const override { return r_.main_time_at(h); }
    std::optional<Hash32> seed_id_for(std::uint64_t h_child) const override { return r_.seed_hash_for_height(h_child); }
    std::uint64_t tip_height() const override { return r_.tip_height(); }

private:
    const ::c2pool::xmr::native::ChainIndex::HeldRowsReader& r_;
    const PathbFollowerRows& fr_;
};

inline SeedRowsHold index_seed_rows(const ::c2pool::xmr::native::ChainIndex& ix, const PathbFollowerRows& fr) {
    return [&ix, &fr](const std::function<void(const ISeedRows&)>& fn) {
        ix.with_held_rows([&](const ::c2pool::xmr::native::ChainIndex::HeldRowsReader& r) {
            const IndexSeedRows a(r, fr);
            fn(a);
        });
    };
}

}  // namespace c2pool::xmr::pathb
