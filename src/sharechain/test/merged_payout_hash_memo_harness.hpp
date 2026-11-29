// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// The lane-independent half of the merged-payout-hash memo KATs (LTC, BTC,
// DGB, BIP110): a randomised share forest grown on a real ShareTracker, the
// query set, and the memo-against-direct comparison.
//
// A lane test supplies a Lane type:
//   using Tracker   = <lane>::ShareTracker;
//   using ShareType = <lane>::ShareType;
//   static ShareType make_share(const mph_test::Spec&);
//   static constexpr int kKinds;        // share kinds make_share knows (Spec::kind < kKinds)
//
// The forest is grown by the operations the live tracker sees: a share
// extending a head or forking anywhere, a share whose parent is missing (a
// disconnected segment), the missing parent arriving later, a genesis share,
// removal of a head (ShareChain::remove branches 1/2), of a tail child
// (branches 3/4) and of a share with children (aborted), and re-adding a
// removed hash with its own content. Shares enter and leave the tracker's
// verified set at random, and some V36 shares carry merged_addresses (they
// fill the Tier-1.5 table as they arrive): neither may change a result.
// Every hash has a rank and a prev link points to a strictly lower rank, so
// no prev-link cycle can form.
// Some hashes share their low 64 bits with an earlier hash (the chain's
// hasher), so a memo that compared a truncated key would serve the wrong
// entry.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <random>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <core/uint256.hpp>

namespace mph_test {

inline uint64_t mix64(uint64_t x)
{
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

// A distinct, well-spread hash for every (salt, n); never null.
inline uint256 make_hash(uint64_t salt, uint64_t n)
{
    uint256 h;
    uint32_t* p = h.begin();
    uint64_t s = mix64(salt * 0x100000001B3ull + n);
    for (int i = 0; i < 8; i += 2) {
        s = mix64(s + static_cast<uint64_t>(i));
        p[i] = static_cast<uint32_t>(s);
        p[i + 1] = static_cast<uint32_t>(s >> 32);
    }
    p[7] |= 0x80000000u;   // never null
    return h;
}

// `h` with the low 64 bits of `twin_of` (the upper bits stay h's own).
inline uint256 with_low64_of(uint256 h, const uint256& twin_of)
{
    uint32_t* p = h.begin();
    const uint64_t low = twin_of.GetUint64(0);
    p[0] = static_cast<uint32_t>(low);
    p[1] = static_cast<uint32_t>(low >> 32);
    return h;
}

struct HashHasher
{
    size_t operator()(const uint256& h) const { return static_cast<size_t>(mix64(h.GetLow64() ^ h.GetUint64(3))); }
};

// One share's fields, as the lane's make_share sets them.
struct Spec
{
    uint256 hash;
    uint256 prev;
    uint32_t bits{0x1e0fffff};
    uint64_t desired_version{36};
    uint16_t donation{0};
    uint32_t payee{0};
    uint8_t pubkey_type{0};
    int kind{0};             // 0: the lane's V36 share; others lane-defined
    uint32_t timestamp{1700000000u};
    uint32_t absheight{1};
    bool merged_addr{false}; // a DOGE (0x62) merged address, on share types that carry them
};

// The payee's DOGE payout script (a P2PKH form; the bytes only identify it).
inline std::vector<unsigned char> merged_script(uint32_t payee)
{
    const uint256 h = make_hash(0x3e46ed, payee);
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    s.insert(s.end(), h.data(), h.data() + 20);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

// Sets the spec's merged address on a share type that carries
// m_merged_addresses (the V36 share; LTC's 3601 share too).
template <typename ShareT>
void set_merged_addresses(ShareT* sh, const Spec& s)
{
    if constexpr (requires { sh->m_merged_addresses; }) {
        if (!s.merged_addr)
            return;
        typename decltype(sh->m_merged_addresses)::value_type e;
        e.m_chain_id = 0x62;
        e.m_script.m_data = merged_script(s.payee);
        sh->m_merged_addresses.push_back(e);
    }
}

inline uint32_t bits_for(uint64_t n)
{
    static const uint32_t kBits[] = {0x1e0fffff, 0x1e07ffff, 0x1e03ffff, 0x1d7fffff};
    return kBits[n % 4];
}

template <typename Lane>
struct Forest
{
    using Tracker = typename Lane::Tracker;

    Tracker& tracker;
    uint64_t salt;
    std::mt19937_64 rng;
    uint64_t next_id{0};
    uint32_t payees{12};
    std::unordered_map<uint256, Spec, HashHasher> spec_of;     // every hash ever made
    std::unordered_map<uint256, double, HashHasher> rank_of;   // prev rank < child rank
    std::vector<uint256> universe;                               // every hash ever made, in order
    std::vector<uint256> removed;                                // removed, re-addable
    std::vector<uint256> missing;                                // parents not yet added
    double top_rank{0};

    Forest(Tracker& t, uint64_t seed) : tracker(t), salt(seed), rng(seed) {}

    size_t pick(size_t n) { return std::uniform_int_distribution<size_t>(0, n - 1)(rng); }
    bool chance(int pct) { return std::uniform_int_distribution<int>(0, 99)(rng) < pct; }

    uint256 new_hash()
    {
        uint256 h = make_hash(salt, next_id++);
        if (!universe.empty() && chance(5))
            h = with_low64_of(h, universe[pick(universe.size())]);
        universe.push_back(h);
        return h;
    }
    uint256 fresh()
    {
        const uint256 h = new_hash();
        rank_of[h] = (top_rank += 1.0);
        return h;
    }
    uint256 fresh_parent_of(const uint256& child)
    {
        const uint256 h = new_hash();
        rank_of[h] = rank_of[child] - 1e-3;
        missing.push_back(h);
        return h;
    }

    Spec random_spec(const uint256& h, const uint256& prev)
    {
        Spec s;
        s.hash = h;
        s.prev = prev;
        const uint64_t m = mix64(h.GetLow64() ^ h.GetUint64(2));
        s.bits = bits_for(m);
        s.payee = static_cast<uint32_t>(pick(payees));
        s.pubkey_type = static_cast<uint8_t>(pick(3));
        static const uint16_t kDonations[] = {0, 50, 66, 655, 3277};
        s.donation = kDonations[pick(5)];
        s.desired_version = chance(10) ? 35 : 36;
        s.kind = Lane::kKinds > 1 && chance(25) ? 1 + static_cast<int>(pick(Lane::kKinds - 1)) : 0;
        s.merged_addr = chance(30);
        s.timestamp = 1700000000u + static_cast<uint32_t>(rank_of[h] * 10.0);
        auto pit = spec_of.find(prev);
        s.absheight = pit != spec_of.end() ? pit->second.absheight + 1 : 1;
        return s;
    }

    void add_share(const uint256& h, const uint256& prev)
    {
        auto it = spec_of.find(h);
        if (it == spec_of.end())
            it = spec_of.emplace(h, random_spec(h, prev)).first;
        tracker.add(Lane::make_share(it->second));
    }

    std::vector<uint256> present_hashes() const
    {
        std::vector<uint256> out;
        for (const auto& h : universe)
            if (tracker.chain.contains(h))
                out.push_back(h);
        return out;
    }

    std::vector<uint256> sorted_heads() const
    {
        std::vector<uint256> out;
        for (const auto& [h, t] : tracker.chain.get_heads())
            out.push_back(h);
        std::sort(out.begin(), out.end());
        return out;
    }

    std::vector<uint256> tail_children() const
    {
        std::vector<uint256> out;
        const auto& rev = tracker.chain.get_reverse();
        for (const auto& [t, hs] : tracker.chain.get_tails()) {
            auto it = rev.find(t);
            if (it == rev.end())
                continue;
            for (const auto& c : it->second)
                if (tracker.chain.contains(c))
                    out.push_back(c);
        }
        std::sort(out.begin(), out.end());
        out.erase(std::unique(out.begin(), out.end()), out.end());
        return out;
    }

    // A linear run of `n` shares on top of `parent` (null: a genesis share).
    uint256 extend(uint256 parent, size_t n)
    {
        for (size_t i = 0; i < n; ++i) {
            const uint256 h = fresh();
            add_share(h, parent);
            parent = h;
        }
        return parent;
    }

    // One random growth step (no removals).
    void grow_step()
    {
        auto present = present_hashes();
        const int r = std::uniform_int_distribution<int>(0, 99)(rng);
        if (present.empty() || r < 4) {
            const uint256 h = fresh();
            uint256 prev;
            if (chance(50))
                prev = fresh_parent_of(h);
            add_share(h, prev);
            return;
        }
        if (r < 70) {
            auto heads = sorted_heads();
            const uint256 parent = heads.empty() ? present[pick(present.size())] : heads[pick(heads.size())];
            add_share(fresh(), parent);
            return;
        }
        if (r < 82) {
            add_share(fresh(), present[pick(present.size())]);
            return;
        }
        if (r < 94 && !missing.empty()) {
            const size_t i = pick(missing.size());
            const uint256 h = missing[i];
            missing.erase(missing.begin() + static_cast<long>(i));
            if (tracker.chain.contains(h))
                return;
            uint256 prev;
            const int k = std::uniform_int_distribution<int>(0, 2)(rng);
            if (k == 0) {
                prev = fresh_parent_of(h);
            } else if (k == 1) {
                std::vector<uint256> below;   // lower rank: cannot be a descendant
                for (const auto& x : present)
                    if (rank_of[x] < rank_of[h])
                        below.push_back(x);
                if (!below.empty())
                    prev = below[pick(below.size())];
            }
            add_share(h, prev);
            return;
        }
        if (!removed.empty()) {
            const size_t i = pick(removed.size());
            const uint256 h = removed[i];
            removed.erase(removed.begin() + static_cast<long>(i));
            if (!tracker.chain.contains(h))
                add_share(h, spec_of.at(h).prev);   // the same content
            return;
        }
        add_share(fresh(), present[pick(present.size())]);
    }

    // A random present share into the verified set, or (one time in three) a
    // verified one out of it. verified borrows the chain's share objects.
    void verify_step()
    {
        auto& v = tracker.verified;
        std::vector<uint256> in, out;
        for (const auto& h : universe) {
            if (!tracker.chain.contains(h))
                continue;
            (v.contains(h) ? in : out).push_back(h);
        }
        if (!in.empty() && (out.empty() || chance(33))) {
            v.remove(in[pick(in.size())], /*owns_data=*/false);   // refused when it has verified children
            return;
        }
        if (!out.empty())
            v.add(tracker.chain.get_share(out[pick(out.size())]));
    }

    // One random removal step. Returns whether something was removed.
    bool remove_step()
    {
        const int r = std::uniform_int_distribution<int>(0, 99)(rng);
        std::vector<uint256> cand;
        if (r < 45)
            cand = sorted_heads();
        else if (r < 85)
            cand = tail_children();
        else
            cand = present_hashes();
        if (cand.empty())
            return false;
        const uint256 h = cand[pick(cand.size())];
        if (!tracker.chain.contains(h))
            return false;
        // verified borrows the share: out of it first, or the chain keeps it.
        if (tracker.verified.contains(h) && !tracker.verified.remove(h, /*owns_data=*/false))
            return false;
        const bool ok = tracker.chain.remove(h);
        if (ok)
            removed.push_back(h);
        return ok;
    }

    // `max_heads` heads (all when fewer, else a random pick), the parent of
    // each (present or not), `n_random` hashes of everything ever made
    // (present, removed or never added) and the null hash.
    std::vector<uint256> query_set(size_t n_random, size_t max_heads = SIZE_MAX)
    {
        std::vector<uint256> q;
        auto heads = sorted_heads();
        if (heads.size() > max_heads) {
            std::shuffle(heads.begin(), heads.end(), rng);
            heads.resize(max_heads);
        }
        for (const auto& h : heads) {
            q.push_back(h);
            q.push_back(spec_of.count(h) ? spec_of.at(h).prev : uint256());
        }
        for (size_t i = 0; i < n_random && !universe.empty(); ++i)
            q.push_back(universe[pick(universe.size())]);
        q.push_back(uint256());
        return q;
    }
};

// Memo result (through compute_merged_payout_hash) against the direct
// computation (compute_merged_payout_hash_uncached), bitwise, for every hash
// of `qs`, asked twice in a row (the second ask is a hit). The two calls get
// different block targets: the result must not depend on it.
struct Compare
{
    size_t calls{0};
    size_t nonzero{0};
    size_t mismatches{0};
    std::string first_mismatch;

    template <typename Tracker>
    void run(Tracker& t, const std::vector<uint256>& qs, const char* ctx)
    {
        uint256 ta, tb;
        ta.SetHex("00000000ffff0000000000000000000000000000000000000000000000000000");
        tb.SetHex("0000000000000fffff0000000000000000000000000000000000000000000000");
        for (const auto& q : qs) {
            const uint256 direct = t.compute_merged_payout_hash_uncached(q, ta);
            for (int rep = 0; rep < 2; ++rep) {
                const uint256 memo = t.compute_merged_payout_hash(q, rep ? ta : tb);
                ++calls;
                if (memo != direct) {
                    if (mismatches++ == 0)
                        first_mismatch = std::string(ctx) + ": prev=" + q.GetHex() + " memo=" + memo.GetHex() +
                                         " direct=" + direct.GetHex();
                }
            }
            if (!direct.IsNull())
                ++nonzero;
        }
    }
};

// ── The lane-independent scenarios ──────────────────────────────────────────

struct Result
{
    Compare c;
    uint64_t hits{0};
    uint64_t misses{0};
    size_t below_cap{0};   // run_cap_crossing: steps with the head below / at the cap
    size_t at_cap{0};
};

// Randomised forests: after every add, remove and verified-set change, the
// query set (4 heads, all when fewer, their parents, 8 random hashes, null)
// through the memo and directly.
// `capacity`: the memo size (a large one keeps every entry, so a stale entry
// would be served instead of evicted).
template <typename Lane>
Result run_forests(size_t seeds, size_t ops, size_t capacity, uint64_t salt)
{
    Result r;
    for (size_t seed = 1; seed <= seeds; ++seed) {
        typename Lane::Tracker t;
        t.merged_payout_hash_memo_for_test().set_capacity_for_test(capacity);
        Forest<Lane> f(t, salt + seed * 7919 + capacity);
        f.extend(uint256(), 30);
        for (size_t op = 0; op < ops; ++op) {
            const int what = std::uniform_int_distribution<int>(0, 99)(f.rng);
            if (what < 22)
                f.remove_step();
            else if (what < 34)
                f.verify_step();
            else
                f.grow_step();
            r.c.run(t, f.query_set(8, 4), "forest");
        }
        const auto st = t.merged_payout_hash_memo_for_test().stats();
        r.hits += st.hits;
        r.misses += st.misses;
    }
    return r;
}

// chain_len through the cap: a linear chain of rcl + missing/2 shares whose
// bottom `missing` arrive last, children first (the head's height grows
// through rcl), then are removed again as tail children (it shrinks back
// through rcl). The head and a shallow share are compared after every step.
// Every share is the lane's V36 share (kind 0, desired_version 36), so each
// one in the window changes the hash (its total and donation weights at
// least); two payees keep the cost per walked share low.
template <typename Lane>
Result run_cap_crossing(size_t rcl, uint64_t salt, size_t missing = 30)
{
    Result r;
    typename Lane::Tracker t;
    t.merged_payout_hash_memo_for_test().set_capacity_for_test(4096);
    Forest<Lane> f(t, salt);
    f.payees = 2;
    const size_t n = rcl + missing / 2;
    std::vector<uint256> hs;
    for (size_t i = 0; i < n; ++i)
        hs.push_back(f.fresh());
    for (size_t i = 0; i < n; ++i) {
        Spec s = f.random_spec(hs[i], i ? hs[i - 1] : uint256());
        s.desired_version = 36;
        s.kind = 0;
        f.spec_of.emplace(hs[i], s);
    }
    for (size_t i = missing; i < n; ++i)
        f.add_share(hs[i], hs[i - 1]);
    const std::vector<uint256> q = {hs[n - 1], hs[missing + 5]};
    r.c.run(t, q, "start");
    auto note = [&] {
        if (t.chain.get_height(hs[n - 1]) >= static_cast<int32_t>(rcl))
            ++r.at_cap;
        else
            ++r.below_cap;
    };
    for (size_t i = missing; i-- > 0;) {
        f.add_share(hs[i], i ? hs[i - 1] : uint256());
        note();
        r.c.run(t, q, "grow");
    }
    for (size_t i = 0; i < missing; ++i) {
        if (!t.chain.remove(hs[i]) && r.c.mismatches++ == 0)
            r.c.first_mismatch = "shrink: remove refused";
        note();
        r.c.run(t, q, "shrink");
    }
    const auto st = t.merged_payout_hash_memo_for_test().stats();
    r.hits = st.hits;
    r.misses = st.misses;
    return r;
}

// Threads: `readers` threads under the shared tracker lock ask for a few heads
// and random hashes, through the memo twice and directly once, while the
// writer adds and removes shares under the exclusive lock (the node's
// discipline). Counts reader results that differ from the direct one.
template <typename Lane>
Result run_threads(int readers, int rounds, int writes, uint64_t salt)
{
    Result r;
    typename Lane::Tracker t;
    std::shared_mutex lock;
    Forest<Lane> f(t, salt);
    f.extend(uint256(), 120);
    for (int i = 0; i < 150; ++i)
        f.grow_step();
    std::vector<uint256> pool = f.universe;
    std::atomic<size_t> bad{0}, calls{0}, nonzero{0};
    std::vector<std::thread> th;
    for (int k = 0; k < readers; ++k) {
        th.emplace_back([&, k] {
            std::mt19937_64 rng(salt + 0x5eed + k);
            for (int round = 0; round < rounds; ++round) {
                std::shared_lock<std::shared_mutex> g(lock);
                std::vector<uint256> qs;
                for (const auto& [h, tl] : t.chain.get_heads()) {
                    qs.push_back(h);
                    if (qs.size() >= 4)
                        break;
                }
                for (int j = 0; j < 6; ++j)
                    qs.push_back(pool[std::uniform_int_distribution<size_t>(0, pool.size() - 1)(rng)]);
                for (const auto& q : qs) {
                    const uint256 memo = t.compute_merged_payout_hash(q, uint256());
                    const uint256 again = t.compute_merged_payout_hash(q, uint256());
                    const uint256 direct = t.compute_merged_payout_hash_uncached(q, uint256());
                    calls += 2;
                    if (!direct.IsNull())
                        ++nonzero;
                    if (memo != direct || again != direct)
                        ++bad;
                }
            }
        });
    }
    for (int w = 0; w < writes; ++w) {
        {
            std::unique_lock<std::shared_mutex> g(lock);
            const int what = std::uniform_int_distribution<int>(0, 99)(f.rng);
            if (what < 30)
                f.remove_step();
            else if (what < 45)
                f.verify_step();
            else
                f.grow_step();
            pool = f.universe;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    for (auto& x : th)
        x.join();
    r.c.calls = calls.load();
    r.c.mismatches = bad.load();
    r.c.nonzero = nonzero.load();
    const auto st = t.merged_payout_hash_memo_for_test().stats();
    r.hits = st.hits;
    r.misses = st.misses;
    return r;
}

// Speed: `sessions` asks for the merged payout hash of the best share per
// notify cycle, `cycles` cycles, on a linear chain of `n` shares with a few
// fork heads; memo off, then on. Returns {calls/s off, calls/s on}.
template <typename Lane>
std::pair<double, double> run_speed(size_t n, int sessions, int cycles, uint64_t salt, const char* lane)
{
    typename Lane::Tracker t;
    Forest<Lane> f(t, salt);
    f.payees = 60;
    const uint256 best = f.extend(uint256(), n);
    for (int k = 0; k < 6; ++k)
        f.extend(f.spec_of.at(best).prev, 2);
    double rate[2] = {0, 0};
    for (int memo = 0; memo < 2; ++memo) {
        t.set_merged_payout_hash_memo_for_test(memo != 0);
        uint256 last;
        size_t calls = 0;
        const auto t0 = std::chrono::steady_clock::now();
        for (int cycle = 0; cycle < cycles; ++cycle)
            for (int i = 0; i < sessions; ++i, ++calls)
                last = t.compute_merged_payout_hash(best, uint256());
        const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        rate[memo] = calls / s;
        std::printf("[%s merged payout hash speed] chain=%zu S=%d memo=%-3s %zu calls in %.3f s: %.1f calls/s "
                    "(%.3f ms/call) [%s]\n",
                    lane, t.chain.size(), sessions, memo ? "on" : "off", calls, s, calls / s, 1000.0 * s / calls,
                    last.GetHex().substr(0, 8).c_str());
    }
    return {rate[0], rate[1]};
}

}  // namespace mph_test
