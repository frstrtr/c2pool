// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The LTC pool against Litecoin Core's own: CTxMemPool of v0.21.5.8
// (txmempool.cpp, unmodified, mweb_pool_ref/). The same txs and the same
// blocks go through both; after each step both hold the same txids. (#2137,
// P3a; rides share_test.)
//   - txs, made by libmw's test framework: peg-ins, MWEB spends, peg-outs,
//     two MWEB txs as one, ordinary spends of coins and of a peg-in's change;
//   - blocks: some of the pool's txs, parents first, and txs that never were
//     in it: another spend of a coin or an MWEB output a pool tx spends, one
//     or both parts of a pool tx made of two, another spend of an output of
//     a tx the block mines;
//   - the LTC pool hears what a block's MWEB part did 1 to 5 steps after
//     the block (remove_for_mweb_block), as the MWEB state answers; the
//     pools are compared when no answer is due.
// Core's pool takes what it is given (addUnchecked), and every tx given is
// one Core's checks pass, so the LTC pool must admit each of them too.
// Mempool::self_check() recounts the LTC pool's indexes after each step.
// ---------------------------------------------------------------------------
#include "doge_utxo_lane_harness.hpp"
#include "mweb_pool_ref/pool_ref.hpp"

#include <algorithm>
#include <cstring>
#include <deque>
#include <iostream>
#include <map>
#include <optional>
#include <random>
#include <set>

namespace {

namespace pr = ltc::mweb::pool_ref;
using Op = std::pair<uint256, uint32_t>;

constexpr uint32_t TIP = 3'000'001;
constexpr time_t   T0 = 1'800'000'000;
constexpr int64_t  FEE = 10'000;

uint256 u(const pr::Id& id)
{
    uint256 h;
    std::memcpy(h.data(), id.data(), 32);
    return h;
}

pr::Id ref_id(const uint256& h)
{
    pr::Id id;
    std::memcpy(id.data(), h.data(), 32);
    return id;
}

std::vector<unsigned char> bytes_of(const MutableTransaction& tx)
{
    PackStream ps;
    ps << TX_WITH_WITNESS(tx);
    auto sp = ps.get_span();
    return std::vector<unsigned char>(reinterpret_cast<const unsigned char*>(sp.data()),
                                      reinterpret_cast<const unsigned char*>(sp.data()) + sp.size());
}

MwebFacts facts_of(const pr::Tx& t)
{
    MwebFacts f;
    for (const auto& k : t.kernel_ids)
        f.kernel_ids.push_back(u(k));
    for (const auto& s : t.spent_ids)
        f.spent_ids.push_back(u(s));
    for (const auto& o : t.outputs)
        f.outputs.push_back({u(o.id), o.offset, o.length});
    f.mweb_weight = t.mweb_weight;
    f.mweb_fee = t.mweb_fee;
    f.fee = t.fee;
    f.vsize = t.vsize;
    f.fee_per_kb = t.fee_per_kb;
    f.pegout_sigops = t.pegout_sigops;
    f.lock_height = t.lock_height;
    f.has_pegout = t.has_pegout;
    return f;
}

std::string hex8(const uint256& h) { return h.GetHex().substr(0, 8); }

/// Both pools, the chain they are on, and every tx made: those given to the
/// pools and those only blocks hold.
struct Duo {
    struct Made {
        uint32_t handle{0};                          // the reference's
        MutableTransaction tx;                       // the LTC pool's copy
        uint256 txid;
        bool given{false};                           // to both pools
        bool mweb{false}, mweb_only{false}, pegout{false};
        int64_t fee{0};
        std::optional<MwebFacts> facts;
        std::vector<Op> in;
        std::vector<std::pair<Op, int64_t>> out;     // ordinary outputs a tx may spend
        std::vector<uint256> mweb_in, mweb_out;
        std::vector<size_t> parts;                   // of a tx made of two
        size_t depth{1};
        std::string story;
    };
    struct Due {
        BlockType block;
        MwebBlockIds ids;
        size_t at;
    };

    pr::Reference* ref{pr::open_reference()};
    Mempool pool{core::coin::LTC_LIMITS, Mempool::DEFAULT_MAX_BYTES};
    core::coin::UTXOViewCache view{nullptr};
    time_t now{T0};
    uint32_t height{TIP};
    uint256 prev{genesis(0x21)};
    uint32_t next{1};
    size_t step{0};

    std::map<Op, int64_t> coins;      // confirmed, unspent
    std::set<uint256> mweb_coins;
    std::set<Op> used;                // by a tx given to the pools or in a block
    std::set<uint256> mweb_used;
    std::vector<Made> made;
    std::map<Op, size_t> maker;       // of an output of a tx given to the pools
    std::map<uint256, size_t> mweb_maker;
    std::deque<Due> due;
    bool broken{false};
    size_t blocks{0}, compared{0}, late{0}, conflicts_mined{0}, removed_by_block{0};

    Duo()
    {
        pool.set_tip_height(TIP);
        pool.set_utxo(&view);
        pool.set_clock([this] { return now; });
        pool.set_rng([] { return uint64_t{0}; });
    }
    ~Duo() { pr::close_reference(ref); }
    Duo(const Duo&) = delete;
    Duo& operator=(const Duo&) = delete;

    void fail(const std::string& what)
    {
        ADD_FAILURE() << "step " << step << ": " << what;
        broken = true;
    }

    std::set<uint256> core_pool() const
    {
        std::set<uint256> out;
        for (const auto& id : pr::pool_txids(ref))
            out.insert(u(id));
        return out;
    }
    bool in_pools(size_t i) const { return made[i].given && pool.contains(made[i].txid); }

    /// A confirmed coin of `value`.
    Op fund(int64_t value)
    {
        const Op op{id_of(next++, 0xf0), 0};
        coins[op] = value;
        view.add_coin(Outpoint(op.first, op.second), coin_of(value, height, false));
        return op;
    }
    static uint256 id_of(uint32_t n, uint8_t salt)
    {
        uint256 h;
        h.data()[0] = static_cast<uint8_t>(n);
        h.data()[1] = static_cast<uint8_t>(n >> 8);
        h.data()[2] = static_cast<uint8_t>(n >> 16);
        h.data()[30] = salt;
        h.data()[31] = 0x7e;
        return h;
    }

    /// The reference's tx, in the LTC pool's form. nullopt: it was refused.
    std::optional<size_t> keep(const pr::Tx& t, const std::string& what)
    {
        if (!t.error.empty()) {
            fail(what + ": the reference made no tx: " + t.error);
            return std::nullopt;
        }
        Made m;
        m.handle = t.handle;
        const std::vector<unsigned char> bytes(t.bytes.begin(), t.bytes.end());
        PackStream ps(bytes);
        ps >> TX_WITH_WITNESS(m.tx);
        m.txid = compute_txid(m.tx);
        if (m.txid != u(t.txid) || bytes_of(m.tx) != bytes) {
            fail(what + ": the LTC copy differs from Core's");
            return std::nullopt;
        }
        m.mweb = m.tx.HasMWEBTx();
        m.mweb_only = m.tx.IsMWEBOnly();
        m.pegout = t.has_pegout;
        m.fee = t.fee;
        if (m.mweb) {
            m.facts = facts_of(t);
            m.mweb_in = m.facts->spent_ids;
            for (const auto& o : m.facts->outputs)
                m.mweb_out.push_back(o.id);
        }
        for (const auto& in : m.tx.vin)
            m.in.push_back({in.prevout.hash, in.prevout.index});
        m.story = what + " " + hex8(m.txid);
        made.push_back(std::move(m));
        return made.size() - 1;
    }

    /// Both pools take tx `i`; the LTC pool must admit it.
    bool give(size_t i)
    {
        Made& m = made[i];
        const auto r = m.mweb ? pool.add_mweb_tx(m.tx, *m.facts, &view) : pool.admit(m.tx, &view);
        if (r) {
            fail(m.story + " refused by the LTC pool: " + Mempool::reject_code_name(r->code));
            return false;
        }
        if (!pr::add(ref, m.handle, m.fee)) {
            fail(m.story + " refused by Core's pool");
            return false;
        }
        m.given = true;
        for (const Op& o : m.in) {
            used.insert(o);
            if (maker.count(o))
                m.depth = std::max(m.depth, made[maker[o]].depth + 1);
        }
        for (const uint256& id : m.mweb_in) {
            mweb_used.insert(id);
            if (mweb_maker.count(id))
                m.depth = std::max(m.depth, made[mweb_maker[id]].depth + 1);
        }
        for (const auto& [o, v] : m.out)
            maker[o] = i;
        for (const uint256& id : m.mweb_out)
            mweb_maker[id] = i;
        ok(m.story);
        return true;
    }
    void ok(const std::string& what)
    {
        const std::string s = pool.self_check();
        if (!s.empty())
            fail(what + ": self_check: " + s);
    }

    // ── txs ────────────────────────────────────────────────────────────────

    /// The coins cannot pay what was asked: no tx, and no failure (the mix
    /// spends ever smaller outputs). Any other refusal is a failure.
    static bool too_little(const pr::Tx& t)
    {
        return t.error == "the coin does not pay for the peg-in" || t.error == "the inputs do not pay the fee"
            || t.error == "too little to peg out";
    }

    std::optional<size_t> pegin(const Op& coin, int64_t value, int64_t amount)
    {
        const auto t = pr::pegin(ref, ref_id(coin.first), coin.second, value, amount, FEE, p2pkh(0x51));
        if (too_little(t))
            return std::nullopt;
        const auto i = keep(t, "peg-in");
        if (i)
            made[*i].out.push_back({{made[*i].txid, 1}, value - amount - FEE});
        return i;
    }
    std::optional<size_t> mweb_spend(const std::vector<uint256>& inputs, uint32_t outputs, int64_t fee,
                                     int32_t lock_height = 0)
    {
        std::vector<pr::Id> ids;
        for (const auto& id : inputs)
            ids.push_back(ref_id(id));
        const auto t = pr::spend(ref, ids, outputs, fee, lock_height);
        if (too_little(t))
            return std::nullopt;
        return keep(t, "MWEB spend");
    }
    std::optional<size_t> pegout(const uint256& input)
    {
        const auto t = pr::pegout(ref, ref_id(input), FEE);
        if (too_little(t))
            return std::nullopt;
        return keep(t, "peg-out");
    }
    std::optional<size_t> aggregate(size_t a, size_t b)
    {
        const auto i = keep(pr::aggregate(ref, made[a].handle, made[b].handle), "two as one");
        if (i)
            made[*i].parts = {a, b};
        return i;
    }
    std::optional<size_t> ordinary(const std::vector<std::pair<Op, int64_t>>& from, size_t outputs)
    {
        MutableTransaction tx;
        tx.version = 2;
        tx.locktime = 0;
        int64_t left = -FEE;
        for (const auto& [op, v] : from) {
            tx.vin.push_back(spend(op.first, op.second, 0, 0).vin[0]);
            left += v;
        }
        if (left < static_cast<int64_t>(outputs))
            return std::nullopt;   // too little, as too_little() above
        std::vector<int64_t> values;
        for (size_t k = 0; k < outputs; ++k) {
            const int64_t v = k + 1 == outputs ? left : left / static_cast<int64_t>(outputs - k);
            values.push_back(v);
            left -= v;
            tx.vout.push_back(spend(uint256(), 0, v, static_cast<uint8_t>(0x60 + k)).vout[0]);
        }
        const auto b = bytes_of(tx);
        const auto i = keep(pr::read_tx(ref, std::vector<uint8_t>(b.begin(), b.end())), "ordinary");
        if (i) {
            made[*i].fee = FEE;
            for (size_t k = 0; k < values.size(); ++k)
                made[*i].out.push_back({{made[*i].txid, static_cast<uint32_t>(k)}, values[k]});
        }
        return i;
    }

    // ── blocks ─────────────────────────────────────────────────────────────

    /// A block of txs `txs`, parents first. Both pools see it; the LTC pool
    /// hears what its MWEB part did `delay` steps later.
    void block(const std::vector<size_t>& txs, size_t delay)
    {
        std::vector<MutableTransaction> body;
        std::vector<uint32_t> handles;
        for (size_t i : txs) {
            handles.push_back(made[i].handle);
            if (made[i].mweb_only)
                continue;
            auto tx = made[i].tx;
            tx.mweb_tx_raw.clear();   // a block holds the MWEB parts in its own
            body.push_back(std::move(tx));
        }
        const BlockType b = make_block(prev, ++height, 0x11, std::move(body));
        prev = hash_of(b);
        const pr::Block rb = pr::block_of(ref, handles, static_cast<int32_t>(height));
        if (!rb.error.empty())
            return fail("the reference made no block: " + rb.error);
        const size_t before = core_pool().size();
        if (!pr::remove_for_block(ref, rb.handle, height))
            return fail("Core's pool did not take the block");
        removed_by_block += before - core_pool().size();
        pool.remove_for_block(b);
        ok("block");

        for (size_t i : txs) {
            const Made& m = made[i];
            for (const Op& o : m.in) {
                coins.erase(o);
                used.insert(o);
                view.spend_coin(Outpoint(o.first, o.second));
            }
            for (const auto& [o, v] : m.out) {
                coins[o] = v;
                view.add_coin(Outpoint(o.first, o.second), coin_of(v, height, false));
            }
            for (const uint256& id : m.mweb_in) {
                mweb_coins.erase(id);
                mweb_used.insert(id);
            }
            for (const uint256& id : m.mweb_out)
                mweb_coins.insert(id);
        }
        MwebBlockIds ids{hash_of(b), {}, {}, {}};
        for (const auto& k : rb.kernel_ids)
            ids.kernel_ids.push_back(u(k));
        for (const auto& s : rb.spent_ids)
            ids.spent_ids.push_back(u(s));
        for (const auto& c : rb.created_ids)
            ids.created_ids.push_back(u(c));
        due.push_back({b, std::move(ids), step + delay});
        ++blocks;
    }
    /// The answers whose time has come, oldest first; all of them with `all`.
    void answer(bool all = false)
    {
        while (!due.empty() && (all || due.front().at <= step)) {
            late += due.size() > 1;
            pool.remove_for_mweb_block(due.front().ids);
            due.pop_front();
            ok("answer");
        }
    }
    /// Both pools hold the same txids.
    void compare(const std::string& when)
    {
        if (broken || !due.empty())
            return;
        const auto core = core_pool();
        if (pool.size() != core.size())
            fail(when + ": the LTC pool holds " + std::to_string(pool.size()) + " txs, Core's " +
                 std::to_string(core.size()));
        for (const Made& m : made)
            if (m.given && pool.contains(m.txid) != (core.count(m.txid) > 0))
                fail(when + ": " + m.story + (core.count(m.txid) ? " only in Core's pool" : " only in the LTC pool"));
        ++compared;
    }
};

/// Random txs and blocks on a Duo.
struct Mix {
    std::mt19937 rng;
    Duo d;
    size_t kinds[4] = {0, 0, 0, 0};   // conflicts put in blocks: coin, part, both parts, mined output

    explicit Mix(uint32_t seed) : rng(seed) {}
    size_t pick(size_t n) { return static_cast<size_t>(rng() % n); }
    template <typename T>
    const T& any(const std::vector<T>& v) { return v[pick(v.size())]; }

    std::vector<size_t> in_pool() const
    {
        const auto core = d.core_pool();
        std::vector<size_t> out;
        for (size_t i = 0; i < d.made.size(); ++i)
            if (d.made[i].given && core.count(d.made[i].txid))
                out.push_back(i);
        return out;
    }
    /// What a new tx may spend: confirmed and unspent, or made by a pool tx
    /// not too deep (and, for an MWEB output, without a peg-out).
    std::vector<std::pair<Op, int64_t>> free_coins(bool confirmed_only, bool pool_only = false) const
    {
        std::vector<std::pair<Op, int64_t>> out;
        for (const auto& [o, v] : d.coins)
            if (!d.used.count(o) && !pool_only)
                out.push_back({o, v});
        if (!confirmed_only)
            for (size_t i : in_pool())
                if (d.made[i].depth < 3)
                    for (const auto& [o, v] : d.made[i].out)
                        if (!d.used.count(o))
                            out.push_back({o, v});
        return out;
    }
    std::vector<uint256> free_mweb(bool confirmed_only, bool pool_only = false) const
    {
        std::vector<uint256> out;
        for (const auto& id : d.mweb_coins)
            if (!d.mweb_used.count(id) && !pool_only)
                out.push_back(id);
        if (!confirmed_only)
            for (size_t i : in_pool())
                if (d.made[i].depth < 3 && !d.made[i].pegout)
                    for (const auto& id : d.made[i].mweb_out)
                        if (!d.mweb_used.count(id))
                            out.push_back(id);
        return out;
    }

    /// Half the time only what pool txs made, when there is some: chains of
    /// pool txs, and children a block can leave behind their parent.
    std::vector<std::pair<Op, int64_t>> spendable_coins()
    {
        auto from = free_coins(false, true);
        return !from.empty() && pick(2) == 0 ? from : free_coins(false);
    }
    std::vector<uint256> spendable_mweb()
    {
        auto from = free_mweb(false, true);
        return !from.empty() && pick(2) == 0 ? from : free_mweb(false);
    }

    void tx()
    {
        if (in_pool().size() >= 24)
            return;
        switch (pick(11)) {
        case 0:
            d.fund(5'000'000 + static_cast<int64_t>(pick(5'000'000)));
            return;
        case 1:
        case 2: {
            const auto from = spendable_coins();
            if (from.empty())
                return;
            const auto& [op, v] = any(from);
            if (const auto i = d.pegin(op, v, v / 2))
                d.give(*i);
            return;
        }
        case 3:
        case 4: {
            auto from = spendable_mweb();
            if (from.empty())
                return;
            std::vector<uint256> ins{any(from)};
            if (pick(2) == 0) {
                const uint256 second = any(from);
                if (second != ins[0])
                    ins.push_back(second);
            }
            const int32_t lock = pick(4) == 0 ? static_cast<int32_t>(d.height - pick(10)) : 0;
            if (const auto i = d.mweb_spend(ins, static_cast<uint32_t>(1 + pick(3)),
                                             2'000 + static_cast<int64_t>(pick(20'000)), lock))
                d.give(*i);
            return;
        }
        case 5: {
            const auto from = spendable_mweb();
            if (from.empty())
                return;
            if (const auto i = d.pegout(any(from)))
                d.give(*i);
            return;
        }
        case 6:
        case 7:
        case 8: {
            const auto from = free_mweb(true);
            if (from.size() < 2)
                return;
            const uint256 x = any(from), y = any(from);
            if (x == y)
                return;
            const auto a = d.mweb_spend({x}, static_cast<uint32_t>(1 + pick(2)), FEE);
            const auto b = a ? d.mweb_spend({y}, 1, FEE) : std::nullopt;
            if (!b)
                return;
            if (const auto ab = d.aggregate(*a, *b))
                d.give(*ab);
            return;
        }
        default: {
            const auto from = spendable_coins();
            if (from.empty())
                return;
            std::vector<std::pair<Op, int64_t>> ins{any(from)};
            if (pick(2) == 0) {
                const auto second = any(from);
                if (second.first != ins[0].first)
                    ins.push_back(second);
            }
            if (const auto i = d.ordinary(ins, 1 + pick(2)))
                d.give(*i);
            return;
        }
        }
    }

    /// Some pool txs, parents first, and perhaps a tx that was never in the
    /// pool and spends what a pool tx spends.
    void block()
    {
        const auto pool_txs = in_pool();
        std::vector<size_t> txs;
        std::set<size_t> chosen;
        std::set<Op> spent;
        std::set<uint256> mweb_spent, mweb_made;
        std::map<Op, int64_t> made_here;
        const auto have = [&](const Op& o) { return (d.coins.count(o) || made_here.count(o)) && !spent.count(o); };
        const auto have_mweb = [&](const uint256& id) {
            return (d.mweb_coins.count(id) || mweb_made.count(id)) && !mweb_spent.count(id);
        };
        const auto take = [&](size_t i) {
            const auto& m = d.made[i];
            txs.push_back(i);
            chosen.insert(i);
            spent.insert(m.in.begin(), m.in.end());
            mweb_spent.insert(m.mweb_in.begin(), m.mweb_in.end());
            made_here.insert(m.out.begin(), m.out.end());
            mweb_made.insert(m.mweb_out.begin(), m.mweb_out.end());
        };
        const auto fits = [&](size_t i) {
            const auto& m = d.made[i];
            return std::all_of(m.in.begin(), m.in.end(), have)
                && std::all_of(m.mweb_in.begin(), m.mweb_in.end(), have_mweb);
        };
        // Of the pool's txs: all in a quarter of the blocks, else 1/2 or 1/3.
        const size_t share = pick(4) == 0 ? 1 : 2 + pick(2);
        for (size_t i : pool_txs)
            if (pick(share) == 0 && fits(i))
                take(i);

        // A conflict when a pool tx left out can have one: its kind first,
        // then the tx (a tx picked first seldom can have the kind).
        const auto has_coin = [&](const Duo::Made& m) {
            return std::any_of(m.in.begin(), m.in.end(), [&](const Op& o) { return d.coins.count(o) && have(o); })
                || std::any_of(m.mweb_in.begin(), m.mweb_in.end(),
                               [&](const uint256& id) { return d.mweb_coins.count(id) && have_mweb(id); });
        };
        const auto has_made_here = [&](const Duo::Made& m) {
            return std::any_of(m.in.begin(), m.in.end(), [&](const Op& o) { return made_here.count(o) && have(o); })
                || std::any_of(m.mweb_in.begin(), m.mweb_in.end(),
                               [&](const uint256& id) { return mweb_made.count(id) && have_mweb(id); });
        };
        // A kind of those some pool tx can have, then such a tx.
        std::vector<size_t> by_kind[4];
        for (size_t i : pool_txs) {
            if (chosen.count(i))
                continue;
            const auto& m = d.made[i];
            if (has_coin(m))
                by_kind[0].push_back(i);
            if (m.parts.size() == 2 && fits(m.parts[0])) {
                by_kind[1].push_back(i);
                if (fits(m.parts[1]))
                    by_kind[2].push_back(i);
            }
            if (has_made_here(m))
                by_kind[3].push_back(i);
        }
        // The rarer a kind, the more often it is taken when it can be.
        const size_t weight[4] = {1, 3, 3, 6};
        size_t total = 0;
        for (size_t k = 0; k < 4; ++k)
            total += by_kind[k].empty() ? 0 : weight[k];
        size_t kind = 0;
        for (size_t k = 0, r = total ? pick(total) : 0; k < 4 && total; ++k) {
            if (by_kind[k].empty())
                continue;
            if (r < weight[k]) {
                kind = k;
                break;
            }
            r -= weight[k];
        }
        const std::vector<size_t>& can = by_kind[kind];
        if (!can.empty()) {
            const auto& m = d.made[any(can)];
            if (kind == 1 || kind == 2) {
                // One or both parts of a pool tx made of two.
                take(m.parts[0]);
                if (kind == 1)
                    ++kinds[1];
                else if (fits(m.parts[1])) {
                    take(m.parts[1]);
                    ++kinds[2];
                }
            } else if (kind == 0) {
                // Another spend of a confirmed coin or MWEB output the tx spends.
                std::vector<Op> ins;
                for (const Op& o : m.in)
                    if (d.coins.count(o) && have(o))
                        ins.push_back(o);
                std::vector<uint256> mins;
                for (const uint256& id : m.mweb_in)
                    if (d.mweb_coins.count(id) && have_mweb(id))
                        mins.push_back(id);
                std::optional<size_t> q;
                if (!mins.empty() && (ins.empty() || pick(2) == 0))
                    q = d.mweb_spend({any(mins)}, 1, FEE);
                else if (!ins.empty()) {
                    const Op o = any(ins);
                    q = d.ordinary({{o, d.coins.at(o)}}, 1);
                }
                if (q) {
                    take(*q);
                    ++kinds[0];
                }
            } else {
                // Another spend of an output the block makes and the tx spends.
                std::optional<size_t> q;
                for (const uint256& id : m.mweb_in)
                    if (mweb_made.count(id) && have_mweb(id)) {
                        q = d.mweb_spend({id}, 1, FEE);
                        break;
                    }
                if (!q)
                    for (const Op& o : m.in)
                        if (made_here.count(o) && have(o)) {
                            q = d.ordinary({{o, made_here.at(o)}}, 1);
                            break;
                        }
                if (q) {
                    take(*q);
                    ++kinds[3];
                }
            }
        }
        d.block(txs, 1 + pick(5));
    }

    void run(size_t events)
    {
        for (size_t k = 0; k < 6; ++k)
            d.fund(10'000'000);
        // Confirmed MWEB outputs from the start: what a tx made of two spends.
        std::vector<size_t> pegins;
        for (size_t k = 0; k < 4; ++k)
            if (const auto i = d.pegin(d.fund(10'000'000), 10'000'000, 5'000'000); i && d.give(*i))
                pegins.push_back(*i);
        d.block(pegins, 0);
        d.answer(/*all=*/true);
        for (d.step = 0; d.step < events && !d.broken; ++d.step) {
            d.answer();
            d.compare("before event");
            if (!d.due.empty()) {
                if (d.due.size() < 3 && pick(6) == 0)
                    block();
                continue;
            }
            if (pick(8) == 0)
                block();
            else
                tx();
        }
        d.answer(/*all=*/true);
        d.compare("at the end");
    }
};

} // namespace

TEST(MempoolMwebReference, TheSameTxsAndBlocksLeaveTheSameTxsInBothPools)
{
    size_t given = 0, blocks = 0, compared = 0, late = 0, removed = 0;
    size_t kinds[4] = {0, 0, 0, 0};
    for (uint32_t seed = 1; seed <= 6; ++seed) {
        Mix mix(seed);
        mix.run(150);
        ASSERT_FALSE(mix.d.broken) << "seed " << seed;
        for (const auto& m : mix.d.made)
            given += m.given;
        blocks += mix.d.blocks;
        compared += mix.d.compared;
        late += mix.d.late;
        removed += mix.d.removed_by_block;
        for (size_t k = 0; k < 4; ++k)
            kinds[k] += mix.kinds[k];
    }
    // What the mix did: else it proves little.
    std::cout << "mix: given " << given << ", blocks " << blocks << ", compared " << compared << ", late "
              << late << ", removed by a block " << removed << ", conflicts in blocks " << kinds[0] << "/"
              << kinds[1] << "/" << kinds[2] << "/" << kinds[3] << std::endl;
    EXPECT_GT(given, 300u);
    EXPECT_GT(blocks, 60u);
    EXPECT_GT(compared, 400u);
    EXPECT_GT(late, 10u) << "a block while an answer was due";
    EXPECT_GT(removed, 250u);
    EXPECT_GT(kinds[0], 5u) << "another spend of a coin";
    EXPECT_GT(kinds[1], 1u) << "one part of two";
    EXPECT_GT(kinds[2], 2u) << "both parts";
    EXPECT_GT(kinds[3], 1u) << "another spend of a mined tx's output";
}

namespace {

/// Two confirmed MWEB outputs, from peg-ins in a block both pools saw.
struct Start {
    Duo d;
    uint256 x, y;
    Start()
    {
        const Op a = d.fund(10'000'000), b = d.fund(10'000'000);
        const auto pa = d.pegin(a, 10'000'000, 4'000'000), pb = d.pegin(b, 10'000'000, 4'000'000);
        EXPECT_TRUE(pa && pb && d.give(*pa) && d.give(*pb));
        d.block({*pa, *pb}, 0);
        d.answer();
        d.compare("start");
        x = d.made[*pa].mweb_out.at(0);
        y = d.made[*pb].mweb_out.at(0);
        EXPECT_EQ(d.pool.size(), 0u);
    }
};

} // namespace

TEST(MempoolMwebReference, OnePartOfAPoolTxMadeOfTwoTakesItAndItsChildOut)
{
    Start s;
    Duo& d = s.d;
    const auto a = d.mweb_spend({s.x}, 1, FEE), b = d.mweb_spend({s.y}, 2, FEE);
    ASSERT_TRUE(a && b);
    const auto ab = d.aggregate(*a, *b);
    ASSERT_TRUE(ab && d.give(*ab));
    const auto child = d.mweb_spend({d.made[*b].mweb_out.at(1)}, 1, FEE);
    ASSERT_TRUE(child && d.give(*child));
    d.compare("added");
    ASSERT_EQ(d.pool.size(), 2u);

    d.block({*a}, 0);
    d.answer();
    d.compare("one part mined");
    EXPECT_FALSE(d.broken);
    EXPECT_EQ(d.pool.size(), 0u);
}

TEST(MempoolMwebReference, BothPartsMineAPoolTxMadeOfTwoAndItsChildStays)
{
    Start s;
    Duo& d = s.d;
    const auto a = d.mweb_spend({s.x}, 1, FEE), b = d.mweb_spend({s.y}, 2, FEE);
    ASSERT_TRUE(a && b);
    const auto ab = d.aggregate(*a, *b);
    ASSERT_TRUE(ab && d.give(*ab));
    const auto child = d.mweb_spend({d.made[*b].mweb_out.at(1)}, 1, FEE);
    ASSERT_TRUE(child && d.give(*child));

    d.block({*a, *b}, 0);
    d.answer();
    d.compare("both parts mined");
    EXPECT_FALSE(d.broken);
    EXPECT_FALSE(d.pool.contains(d.made[*ab].txid));
    EXPECT_TRUE(d.pool.contains(d.made[*child].txid)) << "its input is in the block and not spent there";
}

TEST(MempoolMwebReference, AnotherSpendOfAMinedTxsOutputTakesTheChildOut)
{
    Start s;
    Duo& d = s.d;
    const auto p = d.mweb_spend({s.x}, 2, FEE);
    ASSERT_TRUE(p && d.give(*p));
    const auto c = d.mweb_spend({d.made[*p].mweb_out.at(0)}, 1, FEE);
    const auto c2 = d.mweb_spend({d.made[*p].mweb_out.at(1)}, 1, FEE);
    ASSERT_TRUE(c && d.give(*c) && c2 && d.give(*c2));
    const auto q = d.mweb_spend({d.made[*p].mweb_out.at(0)}, 1, FEE);   // never in the pools
    ASSERT_TRUE(q);

    d.block({*p, *q}, 0);
    d.answer();
    d.compare("the parent and another child mined");
    EXPECT_FALSE(d.broken);
    EXPECT_FALSE(d.pool.contains(d.made[*c].txid)) << "its input was made and spent in the block";
    EXPECT_TRUE(d.pool.contains(d.made[*c2].txid));
}

TEST(MempoolMwebReference, AnAnswerAfterTwoMoreBlocksLeavesWhatCoresPoolLeaves)
{
    Start s;
    Duo& d = s.d;
    const Op coin = d.fund(10'000'000);
    const auto pin = d.pegin(coin, 10'000'000, 3'000'000);
    ASSERT_TRUE(pin && d.give(*pin));
    const auto change = d.ordinary({d.made[*pin].out.at(0)}, 1);
    ASSERT_TRUE(change && d.give(*change));
    const auto spend_x = d.mweb_spend({s.x}, 1, FEE);
    ASSERT_TRUE(spend_x && d.give(*spend_x));
    const auto other_x = d.mweb_spend({s.x}, 1, FEE);   // never in the pools
    ASSERT_TRUE(other_x);

    d.step = 0;
    d.block({*pin}, 3);                 // the peg-in, its change spend left
    d.block({*change, *other_x}, 2);    // the change spend, and x spent elsewhere
    d.block({}, 1);
    EXPECT_EQ(d.due.size(), 3u);
    d.answer(/*all=*/true);
    d.compare("three answers late");
    EXPECT_FALSE(d.broken);
    EXPECT_EQ(d.pool.size(), 0u);
}
