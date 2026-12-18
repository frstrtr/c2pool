// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The pool's block-path passes (ltc::coin::Mempool revalidate_inputs,
// recompute_unknown_fees, retry_orphans; LTC and DOGE pools) hold no pool
// lock across a view lookup. T1 copies the work under the lock, T2 looks
// the coins up with no lock, T3 decides under the lock from what T2 read.
// The view's generation() is read before T1 and after T2; when it moved,
// T1-T2 run once more, then the round is left to the next pass.
//
// K1   another caller gets the pool lock while a pass waits in T2.
// K1b  with the view's unique lock held over T1 and T3 (another thread,
//      as a flush), a pass never waits for the view with the pool lock.
// K2   with nothing moving, each pass equals an oracle of the locked rule
//      (seeded pools, partial and full views).
// K3   only the entry T1 copied is acted on: txid and generation.
// K4   a pool parent that leaves the pool during T2 keeps its child.
// K5   the stamp: a view move in T2 re-runs once; a second move skips.
// K5a  a move between the first stamp read and T1 re-runs.
// K5b  a move after the first lookup re-runs.
// K6   an entry whose state changed between T1 and T3 is not decided.
// K6b  after every pass: fee known <=> in the feerate index.
// Rides share_test.
// ---------------------------------------------------------------------------
#include "doge_utxo_lane_harness.hpp"
#include "mempool_test_view.hpp"

#include <impl/ltc/coin/relay_note.hpp>

#include <condition_variable>
#include <future>
#include <map>
#include <mutex>
#include <set>
#include <thread>

namespace {

using Pass = Mempool::LookupPass;
using Point = Mempool::LookupPoint;
using namespace std::chrono_literals;

constexpr uint32_t TIP = 3'000'000;
constexpr uint32_t MATURITY = core::coin::LTC_LIMITS.coinbase_maturity;

Outpoint op_of(uint8_t n, uint32_t index = 0, uint8_t salt = 0)
{
    uint256 h;
    h.data()[0] = n;
    h.data()[1] = salt;
    h.data()[2] = 0xa7;
    h.data()[31] = 0x5c;
    return Outpoint(h, index);
}

MutableTransaction make_tx(const std::vector<Outpoint>& ins, const std::vector<int64_t>& outs, uint8_t tag)
{
    MutableTransaction tx;
    tx.version = 1;
    tx.locktime = 0;
    for (const auto& op : ins) {
        TxIn in;
        in.prevout.hash = op.txid;
        in.prevout.index = op.index;
        in.sequence = 0xffffffff;
        tx.vin.push_back(in);
    }
    for (size_t k = 0; k < outs.size(); ++k) {
        TxOut out;
        out.value = outs[k];
        out.scriptPubKey.m_data = p2pkh(static_cast<uint8_t>(tag + k));
        tx.vout.push_back(out);
    }
    return tx;
}

core::coin::Coin plain_coin(int64_t value) { return coin_of(value, 1, false); }

Outpoint out_of(const MutableTransaction& tx, uint32_t index) { return Outpoint(txid_of(tx), index); }

/// The pool's hook for the test's scope.
struct Hook {
    Mempool& pool;
    Mempool::LookupHook fn;
    Hook(Mempool& p, Mempool::LookupHook f) : pool(p), fn(std::move(f)) { pool.set_lookup_hook_for_test(&fn); }
    ~Hook() { pool.set_lookup_hook_for_test(nullptr); }
    Hook(const Hook&) = delete;
    Hook& operator=(const Hook&) = delete;
};

/// Hook calls per (pass, point).
struct Calls {
    std::mutex mu;
    std::map<std::pair<int, int>, int> n;
    int add(Pass p, Point q)
    {
        std::lock_guard<std::mutex> lock(mu);
        return ++n[{static_cast<int>(p), static_cast<int>(q)}];
    }
    int get(Pass p, Point q)
    {
        std::lock_guard<std::mutex> lock(mu);
        return n[{static_cast<int>(p), static_cast<int>(q)}];
    }
};

bool priced(const Mempool& pool, const MutableTransaction& tx)
{
    const auto e = pool.get_entry(txid_of(tx));
    return e && e->fee_known;
}

void expect_index_matches(const Mempool& pool, const std::string& where)
{
    EXPECT_EQ(pool.priced_count(), pool.feerate_index_size()) << where << ": fee known <=> in the feerate index";
}

struct FakeBroadcaster {
    std::string live_local_daemon_key() const { return {}; }
};

/// Whether `f`, run on its own thread, returns within `limit`. The future
/// is kept in `keep`: clearing it waits for the call.
template <class F>
bool returns_within(F f, std::chrono::milliseconds limit, std::vector<std::future<void>>& keep)
{
    keep.push_back(std::async(std::launch::async, std::move(f)));
    return keep.back().wait_for(limit) == std::future_status::ready;
}

/// A latch a pass waits on inside the hook.
struct Gate {
    std::mutex mu;
    std::condition_variable cv;
    bool entered{false};
    bool open{false};
    void enter_and_wait()
    {
        std::unique_lock<std::mutex> lock(mu);
        entered = true;
        cv.notify_all();
        cv.wait_for(lock, 20s, [&] { return open; });
    }
    bool wait_entered(std::chrono::milliseconds d)
    {
        std::unique_lock<std::mutex> lock(mu);
        return cv.wait_for(lock, d, [&] { return entered; });
    }
    void release()
    {
        {
            std::lock_guard<std::mutex> lock(mu);
            open = true;
        }
        cv.notify_all();
    }
};

/// A full view (anchor 0: built from genesis), DB-backed.
struct FullView {
    TempDb t;
    FullView()
    {
        core::coin::SyncState s;
        s.anchor_height = 0;
        EXPECT_TRUE(t.cache->set_sync_state(s));
        EXPECT_EQ(t.cache->anchor_height(), 0u);
    }
    core::coin::UTXOViewCache& view() { return *t.cache; }
};

core::coin::ScriptVerdict verdict_ok(std::span<const uint8_t>, const std::vector<core::coin::SpentOutput>&, uint32_t)
{
    core::coin::ScriptVerdict v;
    v.ok = true;
    return v;
}

// ─── K1 ──────────────────────────────────────────────────────────────────────

/// A pass blocks in T2 (the hook, before the first lookup); meanwhile a
/// relayed tx's note and the stats JSON take the pool lock and return.
void k1_case(Pass target)
{
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    core::coin::UTXOViewCache view{nullptr};
    view.add_coin(op_of(1), plain_coin(1'000'000));
    view.add_coin(op_of(2), plain_coin(1'000'000));
    const auto a = make_tx({op_of(1)}, {900'000}, 0x61);   // priced: B1 looks it up
    const auto b = make_tx({op_of(2)}, {900'000}, 0x62);   // unpriced: B2 looks it up
    ASSERT_TRUE(pool.add_tx_unchecked(a));
    ASSERT_TRUE(pool.add_tx_unchecked(b));
    pool.set_tx_fee(txid_of(a), 100'000);

    Gate gate;
    Hook hook(pool, [&](Pass p, Point q) {
        if (p == target && q == Point::BeforeLookups)
            gate.enter_and_wait();
    });
    std::thread pass([&] {
        if (target == Pass::Revalidate)
            pool.revalidate_inputs(&view);
        else
            pool.recompute_unknown_fees(&view);
    });
    const bool entered = gate.wait_entered(10s);
    FakeBroadcaster bc;
    const auto other = make_tx({op_of(3)}, {1}, 0x63);
    std::vector<std::future<void>> keep;
    bool relay_ok = false;
    bool stats_ok = false;
    if (entered) {
        relay_ok = returns_within([&] { note_relayed_tx(pool, bc, "peer-a", other); }, 2s, keep);
        stats_ok = returns_within([&] { (void)pool.reject_stats_json(); }, 2s, keep);
    }
    gate.release();
    pass.join();
    keep.clear();
    EXPECT_TRUE(entered) << "the pass never reached its lookups";
    EXPECT_TRUE(relay_ok) << "a relayed tx's note waited for the pass: the pool lock is held across its lookups";
    EXPECT_TRUE(stats_ok) << "the stats JSON waited for the pass: the pool lock is held across its lookups";
    EXPECT_TRUE(pool.contains(txid_of(a)));
    EXPECT_TRUE(priced(pool, a));
    if (target == Pass::Recompute)
        EXPECT_TRUE(priced(pool, b));
    expect_index_matches(pool, "K1");
}

TEST(MempoolUnlockedLookups, K1_RevalidateLooksUpWithoutThePoolLock) { k1_case(Pass::Revalidate); }
TEST(MempoolUnlockedLookups, K1_RecomputeLooksUpWithoutThePoolLock) { k1_case(Pass::Recompute); }

// ─── K1b ─────────────────────────────────────────────────────────────────────

/// Holds the view's unique lock from its own thread on request, as the
/// full set's writer does across a flush.
class ViewHolder {
public:
    explicit ViewHolder(core::coin::UTXOViewCache& view) : m_view(view), m_thread([this] { run(); }) {}
    ~ViewHolder()
    {
        {
            std::lock_guard<std::mutex> lock(m_mu);
            m_stop = true;
        }
        m_cv.notify_all();
        m_thread.join();
    }
    ViewHolder(const ViewHolder&) = delete;
    ViewHolder& operator=(const ViewHolder&) = delete;

    /// Take (true) or release (false) the lock; false if not done in 10 s.
    bool set(bool want)
    {
        std::unique_lock<std::mutex> lock(m_mu);
        m_want = want;
        m_cv.notify_all();
        return m_cv.wait_for(lock, 10s, [&] { return m_held == want; });
    }

private:
    void run()
    {
        std::optional<core::coin::UTXOViewCache::ExclusiveHoldForTest> hold;
        std::unique_lock<std::mutex> lock(m_mu);
        for (;;) {
            m_cv.wait(lock, [&] { return m_stop || m_want != m_held; });
            if (m_stop)
                break;
            const bool want = m_want;
            lock.unlock();
            if (want)
                hold.emplace(m_view);
            else
                hold.reset();
            lock.lock();
            m_held = want;
            m_cv.notify_all();
        }
        hold.reset();
    }

    core::coin::UTXOViewCache& m_view;
    std::mutex m_mu;
    std::condition_variable m_cv;
    bool m_want{false};
    bool m_held{false};
    bool m_stop{false};
    std::thread m_thread;
};

struct K1bResult {
    int stalls{0};                  // the pass stopped while the view was held
    int stalls_holding_pool{0};     // ... and the pool lock was not free meanwhile
    bool finished{false};
};

/// Runs `pass_fn` with the view's unique lock taken before each T1 and
/// each T3 (the hook) and given back before each T2. Whenever the pass
/// makes no progress for 1 s, the pool lock must be free (a relayed tx's
/// note and the stats JSON return within 2 s); then the view is let go.
K1bResult run_k1b(Mempool& pool, core::coin::UTXOViewCache& view, const std::function<void()>& pass_fn)
{
    ViewHolder holder(view);
    std::atomic<bool> give_up{false};
    std::atomic<int> marks{0};
    Hook hook(pool, [&](Pass, Point q) {
        if (!give_up.load()) {
            if (q == Point::BeforeSnapshot || q == Point::BeforeDecide)
                holder.set(true);
            else if (q == Point::BeforeLookups)
                holder.set(false);
        }
        marks.fetch_add(1);
    });
    std::atomic<bool> done{false};
    std::thread pass([&] {
        pass_fn();
        done.store(true);
    });
    K1bResult r;
    FakeBroadcaster bc;
    const auto other = make_tx({op_of(0xee)}, {1}, 0x7e);
    std::vector<std::future<void>> keep;
    const auto deadline = std::chrono::steady_clock::now() + 120s;
    while (!done.load() && std::chrono::steady_clock::now() < deadline) {
        const int seen = marks.load();
        const auto t0 = std::chrono::steady_clock::now();
        while (!done.load() && marks.load() == seen && std::chrono::steady_clock::now() - t0 < 1s)
            std::this_thread::sleep_for(10ms);
        if (done.load() || marks.load() != seen)
            continue;
        ++r.stalls;
        const bool relay_ok = returns_within([&] { note_relayed_tx(pool, bc, "peer-k1b", other); }, 2s, keep);
        const bool stats_ok = returns_within([&] { (void)pool.reject_stats_json(); }, 2s, keep);
        if (!relay_ok || !stats_ok) {
            ++r.stalls_holding_pool;
            give_up.store(true);
        }
        holder.set(false);
    }
    give_up.store(true);
    holder.set(false);
    pass.join();
    keep.clear();
    r.finished = done.load();
    return r;
}

TEST(MempoolUnlockedLookups, K1b_RevalidateNeverWaitsForTheViewUnderThePoolLock)
{
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    core::coin::UTXOViewCache view{nullptr};
    pool.set_utxo(&view);
    view.add_coin(op_of(1), plain_coin(1'000'000));
    view.add_coin(op_of(2), coin_of(1'000'000, TIP - (MATURITY - 1), true));   // immature at the tip
    const auto kept = make_tx({op_of(1)}, {900'000}, 0x61);
    const auto immature = make_tx({op_of(2)}, {900'000}, 0x62);
    const auto stale = make_tx({op_of(3)}, {900'000}, 0x63);                    // its coin is gone
    const auto child = make_tx({out_of(kept, 0)}, {800'000}, 0x64);             // a pool parent's output
    for (const auto* tx : {&kept, &immature, &stale, &child}) {
        ASSERT_TRUE(pool.add_tx_unchecked(*tx));
        pool.set_tx_fee(txid_of(*tx), 1'000);
    }
    const auto r = run_k1b(pool, view, [&] { pool.revalidate_inputs(&view); });
    EXPECT_TRUE(r.finished);
    EXPECT_EQ(r.stalls_holding_pool, 0) << "the pass waited for the view while it held the pool lock";
    EXPECT_EQ(r.stalls, 0) << "revalidate reads nothing from the view outside T2";
    EXPECT_TRUE(pool.contains(txid_of(kept)));
    EXPECT_TRUE(pool.contains(txid_of(child)));
    EXPECT_FALSE(pool.contains(txid_of(stale)));
    EXPECT_FALSE(priced(pool, immature));
    expect_index_matches(pool, "K1b revalidate");
}

TEST(MempoolUnlockedLookups, K1b_RecomputeNeverWaitsForTheViewUnderThePoolLock)
{
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    FullView fv;
    auto& view = fv.view();
    pool.set_utxo(&view);
    pool.set_script_flags([](uint32_t) { return 1u; }, verdict_ok);
    view.add_coin(op_of(1), plain_coin(1'000'000));
    view.add_coin(op_of(2), plain_coin(1'000'000));
    const auto priceable = make_tx({op_of(1)}, {900'000}, 0x61);
    const auto missing = make_tx({op_of(9)}, {900'000}, 0x62);       // parked: no coin, no parent
    const auto negative = make_tx({op_of(2)}, {2'000'000}, 0x63);    // dropped: outputs above inputs
    for (const auto* tx : {&priceable, &missing, &negative})
        ASSERT_TRUE(pool.add_tx_unchecked(*tx));
    const auto r = run_k1b(pool, view, [&] { pool.recompute_unknown_fees(&view); });
    EXPECT_TRUE(r.finished);
    EXPECT_EQ(r.stalls_holding_pool, 0) << "the pass waited for the view while it held the pool lock";
    EXPECT_TRUE(priced(pool, priceable));
    EXPECT_TRUE(pool.is_orphan(txid_of(missing)));
    EXPECT_FALSE(pool.contains(txid_of(negative)));
    EXPECT_FALSE(pool.is_orphan(txid_of(negative)));
    pool.wait_scripts_idle();
    const auto e = pool.get_entry(txid_of(priceable));
    ASSERT_TRUE(e);
    EXPECT_TRUE(e->scripts_ok) << "the check collected at T3 ran";
    expect_index_matches(pool, "K1b recompute");
}

// ─── K2 ──────────────────────────────────────────────────────────────────────

using Key = std::pair<uint256, uint32_t>;

/// A seeded pool and view: view coins (some coinbase near maturity),
/// outpoints in neither, chains of in-pool parents (an output index past
/// the parent's outputs included), fees negative now and then; half the
/// txs priced at the start.
struct Scenario {
    bool full_view{false};
    std::map<Key, core::coin::Coin> coins;
    std::vector<MutableTransaction> txs;   // insertion order, parents first
    std::set<uint256> priced;              // priced before the pass
};

Scenario make_scenario(uint32_t seed, bool full_view)
{
    std::mt19937 rng(seed);
    Scenario s;
    s.full_view = full_view;
    std::vector<Outpoint> fresh;
    for (uint8_t k = 0; k < 14; ++k) {
        const Outpoint op = op_of(k, k % 2, static_cast<uint8_t>(seed));
        core::coin::Coin c = plain_coin(50'000 + static_cast<int64_t>(rng() % 1'000'000));
        if (rng() % 3 == 0) {
            static constexpr uint32_t back[] = {MATURITY - 2, MATURITY - 1, MATURITY, 2 * MATURITY};
            c.coinbase = true;
            c.height = TIP - back[rng() % 4];
        }
        s.coins[{op.txid, op.index}] = c;
        fresh.push_back(op);
    }
    std::shuffle(fresh.begin(), fresh.end(), rng);
    uint8_t absent = 100;
    std::set<Key> used;
    for (uint8_t i = 0; i < 12; ++i) {
        std::vector<Outpoint> ins;
        const int n_in = 1 + static_cast<int>(rng() % 3);
        for (int k = 0; k < n_in; ++k) {
            const uint32_t r = rng() % 100;
            Outpoint op = op_of(absent, 0, static_cast<uint8_t>(seed));
            if (r < 45 && !fresh.empty()) {
                op = fresh.back();
                fresh.pop_back();
            } else if (r >= 60 && i > 0) {
                const auto& parent = s.txs[rng() % s.txs.size()];
                op = Outpoint(txid_of(parent), rng() % 3);   // index 2: past its two outputs
            }
            if (!used.insert({op.txid, op.index}).second)
                op = op_of(absent, 0, static_cast<uint8_t>(seed));
            if (op.txid == op_of(absent, 0, static_cast<uint8_t>(seed)).txid) {
                used.insert({op.txid, op.index});
                ++absent;
            }
            ins.push_back(op);
        }
        std::vector<int64_t> outs;
        for (int k = 0; k < 2; ++k)
            outs.push_back(rng() % 5 == 0 ? 900'000 : 1'000 + static_cast<int64_t>(rng() % 20'000));
        s.txs.push_back(make_tx(ins, outs, static_cast<uint8_t>(0x20 + i * 2)));
        if (rng() % 2 == 0)
            s.priced.insert(txid_of(s.txs.back()));
    }
    return s;
}

/// The pool and view a scenario describes.
struct Built {
    Mempool pool{core::coin::LTC_LIMITS};
    std::unique_ptr<FullView> full;
    std::unique_ptr<core::coin::UTXOViewCache> partial;
    core::coin::UTXOViewCache* view{nullptr};
    explicit Built(const Scenario& s, bool scripts)
    {
        if (s.full_view) {
            full = std::make_unique<FullView>();
            view = &full->view();
        } else {
            partial = std::make_unique<core::coin::UTXOViewCache>(nullptr);
            view = partial.get();
        }
        for (const auto& [k, c] : s.coins)
            view->add_coin(Outpoint(k.first, k.second), c);
        pool.set_tip_height(TIP);
        if (scripts)
            pool.set_script_flags([](uint32_t) { return 1u; }, verdict_ok);
        for (const auto& tx : s.txs) {
            EXPECT_TRUE(pool.add_tx_unchecked(tx));
            if (s.priced.count(txid_of(tx)))
                pool.set_tx_fee(txid_of(tx), 1'000);
        }
    }
};

bool coinbase_immature(const core::coin::Coin& c, uint32_t spend_height)
{
    return c.coinbase && spend_height - c.height < MATURITY;
}

/// The locked revalidate rule: per priced tx, inputs in order, the first
/// that decides wins: a view coin not mature at the tip unprices; an input
/// not in the view evicts unless an in-pool tx has that output.
struct B1Expect {
    std::set<uint256> evicted, unpriced;
};
B1Expect oracle_b1(const Scenario& s)
{
    std::map<uint256, const MutableTransaction*> pool;
    for (const auto& tx : s.txs)
        pool[txid_of(tx)] = &tx;
    B1Expect out;
    for (const auto& tx : s.txs) {
        const uint256 t = txid_of(tx);
        if (!s.priced.count(t))
            continue;
        for (const auto& in : tx.vin) {
            auto c = s.coins.find({in.prevout.hash, in.prevout.index});
            if (c == s.coins.end()) {
                auto p = pool.find(in.prevout.hash);
                if (p != pool.end() && in.prevout.index < p->second->vout.size())
                    continue;
                out.evicted.insert(t);
                break;
            }
            if (coinbase_immature(c->second, TIP)) {
                out.unpriced.insert(t);
                break;
            }
        }
    }
    return out;
}

/// The locked recompute rule: per unpriced tx, a price (view coins mature
/// at the tip, in-pool parents' outputs, outputs not above inputs); else,
/// with a full view, the inputs at the next height: a coin immature there
/// or outputs above inputs drop it, an input in neither parks it, else it
/// stays unknown. Then a script check for every tx left whose every input
/// is a view coin or a left in-pool parent's output.
struct B2Expect {
    std::map<uint256, uint64_t> fee;
    std::set<uint256> parked, dropped, unknown, checked;
};
B2Expect oracle_b2(const Scenario& s)
{
    std::map<uint256, const MutableTransaction*> pool;
    for (const auto& tx : s.txs)
        pool[txid_of(tx)] = &tx;
    auto parent_value = [&](const std::map<uint256, const MutableTransaction*>& in_pool,
                            const TxIn& in) -> std::optional<int64_t> {
        auto p = in_pool.find(in.prevout.hash);
        if (p == in_pool.end() || in.prevout.index >= p->second->vout.size())
            return std::nullopt;
        return p->second->vout[in.prevout.index].value;
    };
    B2Expect out;
    for (const auto& tx : s.txs) {
        const uint256 t = txid_of(tx);
        if (s.priced.count(t))
            continue;
        int64_t value_out = 0;
        for (const auto& o : tx.vout)
            value_out += o.value;
        int64_t value_in = 0;
        bool ok = true;
        for (const auto& in : tx.vin) {
            auto c = s.coins.find({in.prevout.hash, in.prevout.index});
            if (c != s.coins.end()) {
                if (coinbase_immature(c->second, TIP)) {
                    ok = false;
                    break;
                }
                value_in += c->second.value;
            } else if (const auto v = parent_value(pool, in)) {
                value_in += *v;
            } else {
                ok = false;
                break;
            }
        }
        if (ok && value_in >= value_out) {
            out.fee[t] = static_cast<uint64_t>(value_in - value_out);
            continue;
        }
        if (!s.full_view) {
            out.unknown.insert(t);
            continue;
        }
        bool invalid = false;
        bool missing = false;
        value_in = 0;
        for (const auto& in : tx.vin) {
            auto c = s.coins.find({in.prevout.hash, in.prevout.index});
            if (c != s.coins.end()) {
                if (coinbase_immature(c->second, TIP + 1)) {
                    invalid = true;
                    break;
                }
                value_in += c->second.value;
            } else if (const auto v = parent_value(pool, in)) {
                value_in += *v;
            } else {
                missing = true;
            }
        }
        if (invalid)
            out.dropped.insert(t);
        else if (missing)
            out.parked.insert(t);
        else if (value_in < value_out)
            out.dropped.insert(t);
        else
            out.unknown.insert(t);
    }
    std::map<uint256, const MutableTransaction*> left;
    for (const auto& [t, tx] : pool)
        if (!out.parked.count(t) && !out.dropped.count(t))
            left[t] = tx;
    for (const auto& [t, tx] : left) {
        const bool all = std::all_of(tx->vin.begin(), tx->vin.end(), [&](const TxIn& in) {
            return s.coins.count({in.prevout.hash, in.prevout.index}) || parent_value(left, in).has_value();
        });
        if (all)
            out.checked.insert(t);
    }
    return out;
}

TEST(MempoolUnlockedLookups, K2_RevalidateEqualsTheLockedRule)
{
    int evicted = 0;
    int unpriced = 0;
    for (uint32_t seed = 1; seed <= 80; ++seed) {
        const Scenario s = make_scenario(seed, seed % 2 == 0);
        const B1Expect want = oracle_b1(s);
        Built b(s, false);
        const int n = b.pool.revalidate_inputs(b.view);
        SCOPED_TRACE("seed " + std::to_string(seed));
        EXPECT_EQ(n, static_cast<int>(want.evicted.size()));
        for (const auto& tx : s.txs) {
            const uint256 t = txid_of(tx);
            EXPECT_EQ(b.pool.contains(t), !want.evicted.count(t));
            const bool still_priced = s.priced.count(t) && !want.evicted.count(t) && !want.unpriced.count(t);
            EXPECT_EQ(priced(b.pool, tx), still_priced);
        }
        expect_index_matches(b.pool, "K2 revalidate");
        evicted += static_cast<int>(want.evicted.size());
        unpriced += static_cast<int>(want.unpriced.size());
    }
    EXPECT_GT(evicted, 10) << "the seeds evict";
    EXPECT_GT(unpriced, 2) << "the seeds unprice";
}

TEST(MempoolUnlockedLookups, K2_RecomputeEqualsTheLockedRule)
{
    size_t priced_n = 0, parked_n = 0, dropped_n = 0, unknown_n = 0, checked_n = 0;
    for (uint32_t seed = 1; seed <= 80; ++seed) {
        const Scenario s = make_scenario(seed, seed % 2 == 0);
        const B2Expect want = oracle_b2(s);
        Built b(s, true);
        const int n = b.pool.recompute_unknown_fees(b.view);
        b.pool.wait_scripts_idle();
        SCOPED_TRACE("seed " + std::to_string(seed) + (s.full_view ? " full" : " partial"));
        EXPECT_EQ(n, static_cast<int>(want.fee.size()));
        for (const auto& tx : s.txs) {
            const uint256 t = txid_of(tx);
            const auto e = b.pool.get_entry(t);
            const bool gone = want.parked.count(t) || want.dropped.count(t);
            ASSERT_EQ(e.has_value(), !gone);
            EXPECT_EQ(b.pool.is_orphan(t), want.parked.count(t) > 0);
            if (!e)
                continue;
            if (s.priced.count(t)) {
                EXPECT_TRUE(e->fee_known);
            } else if (want.fee.count(t)) {
                EXPECT_TRUE(e->fee_known);
                EXPECT_EQ(e->fee, want.fee.at(t));
            } else {
                EXPECT_FALSE(e->fee_known);
            }
            EXPECT_EQ(e->scripts_ok, want.checked.count(t) > 0);
        }
        expect_index_matches(b.pool, "K2 recompute");
        priced_n += want.fee.size();
        parked_n += want.parked.size();
        dropped_n += want.dropped.size();
        unknown_n += want.unknown.size();
        checked_n += want.checked.size();
    }
    // The seeds reach every outcome.
    EXPECT_GT(priced_n, 10u);
    EXPECT_GT(parked_n, 5u);
    EXPECT_GT(dropped_n, 2u);
    EXPECT_GT(unknown_n, 5u);
    EXPECT_GT(checked_n, 10u);
}

// ─── K3 ──────────────────────────────────────────────────────────────────────

TEST(MempoolUnlockedLookups, K3_AnEntryRemovedDuringTheLookupsIsNotActedOn)
{
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    core::coin::UTXOViewCache view{nullptr};
    const auto e = make_tx({op_of(7)}, {900'000}, 0x61);   // its coin is gone: B1 would evict it
    ASSERT_TRUE(pool.add_tx_unchecked(e));
    pool.set_tx_fee(txid_of(e), 1'000);
    Hook hook(pool, [&](Pass p, Point q) {
        if (p == Pass::Revalidate && q == Point::BeforeLookups)
            pool.remove_tx(txid_of(e));
    });
    EXPECT_EQ(pool.revalidate_inputs(&view), 0) << "a removed entry is not counted";
    EXPECT_FALSE(pool.contains(txid_of(e)));
    expect_index_matches(pool, "K3");
}

TEST(MempoolUnlockedLookups, K3_ASameTxidCopyAdmittedDuringTheLookupsIsNotActedOn)
{
    // E spends P:0; P left the pool for a block the view does not hold.
    // During T2, E leaves and E' (same txid, another witness) comes in,
    // priced against a newer view. T3 must leave E' as it is.
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    core::coin::UTXOViewCache view{nullptr};
    const auto e = make_tx({op_of(8)}, {900'000}, 0x61);
    auto e2 = e;
    e2.vin[0].scriptWitness.stack = {{0x01, 0x02, 0x03}};
    ASSERT_EQ(txid_of(e), txid_of(e2));
    ASSERT_NE(compute_wtxid(e), compute_wtxid(e2));
    ASSERT_TRUE(pool.add_tx_unchecked(e));
    pool.set_tx_fee(txid_of(e), 1'000);
    const uint64_t g_before = pool.get_entry(txid_of(e))->generation;
    Hook hook(pool, [&](Pass p, Point q) {
        if (p == Pass::Revalidate && q == Point::BeforeLookups) {
            pool.remove_tx(txid_of(e));
            ASSERT_TRUE(pool.add_tx_unchecked(e2));
            pool.set_tx_fee(txid_of(e2), 2'000);
        }
    });
    EXPECT_EQ(pool.revalidate_inputs(&view), 0);
    const auto now = pool.get_entry(txid_of(e));
    ASSERT_TRUE(now) << "E' was acted on as the entry T1 copied";
    EXPECT_NE(now->generation, g_before);
    EXPECT_EQ(now->wtxid, compute_wtxid(e2));
    EXPECT_TRUE(now->fee_known);
    expect_index_matches(pool, "K3 E'");
}

// ─── K4 ──────────────────────────────────────────────────────────────────────

/// P (in the pool, spending a view coin) and its child E. During T2 a
/// block confirming P cleans the pool; the view does not hold it yet.
struct ParentLeaves {
    Mempool pool{core::coin::LTC_LIMITS};
    std::unique_ptr<FullView> fv = std::make_unique<FullView>();
    core::coin::UTXOViewCache& view = fv->view();
    MutableTransaction p = make_tx({op_of(5)}, {900'000, 50'000}, 0x51);
    MutableTransaction e = make_tx({out_of(p, 0)}, {800'000}, 0x53);
    BlockType block = make_block(uint256(), TIP + 1, 0x55, {p});
    ParentLeaves(bool child_priced)
    {
        pool.set_tip_height(TIP);
        view.add_coin(op_of(5), plain_coin(1'000'000));
        EXPECT_TRUE(pool.add_tx_unchecked(p));
        pool.set_tx_fee(txid_of(p), 50'000);
        EXPECT_TRUE(pool.add_tx_unchecked(e));
        if (child_priced)
            pool.set_tx_fee(txid_of(e), 100'000);
    }
    /// The block's outputs in the view (the full set connected it).
    void connect()
    {
        view.spend_coin(op_of(5));
        view.add_coin(out_of(p, 0), coin_of(900'000, TIP + 1, false));
        view.add_coin(out_of(p, 1), coin_of(50'000, TIP + 1, false));
    }
};

TEST(MempoolUnlockedLookups, K4_RevalidateKeepsAChildWhoseParentLeftDuringTheLookups)
{
    ParentLeaves f(/*child_priced=*/true);
    Calls calls;
    Hook hook(f.pool, [&](Pass p, Point q) {
        calls.add(p, q);
        if (p == Pass::Revalidate && q == Point::BeforeLookups && calls.get(p, q) == 1)
            f.pool.remove_for_block(f.block);
    });
    EXPECT_EQ(f.pool.revalidate_inputs(&f.view), 0);
    EXPECT_EQ(calls.get(Pass::Revalidate, Point::BeforeSnapshot), 1) << "the view did not move";
    EXPECT_FALSE(f.pool.contains(txid_of(f.p)));
    EXPECT_TRUE(f.pool.contains(txid_of(f.e))) << "the child of a parent its block confirmed was evicted";
    EXPECT_TRUE(priced(f.pool, f.e));
    expect_index_matches(f.pool, "K4 revalidate");
}

TEST(MempoolUnlockedLookups, K4_RecomputeLeavesAChildWhoseParentLeftDuringTheLookupsUndecided)
{
    ParentLeaves f(/*child_priced=*/false);
    Hook hook(f.pool, [&](Pass p, Point q) {
        if (p == Pass::Recompute && q == Point::BeforeLookups)
            f.pool.remove_for_block(f.block);
    });
    EXPECT_EQ(f.pool.recompute_unknown_fees(&f.view), 0);
    EXPECT_FALSE(f.pool.is_orphan(txid_of(f.e))) << "the child of a parent its block confirmed was parked";
    EXPECT_TRUE(f.pool.contains(txid_of(f.e)));
    EXPECT_FALSE(priced(f.pool, f.e));
    expect_index_matches(f.pool, "K4 recompute");
    // The block's own pass, once the view holds it, prices the child.
    f.pool.set_lookup_hook_for_test(nullptr);
    f.connect();
    EXPECT_EQ(f.pool.recompute_unknown_fees(&f.view), 1);
    EXPECT_TRUE(priced(f.pool, f.e));
}

TEST(MempoolUnlockedLookups, K4_TheViewTakesTheBlockThenThePoolDropsTheParent)
{
    ParentLeaves f(/*child_priced=*/true);
    Calls calls;
    Hook hook(f.pool, [&](Pass p, Point q) {
        calls.add(p, q);
        if (p == Pass::Revalidate && q == Point::BeforeLookups && calls.get(p, q) == 1) {
            f.connect();
            f.pool.remove_for_block(f.block);
        }
    });
    EXPECT_EQ(f.pool.revalidate_inputs(&f.view), 0);
    EXPECT_EQ(calls.get(Pass::Revalidate, Point::BeforeSnapshot), 2) << "the view moved: one re-run";
    EXPECT_EQ(f.pool.lookups_view_moved(), 0u);
    EXPECT_TRUE(f.pool.contains(txid_of(f.e)));
    EXPECT_TRUE(priced(f.pool, f.e));
    expect_index_matches(f.pool, "K4 companion");
}

// ─── K5 / K5a / K5b ──────────────────────────────────────────────────────────

/// E priced, spending coin c1 of the view.
struct OneSpend {
    Mempool pool{core::coin::LTC_LIMITS};
    core::coin::UTXOViewCache view{nullptr};
    MutableTransaction e = make_tx({op_of(1), op_of(2)}, {1'500'000}, 0x61);
    explicit OneSpend(bool priced_e)
    {
        pool.set_tip_height(TIP);
        view.add_coin(op_of(1), plain_coin(1'000'000));
        view.add_coin(op_of(2), plain_coin(1'000'000));
        EXPECT_TRUE(pool.add_tx_unchecked(e));
        if (priced_e)
            pool.set_tx_fee(txid_of(e), 500'000);
    }
};

TEST(MempoolUnlockedLookups, K5_AViewMoveDuringTheLookupsReRunsOnceFromTheNewView)
{
    OneSpend f(true);
    Calls calls;
    Hook hook(f.pool, [&](Pass p, Point q) {
        calls.add(p, q);
        if (p == Pass::Revalidate && q == Point::BeforeLookups && calls.get(p, q) == 1)
            f.view.spend_coin(op_of(1));   // a block spent it
    });
    EXPECT_EQ(f.pool.revalidate_inputs(&f.view), 1);
    EXPECT_EQ(calls.get(Pass::Revalidate, Point::BeforeSnapshot), 2) << "one re-run";
    EXPECT_EQ(f.pool.lookups_view_moved(), 0u);
    EXPECT_FALSE(f.pool.contains(txid_of(f.e)));
    expect_index_matches(f.pool, "K5");
}

TEST(MempoolUnlockedLookups, K5_AViewMovingOnBothRunsSkipsTheRound)
{
    OneSpend f(true);
    Calls calls;
    Hook hook(f.pool, [&](Pass p, Point q) {
        const int n = calls.add(p, q);
        if (p == Pass::Revalidate && q == Point::BeforeLookups) {
            if (n % 2 == 1)
                f.view.spend_coin(op_of(1));
            else
                f.view.add_coin(op_of(1), plain_coin(1'000'000));
        }
    });
    EXPECT_EQ(f.pool.revalidate_inputs(&f.view), 0);
    EXPECT_EQ(calls.get(Pass::Revalidate, Point::BeforeSnapshot), 2);
    EXPECT_EQ(calls.get(Pass::Revalidate, Point::BeforeDecide), 0) << "no T3 for a skipped round";
    EXPECT_EQ(f.pool.lookups_view_moved(), 1u);
    EXPECT_EQ(f.pool.reject_stats_json()["lookups_view_moved"].get<uint64_t>(), 1u);
    EXPECT_TRUE(f.pool.contains(txid_of(f.e))) << "the pool is unchanged";
    EXPECT_TRUE(priced(f.pool, f.e));
    expect_index_matches(f.pool, "K5 skip");
}

TEST(MempoolUnlockedLookups, K5_RecomputeSkipsARoundTheViewMovedUnderTwice)
{
    OneSpend f(false);
    Calls calls;
    Hook hook(f.pool, [&](Pass p, Point q) {
        const int n = calls.add(p, q);
        if (p == Pass::Recompute && q == Point::BeforeLookups) {
            if (n % 2 == 1)
                f.view.add_coin(op_of(9), plain_coin(1));
            else
                f.view.spend_coin(op_of(9));
        }
    });
    EXPECT_EQ(f.pool.recompute_unknown_fees(&f.view), 0);
    EXPECT_EQ(f.pool.lookups_view_moved(), 1u);
    EXPECT_FALSE(priced(f.pool, f.e)) << "nothing decided in a skipped round";
    EXPECT_TRUE(f.pool.contains(txid_of(f.e)));
    expect_index_matches(f.pool, "K5 recompute skip");
}

TEST(MempoolUnlockedLookups, K5a_AViewMoveBeforeTheSnapshotReRuns)
{
    // Between the first stamp read and T1: a block spends c1 and the pool
    // has not seen it. The stamp moves, so T1-T2 run again.
    OneSpend f(true);
    Calls calls;
    Hook hook(f.pool, [&](Pass p, Point q) {
        calls.add(p, q);
        if (p == Pass::Revalidate && q == Point::BeforeSnapshot && calls.get(p, q) == 1)
            f.view.spend_coin(op_of(1));
    });
    EXPECT_EQ(f.pool.revalidate_inputs(&f.view), 1);
    EXPECT_EQ(calls.get(Pass::Revalidate, Point::BeforeSnapshot), 2) << "the stamp read before T1 saw no move";
    EXPECT_FALSE(f.pool.contains(txid_of(f.e)));
    expect_index_matches(f.pool, "K5a");
}

TEST(MempoolUnlockedLookups, K5b_AViewMoveAfterTheFirstLookupReRuns)
{
    // After c1 was looked up (present), a block spends it. The re-run sees
    // it spent; a pass that trusted the first read would keep E.
    OneSpend f(true);
    Calls calls;
    Hook hook(f.pool, [&](Pass p, Point q) {
        calls.add(p, q);
        if (p == Pass::Revalidate && q == Point::AfterFirstLookup && calls.get(p, q) == 1)
            f.view.spend_coin(op_of(1));
    });
    EXPECT_EQ(f.pool.revalidate_inputs(&f.view), 1);
    EXPECT_EQ(calls.get(Pass::Revalidate, Point::BeforeSnapshot), 2);
    EXPECT_FALSE(f.pool.contains(txid_of(f.e))) << "decided from a lookup the view moved under";
    expect_index_matches(f.pool, "K5b");
}

// ─── K6 / K6b ────────────────────────────────────────────────────────────────

TEST(MempoolUnlockedLookups, K6a_AnEntryPricedAfterTheSnapshotIsNotRevalidated)
{
    // X is unpriced at T1 and its coin is not in the view; priced during
    // T2, it was never looked up: nothing about it is decided.
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    core::coin::UTXOViewCache view{nullptr};
    view.add_coin(op_of(1), plain_coin(1'000'000));
    const auto a = make_tx({op_of(1)}, {900'000}, 0x61);
    const auto x = make_tx({op_of(4)}, {900'000}, 0x62);
    ASSERT_TRUE(pool.add_tx_unchecked(a));
    ASSERT_TRUE(pool.add_tx_unchecked(x));
    pool.set_tx_fee(txid_of(a), 1'000);
    Hook hook(pool, [&](Pass p, Point q) {
        if (p == Pass::Revalidate && q == Point::BeforeLookups)
            pool.set_tx_fee(txid_of(x), 1'000);
    });
    EXPECT_EQ(pool.revalidate_inputs(&view), 0);
    EXPECT_TRUE(pool.contains(txid_of(x))) << "an entry T2 never looked up was evicted";
    EXPECT_TRUE(priced(pool, x));
    expect_index_matches(pool, "K6a");
}

TEST(MempoolUnlockedLookups, K6b_AnEntryUnpricedAfterTheSnapshotIsNotRecomputed)
{
    // Full view. Y is priced at T1 (so T2 never looks its coin up), then
    // every entry is quarantined during T2 (a view adopted). Y's coin is
    // in the view: parking it as an orphan would be wrong.
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    FullView fv;
    auto& view = fv.view();
    view.add_coin(op_of(1), plain_coin(1'000'000));
    view.add_coin(op_of(2), plain_coin(1'000'000));
    const auto y = make_tx({op_of(1)}, {900'000}, 0x61);
    const auto z = make_tx({op_of(2)}, {900'000}, 0x62);
    ASSERT_TRUE(pool.add_tx_unchecked(y));
    ASSERT_TRUE(pool.add_tx_unchecked(z));
    pool.set_tx_fee(txid_of(y), 1'000);
    Hook hook(pool, [&](Pass p, Point q) {
        if (p == Pass::Recompute && q == Point::BeforeLookups)
            pool.requarantine_all();
    });
    EXPECT_EQ(pool.recompute_unknown_fees(&view), 1) << "z, copied at T1, is priced";
    EXPECT_TRUE(priced(pool, z));
    EXPECT_FALSE(pool.is_orphan(txid_of(y))) << "an entry T2 never looked up was parked";
    EXPECT_TRUE(pool.contains(txid_of(y)));
    EXPECT_FALSE(priced(pool, y));
    expect_index_matches(pool, "K6b");
    // The next pass prices it.
    pool.set_lookup_hook_for_test(nullptr);
    EXPECT_EQ(pool.recompute_unknown_fees(&view), 1);
    EXPECT_TRUE(priced(pool, y));
    expect_index_matches(pool, "K6b next");
}

TEST(MempoolUnlockedLookups, K6c_AnEvaluationThatNeedsACoinNotLookedUpIsUndecided)
{
    // Partial view. C spends A:0 (A not in the pool, A:0 not in the view)
    // and B:0 (B in the pool). T2 stops at A:0, so B:0 is not looked up.
    // During T2, A enters the pool: at T3, C's price reads B:0, which T2
    // never looked up. C stays unpriced this round.
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    core::coin::UTXOViewCache view{nullptr};
    view.add_coin(op_of(1), plain_coin(1'000'000));
    view.add_coin(op_of(2), plain_coin(1'000'000));
    const auto a = make_tx({op_of(1)}, {900'000}, 0x61);
    const auto b = make_tx({op_of(2)}, {900'000}, 0x62);
    const auto c = make_tx({out_of(a, 0), out_of(b, 0)}, {1'500'000}, 0x63);
    ASSERT_TRUE(pool.add_tx_unchecked(b));
    pool.set_tx_fee(txid_of(b), 100'000);
    ASSERT_TRUE(pool.add_tx_unchecked(c));
    Hook hook(pool, [&](Pass p, Point q) {
        if (p == Pass::Recompute && q == Point::BeforeLookups)
            EXPECT_TRUE(pool.add_tx_unchecked(a));
    });
    pool.recompute_unknown_fees(&view);
    EXPECT_TRUE(pool.contains(txid_of(c)));
    EXPECT_FALSE(priced(pool, c)) << "priced from a coin T2 never looked up";
    expect_index_matches(pool, "K6c");
    // The next pass looks both up and prices it.
    pool.set_lookup_hook_for_test(nullptr);
    pool.recompute_unknown_fees(&view);
    EXPECT_TRUE(priced(pool, c));
    expect_index_matches(pool, "K6c next");
}

TEST(MempoolUnlockedLookups, K6b_AdoptDuringTheLookupsKeepsTheIndexInStep)
{
    // A view adopted while a pass is in T2: every entry is quarantined.
    // A CPFP child whose inputs all come from pool parents must not be
    // left priced outside the feerate index.
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    core::coin::UTXOViewCache view{nullptr};
    view.add_coin(op_of(1), plain_coin(1'000'000));
    view.add_coin(op_of(2), plain_coin(1'000'000));
    const auto p1 = make_tx({op_of(1)}, {900'000}, 0x61);
    const auto p2 = make_tx({op_of(2)}, {900'000}, 0x62);
    const auto child = make_tx({out_of(p1, 0), out_of(p2, 0)}, {1'700'000}, 0x63);
    const auto loose = make_tx({op_of(3)}, {1}, 0x64);   // unpriced: the pass has work
    for (const auto* tx : {&p1, &p2, &child, &loose})
        ASSERT_TRUE(pool.add_tx_unchecked(*tx));
    pool.set_tx_fee(txid_of(p1), 100'000);
    pool.set_tx_fee(txid_of(p2), 100'000);
    pool.set_tx_fee(txid_of(child), 100'000);
    Hook hook(pool, [&](Pass p, Point q) {
        if (p == Pass::Recompute && q == Point::BeforeLookups)
            pool.requarantine_all();
    });
    pool.recompute_unknown_fees(&view);
    expect_index_matches(pool, "K6b adopt");
    EXPECT_FALSE(priced(pool, child));
    pool.set_lookup_hook_for_test(nullptr);
    pool.recompute_unknown_fees(&view);
    EXPECT_TRUE(priced(pool, child));
    expect_index_matches(pool, "K6b adopt next");
}

// ─── Orphans ─────────────────────────────────────────────────────────────────

TEST(MempoolUnlockedLookups, RetryOrphansLooksUpWithoutThePoolLockAndAdmits)
{
    // Full view: an unpriced tx whose coin is in neither is parked; once a
    // block puts the coin in the view, the next pass takes it back.
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    FullView fv;
    auto& view = fv.view();
    pool.set_utxo(&view);
    const auto o = make_tx({op_of(6)}, {900'000}, 0x61);
    ASSERT_TRUE(pool.add_tx_unchecked(o));
    pool.recompute_unknown_fees(&view);
    ASSERT_TRUE(pool.is_orphan(txid_of(o)));
    view.add_coin(op_of(6), plain_coin(1'000'000));
    Gate gate;
    Hook hook(pool, [&](Pass p, Point q) {
        if (p == Pass::RetryOrphans && q == Point::BeforeLookups)
            gate.enter_and_wait();
    });
    std::thread pass([&] { pool.recompute_unknown_fees(&view); });
    const bool entered = gate.wait_entered(10s);
    std::vector<std::future<void>> keep;
    const bool stats_ok = entered && returns_within([&] { (void)pool.reject_stats_json(); }, 2s, keep);
    gate.release();
    pass.join();
    keep.clear();
    EXPECT_TRUE(entered);
    EXPECT_TRUE(stats_ok) << "the pool lock is held across the orphans' lookups";
    EXPECT_FALSE(pool.is_orphan(txid_of(o)));
    EXPECT_TRUE(priced(pool, o));
    expect_index_matches(pool, "orphans");
}

} // namespace
