// SPDX-License-Identifier: AGPL-3.0-or-later
//
// bip110_found_block_kat.cpp -- (24) of bip110_m3_serving_kat: a block solved by
// a share of the pool (stratum/found_block_relay.hpp).
//
// Real bip110::pool::Node objects, each with its own share store, header chain,
// io thread and work source, wired as main_bip110 wires them; the relay and the
// record are recording fakes. A share crosses to another node as its serialized
// bytes, through processing_shares and think().
//
//   [24a] the header chain's two found-block answers: the bits after a recent
//         parent and that parent's median time past;
//   [24b] the marks: separate for relay and record, kept as long as the hook can
//         still fire for a block of that height, one relay and one record per
//         block whatever comes first; the hook fires at the network's bits only,
//         and the refusals' log is throttled;
//   [24c] a node's own block: one relay and one record in total, from the
//         submit; the hook adds none;
//   [24d] a peer's share that solves a block: one relay, of the very bytes the
//         finder submitted, on the io thread, and one record; the same for a
//         share that builds on another one;
//   [24e] a submit that reached no peer: the hook relays the block, once, after
//         the submit has returned; still one record;
//   [24f] a verified share at each header rule: relayed and recorded only when
//         it keeps the rule; marked as a block's solution only at the network's
//         bits; with transactions the share does not name: recorded, not
//         relayed; a parent that arrives after the share: nothing; no median
//         time past known: relayed, with one warning;
//   [24g] a share that meets the share target only: nothing;
//   [24h] the hook taken off: nothing;
//   [24i] main_bip110 binds the hook, before the first peer is dialed, and
//         takes it off after the io loop; both won-block paths share the sinks.

#include <impl/bip110/coin/block_body_check.hpp>
#include <impl/bip110/coin/header_chain.hpp>
#include <impl/bip110/params.hpp>
#include <impl/bip110/pool/config_pool.hpp>
#include <impl/bip110/pool/node.hpp>
#include <impl/bip110/pool/share_tracker.hpp>
#include <impl/bip110/stratum/found_block_relay.hpp>
#include <impl/bip110/stratum/sharechain_wiring.hpp>
#include <impl/bip110/stratum/work_source.hpp>
#include <core/filesystem.hpp>
#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/stratum_types.hpp>
#include <core/target_utils.hpp>
#include <core/test/log_record_capture.hpp>
#include <core/uint256.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifndef BIP110_STALE_KAT_SRC
#error "BIP110_STALE_KAT_SRC must be defined by CMake to the path of src"
#endif

namespace {

namespace bs = bip110::stratum;
namespace bp = bip110::pool;
namespace bc = bip110::coin;

int fails = 0;
void expect(const std::string& what, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "ok" : "FAIL", what.c_str());
    if (!ok) ++fails;
}

using Bytes = std::vector<unsigned char>;

constexpr uint32_t kEasyBits = 0x207fffff;

// A chain on the regtest genesis: BLAKE2b from height 1, every block at
// `pow_limit`.
bc::BTCChainParams chain_params(const char* pow_limit)
{
    bc::BTCChainParams p = bc::BTCChainParams::regtest();
    p.pow_limit.SetHex(pow_limit);
    p.blake2b_height = 1;
    return p;
}
const char* const kEasyLimit = "7fffff0000000000000000000000000000000000000000000000000000000000";
const char* const kHardLimit = "00000000ffff0000000000000000000000000000000000000000000000000000";

// A chain rooted at a block of height 100 whose header is not held. Its bits
// follow the parent's, as on the fork's network: no minimum-difficulty rule.
bc::BTCChainParams rooted_params()
{
    bc::BTCChainParams p = chain_params(kEasyLimit);
    p.allow_min_difficulty = false;
    p.fast_start_checkpoint = bc::BTCChainParams::Checkpoint{100, uint256(100), std::nullopt};
    return p;
}

// The next block of `chain` on `prev`, at `time`, added. Null: not accepted.
uint256 add_block(bc::HeaderChain& chain, const uint256& prev, uint32_t time, uint32_t bits = kEasyBits)
{
    const auto parent = chain.get_header(prev);
    if (!parent) return uint256();
    bc::BlockHeaderType h;
    h.m_version        = 0xA0000000u;
    h.m_previous_block = prev;
    h.m_merkle_root    = Hash(std::span<const unsigned char>(prev.data(), 32));
    h.m_timestamp      = time;
    h.m_bits           = bits;
    h.m_txcount        = 1;
    h.m_height         = static_cast<int32_t>(parent->height + 1);
    while (!bc::check_pow(bc::block_hash(h), h.m_bits, chain.params().pow_limit))
        ++h.m_nonce;
    return chain.add_header(h) ? bc::block_hash(h) : uint256();
}

// `n` blocks on the tip, `step` seconds apart, the last one at `last`.
std::vector<uint256> add_blocks(bc::HeaderChain& chain, int n, uint32_t last, uint32_t step = 600)
{
    std::vector<uint256> out;
    uint256 prev = chain.tip()->block_hash;
    for (int i = 0; i < n; ++i) {
        prev = add_block(chain, prev, last - static_cast<uint32_t>(n - 1 - i) * step);
        out.push_back(prev);
    }
    return out;
}

void header_chain_answers()
{
    std::printf("(24a) the bits after a recent parent, and its median time past\n");
    const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
    bc::HeaderChain chain(chain_params(kEasyLimit));
    expect("[24a] init", chain.init());
    const uint256 genesis = chain.tip()->block_hash;
    const auto b = add_blocks(chain, 12, now);
    expect("[24a] 12 blocks", chain.height() == 12 && !b.back().IsNull());

    expect("[24a] the tip: its bits", chain.expected_bits_after(b[11], now, 6) == kEasyBits);
    expect("[24a] 6 blocks below the tip: its bits", chain.expected_bits_after(b[5], now, 6) == kEasyBits);
    expect("[24a] 7 blocks below the tip: no answer", !chain.expected_bits_after(b[4], now, 6));
    expect("[24a] 7 below, without a limit: its bits", chain.expected_bits_after(b[4], now) == kEasyBits);
    expect("[24a] an unknown parent: no answer", !chain.expected_bits_after(uint256(77), now, 6));
    expect("[24a] a time outside 32 bits: no answer",
           !chain.expected_bits_after(b[11], -1, 6) && !chain.expected_bits_after(b[11], int64_t{1} << 32, 6));

    // The sibling of the tip: a block of a side branch that leaves the best
    // chain one block below the tip.
    const uint256 side = add_block(chain, b[10], now - 10);
    const uint256 tip = chain.tip()->block_hash;
    const uint256 off = tip == side ? b[11] : side;
    expect("[24a] a recent side branch: its bits", !side.IsNull() && chain.expected_bits_after(off, now, 6) == kEasyBits);

    // A branch from height 4 up to height 9: its last block is 3 below the tip,
    // the block it leaves the best chain at is 8 below.
    uint256 branch = b[3];
    for (uint32_t i = 1; i <= 5; ++i)
        branch = add_block(chain, branch, now - 8 * 600 + i * 60);
    expect("[24a] a side branch that leaves the best chain 8 below the tip: no answer",
           chain.get_header(branch) && chain.get_header(branch)->height == 9 && chain.height() == 12
               && !chain.expected_bits_after(branch, now, 6)
               && chain.expected_bits_after(branch, now, 8) == kEasyBits);

    // 11 headers, the 6th in order of time: b[1]..b[11] -> b[6].
    expect("[24a] the median of 11 headers", chain.median_time_past_of(b[11], 6) == int64_t{now} - 5 * 600);
    // Fewer than 11 down to genesis: b[0], genesis -> the later one of the two.
    expect("[24a] at height 1: over 2 headers", chain.median_time_past_of(b[0]) == int64_t{now} - 11 * 600);
    expect("[24a] genesis: its own time", chain.median_time_past_of(genesis) == int64_t{1296688602});
    expect("[24a] too deep, or unknown: no median",
           !chain.median_time_past_of(b[4], 6) && !chain.median_time_past_of(uint256(77)));

    bc::HeaderChain from(rooted_params());
    expect("[24a] rooted init", from.init() && from.height() == 100);
    expect("[24a] on a root without its header: no bits", !from.expected_bits_after(uint256(100), now, 6));
    const uint256 r1 = add_block(from, uint256(100), now - 600);
    const uint256 r2 = add_block(from, r1, now);
    expect("[24a] two blocks above it: bits, no median",
           !r2.IsNull() && from.expected_bits_after(r2, now + 1, 6) == kEasyBits && !from.median_time_past_of(r2));

    // The root as the last of the 11 headers: no median. One block later the 11
    // are all held: heights 101 to 111, the 6th in order of time.
    bc::HeaderChain eleven(rooted_params());
    expect("[24a] a third rooted init", eleven.init());
    const auto e = add_blocks(eleven, 11, now);
    expect("[24a] the root as the 11th header: no median",
           !e.back().IsNull() && !eleven.median_time_past_of(e[9]));
    expect("[24a] 11 headers above the root: their median",
           !e.back().IsNull() && eleven.median_time_past_of(e[10]) == int64_t{now} - 5 * 600);

    // The minimum-difficulty rule walks back over blocks at the limit, here
    // down to the root.
    bc::BTCChainParams walk = rooted_params();
    walk.allow_min_difficulty = true;
    bc::HeaderChain back(walk);
    expect("[24a] a second rooted init", back.init());
    const uint256 w1 = add_block(back, uint256(100), now - 600);
    expect("[24a] a rule that reads the root without its header: no bits",
           !w1.IsNull() && !back.expected_bits_after(w1, now, 6));

    // A window of 4 blocks that opens at the root (height 100, its header
    // held) and closes at height 103, 3 minutes later: a quarter of the target.
    constexpr uint32_t kWindowBits = 0x1f07ffff;
    bc::BlockHeaderType root;
    root.m_version        = 0xA0000000u;
    root.m_previous_block = uint256(99);
    root.m_timestamp      = now - 180;
    root.m_bits           = kWindowBits;
    root.m_txcount        = 1;
    root.m_height         = 100;
    bc::BTCChainParams window = rooted_params();
    window.no_retargeting = false;
    window.target_timespan = 2400;
    window.fast_start_checkpoint = bc::BTCChainParams::Checkpoint{100, bc::block_hash(root), root};
    bc::HeaderChain retarget(window);
    expect("[24a] retarget init", retarget.init() && retarget.height() == 100);
    const uint256 t1 = add_block(retarget, bc::block_hash(root), now - 120, kWindowBits);
    const uint256 t2 = add_block(retarget, t1, now - 60, kWindowBits);
    const uint256 t3 = add_block(retarget, t2, now, kWindowBits);
    uint256 quarter = chain::bits_to_target(kWindowBits);
    quarter >>= 2;
    expect("[24a] inside a window: the parent's bits",
           !t3.IsNull() && retarget.expected_bits_after(t2, now + 60, 6) == kWindowBits);
    expect("[24a] at a window's end: the retargeted bits",
           !t3.IsNull() && retarget.expected_bits_after(t3, now + 60, 6) == quarter.GetCompact());
}

struct Row { uint256 hash; uint32_t height; bool found_here; std::size_t bytes; };

void marks_and_post()
{
    std::printf("(24b) one relay and one record per block\n");
    bs::WonBlockMarks m;
    m.mark_relayed(uint256(1), 100);
    expect("[24b] a relay marks no record", m.relayed(uint256(1)) && !m.recorded(uint256(1)));
    m.mark_recorded(uint256(2), 100);
    expect("[24b] a record marks no relay", m.recorded(uint256(2)) && !m.relayed(uint256(2)));
    // The depth itself, not its name: with a block at 106 the tip is at 105 or
    // above, and the parent of a block at 100 is 6 below it.
    for (uint64_t i = 0; i < 100; ++i)
        m.mark_relayed(uint256(1000 + i), 101);
    m.mark_relayed(uint256(3), 106);
    expect("[24b] a block 6 below the highest one is remembered, however many came between",
           m.relayed(uint256(1)) && m.recorded(uint256(2)) && m.relayed(uint256(3)));
    m.mark_recorded(uint256(4), 107);
    expect("[24b] a block 7 below it is not", !m.relayed(uint256(1)) && !m.recorded(uint256(2))
               && m.relayed(uint256(1000)) && m.relayed(uint256(1099)) && m.relayed(uint256(3))
               && m.recorded(uint256(4)));
    m.mark_relayed(uint256(5), 102);
    expect("[24b] a mark at a lower height drops none",
           m.relayed(uint256(5)) && m.relayed(uint256(1000)) && m.recorded(uint256(4)));

    boost::asio::io_context ioc;
    auto sinks = std::make_shared<bs::WonBlockSinks>();
    int relays = 0, records = 0;
    bool reach = true;
    sinks->relay = [&](const Bytes&) { ++relays; return reach; };
    sinks->record = [&](const Bytes&, uint32_t, bool) { ++records; };
    const auto post = [&](uint64_t id, bool complete) {
        relays = records = 0;
        bs::post_won_block(ioc, sinks, bs::WonBlock{uint256(id), 5, Bytes{1, 2, 3}, complete});
        const bool waited = relays == 0 && records == 0;
        ioc.restart();
        ioc.run();
        return waited;
    };
    expect("[24b] nothing runs in the caller", post(10, true));
    expect("[24b] a new block: one relay, one record", relays == 1 && records == 1);
    post(10, true);
    expect("[24b] again: none", relays == 0 && records == 0);
    sinks->marks.mark_relayed(uint256(11), 5);
    post(11, true);
    expect("[24b] relayed, not recorded: the record only", relays == 0 && records == 1);
    sinks->marks.mark_recorded(uint256(12), 5);
    post(12, true);
    expect("[24b] recorded, not relayed: the relay only", relays == 1 && records == 0);
    reach = false;
    post(13, true);
    expect("[24b] a relay that reached no peer leaves no mark", relays == 1 && records == 1
               && !sinks->marks.relayed(uint256(13)) && sinks->marks.recorded(uint256(13)));
    reach = true;
    post(14, false);
    expect("[24b] a block without its body: the record only", relays == 0 && records == 1
               && !sinks->marks.relayed(uint256(14)));
    sinks->relay = [&](const Bytes&) -> bool { ++relays; throw std::runtime_error("relay"); };
    sinks->record = [&](const Bytes&, uint32_t, bool) { ++records; throw std::runtime_error("record"); };
    post(15, true);
    expect("[24b] a relay and a record that throw end in the task", relays == 1 && records == 1
               && !sinks->marks.relayed(uint256(15)) && !sinks->marks.recorded(uint256(15)));
    sinks->record = {};
    sinks->relay = [&](const Bytes&) { ++relays; return true; };
    post(16, true);
    expect("[24b] without a dashboard: the relay only", relays == 1 && !sinks->marks.recorded(uint256(16)));
    expect("[24b] bytes without a header: no hash", bs::won_block_hash(Bytes{1, 2, 3}).IsNull());
    {
        boost::asio::io_context stopped;
        relays = 0;
        bs::post_won_block(stopped, sinks, bs::WonBlock{uint256(17), 5, Bytes{1, 2, 3}, true});
        stopped.stop();
        stopped.run();
    }
    expect("[24b] a task still queued when the io context stops: no relay, no mark",
           relays == 0 && !sinks->marks.relayed(uint256(17)));
}

// The tracker's gate alone: which answers of the header chain fire the hook.
void tracker_gate()
{
    std::printf("(24b) the hook fires at the network's bits only\n");
    bp::ShareTracker t;
    int fired = 0;
    uint256 asked;
    int64_t asked_at = 0;
    std::optional<uint32_t> answer;
    const auto fire = [&](uint32_t bits) {
        fired = 0;
        const bool said = t.fire_block_found_checked(uint256(1), uint256(2), bits, 4000000000u);
        return said == (fired == 1) ? fired : -1;
    };
    expect("[24b] no hook: nothing", fire(kEasyBits) == 0);
    t.set_on_block_found([&](const uint256& h) { fired += h == uint256(1) ? 1 : 100; });
    expect("[24b] no header chain bound: not fired", fire(kEasyBits) == 0);
    t.m_expected_block_bits = [&](const uint256& prev, int64_t at) { asked = prev; asked_at = at; return answer; };
    expect("[24b] a parent the header chain does not know: not fired", fire(kEasyBits) == 0);
    answer = kEasyBits;
    expect("[24b] the network's bits: fired once", fire(kEasyBits) == 1);
    expect("[24b] asked for the header's parent, at the header's time", asked == uint256(2) && asked_at == 4000000000);
    expect("[24b] other bits: not fired", fire(kEasyBits - 1) == 0);

    // The log of the refusals: the first 3 of each tracker, then every 10th.
    const auto refusals = [](bp::ShareTracker& r, int n, uint32_t bits) {
        core::test::LogRecordCapture log;
        for (int i = 0; i < n; ++i)
            (void)r.fire_block_found_checked(uint256(1), uint256(2), bits, 0);
        std::vector<std::string> lines;
        for (const std::string& line : log.records())
            if (line.find("[BLOCK-FOUND]") != std::string::npos && line.find(uint256(1).GetHex()) != std::string::npos)
                lines.push_back(line);
        return lines;
    };
    const auto says = [](const std::vector<std::string>& lines, std::size_t i, const char* what) {
        return i < lines.size() && lines[i].find(what) != std::string::npos;
    };
    bp::ShareTracker r;
    r.set_on_block_found([](const uint256&) {});
    const auto none = refusals(r, 1, kEasyBits);
    r.m_expected_block_bits = [&](const uint256&, int64_t) { return answer; };
    answer.reset();
    const auto unknown = refusals(r, 1, kEasyBits);
    answer = kEasyBits;
    const auto other = refusals(r, 28, kEasyBits - 1);   // the 3rd to the 30th
    expect("[24b] one line names the share and the reason", none.size() == 1 && says(none, 0, "no coin header chain")
               && unknown.size() == 1 && says(unknown, 0, "are unknown here")
               && says(other, 0, "0x207ffffe are not the network's 0x207fffff"));
    expect("[24b] of 30 refusals the first 3 and every 10th are logged", other.size() == 4
               && says(other, 0, "(refusal #3)") && says(other, 1, "(refusal #10)")
               && says(other, 2, "(refusal #20)") && says(other, 3, "(refusal #30)"));
}

// ── real nodes ──────────────────────────────────────────────────────────────

struct KatNode : public bp::Node
{
    KatNode(boost::asio::io_context* ctx, bp::Config* cfg) : bp::NodeImpl(ctx, cfg), bp::Node(ctx, cfg) {}
    using bp::NodeImpl::processing_shares;
    // No think cycle holds the slot or waits for it.
    bool idle() const { return !m_think_running.load() && !m_rethink_pending.load(); }
};

std::filesystem::path next_dir()
{
    static int n = 0;
    static const auto root = std::filesystem::temp_directory_path()
        / ("bip110_found_block_kat_" + std::to_string(std::random_device{}()));
    const auto dir = root / std::to_string(n++);
    std::filesystem::create_directories(dir);
    return dir;
}

// One pool node: the wiring of main_bip110 with --bip110-sharechain, the relay
// and the record replaced by lists.
class PoolNode
{
public:
    PoolNode(const bc::BTCChainParams& params, int blocks)
        : chain(params), dir(next_dir()), work(boost::asio::make_work_guard(ioc))
    {
        ok = chain.init();
        parents = add_blocks(chain, blocks, static_cast<uint32_t>(std::time(nullptr)) - 60);
        ok = ok && chain.height() == static_cast<uint32_t>(blocks);
        core::filesystem::set_data_dir(dir);
        node = std::make_shared<KatNode>(&ioc, &cfg);

        sinks = std::make_shared<bs::WonBlockSinks>();
        sinks->relay = [this](const Bytes& block) {
            relayed.push_back(block);
            relay_in_submit.push_back(in_submit);
            relay_on_io = relay_on_io && std::this_thread::get_id() == io.get_id();
            return static_cast<int>(relayed.size()) > unreached;
        };
        sinks->record = [this](const Bytes& block, uint32_t height, bool found_here) {
            rows.push_back(Row{bs::won_block_hash(block), height, found_here, block.size()});
        };

        ws = std::make_shared<bs::Bip110WorkSource>(
            chain, /*is_testnet=*/false,
            [s = sinks](const Bytes& block, uint32_t height) { return bs::submit_won_block(*s, block, height); });
        ws->set_regtest(true);
        ws->set_donation_script(bp::PoolConfig::get_donation_script(36));
        bp::Node* raw = node.get();
        ws->set_create_share_fn(
            [this, raw](const Bytes& coinbase, const Bytes& header, const core::stratum::JobSnapshot& job,
                        const Bytes& payout) {
                minted = bs::mint_submitted_share(raw, coinbase, header, job, payout, /*donation=*/328);
                return minted;
            });
        ws->set_best_share_hash_fn([raw] { return raw->best_share_hash(); });
        ws->set_pplns_fn([raw](const uint256& prev, const uint256& target, uint64_t subsidy, const Bytes& donation)
                             -> std::map<Bytes, double> {
            auto guard = raw->read_tracker();
            if (!guard) return {};
            return guard->get_expected_payouts(prev, target, subsidy, donation);
        });
        ws->set_ref_hash_fn([raw](const uint256& prev, const Bytes& script_sig, const Bytes& payout, uint64_t subsidy,
                                  uint32_t block_bits, uint32_t timestamp) {
            return bs::job_ref_hash(raw, prev, script_sig, payout, subsidy, block_bits, timestamp, 328);
        });
        bs::bind_found_block_relay(*node, chain, ioc, sinks);
    }

    ~PoolNode()
    {
        work.reset();
        ioc.stop();
        if (io.joinable()) io.join();
        bs::unbind_found_block_relay(*node);
        ws.reset();
        node.reset();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    PoolNode(const PoolNode&) = delete;
    PoolNode& operator=(const PoolNode&) = delete;

    void start()
    {
        std::promise<void> go;
        io = std::thread([this, f = go.get_future()]() mutable { f.wait(); ioc.run(); });
        go.set_value();
    }

    template <typename F>
    auto on_io(F f) -> decltype(f())
    {
        std::promise<decltype(f())> p;
        auto fut = p.get_future();
        boost::asio::post(ioc, [&] { p.set_value(f()); });
        return fut.get();
    }

    // Until `done` holds on the io thread, the tracker free and no think cycle
    // running or due: whatever the hook posted has run by then.
    bool settle(const std::function<bool()>& done)
    {
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(120);
        while (std::chrono::steady_clock::now() < until) {
            const bool settled = on_io([&] {
                if (!node->idle()) return false;
                std::unique_lock lock(node->tracker_mutex(), std::try_to_lock);
                return lock.owns_lock() && done();
            });
            if (settled) {
                on_io([] { return true; });   // what was posted before the check
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        return false;
    }

    bool verified(const uint256& hash) { return node->tracker().verified.contains(hash); }

    // The share's mark as a block's solution (the dashboard's).
    bool block_solution(const uint256& hash)
    {
        return on_io([&] {
            const auto* index = node->tracker().chain.get_index(hash);
            return index && index->is_block_solution;
        });
    }

    // One job on the node's best share, solved and submitted as the stratum
    // server does. Returns the share minted.
    uint256 solve(unsigned char payout_fill)
    {
        const uint256 before = on_io([&] { return node->best_share_hash(); });
        const uint256 share = on_io([&] {
            minted = uint256();
            Bytes payout{0x00, 0x14};
            payout.insert(payout.end(), 20, payout_fill);
            const auto cb = ws->build_connection_coinbase(before, "00000000", payout, {});
            if (cb.coinb1.empty()) return uint256();
            core::stratum::JobSnapshot job;
            job.has_payout      = true;
            job.payout_script   = payout;
            job.coinb1          = cb.coinb1;
            job.gbt_prevhash    = cb.snapshot.gbt_prevhash;
            job.block_nbits     = cb.snapshot.block_nbits_hex;
            job.version         = cb.snapshot.header_version;
            job.segwit_active   = cb.snapshot.segwit_active;
            job.prev_share_hash = before;
            job.subsidy         = cb.snapshot.subsidy;
            job.frozen_ref      = cb.snapshot.frozen_ref;
            char ntime[9];
            std::snprintf(ntime, sizeof ntime, "%08x", cb.snapshot.curtime);
            const double need = chain::target_to_difficulty(chain::bits_to_target(cb.snapshot.frozen_ref.bits));
            for (uint32_t n = 0; n < 1000000; ++n) {
                char nonce[9];
                std::snprintf(nonce, sizeof nonce, "%08x", n);
                if (ws->compute_share_difficulty(job.coinb1, "", "00000000", "00000000", ntime, nonce, job.version, "",
                                                 "", {}) < need * 1.001)
                    continue;
                in_submit = true;
                ws->mining_submit("kat", "1", "00000000", "00000000", ntime, nonce, "", {}, &job);
                in_submit = false;
                break;
            }
            return minted;
        });
        if (!share.IsNull())
            settle([&] { return verified(share) && node->best_share_hash() == share; });
        return share;
    }

    // The share's bytes, as it goes over the wire.
    chain::RawShare raw(const uint256& hash)
    {
        return on_io([&] {
            auto& share = node->tracker().chain.get_share(hash);
            return chain::RawShare(share.version(), pack(share));
        });
    }

    // A share received from a peer.
    void receive(chain::RawShare raw)
    {
        on_io([&] {
            chain::RawShare copy = raw;
            bp::HandleSharesData data;
            data.add(bp::load_share(raw, NetService{}), {}, copy);
            node->processing_shares(data, NetService{});
            return true;
        });
    }

    void receive(const bp::MergedMiningShare& s)
    {
        bp::ShareType wire(new bp::MergedMiningShare(s));   // does not own the share
        const chain::RawShare raw(36, pack(wire));
        wire.destroy();
        receive(raw);
    }

    // The tracker's scan for block solutions, from `tip` down.
    void scan(const uint256& tip)
    {
        on_io([&] {
            std::unique_lock lock(node->tracker_mutex());
            node->tracker().scan_chain_for_blocks(tip, 10);
            return true;
        });
    }

    std::size_t relays() { return on_io([&] { return relayed.size(); }); }
    std::size_t records() { return on_io([&] { return rows.size(); }); }

    bool ok = false;
    bc::HeaderChain chain;
    std::vector<uint256> parents;          // the blocks after genesis
    std::filesystem::path dir;
    boost::asio::io_context ioc;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work;
    bp::Config cfg;
    std::shared_ptr<KatNode> node;
    std::shared_ptr<bs::WonBlockSinks> sinks;
    std::shared_ptr<bs::Bip110WorkSource> ws;
    std::thread io;

    // io thread
    std::vector<Bytes> relayed;
    std::vector<bool>  relay_in_submit;
    std::vector<Row>   rows;
    uint256            minted;
    bool               in_submit = false;
    bool               relay_on_io = true;
    int                unreached = 0;      // so many relays reach no peer first
};

// The block a coin node would read: its header hashes to `share`, which meets
// the header's bits, and its body belongs to the header.
bool is_the_shares_block(const Bytes& bytes, const uint256& share)
{
    bc::BlockType block;
    PackStream ps(bytes);
    ps >> block;
    if (ps.cursor_size() != 0 || block.m_txs.size() != 1)
        return false;
    const auto& stack = block.m_txs.front().vin.front().scriptWitness.stack;
    return bytes.size() > 164 && block.is_v2() && bc::block_hash(block) == share
        && share <= chain::bits_to_target(block.m_bits)
        && block.m_merkle_root == bc::compute_txid(block.m_txs.front())
        && stack.size() == 1 && stack.front().size() == 32
        && bc::block_body_rule(block, /*rdts_weight_cap=*/true) == bc::BodyRule::Ok;
}

void own_and_peer_blocks()
{
    std::printf("(24c/24d) the finder's block, and the same block on another node\n");
    PoolNode finder(chain_params(kEasyLimit), 0), peer(chain_params(kEasyLimit), 0);
    expect("[24c] two nodes", finder.ok && peer.ok);
    finder.start();
    peer.start();

    const uint256 first = finder.solve(0x51);
    expect("[24c] the finder minted a share on its block", !first.IsNull());
    expect("[24c] one relay, from the submit", finder.relays() == 1 && finder.relay_in_submit[0]);
    expect("[24c] one record, as found here", finder.records() == 1 && finder.rows[0].hash == first
               && finder.rows[0].found_here && finder.rows[0].height == 1);
    if (first.IsNull() || finder.relays() != 1) return;
    expect("[24c] the relayed block is the share's", is_the_shares_block(finder.relayed[0], first));

    peer.receive(finder.raw(first));
    expect("[24d] the peer verified the share", peer.settle([&] { return peer.verified(first); }));
    expect("[24d] one relay", peer.relays() == 1);
    expect("[24d] the share is marked as a block's solution on both nodes",
           finder.block_solution(first) && peer.block_solution(first));
    expect("[24d] the relayed block is the share's",
           peer.relays() == 1 && is_the_shares_block(peer.relayed[0], first));
    expect("[24d] byte for byte the block the finder submitted",
           peer.relays() == 1 && peer.relayed[0] == finder.relayed[0]);
    expect("[24d] relayed on the io thread", peer.relay_on_io);
    expect("[24d] one record, as found by a peer", peer.records() == 1 && peer.rows[0].hash == first
               && !peer.rows[0].found_here && peer.rows[0].height == 1);

    // The same share again, and a share that builds on it: its generation
    // transaction pays the first share's miner.
    peer.receive(finder.raw(first));
    const uint256 second = finder.solve(0x52);
    expect("[24d] a second share, on the first", !second.IsNull() && second != first);
    if (second.IsNull()) return;
    expect("[24c] two own blocks: two relays, two records", finder.relays() == 2 && finder.records() == 2);
    peer.receive(finder.raw(second));
    expect("[24d] the peer verified it", peer.settle([&] { return peer.verified(second); }));
    expect("[24d] one relay and one record more", peer.relays() == 2 && peer.records() == 2);
    expect("[24d] byte for byte again", peer.relays() == 2 && peer.relayed[1] == finder.relayed[1]
               && is_the_shares_block(peer.relayed[1], second) && peer.relayed[1].size() > peer.relayed[0].size());

    // The chain scan names both blocks again.
    peer.on_io([&] {
        std::unique_lock lock(peer.node->tracker_mutex());
        return peer.node->tracker().chain.get_index(first)->is_block_solution = false;
    });
    peer.scan(second);
    expect("[24d] a scan of the chain adds none", peer.relays() == 2 && peer.records() == 2);
    expect("[24d] it marks a block's solution", peer.block_solution(first) && peer.block_solution(second));
}

void submit_reached_no_peer()
{
    std::printf("(24e) the submit reached no peer\n");
    PoolNode n(chain_params(kEasyLimit), 0);
    n.unreached = 1;
    n.start();
    const uint256 share = n.solve(0x51);
    expect("[24e] a share on the block", !share.IsNull());
    expect("[24e] the hook relays it, once", n.relays() == 2 && n.relayed[0] == n.relayed[1]);
    expect("[24e] after the submit has returned", n.relays() == 2 && n.relay_in_submit[0] && !n.relay_in_submit[1]);
    expect("[24e] one record, as found here", n.records() == 1 && n.rows[0].found_here);
    expect("[24e] the block is marked relayed", n.sinks->marks.relayed(share));
}

// A share with `base`'s fields as `mutate` leaves them, its generation
// transaction rebuilt and its header mined to the share and the block target.
// `base` is the first share of a chain, so no ancestor is needed.
bp::MergedMiningShare remake(const bp::MergedMiningShare& base,
                             const std::function<void(bp::MergedMiningShare&)>& mutate)
{
    bp::MergedMiningShare s = base;
    mutate(s);
    bp::ShareTracker empty;
    Bytes gentx;
    (void)bp::generate_share_transaction(s, empty, false, true, &gentx);
    s.m_hash_link = bp::prefix_to_hash_link(Bytes(gentx.begin(), gentx.end() - 44),
                                            bp::compute_gentx_before_refhash(int64_t(36)));
    s.m_merkle_link = s.m_segwit_data->m_txid_merkle_link;
    const uint256 root = bp::check_merkle_link(Hash(std::span<const unsigned char>(gentx)), s.m_merkle_link);
    const uint256 target = std::min(chain::bits_to_target(s.m_bits), chain::bits_to_target(s.m_min_header.m_bits));
    while (!(bp::compute_share_hash(s.m_min_header, root) <= target))
        ++s.m_min_header.m_nonce;
    s.m_hash = bp::compute_share_hash(s.m_min_header, root);
    return s;
}

void header_rules()
{
    std::printf("(24f) which verified shares are relayed\n");
    // The tip is at height 13, so a median time past reads 11 headers.
    PoolNode finder(chain_params(kEasyLimit), 0), peer(chain_params(kEasyLimit), 13);
    expect("[24f] two nodes", finder.ok && peer.ok);
    finder.start();
    peer.start();
    const uint256 solved = finder.solve(0x51);
    expect("[24f] a share to start from", !solved.IsNull());
    if (solved.IsNull()) return;
    const bp::MergedMiningShare base = finder.on_io([&] {
        bp::MergedMiningShare out;
        finder.node->tracker().chain.get_share(solved).invoke([&](auto* s) { out = *s; });
        return out;
    });

    const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
    const auto parent = [&](uint32_t height) { return peer.parents.at(height - 1); };
    const uint32_t mtp = static_cast<uint32_t>(*peer.chain.median_time_past_of(parent(13)));
    const auto on = [&](bp::MergedMiningShare& s, uint32_t height) {
        s.m_min_header.m_previous_block = parent(height);
        s.m_min_header.m_height = static_cast<int32_t>(height + 1);
        s.m_min_header.m_timestamp = now;
    };
    using Mutate = std::function<void(bp::MergedMiningShare&)>;
    // marked: as a block's solution, that is at the network's bits
    struct Case { const char* what; std::size_t relays, records; bool marked; Mutate mutate; };
    const Case cases[] = {
        {"on the tip: relayed", 1, 1, true, [&](auto& s) { on(s, 13); }},
        {"on a block 6 below the tip: relayed", 1, 1, true, [&](auto& s) { on(s, 7); }},
        {"on a block 7 below the tip: nothing", 0, 0, false, [&](auto& s) { on(s, 6); }},
        {"on an unknown block: nothing", 0, 0, false,
         [&](auto& s) { on(s, 13); s.m_min_header.m_previous_block = uint256(77); }},
        {"other bits than the network's: nothing", 0, 0, false,
         [&](auto& s) { on(s, 13); s.m_min_header.m_bits = 0x207ffffe; }},
        {"a height that is not its parent's + 1: nothing", 0, 0, true,
         [&](auto& s) { on(s, 13); s.m_min_header.m_height = 13; }},
        {"at its parent's median time past: nothing", 0, 0, true,
         [&](auto& s) { on(s, 13); s.m_min_header.m_timestamp = mtp; }},
        {"one second after it: relayed", 1, 1, true,
         [&](auto& s) { on(s, 13); s.m_min_header.m_timestamp = mtp + 1; }},
        {"more than 2 h after the clock: nothing", 0, 0, true,
         [&](auto& s) { on(s, 13); s.m_min_header.m_timestamp = now + 7200 + 1800; }},
        {"less than 2 h after the clock: relayed", 1, 1, true,
         [&](auto& s) { on(s, 13); s.m_min_header.m_timestamp = now + 7200 - 1800; }},
        {"a version without the fork's bit: nothing", 0, 0, true,
         [&](auto& s) { on(s, 13); s.m_min_header.m_version = 0x20000000; }},
        {"a transaction count of 2 over one transaction: nothing", 0, 0, true,
         [&](auto& s) { on(s, 13); s.m_min_header.m_txcount = 2; }},
        {"a witness root the body does not have: nothing", 0, 0, true,
         [&](auto& s) { on(s, 13); s.m_segwit_data->m_wtxid_merkle_root = uint256(5); }},
        {"transactions the share does not name: recorded, not relayed", 0, 1, true,
         [&](auto& s) {
             on(s, 13);
             s.m_min_header.m_txcount = 2;
             s.m_segwit_data->m_txid_merkle_link.m_branch = {uint256(6)};
             s.m_segwit_data->m_wtxid_merkle_root = uint256(5);
         }},
    };
    uint32_t salt = 0;
    for (const Case& c : cases) {
        const bp::MergedMiningShare s = remake(base, [&](bp::MergedMiningShare& m) {
            c.mutate(m);
            m.m_min_header.m_nonce3 = ++salt;   // each share its own hash
        });
        const std::size_t relays = peer.relays(), records = peer.records();
        peer.receive(s);
        const bool verified = peer.settle([&] { return peer.verified(s.m_hash); });
        const std::size_t relayed = peer.relays() - relays, recorded = peer.records() - records;
        // The lists are read only when the counts are right.
        const bool counts = relayed == c.relays && recorded == c.records;
        const bool right = counts && (c.relays == 0 || is_the_shares_block(peer.relayed.back(), s.m_hash))
            && (c.records == 0 || (peer.rows.back().hash == s.m_hash && !peer.rows.back().found_here
                                   && peer.rows.back().height == static_cast<uint32_t>(s.m_min_header.m_height)
                                   && (c.relays == 1 || peer.rows.back().bytes == 164)));
        std::printf("      %s: verified=%d relays=%zu records=%zu\n", c.what, verified ? 1 : 0, relayed, recorded);
        expect(std::string("[24f] ") + c.what, verified && right);
        if (!c.marked)
            peer.scan(s.m_hash);
        expect(std::string("[24f]   marked as a block's solution: ") + (c.marked ? "yes" : "no, nor by a scan"),
               verified && peer.block_solution(s.m_hash) == c.marked);
    }

    // Not checked: the value the generation transaction pays and the height its
    // script names (1, the height the finder's job was for).
    {
        const bp::MergedMiningShare s = remake(base, [&](bp::MergedMiningShare& m) {
            on(m, 13);
            m.m_subsidy += 1;
            m.m_min_header.m_nonce3 = ++salt;
        });
        const std::size_t relays = peer.relays();
        peer.receive(s);
        (void)peer.settle([&] { return peer.verified(s.m_hash); });
        const auto generation = [](const Bytes& bytes) {
            bc::BlockType block;
            PackStream ps(bytes);
            ps >> block;
            return block.m_txs.at(0);
        };
        bool same = peer.relays() == relays + 1 && is_the_shares_block(peer.relayed.back(), s.m_hash);
        if (same) {
            const auto sent = generation(peer.relayed.back()), first = generation(finder.relayed.at(0));
            const auto paid = [](const auto& tx) {
                int64_t sum = 0;
                for (const auto& out : tx.vout) sum += out.value;
                return sum;
            };
            same = paid(sent) == paid(first) + 1 && sent.vin.at(0).scriptSig == first.vin.at(0).scriptSig;
        }
        expect("[24f] another value, and a script for another height: relayed", same);
    }

    // The header check alone, one broken field at a time.
    const auto mined = [&](const std::function<void(bc::BlockHeaderType&)>& change) {
        bc::BlockHeaderType h = base.m_min_header.to_full(uint256(1));
        h.m_previous_block = parent(13);
        h.m_height = 14;
        h.m_timestamp = now;
        change(h);
        while (!bc::check_pow(bc::block_hash(h), kEasyBits, peer.chain.params().pow_limit)) ++h.m_nonce;
        return h;
    };
    const auto verdict = [&](const bc::BlockHeaderType& h) {
        return bs::check_won_header(h, bc::block_hash(h), peer.chain, now);
    };
    const auto refused = [](const bs::WonHeaderVerdict& v, const char* why) {
        return v.refusal.find(why) != std::string::npos;
    };
    const auto good = verdict(mined([](auto&) {}));
    expect("[24f] the check takes a good header", good.refusal.empty() && good.height == 14
               && good.parent_median_time == int64_t{mtp});
    expect("[24f] an unknown parent: refused",
           refused(verdict(mined([](auto& h) { h.m_previous_block = uint256(77); })), "unknown"));
    // A parent 7 below the tip is held, the bits after it are not answered. The
    // header keeps every other rule: only the missing answer refuses it.
    const auto deep = verdict(mined([&](auto& h) { h.m_previous_block = parent(6); h.m_height = 7; }));
    expect("[24f] a known parent without an answer for the bits: refused as unknown",
           peer.chain.get_header(parent(6)) && !peer.chain.expected_bits_after(parent(6), now, 6)
               && refused(deep, "unknown") && deep.height == 0);
    expect("[24f] other bits: refused",
           refused(verdict(mined([](auto& h) { h.m_bits = 0x207ffffe; })), "not the network's"));
    expect("[24f] not the share's hash: refused",
           refused(bs::check_won_header(mined([](auto&) {}), uint256(1), peer.chain, now), "not the share hash"));
    bc::BlockHeaderType above = mined([](auto&) {});
    while (bc::check_pow(bc::block_hash(above), kEasyBits, peer.chain.params().pow_limit)) ++above.m_nonce;
    expect("[24f] above the target: refused", refused(verdict(above), "target"));
    expect("[24f] a header of the format before the fork: refused",
           refused(verdict(mined([](auto& h) { h.m_version = 0x20000000; })), "version"));
    expect("[24f] another height: refused", refused(verdict(mined([](auto& h) { h.m_height = 15; })), "height"));
    expect("[24f] at the median time past: refused",
           refused(verdict(mined([&](auto& h) { h.m_timestamp = mtp; })), "median time past"));
    expect("[24f] 2 h after the clock: taken",
           verdict(mined([&](auto& h) { h.m_timestamp = now + 7200; })).refusal.empty());
    expect("[24f] 2 h and 1 s after the clock: refused",
           refused(verdict(mined([&](auto& h) { h.m_timestamp = now + 7201; })), "clock"));
    // A parent whose 11 headers are not all held: the rest of the checks decide.
    bc::HeaderChain from(rooted_params());
    (void)from.init();
    const uint256 above_root = add_block(from, uint256(100), now - 600);
    const auto open = mined([&](auto& h) { h.m_previous_block = above_root; h.m_height = 102; });
    const auto taken = bs::check_won_header(open, bc::block_hash(open), from, now);
    expect("[24f] no median time past known: taken", taken.refusal.empty() && taken.height == 102
               && !taken.parent_median_time);

    // The same on a node whose header chain holds two headers above its root.
    PoolNode young(rooted_params(), 2);
    young.start();
    const bp::MergedMiningShare early = remake(base, [&](bp::MergedMiningShare& m) {
        m.m_min_header.m_previous_block = young.parents.at(1);
        m.m_min_header.m_height = 103;
        m.m_min_header.m_timestamp = now;
    });
    const auto time_warnings = [](const core::test::LogRecordCapture& log, const uint256& block) {
        const auto lines = log.warnings();
        return std::count_if(lines.begin(), lines.end(), [&](const std::string& line) {
            return line.find("its time was not checked") != std::string::npos
                && line.find(block.GetHex()) != std::string::npos;
        });
    };
    {
        core::test::LogRecordCapture log;
        young.receive(early);
        const bool verified = young.settle([&] { return young.verified(early.m_hash); });
        expect("[24f] no median time past known: relayed and recorded, with one warning",
               verified && young.relays() == 1 && young.records() == 1 && time_warnings(log, early.m_hash) == 1);
    }

    // The parent's header arrives after the share: the share is looked at once.
    // Another share on the same parent is relayed.
    const bc::BlockHeaderType next = mined([](auto&) {});
    const auto on_next = [&] {
        return remake(base, [&](bp::MergedMiningShare& m) {
            m.m_min_header.m_previous_block = bc::block_hash(next);
            m.m_min_header.m_height = 15;
            m.m_min_header.m_timestamp = now;
            m.m_min_header.m_nonce3 = ++salt;
        });
    };
    core::test::LogRecordCapture log;
    const bp::MergedMiningShare before = on_next(), after = on_next();
    const std::size_t relays = peer.relays(), records = peer.records();
    peer.receive(before);
    (void)peer.settle([&] { return peer.verified(before.m_hash); });
    const bool known = peer.on_io([&] { return peer.chain.add_header(next); });
    peer.receive(before);
    peer.receive(after);
    const bool verified = peer.settle([&] { return peer.verified(before.m_hash) && peer.verified(after.m_hash); });
    expect("[24f] a parent that arrives after the share: nothing for that share", known && verified
               && peer.relays() == relays + 1 && peer.records() == records + 1
               && !peer.sinks->marks.relayed(before.m_hash) && !peer.block_solution(before.m_hash));
    expect("[24f] the next share on that parent: relayed", peer.sinks->marks.relayed(after.m_hash)
               && peer.block_solution(after.m_hash) && time_warnings(log, after.m_hash) == 0);
}

void below_the_block_target_and_unbound()
{
    std::printf("(24g/24h) no block, and no hook\n");
    // The network's bits are difficulty 1, the share target the test floor.
    PoolNode finder(chain_params(kHardLimit), 0), peer(chain_params(kHardLimit), 0);
    finder.start();
    peer.start();
    const uint256 share = finder.solve(0x51);
    expect("[24g] a share below the block target", !share.IsNull());
    if (!share.IsNull()) {
        peer.receive(finder.raw(share));
        expect("[24g] the peer verified it", peer.settle([&] { return peer.verified(share); }));
    }
    expect("[24g] no relay and no record on either node",
           finder.relays() == 0 && finder.records() == 0 && peer.relays() == 0 && peer.records() == 0);
    expect("[24g] it is not marked as a block's solution",
           !share.IsNull() && !finder.block_solution(share) && !peer.block_solution(share));

    PoolNode miner(chain_params(kEasyLimit), 0), off(chain_params(kEasyLimit), 0);
    bs::unbind_found_block_relay(*off.node);
    expect("[24h] the bits function is off", !off.node->tracker().m_expected_block_bits);
    // With an answer for the bits again, only the hook itself is missing.
    off.node->tracker().m_expected_block_bits = [](const uint256&, int64_t) -> std::optional<uint32_t> {
        return kEasyBits;
    };
    miner.start();
    off.start();
    const uint256 block = miner.solve(0x51);
    expect("[24h] a block", !block.IsNull() && miner.relays() == 1);
    if (block.IsNull()) return;
    off.receive(miner.raw(block));
    expect("[24h] the share is verified without the hook", off.settle([&] { return off.verified(block); }));
    expect("[24h] no relay and no record", off.relays() == 0 && off.records() == 0);
}

// ── (24i) the production wiring ─────────────────────────────────────────────

std::string read_stripped(const std::string& rel)
{
    std::ifstream in(std::string(BIP110_STALE_KAT_SRC) + "/" + rel);
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string s = ss.str();
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '/' && i + 1 < s.size() && s[i + 1] == '/') {
            while (i < s.size() && s[i] != '\n') ++i;
            continue;
        }
        if (!std::isspace(static_cast<unsigned char>(s[i]))) out.push_back(s[i]);
    }
    return out;
}

void production_wiring()
{
    std::printf("(24i) main_bip110 wires both won-block paths\n");
    const std::string main = read_stripped("c2pool/main_bip110.cpp");
    const auto at = [&](const std::string& needle) {
        const auto first = main.find(needle);
        return main.find(needle, first == std::string::npos ? first : first + 1) == std::string::npos
            ? first : std::string::npos;
    };
    const auto none = std::string::npos;
    const auto bind = at("bip110::stratum::bind_found_block_relay(*sharechain_node,header_chain,ioc,won_blocks);");
    const auto dial = at("node_raw->start_outbound_connections();");
    const auto run = at("ioc.run();");
    const auto unbind = at("if(sharechain_node)bip110::stratum::unbind_found_block_relay(*sharechain_node);");
    expect("[24i] the hook is bound once, before the first peer is dialed", bind != none && dial != none && bind < dial);
    expect("[24i] it is taken off after the io loop", run != none && unbind != none && run < unbind);
    expect("[24i] the stratum submit goes through the same sinks",
           at("returnbip110::stratum::submit_won_block(*won_blocks,block_bytes,height);") != none);
    expect("[24i] one relay for both: the fan-out keystone, else the primary relay",
           at("won_blocks->relay=[primary_relay,&coin_broadcaster_full](conststd::vector<unsignedchar>&block_bytes)->bool{"
              "returncoin_broadcaster_full?coin_broadcaster_full->on_block_found(block_bytes).reached_network()"
              ":primary_relay(block_bytes);};") != none);
    expect("[24i] one record for both", at("won_blocks->record=[mi](conststd::vector<unsignedchar>&block_bytes,"
                                           "uint32_theight,boolfound_here){") != none);
    expect("[24i] a peer's block is recorded as a peer's",
           at("found_here?core::MiningInterface::BlockAuthorship::this_node"
              ":core::MiningInterface::BlockAuthorship::sharechain_peer);") != none);
}

} // namespace

int run_found_block_kat()
{
    fails = 0;
    uint256 easy;
    easy.SetHex(kEasyLimit);
    bp::PoolConfig::override_max_target = easy;   // test seam: share floor 0x207fffff
    header_chain_answers();
    marks_and_post();
    tracker_gate();
    own_and_peer_blocks();
    submit_reached_no_peer();
    header_rules();
    below_the_block_target_and_unbound();
    production_wiring();
    bp::PoolConfig::override_max_target.reset();
    return fails;
}
