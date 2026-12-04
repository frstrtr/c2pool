// SPDX-License-Identifier: AGPL-3.0-or-later
//
// bip110_genesis_header_kat — the genesis header starts only an empty BIP-110
// header store.
//
// The genesis branch of HeaderChain::add_header_internal sets the tip, its
// height and the best work. Only a store without a tip takes the genesis
// header; a store that has one keeps its tip, height and best work.
//
// Every BTCChainParams factory seeds the genesis hash as the store's height-0
// root (fast_start_checkpoint {0, genesis}); at main_bip110's defaults a
// peer's genesis header is already known and changes nothing. With
// --fork-checkpoint main_bip110 seeds its root at the first BLAKE2b block
// instead, and a store first started that way holds a tip and no genesis
// entry, with or without the flag later: it does not take the genesis header
// either.
//
// Driven through a REAL bip110::coin::HeaderChain (in memory, or over a
// LevelDB directory for the restart) and main_bip110's header sync, modelled:
// its new_headers handler (a full batch asks for the next one from the
// batch's last header; a smaller one marks the sync caught up) and its
// getheaders from the tip (the header-sync driver while not caught up). The
// test chain forks at its checkpoint height, as mainnet does at 961640:
// headers from there are v2 (BLAKE2b). A peer answers getheaders as Knots
// does. Each step's state is printed; its tip, height, best work and "synced"
// are checked.
//
// Rides the bip110_explorer_retention_kat executable; invoked from its main()
// via run_genesis_header_kat().

#include <impl/bip110/coin/block.hpp>
#include <impl/bip110/coin/header_chain.hpp>

#include <core/uint256.hpp>

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <deque>
#include <exception>
#include <filesystem>
#include <map>
#include <random>
#include <string>
#include <utility>
#include <vector>

namespace {

using bip110::coin::BlockHeaderType;
using bip110::coin::BTCChainParams;
using bip110::coin::HeaderChain;

int g_failures = 0;
int g_case_failures = 0;

#define GH_CHECK(cond) do { if (!(cond)) { \
    std::printf("    CHECK FAILED: %s @ line %d\n", #cond, __LINE__); ++g_case_failures; } } while (0)

void run_case(const char* name, void (*fn)())
{
    g_case_failures = 0;
    try {
        fn();
    } catch (const std::exception& e) {
        std::printf("    FAIL: threw: %s\n", e.what());
        ++g_case_failures;
    }
    std::printf("  [%s] Bip110GenesisHeader.%s\n", g_case_failures == 0 ? "ok" : "FAIL", name);
    g_failures += g_case_failures;
}

constexpr uint32_t kEasyBits = 0x207fffff;   // the regtest powLimit

/// Headers per getheaders answer in these tests. It stands for Knots' 2,000
/// (main_bip110 asks for the next batch after a batch of 2,000).
constexpr std::size_t kPeerBatch = 8;

BlockHeaderType genesis_header(uint32_t time, uint32_t bits, uint32_t nonce)
{
    BlockHeaderType g;
    g.m_version = 1;
    g.m_previous_block.SetNull();
    g.m_merkle_root.SetHex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
    g.m_timestamp = time;
    g.m_bits = bits;
    g.m_nonce = nonce;
    return g;
}

// Bitcoin Core's genesis headers (kernel/chainparams.cpp), shared by BIP-110.
BlockHeaderType mainnet_genesis() { return genesis_header(1231006505, 0x1d00ffff, 2083236893); }
BlockHeaderType regtest_genesis() { return genesis_header(1296688602, kEasyBits, 2); }

/// The regtest parameters with the BLAKE2b fork at `fork_height`.
BTCChainParams forked_regtest(uint32_t fork_height)
{
    auto p = BTCChainParams::regtest();
    p.blake2b_height = fork_height;
    return p;
}

/// A chain a peer serves, on the regtest genesis, forking to v2 (BLAKE2b)
/// headers at the checkpoint: the heights below it stamped years ago, the
/// ones above it within the last hour (a synced tip). The peer serves the
/// heights up to `served`.
struct HonestBip110Chain {
    std::vector<BlockHeaderType> headers;  // by height
    std::map<uint256, uint32_t> height_of;
    uint32_t cp;
    uint32_t served;

    HonestBip110Chain(uint32_t cp_height, uint32_t top, uint32_t served_top)
        : cp(cp_height), served(served_top)
    {
        const auto params = forked_regtest(cp_height);
        const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
        headers.push_back(regtest_genesis());
        height_of[bip110::coin::block_hash(headers[0])] = 0;
        for (uint32_t h = 1; h <= top; ++h) {
            BlockHeaderType x;
            const bool v2 = h >= params.blake2b_height;
            x.m_version = v2 ? (bip110::coin::VERSION_HEADER_V2_FLAG | 0x20000000u) : 0x20000000u;
            x.m_previous_block = bip110::coin::block_hash(headers.back());
            x.m_merkle_root.SetHex(std::to_string(8000 + h));
            x.m_timestamp = h <= cp ? headers[0].m_timestamp + 600 * h : now - 60 - 600 * (top - h);
            x.m_bits = kEasyBits;
            if (v2) {
                x.m_txcount = 1;
                x.m_flags = 0;   // the 80-byte Sia layout
                x.m_height = static_cast<int32_t>(h);
            }
            for (x.m_nonce = 0;; ++x.m_nonce) {
                if (x.m_nonce == (1u << 20)) {
                    x.m_nonce = 0;
                    ++x.m_nonce2;
                }
                if (bip110::coin::check_pow(bip110::coin::block_hash(x), x.m_bits, params.pow_limit))
                    break;
            }
            height_of[bip110::coin::block_hash(x)] = h;
            headers.push_back(x);
        }
    }

    const BlockHeaderType& at(uint32_t h) const { return headers.at(h); }
    uint256 hash(uint32_t h) const { return bip110::coin::block_hash(headers.at(h)); }
    std::vector<BlockHeaderType> range(uint32_t from, uint32_t to) const
    {
        return std::vector<BlockHeaderType>(headers.begin() + from, headers.begin() + to + 1);
    }

    /// getheaders as Knots answers it: the headers after the first locator
    /// hash on this chain (none on it: after genesis), at most `max`.
    std::vector<BlockHeaderType> getheaders(const std::vector<uint256>& locator, std::size_t max) const
    {
        uint32_t from = 0;
        for (const auto& l : locator) {
            auto it = height_of.find(l);
            if (it != height_of.end() && it->second <= served) {
                from = it->second;
                break;
            }
        }
        std::vector<BlockHeaderType> out;
        for (uint32_t h = from + 1; h <= served && out.size() < max; ++h)
            out.push_back(headers[h]);
        return out;
    }

    std::string name(const uint256& h) const
    {
        auto it = height_of.find(h);
        if (it == height_of.end())
            return "(unknown)";
        if (it->second == 0)
            return "genesis";
        return "h" + std::to_string(it->second) + (it->second == cp ? " (checkpoint)" : "");
    }
};

/// main_bip110 with --fork-checkpoint: the root at the first BLAKE2b block.
BTCChainParams fork_checkpoint(const HonestBip110Chain& net)
{
    auto p = forked_regtest(net.cp);
    p.fast_start_checkpoint = BTCChainParams::Checkpoint{net.cp, net.hash(net.cp)};
    return p;
}

/// main_bip110 without it: the factory's root, the genesis hash.
BTCChainParams without_fork_checkpoint(const HonestBip110Chain& net) { return forked_regtest(net.cp); }

/// No root: init() leaves the store empty.
BTCChainParams no_root(BTCChainParams p)
{
    p.fast_start_checkpoint.reset();
    return p;
}

/// main_bip110's header sync around a HeaderChain. Every getheaders the node
/// sends is answered from the served chain.
struct Bip110Node {
    HeaderChain chain;
    bool caught_up = false;
    uint32_t last_height = 0;
    bool settled = true;
    std::deque<std::vector<uint256>> asks;  // the locators of the getheaders sent

    Bip110Node(const BTCChainParams& p, const std::string& db) : chain(p, db) {}

    /// main_bip110's new_headers handler.
    void on_headers(const std::vector<BlockHeaderType>& headers)
    {
        if (headers.empty())
            return;
        chain.add_headers(headers);
        if (headers.size() >= kPeerBatch) {
            caught_up = false;
            asks.push_back({bip110::coin::block_hash(headers.back())});
        } else {
            caught_up = true;
        }
    }

    /// A getheaders from the tip (or genesis on a store without one).
    void ask_from_tip()
    {
        const auto tip = chain.tip();
        asks.push_back({tip ? tip->block_hash : chain.params().genesis_hash});
    }

    /// Every getheaders sent, and the ones they lead to, answered.
    void answer(const HonestBip110Chain& net)
    {
        for (int guard = 0; guard < 1000; ++guard) {
            if (asks.empty())
                return;
            const auto loc = asks.front();
            asks.pop_front();
            on_headers(net.getheaders(loc, kPeerBatch));
        }
        asks.clear();
        settled = false;
    }

    /// main_bip110's start: the driver's first getheaders from the tip.
    void start(const HonestBip110Chain& net)
    {
        last_height = chain.height();
        ask_from_tip();
        answer(net);
    }

    /// Two ticks of the header-sync driver: a getheaders from the tip while
    /// not caught up and not advancing, answered.
    void poll(const HonestBip110Chain& net)
    {
        for (int i = 0; i < 2; ++i) {
            const uint32_t h = chain.height();
            const bool advanced = h > last_height;
            if (advanced)
                last_height = h;
            if (!caught_up && !advanced)
                ask_from_tip();
            answer(net);
        }
    }
};

/// The step's state, printed; then its tip, height, best work and "synced"
/// checked, that the sync settled, and that no genesis entry was stored.
void expect_tip(Bip110Node& node, const HonestBip110Chain& net, const std::string& step, uint32_t height,
                const uint256& work)
{
    const auto& chain = node.chain;
    const auto tip = chain.tip();
    const bool synced = chain.is_synced();
    std::printf("    [ bip110 genesis ] %s: tip=%s height=%u best_work=%llu synced=%d genesis_stored=%d"
                " size=%zu settled=%d\n",
                step.c_str(), tip ? net.name(tip->block_hash).c_str() : "(none)", chain.height(),
                static_cast<unsigned long long>(chain.cumulative_work().GetLow64()), synced ? 1 : 0,
                chain.has_header(net.hash(0)) ? 1 : 0, chain.size(), node.settled ? 1 : 0);
    GH_CHECK(node.settled);
    node.settled = true;
    GH_CHECK(tip.has_value());
    if (!tip)
        return;
    GH_CHECK(tip->block_hash == net.hash(height));
    GH_CHECK(chain.height() == height);
    GH_CHECK(chain.cumulative_work() == work);
    GH_CHECK(synced);
    GH_CHECK(!chain.has_header(net.hash(0)));
}

struct TempDir {
    std::filesystem::path dir;
    TempDir()
    {
        std::mt19937_64 rng(std::random_device{}());
        dir = std::filesystem::temp_directory_path() / ("bip110_genesis_store_" + std::to_string(rng()));
    }
    ~TempDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

// Every factory's store starts with the genesis hash as its root; a peer's
// genesis header is already known there: tip, height and best work stay, the
// root stays the seeded entry, and the sync goes on from it.
void TheDefaultStartHasItAsTheRoot()
{
    const BTCChainParams factories[] = {
        BTCChainParams::mainnet(), BTCChainParams::testnet(), BTCChainParams::testnet4(),
        BTCChainParams::regtest(),
    };
    for (const auto& p : factories) {
        GH_CHECK(p.fast_start_checkpoint.has_value());
        if (!p.fast_start_checkpoint)
            continue;
        GH_CHECK(p.fast_start_checkpoint->height == 0u);
        GH_CHECK(p.fast_start_checkpoint->hash == p.genesis_hash);
        HeaderChain chain(p);
        GH_CHECK(chain.init());
        GH_CHECK(chain.tip().has_value() && chain.tip()->block_hash == p.genesis_hash);
        GH_CHECK(chain.height() == 0u);
        GH_CHECK(chain.size() == 1u);
        GH_CHECK(chain.cumulative_work() == uint256::ONE);
    }

    const std::pair<BTCChainParams, BlockHeaderType> nets[] = {
        {BTCChainParams::mainnet(), mainnet_genesis()},
        {BTCChainParams::regtest(), regtest_genesis()},
    };
    for (const auto& [p, g] : nets) {
        GH_CHECK(bip110::coin::block_hash(g) == p.genesis_hash);
        HeaderChain chain(p);
        GH_CHECK(chain.init());
        GH_CHECK(!chain.add_header(g));
        GH_CHECK(chain.add_headers({g}) == 0);
        GH_CHECK(chain.tip().has_value() && chain.tip()->block_hash == p.genesis_hash);
        GH_CHECK(chain.height() == 0u);
        GH_CHECK(chain.cumulative_work() == uint256::ONE);
        const auto seeded = chain.get_header(p.genesis_hash);
        GH_CHECK(seeded.has_value() && seeded->header.m_bits == g.m_bits);   // still the seeded root
    }

    HonestBip110Chain net(40, 43, 43);
    HeaderChain chain(without_fork_checkpoint(net));
    GH_CHECK(chain.init());
    GH_CHECK(chain.add_headers(net.range(0, 3)) == 3);
    GH_CHECK(chain.height() == 3u);
    GH_CHECK(chain.tip().has_value() && chain.tip()->block_hash == net.hash(3));
}

// A store without a root starts from the genesis header, alone or first in a
// peer's batch, and the sync goes on from it.
void AnEmptyStoreStartsFromIt()
{
    HonestBip110Chain net(40, 43, 43);
    const uint256 proof = bip110::coin::get_block_proof(kEasyBits);
    {
        HeaderChain chain(no_root(forked_regtest(net.cp)));
        GH_CHECK(chain.init());
        GH_CHECK(chain.size() == 0u);
        GH_CHECK(!chain.tip().has_value());
        GH_CHECK(chain.add_header(net.at(0)));
        GH_CHECK(chain.tip().has_value() && chain.tip()->block_hash == net.hash(0));
        GH_CHECK(chain.height() == 0u);
        GH_CHECK(chain.cumulative_work() == proof);
        GH_CHECK(chain.add_headers(net.range(1, 3)) == 3);
        GH_CHECK(chain.height() == 3u);
        GH_CHECK(chain.cumulative_work() == proof + proof + proof + proof);
    }
    {
        HeaderChain chain(no_root(forked_regtest(net.cp)));
        GH_CHECK(chain.init());
        GH_CHECK(chain.add_headers(net.range(0, 1)) == 2);
        GH_CHECK(chain.height() == 1u);
    }
    {
        const auto p = no_root(BTCChainParams::mainnet());
        HeaderChain chain(p);
        GH_CHECK(chain.init());
        GH_CHECK(chain.add_header(mainnet_genesis()));
        GH_CHECK(chain.tip().has_value() && chain.tip()->block_hash == p.genesis_hash);
        GH_CHECK(chain.height() == 0u);
        GH_CHECK(chain.cumulative_work() == bip110::coin::get_block_proof(0x1d00ffff));
    }
}

// A store that has a tip does not take the genesis header, alone or in a
// batch: its tip, height and best work stay, and it keeps extending. The
// --fork-checkpoint root alone (main_bip110's mainnet start, and the test
// chain's), a dynamic checkpoint, and the root with headers above it.
void AnAnchoredStoreRefusesIt()
{
    {
        // main_bip110's --fork-checkpoint start on mainnet.
        auto p = BTCChainParams::mainnet();
        BTCChainParams::Checkpoint cp;
        cp.height = 961640;
        cp.hash.SetHex("0000000000000050c1e5f69672f459293be14f46e5a494e7a8c8541396f18eeb");
        p.fast_start_checkpoint = cp;
        HeaderChain chain(p);
        GH_CHECK(chain.init());
        GH_CHECK(chain.height() == 961640u);
        GH_CHECK(!chain.add_header(mainnet_genesis()));
        GH_CHECK(chain.add_headers({mainnet_genesis()}) == 0);
        GH_CHECK(chain.tip().has_value() && chain.tip()->block_hash == cp.hash);
        GH_CHECK(chain.height() == 961640u);
        GH_CHECK(chain.cumulative_work() == uint256::ONE);
        GH_CHECK(!chain.has_header(p.genesis_hash));
    }
    HonestBip110Chain net(40, 46, 46);
    for (const bool dynamic : {false, true}) {
        HeaderChain chain(dynamic ? no_root(forked_regtest(net.cp)) : fork_checkpoint(net));
        GH_CHECK(chain.init());
        if (dynamic)
            chain.set_dynamic_checkpoint(net.cp, net.hash(net.cp));
        GH_CHECK(chain.height() == net.cp);
        GH_CHECK(!chain.add_header(net.at(0)));
        GH_CHECK(chain.add_headers({net.at(0)}) == 0);
        GH_CHECK(chain.tip().has_value() && chain.tip()->block_hash == net.hash(net.cp));
        GH_CHECK(chain.height() == net.cp);
        GH_CHECK(chain.cumulative_work() == uint256::ONE);
        GH_CHECK(!chain.has_header(net.hash(0)));
    }
    HeaderChain chain(fork_checkpoint(net));
    GH_CHECK(chain.init());
    GH_CHECK(chain.add_headers(net.range(41, 45)) == 5);
    GH_CHECK(chain.height() == 45u);
    const uint256 work = chain.cumulative_work();

    GH_CHECK(!chain.add_header(net.at(0)));
    GH_CHECK(chain.add_headers({net.at(0)}) == 0);
    GH_CHECK(chain.add_headers(net.range(0, 1)) == 0);
    GH_CHECK(chain.tip().has_value() && chain.tip()->block_hash == net.hash(45));
    GH_CHECK(chain.height() == 45u);
    GH_CHECK(chain.cumulative_work() == work);
    GH_CHECK(chain.is_synced());
    GH_CHECK(!chain.has_header(net.hash(0)));
    GH_CHECK(!chain.has_header(net.hash(1)));

    GH_CHECK(chain.add_header(net.at(46)));
    GH_CHECK(chain.height() == 46u);
}

// A store first started with --fork-checkpoint, reopened without it: init()
// loads its tip and seeds no root; it holds a tip and no genesis entry.
// It does not take the genesis header.
void AStoreWithATipAndNoGenesisEntryRefusesIt()
{
    HonestBip110Chain net(40, 46, 46);
    TempDir tmp;
    uint256 work;
    {
        HeaderChain chain(fork_checkpoint(net), tmp.dir.string());
        GH_CHECK(chain.init());
        GH_CHECK(chain.add_headers(net.range(41, 45)) == 5);
        work = chain.cumulative_work();
    }
    HeaderChain chain(without_fork_checkpoint(net), tmp.dir.string());
    GH_CHECK(chain.init());
    GH_CHECK(chain.tip().has_value() && chain.tip()->block_hash == net.hash(45));
    GH_CHECK(!chain.has_header(net.hash(0)));

    GH_CHECK(!chain.add_header(net.at(0)));
    GH_CHECK(chain.add_headers(net.range(0, 1)) == 0);
    GH_CHECK(chain.tip().has_value() && chain.tip()->block_hash == net.hash(45));
    GH_CHECK(chain.height() == 45u);
    GH_CHECK(chain.cumulative_work() == work);
    GH_CHECK(!chain.has_header(net.hash(0)));
    GH_CHECK(chain.add_header(net.at(46)));
    GH_CHECK(chain.height() == 46u);
}

// The genesis header handed to a --fork-checkpoint store (the root at the
// first BLAKE2b block, 40, headers up to 50, a synced tip), then what the
// node does next: a getheaders from its tip answered from the served chain
// until nothing new comes, a live header at the tip + 1, a restart (the store
// reloaded, main_bip110's start with --fork-checkpoint) and another live
// header.
void AnAnchoredTipHoldsThroughResyncLiveHeaderAndRestart()
{
    constexpr uint32_t kCp = 40, kTip = 50;
    HonestBip110Chain net(kCp, kTip + 2, kTip);
    const uint256 proof = bip110::coin::get_block_proof(kEasyBits);
    TempDir tmp;
    uint256 w0;
    {
        Bip110Node node(fork_checkpoint(net), tmp.dir.string());
        GH_CHECK(node.chain.init());
        GH_CHECK(node.chain.add_headers(net.range(kCp + 1, kTip)) == static_cast<int>(kTip - kCp));
        node.start(net);
        w0 = node.chain.cumulative_work();
        expect_tip(node, net, "0 anchored", kTip, w0);

        // 1. A peer's headers message with the genesis header.
        node.on_headers({net.at(0)});
        expect_tip(node, net, "1 genesis header", kTip, w0);

        // 2. A getheaders from the tip, answered until nothing new comes;
        //    then the header-sync driver.
        node.ask_from_tip();
        node.answer(net);
        node.poll(net);
        expect_tip(node, net, "2 resync", kTip, w0);

        // 3. A live header at the tip + 1.
        net.served = kTip + 1;
        node.on_headers({net.at(kTip + 1)});
        node.answer(net);
        node.poll(net);
        expect_tip(node, net, "3 live header", kTip + 1, w0 + proof);
    }
    // 4. A restart: the store reloaded, main_bip110's start, then a live
    //    header.
    {
        Bip110Node node(fork_checkpoint(net), tmp.dir.string());
        GH_CHECK(node.chain.init());
        expect_tip(node, net, "4 reload", kTip + 1, w0 + proof);
        node.start(net);
        node.poll(net);
        expect_tip(node, net, "4 start", kTip + 1, w0 + proof);

        net.served = kTip + 2;
        node.on_headers({net.at(kTip + 2)});
        node.answer(net);
        expect_tip(node, net, "5 live header after the restart", kTip + 2, w0 + proof + proof);
    }
}

// The same store, the live header taken before any getheaders the genesis
// header could lead to is answered: (A) none sent before it, (B) one from the
// tip sent before it and answered after it.
void AnAnchoredTipHoldsWhenALiveHeaderComesFirst()
{
    constexpr uint32_t kCp = 40, kTip = 50;
    const uint256 proof = bip110::coin::get_block_proof(kEasyBits);
    for (const bool asked_first : {false, true}) {
        const std::string tag = asked_first ? "B " : "A ";
        HonestBip110Chain net(kCp, kTip + 1, kTip);
        Bip110Node node(fork_checkpoint(net), "");
        GH_CHECK(node.chain.init());
        GH_CHECK(node.chain.add_headers(net.range(kCp + 1, kTip)) == static_cast<int>(kTip - kCp));
        node.start(net);
        const uint256 w0 = node.chain.cumulative_work();

        node.on_headers({net.at(0)});
        if (asked_first)
            node.ask_from_tip();
        expect_tip(node, net, tag + "T1 genesis header", kTip, w0);

        net.served = kTip + 1;
        auto pending = std::move(node.asks);
        node.asks.clear();
        node.on_headers({net.at(kTip + 1)});
        expect_tip(node, net, tag + "T2 live header before any answer", kTip + 1, w0 + proof);

        for (auto& loc : pending)
            node.asks.push_back(std::move(loc));
        node.answer(net);
        node.ask_from_tip();
        node.answer(net);
        node.poll(net);
        expect_tip(node, net, tag + "T3 the answers", kTip + 1, w0 + proof);
    }
}

} // namespace

int run_genesis_header_kat()
{
    std::printf("\n---- bip110 genesis header: only an empty store starts from it ----\n");
    g_failures = 0;
    run_case("TheDefaultStartHasItAsTheRoot", TheDefaultStartHasItAsTheRoot);
    run_case("AnEmptyStoreStartsFromIt", AnEmptyStoreStartsFromIt);
    run_case("AnAnchoredStoreRefusesIt", AnAnchoredStoreRefusesIt);
    run_case("AStoreWithATipAndNoGenesisEntryRefusesIt", AStoreWithATipAndNoGenesisEntryRefusesIt);
    run_case("AnAnchoredTipHoldsThroughResyncLiveHeaderAndRestart",
             AnAnchoredTipHoldsThroughResyncLiveHeaderAndRestart);
    run_case("AnAnchoredTipHoldsWhenALiveHeaderComesFirst", AnAnchoredTipHoldsWhenALiveHeaderComesFirst);
    if (g_failures)
        std::printf("FAIL: bip110 genesis header: %d check(s) failed\n", g_failures);
    return g_failures;
}
