// SPDX-License-Identifier: AGPL-3.0-or-later
// The genesis header starts only an empty BTC header store.
//
// The genesis branch of HeaderChain::add_header_internal sets the tip, its
// height and the best work. Only a store without a tip takes the genesis
// header; a store that has one keeps its tip, height and best work.
//
// Every BTCChainParams factory seeds the genesis hash as the store's height-0
// root (fast_start_checkpoint {0, genesis}); at the node's defaults a peer's
// genesis header is already known and changes nothing. A store that holds a
// tip but no genesis entry (one started from a checkpoint above genesis) does
// not take it either.
//
// Driven through a REAL btc::coin::HeaderChain (in memory, or over a LevelDB
// directory for the restart) and main_btc's header sync, modelled: its
// new_headers handler (a full batch asks for the next one from the batch's
// last header; a smaller one marks the sync caught up) and its getheaders
// from the tip (the initial one, the standalone driver while not caught up,
// the tip-reconcile poll while a submit is pending). A peer answers getheaders
// as Bitcoin Core does. Each step's state is printed; its tip, height, best
// work and "synced" are checked.
//
// Built in the btc_share_test target.

#include <gtest/gtest.h>

#include <core/uint256.hpp>
#include <impl/btc/coin/header_chain.hpp>

#include <cstdint>
#include <ctime>
#include <deque>
#include <filesystem>
#include <iostream>
#include <map>
#include <random>
#include <string>
#include <vector>

namespace {

using btc::coin::BlockHeaderType;
using btc::coin::BTCChainParams;
using btc::coin::HeaderChain;

constexpr uint32_t kEasyBits = 0x207fffff;   // the regtest powLimit

/// Headers per getheaders answer in these tests. It stands for Core's 2,000
/// (main_btc asks for the next batch after a batch of 2,000).
constexpr size_t kPeerBatch = 8;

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

// Bitcoin Core's genesis headers (kernel/chainparams.cpp).
BlockHeaderType mainnet_genesis() { return genesis_header(1231006505, 0x1d00ffff, 2083236893); }
BlockHeaderType testnet3_genesis() { return genesis_header(1296688602, 0x1d00ffff, 414098458); }
BlockHeaderType regtest_genesis() { return genesis_header(1296688602, kEasyBits, 2); }

/// A chain a peer serves, on the regtest genesis: the heights up to the
/// checkpoint stamped years ago, the ones above it within the last hour (a
/// synced tip). The peer serves the heights up to `served`.
struct HonestBtcChain {
    std::vector<BlockHeaderType> headers;  // by height
    std::map<uint256, uint32_t> height_of;
    uint32_t cp;
    uint32_t served;

    HonestBtcChain(uint32_t cp_height, uint32_t top, uint32_t served_top)
        : cp(cp_height), served(served_top)
    {
        const auto params = BTCChainParams::regtest();
        const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
        headers.push_back(regtest_genesis());
        height_of[btc::coin::block_hash(headers[0])] = 0;
        for (uint32_t h = 1; h <= top; ++h) {
            BlockHeaderType x;
            x.m_version = 0x20000000;
            x.m_previous_block = btc::coin::block_hash(headers.back());
            x.m_merkle_root.SetHex(std::to_string(7000 + h));
            x.m_timestamp = h <= cp ? headers[0].m_timestamp + 600 * h : now - 60 - 600 * (top - h);
            x.m_bits = kEasyBits;
            x.m_nonce = 0;
            while (!btc::coin::check_pow(btc::coin::block_hash(x), x.m_bits, params.pow_limit))
                ++x.m_nonce;
            height_of[btc::coin::block_hash(x)] = h;
            headers.push_back(x);
        }
    }

    const BlockHeaderType& at(uint32_t h) const { return headers.at(h); }
    uint256 hash(uint32_t h) const { return btc::coin::block_hash(headers.at(h)); }

    /// getheaders as Bitcoin Core answers it: the headers after the first
    /// locator hash on this chain (none on it: after genesis), at most `max`.
    std::vector<BlockHeaderType> getheaders(const std::vector<uint256>& locator, size_t max) const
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

/// The node's start (main_btc: BTCChainParams::regtest() here).
BTCChainParams defaults() { return BTCChainParams::regtest(); }

/// A store started from a checkpoint above genesis: its root is `cp`.
BTCChainParams from_checkpoint(const HonestBtcChain& net)
{
    auto p = BTCChainParams::regtest();
    p.fast_start_checkpoint = BTCChainParams::Checkpoint{net.cp, net.hash(net.cp)};
    return p;
}

/// No root: init() leaves the store empty.
BTCChainParams no_root(BTCChainParams p = BTCChainParams::regtest())
{
    p.fast_start_checkpoint.reset();
    return p;
}

/// main_btc's header sync around a HeaderChain. Every getheaders the node
/// sends is answered from the served chain.
struct BtcNode {
    HeaderChain chain;
    bool caught_up = false;
    uint32_t last_height = 0;
    std::deque<std::vector<uint256>> asks;  // the locators of the getheaders sent

    BtcNode(const BTCChainParams& p, const std::string& db) : chain(p, db) {}

    /// main_btc's new_headers handler.
    void on_headers(const std::vector<BlockHeaderType>& headers)
    {
        if (headers.empty())
            return;
        chain.add_headers(headers);
        if (headers.size() >= kPeerBatch) {
            caught_up = false;
            asks.push_back({btc::coin::block_hash(headers.back())});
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
    void answer(const HonestBtcChain& net)
    {
        for (int guard = 0; guard < 1000; ++guard) {
            if (asks.empty())
                return;
            const auto loc = asks.front();
            asks.pop_front();
            on_headers(net.getheaders(loc, kPeerBatch));
        }
        ADD_FAILURE() << "the header sync did not settle";
    }

    /// main_btc's start: the initial getheaders from the tip, answered.
    void start(const HonestBtcChain& net)
    {
        last_height = chain.height();
        ask_from_tip();
        answer(net);
    }

    /// Two ticks of the standalone driver: a getheaders from the tip while
    /// not caught up and not advancing, answered.
    void poll(const HonestBtcChain& net)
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
/// checked, and that no genesis entry was stored.
void expect_tip(const HeaderChain& chain, const HonestBtcChain& net, const std::string& step,
                uint32_t height, const uint256& work)
{
    const auto tip = chain.tip();
    const bool synced = chain.is_synced();
    std::cout << "[ btc genesis ] " << step << ": tip=" << (tip ? net.name(tip->block_hash) : "(none)")
              << " height=" << chain.height() << " best_work=" << chain.cumulative_work().GetLow64()
              << " synced=" << synced << " genesis_stored=" << chain.has_header(net.hash(0))
              << " size=" << chain.size() << std::endl;
    ASSERT_TRUE(tip.has_value()) << step;
    EXPECT_EQ(tip->block_hash, net.hash(height)) << step << ": the tip is " << net.name(tip->block_hash);
    EXPECT_EQ(chain.height(), height) << step;
    EXPECT_EQ(chain.cumulative_work(), work) << step;
    EXPECT_TRUE(synced) << step;
    EXPECT_FALSE(chain.has_header(net.hash(0))) << step << ": a genesis entry was stored";
}

struct TempDir {
    std::filesystem::path dir;
    TempDir()
    {
        std::mt19937_64 rng(std::random_device{}());
        dir = std::filesystem::temp_directory_path() / ("btc_genesis_store_" + std::to_string(rng()));
    }
    ~TempDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

} // namespace

// Every factory's store starts with the genesis hash as its root; a peer's
// genesis header is already known there: tip, height and best work stay, the
// root stays the seeded entry, and the sync goes on from it.
TEST(BtcGenesisHeader, TheDefaultStartHasItAsTheRoot)
{
    const std::pair<const char*, BTCChainParams> factories[] = {
        {"mainnet", BTCChainParams::mainnet()},
        {"testnet3", BTCChainParams::testnet()},
        {"testnet4", BTCChainParams::testnet4()},
        {"regtest", BTCChainParams::regtest()},
    };
    for (const auto& [name, p] : factories) {
        SCOPED_TRACE(name);
        ASSERT_TRUE(p.fast_start_checkpoint.has_value());
        EXPECT_EQ(p.fast_start_checkpoint->height, 0u);
        EXPECT_EQ(p.fast_start_checkpoint->hash, p.genesis_hash);
        HeaderChain chain(p);
        ASSERT_TRUE(chain.init());
        ASSERT_TRUE(chain.tip().has_value());
        EXPECT_EQ(chain.tip()->block_hash, p.genesis_hash);
        EXPECT_EQ(chain.height(), 0u);
        EXPECT_EQ(chain.size(), 1u);
        EXPECT_EQ(chain.cumulative_work(), uint256::ONE);
    }

    const std::pair<BTCChainParams, BlockHeaderType> nets[] = {
        {BTCChainParams::mainnet(), mainnet_genesis()},
        {BTCChainParams::testnet(), testnet3_genesis()},
        {BTCChainParams::regtest(), regtest_genesis()},
    };
    for (const auto& [p, g] : nets) {
        ASSERT_EQ(btc::coin::block_hash(g), p.genesis_hash);
        HeaderChain chain(p);
        ASSERT_TRUE(chain.init());
        EXPECT_FALSE(chain.add_header(g));
        EXPECT_EQ(chain.add_headers({g}), 0);
        ASSERT_TRUE(chain.tip().has_value());
        EXPECT_EQ(chain.tip()->block_hash, p.genesis_hash);
        EXPECT_EQ(chain.height(), 0u);
        EXPECT_EQ(chain.cumulative_work(), uint256::ONE);
        ASSERT_TRUE(chain.get_header(p.genesis_hash).has_value());
        EXPECT_EQ(chain.get_header(p.genesis_hash)->header.m_bits, g.m_bits);
    }

    HonestBtcChain net(40, 43, 43);
    HeaderChain chain(defaults());
    ASSERT_TRUE(chain.init());
    EXPECT_EQ(chain.add_headers({net.at(0), net.at(1), net.at(2), net.at(3)}), 3);
    EXPECT_EQ(chain.height(), 3u);
    ASSERT_TRUE(chain.tip().has_value());
    EXPECT_EQ(chain.tip()->block_hash, net.hash(3));
}

// A store without a root starts from the genesis header, alone or first in a
// peer's batch, and the sync goes on from it.
TEST(BtcGenesisHeader, AnEmptyStoreStartsFromIt)
{
    HonestBtcChain net(40, 43, 43);
    const uint256 proof = btc::coin::get_block_proof(kEasyBits);
    {
        HeaderChain chain(no_root());
        ASSERT_TRUE(chain.init());
        ASSERT_EQ(chain.size(), 0u);
        ASSERT_FALSE(chain.tip().has_value());
        EXPECT_TRUE(chain.add_header(net.at(0)));
        ASSERT_TRUE(chain.tip().has_value());
        EXPECT_EQ(chain.tip()->block_hash, net.hash(0));
        EXPECT_EQ(chain.height(), 0u);
        EXPECT_EQ(chain.cumulative_work(), proof);
        EXPECT_EQ(chain.add_headers({net.at(1), net.at(2), net.at(3)}), 3);
        EXPECT_EQ(chain.height(), 3u);
        EXPECT_EQ(chain.cumulative_work(), proof + proof + proof + proof);
    }
    {
        HeaderChain chain(no_root());
        ASSERT_TRUE(chain.init());
        EXPECT_EQ(chain.add_headers({net.at(0), net.at(1)}), 2);
        EXPECT_EQ(chain.height(), 1u);
    }
    {
        const auto p = no_root(BTCChainParams::mainnet());
        HeaderChain chain(p);
        ASSERT_TRUE(chain.init());
        EXPECT_TRUE(chain.add_header(mainnet_genesis()));
        ASSERT_TRUE(chain.tip().has_value());
        EXPECT_EQ(chain.tip()->block_hash, p.genesis_hash);
        EXPECT_EQ(chain.height(), 0u);
        EXPECT_EQ(chain.cumulative_work(), btc::coin::get_block_proof(0x1d00ffff));
    }
}

// A store that has a tip does not take the genesis header, alone or in a
// batch: its tip, height and best work stay, and it keeps extending. A root
// from the checkpoint alone, a dynamic checkpoint, and a root with headers.
TEST(BtcGenesisHeader, AnAnchoredStoreRefusesIt)
{
    HonestBtcChain net(40, 46, 46);
    for (const bool dynamic : {false, true}) {
        SCOPED_TRACE(dynamic ? "dynamic checkpoint" : "checkpoint root");
        HeaderChain chain(dynamic ? no_root() : from_checkpoint(net));
        ASSERT_TRUE(chain.init());
        if (dynamic)
            chain.set_dynamic_checkpoint(net.cp, net.hash(net.cp));
        ASSERT_EQ(chain.height(), net.cp);
        EXPECT_FALSE(chain.add_header(net.at(0)));
        EXPECT_EQ(chain.add_headers({net.at(0)}), 0);
        ASSERT_TRUE(chain.tip().has_value());
        EXPECT_EQ(chain.tip()->block_hash, net.hash(net.cp));
        EXPECT_EQ(chain.height(), net.cp);
        EXPECT_EQ(chain.cumulative_work(), uint256::ONE);
        EXPECT_FALSE(chain.has_header(net.hash(0)));
    }
    HeaderChain chain(from_checkpoint(net));
    ASSERT_TRUE(chain.init());
    const std::vector<BlockHeaderType> above(net.headers.begin() + 41, net.headers.begin() + 46);
    ASSERT_EQ(chain.add_headers(above), 5);
    ASSERT_EQ(chain.height(), 45u);
    const uint256 work = chain.cumulative_work();

    EXPECT_FALSE(chain.add_header(net.at(0))) << "the genesis header is refused by an anchored store";
    EXPECT_EQ(chain.add_headers({net.at(0)}), 0);
    EXPECT_EQ(chain.add_headers({net.at(0), net.at(1)}), 0);
    ASSERT_TRUE(chain.tip().has_value());
    EXPECT_EQ(chain.tip()->block_hash, net.hash(45)) << "the tip did not move";
    EXPECT_EQ(chain.height(), 45u);
    EXPECT_EQ(chain.cumulative_work(), work);
    EXPECT_TRUE(chain.is_synced());
    EXPECT_FALSE(chain.has_header(net.hash(0)));
    EXPECT_FALSE(chain.has_header(net.hash(1)));

    EXPECT_TRUE(chain.add_header(net.at(46))) << "the chain keeps extending from its tip";
    EXPECT_EQ(chain.height(), 46u);
}

// A store written from a checkpoint above genesis, reopened at the node's
// defaults: init() loads its tip and seeds no root; it holds a tip and no
// genesis entry. It does not take the genesis header.
TEST(BtcGenesisHeader, AStoreWithATipAndNoGenesisEntryRefusesIt)
{
    HonestBtcChain net(40, 46, 46);
    TempDir tmp;
    uint256 work;
    {
        HeaderChain chain(from_checkpoint(net), tmp.dir.string());
        ASSERT_TRUE(chain.init());
        const std::vector<BlockHeaderType> above(net.headers.begin() + 41, net.headers.begin() + 46);
        ASSERT_EQ(chain.add_headers(above), 5);
        work = chain.cumulative_work();
    }
    HeaderChain chain(defaults(), tmp.dir.string());
    ASSERT_TRUE(chain.init());
    ASSERT_TRUE(chain.tip().has_value());
    ASSERT_EQ(chain.tip()->block_hash, net.hash(45));
    ASSERT_FALSE(chain.has_header(net.hash(0)));

    EXPECT_FALSE(chain.add_header(net.at(0)));
    EXPECT_EQ(chain.add_headers({net.at(0), net.at(1)}), 0);
    ASSERT_TRUE(chain.tip().has_value());
    EXPECT_EQ(chain.tip()->block_hash, net.hash(45));
    EXPECT_EQ(chain.height(), 45u);
    EXPECT_EQ(chain.cumulative_work(), work);
    EXPECT_FALSE(chain.has_header(net.hash(0)));
    EXPECT_TRUE(chain.add_header(net.at(46)));
    EXPECT_EQ(chain.height(), 46u);
}

// The genesis header handed to a store with a tip and no genesis entry (a
// checkpoint root at 40, headers up to 50, a synced tip), then what the node
// does next: a getheaders from its tip answered from the served chain until
// nothing new comes, a live header at the tip + 1, a restart at the node's
// defaults (the store reloaded, main_btc's start) and another live header.
TEST(BtcGenesisHeader, AnAnchoredTipHoldsThroughResyncLiveHeaderAndRestart)
{
    constexpr uint32_t kCp = 40, kTip = 50;
    HonestBtcChain net(kCp, kTip + 2, kTip);
    const uint256 proof = btc::coin::get_block_proof(kEasyBits);
    TempDir tmp;
    uint256 w0;
    {
        BtcNode node(from_checkpoint(net), tmp.dir.string());
        ASSERT_TRUE(node.chain.init());
        const std::vector<BlockHeaderType> above(net.headers.begin() + kCp + 1, net.headers.begin() + kTip + 1);
        ASSERT_EQ(node.chain.add_headers(above), static_cast<int>(kTip - kCp));
        node.start(net);
        w0 = node.chain.cumulative_work();
        expect_tip(node.chain, net, "0 anchored", kTip, w0);

        // 1. A peer's headers message with the genesis header.
        node.on_headers({net.at(0)});
        expect_tip(node.chain, net, "1 genesis header", kTip, w0);

        // 2. A getheaders from the tip, answered until nothing new comes;
        //    then the standalone driver.
        node.ask_from_tip();
        node.answer(net);
        node.poll(net);
        expect_tip(node.chain, net, "2 resync", kTip, w0);

        // 3. A live header at the tip + 1.
        net.served = kTip + 1;
        node.on_headers({net.at(kTip + 1)});
        node.answer(net);
        node.poll(net);
        expect_tip(node.chain, net, "3 live header", kTip + 1, w0 + proof);
    }
    // 4. A restart: the store reloaded at the node's defaults, main_btc's
    //    start, then a live header.
    {
        BtcNode node(defaults(), tmp.dir.string());
        ASSERT_TRUE(node.chain.init());
        expect_tip(node.chain, net, "4 reload", kTip + 1, w0 + proof);
        node.start(net);
        node.poll(net);
        expect_tip(node.chain, net, "4 start", kTip + 1, w0 + proof);

        net.served = kTip + 2;
        node.on_headers({net.at(kTip + 2)});
        node.answer(net);
        expect_tip(node.chain, net, "5 live header after the restart", kTip + 2, w0 + proof + proof);
    }
}

// The same store, the live header taken before any getheaders the genesis
// header could lead to is answered: (A) none sent before it, (B) one from the
// tip sent before it and answered after it.
TEST(BtcGenesisHeader, AnAnchoredTipHoldsWhenALiveHeaderComesFirst)
{
    constexpr uint32_t kCp = 40, kTip = 50;
    const uint256 proof = btc::coin::get_block_proof(kEasyBits);
    for (const bool asked_first : {false, true}) {
        SCOPED_TRACE(asked_first ? "B: a getheaders from the tip sent first" : "A: no getheaders sent first");
        const std::string tag = asked_first ? "B " : "A ";
        HonestBtcChain net(kCp, kTip + 1, kTip);
        BtcNode node(from_checkpoint(net), "");
        ASSERT_TRUE(node.chain.init());
        const std::vector<BlockHeaderType> above(net.headers.begin() + kCp + 1, net.headers.begin() + kTip + 1);
        ASSERT_EQ(node.chain.add_headers(above), static_cast<int>(kTip - kCp));
        node.start(net);
        const uint256 w0 = node.chain.cumulative_work();

        node.on_headers({net.at(0)});
        if (asked_first)
            node.ask_from_tip();
        expect_tip(node.chain, net, tag + "T1 genesis header", kTip, w0);

        net.served = kTip + 1;
        auto pending = std::move(node.asks);
        node.asks.clear();
        node.on_headers({net.at(kTip + 1)});
        expect_tip(node.chain, net, tag + "T2 live header before any answer", kTip + 1, w0 + proof);

        for (auto& loc : pending)
            node.asks.push_back(std::move(loc));
        node.answer(net);
        node.ask_from_tip();
        node.answer(net);
        node.poll(net);
        expect_tip(node.chain, net, tag + "T3 the answers", kTip + 1, w0 + proof);
    }
}
