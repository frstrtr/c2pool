// SPDX-License-Identifier: AGPL-3.0-or-later
//
// chain::PreparedList (sharechain/prepared_list.hpp) orders one inbound batch
// of shares parents-first before phase 2 adds them to the sharechain. It keeps
// one node per hash: make_node() gives a second object with an already placed
// hash no node. Before, the second object's node overwrote the first in
// `nodes`, so ~PreparedList (which frees only what `nodes` holds) never freed
// the first node, and the batch's result listed the share twice.
//
// Oracle: an item type that counts its live copies. Each node holds a copy of
// its item, so a node ~PreparedList does not free keeps one copy alive. The
// sanitizer CI job runs with detect_leaks=0, so the count, not LeakSanitizer,
// sees that leak.
//
//   SameHashPairLeavesNothingBehind: one hash twice, in every input order:
//       listed once, and every copy freed with the list
//   DuplicateFreeBatchMatchesMaster: random batches without a duplicate hash
//       give exactly master's result (prepared_list_master_ref.hpp, a verbatim
//       copy of the header before this change)
//   DuplicateBatchMatchesDeduplicatedBatch: the same batches with copies of
//       some shares added give the result of the batch without them

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <random>
#include <set>
#include <vector>

#include <sharechain/prepared_list.hpp>
#include "prepared_list_master_ref.hpp"

namespace {

struct Item
{
    static inline long live = 0;

    uint64_t h{0};
    uint64_t p{0};
    int tag{0};   // tells two objects with one hash apart

    Item() { ++live; }
    Item(uint64_t hash, uint64_t prev, int t = 0) : h(hash), p(prev), tag(t) { ++live; }
    Item(const Item& o) : h(o.h), p(o.p), tag(o.tag) { ++live; }
    Item& operator=(const Item&) = default;
    ~Item() { --live; }

    uint64_t hash() const { return h; }
    uint64_t prev_hash() const { return p; }
};

std::vector<uint64_t> fixed_order(std::vector<Item> batch)
{
    chain::PreparedList<uint64_t, Item> list(batch);
    std::vector<uint64_t> out;
    for (const auto& it : list.build_list())
        out.push_back(it.hash());
    return out;
}

std::vector<uint64_t> master_order(std::vector<Item> batch)
{
    chain_master_ref::PreparedList<uint64_t, Item> list(batch);
    std::vector<uint64_t> out;
    for (const auto& it : list.build_list())
        out.push_back(it.hash());
    return out;
}

// Chains with distinct roots: no two items share a prev hash, so master's
// order is fully determined (siblings would be ordered by node address).
// Hash = 1000 * chain + depth + 1; each chain hangs off its own outside root.
std::vector<Item> fork_free_batch(std::mt19937& rng)
{
    std::uniform_int_distribution<int> nchains(1, 5), len(1, 12);
    std::vector<Item> batch;
    const int chains = nchains(rng);
    for (int c = 0; c < chains; ++c)
    {
        const uint64_t base = 1000ull * static_cast<uint64_t>(c + 1);
        uint64_t prev = 900000ull + static_cast<uint64_t>(c);   // outside the batch
        const int n = len(rng);
        for (int d = 0; d < n; ++d)
        {
            const uint64_t h = base + static_cast<uint64_t>(d) + 1;
            batch.emplace_back(h, prev);
            prev = h;
        }
    }
    std::shuffle(batch.begin(), batch.end(), rng);
    return batch;
}

// A random forest: each item's parent is an earlier item or outside the batch.
std::vector<Item> forest_batch(std::mt19937& rng)
{
    std::uniform_int_distribution<int> size(1, 30);
    const int n = size(rng);
    std::vector<Item> batch;
    for (int i = 0; i < n; ++i)
    {
        const uint64_t h = 5000ull + static_cast<uint64_t>(i);
        uint64_t prev = 800000ull + static_cast<uint64_t>(rng() % 3);
        if (i > 0 && rng() % 4 != 0)
            prev = 5000ull + static_cast<uint64_t>(rng() % static_cast<uint64_t>(i));
        batch.emplace_back(h, prev);
    }
    std::shuffle(batch.begin(), batch.end(), rng);
    return batch;
}

// Every hash once, and every parent in the batch before its children.
void expect_topological(const std::vector<Item>& batch, const std::vector<uint64_t>& order)
{
    std::set<uint64_t> unique;
    std::map<uint64_t, uint64_t> parent;
    for (const auto& it : batch) { unique.insert(it.h); parent[it.h] = it.p; }
    ASSERT_EQ(order.size(), unique.size()) << "each hash listed exactly once";
    std::map<uint64_t, size_t> pos;
    for (size_t i = 0; i < order.size(); ++i) pos[order[i]] = i;
    ASSERT_EQ(pos.size(), unique.size());
    for (const auto& [h, p] : parent)
        if (pos.count(p))
            EXPECT_LT(pos[p], pos[h]) << "parent " << p << " before " << h;
}

std::vector<Item> with_copies(const std::vector<Item>& batch, std::mt19937& rng)
{
    std::vector<Item> out = batch;
    std::uniform_int_distribution<int> k(1, 3);
    const int copies = k(rng);
    for (int i = 0; i < copies; ++i)
    {
        Item copy = batch[rng() % batch.size()];
        copy.tag = 100 + i;
        out.insert(out.begin() + static_cast<long>(rng() % (out.size() + 1)), copy);
    }
    return out;
}

} // namespace

TEST(PreparedListSameHash, SameHashPairLeavesNothingBehind)
{
    const long before = Item::live;
    {
        // p <- {a, b} (one hash, two objects) <- c, in every input order.
        std::vector<Item> base{Item(1, 0), Item(2, 1, 1), Item(2, 1, 2), Item(3, 2)};
        std::vector<int> idx{0, 1, 2, 3};
        do
        {
            std::vector<Item> batch;
            for (int i : idx) batch.push_back(base[i]);
            const auto order = fixed_order(batch);
            EXPECT_EQ(order, (std::vector<uint64_t>{1, 2, 3}))
                << "the shared hash is listed once, parents first";
        } while (std::next_permutation(idx.begin(), idx.end()));

        // The pair alone, and the pair as roots of the batch.
        EXPECT_EQ(fixed_order({Item(7, 6, 1), Item(7, 6, 2)}), (std::vector<uint64_t>{7}));
        EXPECT_EQ(fixed_order({Item(7, 6, 1), Item(8, 7), Item(7, 6, 2)}),
                  (std::vector<uint64_t>{7, 8}));
    }
    EXPECT_EQ(Item::live, before)
        << "every node the list allocated is freed with it";
}

TEST(PreparedListSameHash, DuplicateFreeBatchMatchesMaster)
{
    const long before = Item::live;
    {
        std::mt19937 rng(20261211);
        for (int round = 0; round < 300; ++round)
        {
            const auto batch = fork_free_batch(rng);
            EXPECT_EQ(fixed_order(batch), master_order(batch)) << "fork-free round " << round;
        }
        for (int round = 0; round < 300; ++round)
        {
            // With forks master orders siblings by node address: compare the
            // property phase 2 relies on, and the same set of hashes.
            const auto batch = forest_batch(rng);
            const auto fixed = fixed_order(batch);
            auto master = master_order(batch);
            expect_topological(batch, fixed);
            auto a = fixed;
            std::sort(a.begin(), a.end());
            std::sort(master.begin(), master.end());
            EXPECT_EQ(a, master) << "forest round " << round;
        }
    }
    EXPECT_EQ(Item::live, before);
}

TEST(PreparedListSameHash, DuplicateBatchMatchesDeduplicatedBatch)
{
    const long before = Item::live;
    {
        std::mt19937 rng(11122026);
        for (int round = 0; round < 300; ++round)
        {
            const auto batch = fork_free_batch(rng);
            const auto dup = with_copies(batch, rng);
            EXPECT_EQ(fixed_order(dup), fixed_order(batch)) << "fork-free round " << round;
            EXPECT_EQ(fixed_order(dup), master_order(batch)) << "fork-free round " << round;
        }
        for (int round = 0; round < 300; ++round)
        {
            const auto batch = forest_batch(rng);
            const auto dup = with_copies(batch, rng);
            const auto fixed = fixed_order(dup);
            expect_topological(batch, fixed);
            auto a = fixed, b = fixed_order(batch);
            std::sort(a.begin(), a.end());
            std::sort(b.begin(), b.end());
            EXPECT_EQ(a, b) << "forest round " << round;
        }
    }
    EXPECT_EQ(Item::live, before)
        << "a batch with copies frees every node it allocated";
}
