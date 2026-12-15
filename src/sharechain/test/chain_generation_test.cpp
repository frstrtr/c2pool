// SPDX-License-Identifier: AGPL-3.0-or-later
//
// ShareChain::generation(): a counter that changes whenever the chain's
// structure changes (the shares it holds, their prev links, its heads and
// tails), so equal values read under one lock discipline mean the same
// structure.
//
//   * Every mutator changes it: add (both overloads, every head/tail case),
//     remove (branches 1, 2 with and without siblings, 3, 4), trim when it
//     evicts, clear_unowned.
//   * A call that changes nothing leaves it unchanged: reads, an aborted
//     remove, a remove of an absent hash, a trim that evicts nothing.
//   * Over seeded random forests (forks, disconnected segments, parents after
//     their children, every remove branch, aborted removes, re-added hashes),
//     after every operation: a structure change changed the generation, and
//     every generation ever read maps to one structure.
//   * Source pin: every member of ShareChain that writes m_shares, m_reverse,
//     m_heads or m_tails calls bump_generation(), the set of such members is
//     the one driven here, the counter is only ever incremented, and no member
//     hands out a writable reference to those maps.

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <core/uint256.hpp>
#include <impl/ltc/share.hpp>
#include <sharechain/test/random_forest.hpp>

namespace {

using forest_test::make_hash;
using forest_test::make_share;

constexpr uint32_t kBits = 0x1e0fffff;

// Everything a reader can learn about the chain's structure.
struct Structure {
    std::vector<std::pair<uint256, uint256>> links;              // (hash, prev), sorted
    std::vector<std::pair<uint256, uint256>> heads;              // (head, tail), sorted
    std::vector<std::pair<uint256, std::vector<uint256>>> tails; // (tail, heads), sorted
    std::vector<std::pair<uint256, std::vector<uint256>>> reverse;

    bool operator==(const Structure&) const = default;
};

Structure structure_of(ltc::ShareChain& chain)
{
    Structure s;
    for (const auto& [h, t] : chain.get_heads())
        s.heads.emplace_back(h, t);
    for (const auto& [t, hs] : chain.get_tails())
        s.tails.emplace_back(t, std::vector<uint256>(hs.begin(), hs.end()));
    for (const auto& [p, cs] : chain.get_reverse()) {
        s.reverse.emplace_back(p, std::vector<uint256>(cs.begin(), cs.end()));
        for (const auto& c : cs)
            if (chain.contains(c))
                s.links.emplace_back(c, p);
    }
    std::sort(s.links.begin(), s.links.end());
    std::sort(s.heads.begin(), s.heads.end());
    std::sort(s.tails.begin(), s.tails.end());
    std::sort(s.reverse.begin(), s.reverse.end());
    return s;
}

// Every generation read maps to one structure.
struct GenerationLedger {
    std::map<uint64_t, Structure> seen;

    void observe(ltc::ShareChain& chain)
    {
        const uint64_t g = chain.generation();
        auto s = structure_of(chain);
        auto [it, fresh] = seen.emplace(g, s);
        if (!fresh) {
            ASSERT_TRUE(it->second == s) << "generation " << g << " read for two structures";
        }
    }
};

uint256 H(uint64_t n) { return make_hash(0xC0FFEE, n); }

void add(ltc::ShareChain& chain, const uint256& h, const uint256& prev)
{
    chain.add(make_share(h, prev, kBits));
}

// A linear chain of `n` shares on a missing parent; returns hashes oldest first.
std::vector<uint256> linear(ltc::ShareChain& chain, uint64_t base, int n)
{
    std::vector<uint256> out;
    uint256 prev = H(base + 100000);   // missing parent
    for (int i = 0; i < n; ++i) {
        const uint256 h = H(base + static_cast<uint64_t>(i));
        add(chain, h, prev);
        out.push_back(h);
        prev = h;
    }
    return out;
}

bool is_head(ltc::ShareChain& chain, const uint256& h) { return chain.get_heads().contains(h); }
bool is_tail(ltc::ShareChain& chain, const uint256& h) { return chain.get_tails().contains(h); }

}  // namespace

TEST(ShareChainGeneration, ReadsLeaveItUnchanged)
{
    ltc::ShareChain chain;
    const auto c = linear(chain, 0, 12);
    add(chain, H(500), c[5]);   // a fork
    const uint64_t g = chain.generation();
    const auto before = structure_of(chain);

    EXPECT_TRUE(chain.contains(c[3]));
    EXPECT_EQ(chain.get_height(c.back()), 12);
    EXPECT_EQ(chain.get_last(c.back()), H(100000));
    EXPECT_TRUE(chain.has_depth(c.back(), 12));
    EXPECT_FALSE(chain.has_depth(c.back(), 13));
    size_t n = 0;
    for (auto [hash, data] : chain.get_chain(c.back(), 10)) {
        (void)hash; (void)data;
        ++n;
    }
    EXPECT_EQ(n, 10u);
    EXPECT_TRUE(chain.is_child_of(c[2], c.back()));
    (void)chain.get_work(c.back());
    (void)chain.get_acc_height(c.back());
    (void)chain.get_nth_parent_via_skip(c.back(), 4);
    (void)chain.head_hashes();
    (void)chain.tail_hashes();
    (void)chain.get_share(c[1]);
    (void)chain.get_index(c[1]);
    EXPECT_EQ(chain.size(), 13u);

    EXPECT_EQ(chain.generation(), g);
    EXPECT_TRUE(structure_of(chain) == before);
}

TEST(ShareChainGeneration, EveryAddChangesIt)
{
    ltc::ShareChain chain;
    GenerationLedger ledger;
    ledger.observe(chain);
    uint64_t g = chain.generation();
    auto changed = [&] {
        const uint64_t cur = chain.generation();
        const bool c = cur != g;
        g = cur;
        ledger.observe(chain);
        return c;
    };

    // The variant overload (add(share_t)).
    add(chain, H(1), uint256());            // a genesis: tail is the null hash
    EXPECT_TRUE(changed());
    add(chain, H(2), H(1));                 // extends a head
    EXPECT_TRUE(changed());
    add(chain, H(4), H(3));                 // child before its parent: a new segment
    EXPECT_TRUE(changed());
    add(chain, H(3), H(2));                 // the parent arrives: two segments join
    EXPECT_TRUE(changed());
    EXPECT_EQ(chain.get_height(H(4)), 4);
    add(chain, H(5), H(2));                 // a fork off a mid-chain share
    EXPECT_TRUE(changed());

    // The pointer overload (add(ShareT*)).
    auto* raw = new ltc::MergedMiningShare();
    raw->m_hash = H(6);
    raw->m_prev_hash = H(5);
    raw->m_bits = kBits;
    raw->m_max_bits = kBits;
    raw->m_timestamp = 1700000000u;
    chain.add(raw);
    EXPECT_TRUE(changed());
    EXPECT_EQ(chain.get_height(H(6)), 4);
}

TEST(ShareChainGeneration, EveryRemoveBranchChangesIt)
{
    ltc::ShareChain chain;
    GenerationLedger ledger;
    uint64_t g = 0;
    auto mark = [&] { g = chain.generation(); ledger.observe(chain); };
    auto changed = [&] {
        const bool c = chain.generation() != g;
        mark();
        return c;
    };

    // Branch 1: a head on a tail (a one-share segment).
    add(chain, H(10), uint256());
    mark();
    ASSERT_TRUE(chain.remove(H(10)));
    EXPECT_TRUE(changed());
    EXPECT_EQ(chain.size(), 0u);

    // Branch 2, only child: the head's parent becomes the head.
    add(chain, H(20), uint256());
    add(chain, H(21), H(20));
    mark();
    ASSERT_TRUE(chain.remove(H(21)));
    EXPECT_TRUE(changed());
    EXPECT_TRUE(is_head(chain, H(20)));

    // Branch 2, with a sibling: the parent stays an inner share.
    add(chain, H(22), H(20));
    add(chain, H(23), H(20));
    mark();
    ASSERT_TRUE(chain.remove(H(22)));
    EXPECT_TRUE(changed());
    EXPECT_FALSE(is_head(chain, H(20)));
    EXPECT_TRUE(is_head(chain, H(23)));

    // Branch 3: the only child of a tail; the heads move to the removed hash.
    mark();
    ASSERT_TRUE(chain.remove(H(20)));
    EXPECT_TRUE(changed());
    EXPECT_TRUE(is_tail(chain, H(20)));

    // Branch 4: one of several children of a tail.
    ltc::ShareChain two;
    add(two, H(30), uint256());
    add(two, H(31), H(30));
    add(two, H(40), uint256());
    add(two, H(41), H(40));
    uint64_t g2 = two.generation();
    ASSERT_TRUE(two.remove(H(30)));
    EXPECT_NE(two.generation(), g2);
    EXPECT_TRUE(is_tail(two, H(30)));
    EXPECT_TRUE(is_head(two, H(41)));

    // An aborted remove (a share with dependents) and an absent hash change
    // nothing, the generation included.
    add(chain, H(50), H(23));
    add(chain, H(51), H(50));
    mark();
    const auto before = structure_of(chain);
    EXPECT_FALSE(chain.remove(H(50)));
    EXPECT_FALSE(chain.remove(H(999)));
    EXPECT_FALSE(chain.remove(uint256()));
    EXPECT_FALSE(changed());
    EXPECT_TRUE(structure_of(chain) == before);

    // A borrowing chain's remove (owns_data = false) changes it the same way.
    ltc::ShareChain owner, borrower;
    add(owner, H(60), uint256());
    add(owner, H(61), H(60));
    borrower.add(owner.get_share(H(60)));
    borrower.add(owner.get_share(H(61)));
    g2 = borrower.generation();
    ASSERT_TRUE(borrower.remove(H(61), /*owns_data=*/false));
    EXPECT_NE(borrower.generation(), g2);
    borrower.clear_unowned();
}

TEST(ShareChainGeneration, TrimChangesItOnlyWhenItEvicts)
{
    ltc::ShareChain chain;
    const auto c = linear(chain, 0, 10);
    uint64_t g = chain.generation();
    const auto before = structure_of(chain);

    EXPECT_EQ(chain.trim(c.back(), 10), 0u);     // as long as the chain
    EXPECT_EQ(chain.trim(c.back(), 50), 0u);
    EXPECT_EQ(chain.trim(c.back(), 0), 0u);      // max_size 0: a no-op
    EXPECT_EQ(chain.trim(H(777), 3), 0u);        // an absent head
    EXPECT_EQ(chain.generation(), g);
    EXPECT_TRUE(structure_of(chain) == before);

    std::vector<uint256> evicted;
    EXPECT_EQ(chain.trim(c.back(), 6, true, &evicted), 4u);
    EXPECT_NE(chain.generation(), g);
    EXPECT_EQ(evicted.size(), 4u);
    EXPECT_EQ(chain.size(), 6u);
    g = chain.generation();

    // Deferred destruction: the shares leave the chain, the caller frees them.
    std::vector<ltc::ShareType> deferred;
    EXPECT_EQ(chain.trim(c.back(), 2, true, nullptr, &deferred), 4u);
    EXPECT_NE(chain.generation(), g);
    EXPECT_EQ(deferred.size(), 4u);
    for (auto& s : deferred)
        s.destroy();
}

TEST(ShareChainGeneration, ClearUnownedChangesItAndItNeverRepeats)
{
    ltc::ShareChain owner, borrower;
    GenerationLedger ledger;
    const auto c = linear(owner, 0, 5);
    ledger.observe(borrower);
    for (const auto& h : c) {
        borrower.add(owner.get_share(h));
        ledger.observe(borrower);
    }
    const uint64_t g = borrower.generation();
    borrower.clear_unowned();
    EXPECT_NE(borrower.generation(), g);
    EXPECT_EQ(borrower.size(), 0u);
    ledger.observe(borrower);

    // Refilled with other shares, the chain never reads a generation it read
    // before with another structure.
    ltc::ShareChain owner2;
    const auto d = linear(owner2, 1000, 5);
    for (const auto& h : d) {
        borrower.add(owner2.get_share(h));
        ledger.observe(borrower);
    }
    borrower.clear_unowned();
}

TEST(ShareChainGeneration, RandomForestsChangeItOnEveryStructureChange)
{
    size_t adds = 0, removes_ok = 0, removes_aborted = 0;
    for (uint64_t seed = 1; seed <= 12; ++seed) {
        ltc::ShareChain chain;
        forest_test::ForestGrower<ltc::ShareChain> grower(chain, seed);
        GenerationLedger ledger;
        auto addf = [&](const uint256& h, const uint256& p, uint32_t bits) {
            chain.add(make_share(h, p, bits));
        };
        auto removef = [&](const uint256& h) { return chain.remove(h); };
        ledger.observe(chain);
        for (int op = 0; op < 200; ++op) {
            const uint64_t g = chain.generation();
            const auto before = structure_of(chain);
            if (op > 20 && grower.chance(25)) {
                if (grower.remove_step(removef))
                    ++removes_ok;
                else
                    ++removes_aborted;
            } else {
                grower.grow_step(addf);
                ++adds;
            }
            const auto after = structure_of(chain);
            if (!(after == before)) {
                ASSERT_NE(chain.generation(), g) << "seed " << seed << " op " << op;
            }
            ASSERT_GE(chain.generation(), g);
            ledger.observe(chain);
            if (::testing::Test::HasFatalFailure())
                return;
        }
    }
    EXPECT_GT(adds, 1000u);
    EXPECT_GT(removes_ok, 100u);
    EXPECT_GT(removes_aborted, 10u);
}

// ─── Source pin ────────────────────────────────────────────────────────────

namespace {

std::string read_file(const std::string& path)
{
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Comments and string/char literals blanked out (lengths kept).
std::string strip(const std::string& s)
{
    std::string o = s;
    size_t i = 0;
    while (i < o.size()) {
        if (o.compare(i, 2, "//") == 0) {
            while (i < o.size() && o[i] != '\n') o[i++] = ' ';
        } else if (o.compare(i, 2, "/*") == 0) {
            while (i < o.size() && o.compare(i, 2, "*/") != 0) { if (o[i] != '\n') o[i] = ' '; ++i; }
            if (i < o.size()) { o[i] = o[i + 1] = ' '; i += 2; }
        } else if (o[i] == '"' || o[i] == '\'') {
            const char q = o[i++];
            while (i < o.size() && o[i] != q) {
                if (o[i] == '\\' && i + 1 < o.size()) o[i++] = ' ';
                if (o[i] != '\n') o[i] = ' ';
                ++i;
            }
            ++i;
        } else {
            ++i;
        }
    }
    return o;
}

struct Unit {
    std::string header;   // text before the opening brace
    std::string name;     // the member's name (last identifier before '(' or after class/struct)
    std::string body;
};

// The brace blocks at the top level of the class body: member function
// bodies, nested classes, brace initialisers.
std::vector<Unit> units_of_class(const std::string& src, const std::string& class_decl)
{
    std::vector<Unit> out;
    const size_t at = src.find(class_decl);
    if (at == std::string::npos)
        return out;
    const size_t open = src.find('{', at);
    int depth = 0;
    size_t header_start = open + 1;
    size_t body_start = 0;
    for (size_t i = open; i < src.size(); ++i) {
        const char ch = src[i];
        if (ch == '{') {
            if (depth == 1)
                body_start = i;
            ++depth;
        } else if (ch == '}') {
            --depth;
            if (depth == 0)
                break;
            if (depth == 1) {
                Unit u;
                u.header = src.substr(header_start, body_start - header_start);
                u.body = src.substr(body_start, i - body_start + 1);
                static const std::regex fn(R"(([~A-Za-z_][A-Za-z_0-9]*)\s*\([^()]*(\([^()]*\)[^()]*)*\)[^()]*$)");
                static const std::regex cls(R"((class|struct)\s+([A-Za-z_][A-Za-z_0-9]*)[^;]*$)");
                std::smatch m;
                if (std::regex_search(u.header, m, cls))
                    u.name = m[2];
                else if (std::regex_search(u.header, m, fn))
                    u.name = m[1];
                out.push_back(std::move(u));
                header_start = i + 1;
            }
        } else if (depth == 1 && (ch == ';' || (ch == ':' && i + 1 < src.size() && src[i + 1] != ':' && src[i - 1] != ':'))) {
            header_start = i + 1;
        }
    }
    return out;
}

bool writes_share_maps(const std::string& body)
{
    static const std::string M = R"(\bm_(shares|reverse|heads|tails)\b)";
    static const std::regex method(M + R"(\s*\.\s*(erase|insert|emplace|emplace_hint|try_emplace|insert_or_assign|clear|swap|extract|merge)\s*\()");
    static const std::regex sub_write(M + R"(\s*\[[^\];]*\]\s*(=[^=]|\.\s*(erase|insert|emplace|clear|swap|extract|merge)\s*\())");
    static const std::regex assign(M + R"(\s*=[^=])");
    static const std::regex swap_fn(R"(\bswap\s*\(\s*m_(shares|reverse|heads|tails)\b)");
    static const std::regex ref_bind(R"(\bauto\s*&\s*[A-Za-z_]\w*\s*=\s*)" + M);
    static const std::regex mentions(M);
    static const std::regex iter_write(R"(->\s*second\s*(\.\s*(erase|insert|emplace|clear|swap|extract|merge)\s*\(|=[^=]))");
    return std::regex_search(body, method) || std::regex_search(body, sub_write) ||
           std::regex_search(body, assign) || std::regex_search(body, swap_fn) ||
           std::regex_search(body, ref_bind) ||
           (std::regex_search(body, mentions) && std::regex_search(body, iter_write));
}

}  // namespace

TEST(ShareChainGeneration, EveryMemberThatChangesTheShareMapsBumpsIt)
{
    const std::string path = std::string(C2POOL_IMPL_DIR) + "/../sharechain/sharechain.hpp";
    const std::string raw = read_file(path);
    ASSERT_FALSE(raw.empty()) << path;
    const std::string src = strip(raw);

    const auto units = units_of_class(src, "class ShareChain\n{");
    ASSERT_GT(units.size(), 20u) << "the class body was not found";

    // The members that write the four maps: each bumps the generation, and
    // the set is the one the KATs above drive. A new member here needs a
    // bump_generation() call and a KAT row.
    const std::multiset<std::string> expected{"calculate_head_tail", "add", "clear_unowned", "trim", "remove"};
    std::multiset<std::string> found;
    for (const auto& u : units) {
        if (!writes_share_maps(u.body))
            continue;
        if (u.name == "~ShareChain")
            continue;   // the destructor: nothing reads the chain afterwards
        found.insert(u.name);
        EXPECT_NE(u.body.find("bump_generation()"), std::string::npos)
            << "ShareChain::" << u.name << " changes the share maps without bump_generation()";
    }
    EXPECT_EQ(found, expected);

    // The counter is declared once, only incremented (release) and read
    // (acquire): nothing resets it, so a value is never read twice for two
    // structures.
    std::vector<std::string> uses;
    static const std::regex gen_use(R"([^\n]*\bm_generation\b[^\n]*)");
    for (auto it = std::sregex_iterator(src.begin(), src.end(), gen_use); it != std::sregex_iterator(); ++it)
        uses.push_back(it->str());
    ASSERT_EQ(uses.size(), 3u);
    EXPECT_NE(uses[0].find("std::atomic<uint64_t> m_generation{0};"), std::string::npos) << uses[0];
    EXPECT_NE(uses[1].find("m_generation.fetch_add(1, std::memory_order_release)"), std::string::npos) << uses[1];
    EXPECT_NE(uses[2].find("m_generation.load(std::memory_order_acquire)"), std::string::npos) << uses[2];

    // No member hands out a writable reference or pointer to the maps.
    static const std::regex ret_map(R"(\breturn\s+m_(shares|reverse|heads|tails)\s*;)");
    static const std::regex addr_of(R"([^&\w]&\s*m_(shares|reverse|heads|tails)\b)");
    for (const auto& u : units) {
        if (std::regex_search(u.body, ret_map)) {
            static const std::regex const_getter(R"(^\s*const\b[\s\S]*\)\s*const\s*$)");
            EXPECT_TRUE(std::regex_search(u.header, const_getter))
                << "ShareChain::" << u.name << " returns a share map without const";
        }
        EXPECT_FALSE(std::regex_search(u.body, addr_of))
            << "ShareChain::" << u.name << " takes the address of a share map";
    }
}
