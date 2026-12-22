// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The share-chain found-block hook behind the coin network's rules
// (coin/parent_rules.hpp): a share that meets its own header's bits is
// dispatched as a block only when its header is one the network can accept
// after its parent: Scrypt, a known recent parent (the chain's or a fork
// branch's), the network's Scrypt bits after it, a time after its median time
// past. Our own won block always is.
//
// The header chain is the mainnet checkpoint: 150 real consecutive headers of
// all five algos. Rides dgb_work_source_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstring>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <impl/dgb/coin/dgb_checkpoint.hpp>
#include <impl/dgb/coin/parent_rules.hpp>

namespace {

using c2pool::dgb::HeaderChain;
using c2pool::dgb::HeaderSample;
using dgb::coin::ParentRules;
using dgb::coin::SmallBlockHeaderType;
using Verdict = dgb::coin::ParentRules::Verdict;

constexpr uint32_t kBase = 24'155'880u;   // the checkpoint's first header

// The chain holding the checkpoint's first `n` headers.
HeaderChain chain_of(std::size_t n)
{
    const auto all = c2pool::dgb::mainnet_checkpoint_samples();
    HeaderChain c;
    EXPECT_TRUE(c.seed_trusted(std::vector<HeaderSample>(all.begin(), all.begin() + n), kBase));
    return c;
}

uint256 to_uint256(const c2pool::dgb::u256& v)
{
    uint256 out;
    std::memcpy(out.begin(), v.limb, 32);
    return out;
}

// The rules after each of the newest `count` headers, newest first.
std::vector<c2pool::dgb::ScryptRules> newest_rules(const HeaderChain& c, std::size_t count)
{
    std::vector<c2pool::dgb::ScryptRules> out;
    for (std::size_t back = 0; back < count; ++back)
        out.push_back(c.scrypt_rules_on(c.size() - 1 - back));
    return out;
}

// A header the rules `r` accept (Scrypt, its parent, its bits, 1 s after the median).
SmallBlockHeaderType header_on(const c2pool::dgb::ScryptRules& r)
{
    SmallBlockHeaderType h;
    h.m_version = 0x20000000;
    h.m_previous_block = to_uint256(r.parent);
    h.m_bits = r.bits.value_or(0);
    h.m_timestamp = static_cast<uint32_t>(r.median_time.value_or(0) + 1);
    return h;
}

// The rules of each newest header are the tip's rules of the chain that ends
// there, and the block that followed it carries those bits.
TEST(DgbFoundBlockRules, TheRulesAfterEachNewestHeader)
{
    const auto all = c2pool::dgb::mainnet_checkpoint_samples();
    const std::size_t n = all.size() - 10;   // the blocks above are known too
    const auto rules = newest_rules(chain_of(n), ParentRules::DEPTH);
    ASSERT_EQ(rules.size(), ParentRules::DEPTH);
    int next_is_scrypt = 0;
    for (std::size_t back = 0; back < rules.size(); ++back) {
        const HeaderChain below = chain_of(n - back);
        EXPECT_TRUE(rules[back].parent == all[n - 1 - back].block_hash) << back;
        ASSERT_TRUE(rules[back].bits.has_value()) << back;
        EXPECT_EQ(rules[back].bits, below.next_scrypt_bits()) << back;
        EXPECT_EQ(rules[back].median_time, std::optional<int64_t>(below.median_time_past())) << back;
        const auto& next = all[n - back];
        if (dgb::coin::is_scrypt_header(next.n_version)) {
            ++next_is_scrypt;
            EXPECT_EQ(*rules[back].bits, next.n_bits) << back;
        }
    }
    EXPECT_GT(next_is_scrypt, 0);
    EXPECT_FALSE(newest_rules(chain_of(20), 1)[0].bits.has_value()) << "a short window has no bits";
}

TEST(DgbFoundBlockRules, AHeaderIsCheckedAgainstItsParent)
{
    const HeaderChain chain = chain_of(150);
    ParentRules rules;
    const auto newest = newest_rules(chain, ParentRules::DEPTH + 1);
    ASSERT_EQ(newest.size(), ParentRules::DEPTH + 1);
    EXPECT_EQ(rules.check(header_on(newest[0])), Verdict::no_chain);
    rules.publish(chain);
    for (std::size_t back = 0; back < ParentRules::DEPTH; ++back)
        EXPECT_EQ(rules.check(header_on(newest[back])), Verdict::ok) << back;
    EXPECT_EQ(rules.check(header_on(newest[ParentRules::DEPTH])), Verdict::unknown_parent);

    auto h = header_on(newest[0]);
    h.m_bits = 0x1e0fffff;   // the easiest Scrypt target
    EXPECT_EQ(rules.check(h), Verdict::wrong_bits);
    h = header_on(newest[0]);
    h.m_timestamp = static_cast<uint32_t>(*newest[0].median_time);
    EXPECT_EQ(rules.check(h), Verdict::too_old);
    h = header_on(newest[0]);
    h.m_version = 0x20000200;   // SHA256d
    EXPECT_EQ(rules.check(h), Verdict::not_scrypt);
    h = header_on(newest[0]);
    h.m_previous_block = uint256S("01");
    EXPECT_EQ(rules.check(h), Verdict::unknown_parent);
}

TEST(DgbFoundBlockRules, OnlyANetworkBlockIsDispatched)
{
    const HeaderChain chain = chain_of(150);
    const auto r = newest_rules(chain, 1)[0];
    auto rules = std::make_shared<ParentRules>();
    std::optional<SmallBlockHeaderType> header = header_on(r);
    int dispatched = 0;
    const auto hook = dgb::coin::check_found_block([&](const uint256&) { ++dispatched; }, rules,
                                                   [&](const uint256&) { return header; });
    const uint256 share = uint256S("02");
    hook(share);
    EXPECT_EQ(dispatched, 1) << "nothing published (no header feed): as before";
    rules->publish(chain);
    hook(share);
    EXPECT_EQ(dispatched, 2) << "a network block";
    header->m_bits = 0x1e0fffff;
    hook(share);
    EXPECT_EQ(dispatched, 2) << "easier bits than the network's";
    header.reset();
    hook(share);
    EXPECT_EQ(dispatched, 2) << "a share the tracker does not hold";
    rules->note_own(share);
    hook(share);
    EXPECT_EQ(dispatched, 3) << "our own won block, whatever its header";
}

// A parent stays known when the tip switches off it, until KEEP newer parents
// are published. A fork branch's headers are known too.
TEST(DgbFoundBlockRules, AReplacedParentAndAForkBranchAreKnown)
{
    const auto all = c2pool::dgb::mainnet_checkpoint_samples();
    ParentRules rules;
    const HeaderChain old = chain_of(130);
    rules.publish(old);
    rules.publish(chain_of(129));   // the tip switched: header 130 left the chain
    EXPECT_EQ(rules.check(header_on(newest_rules(old, 1)[0])), Verdict::ok);

    ParentRules many;
    for (std::size_t n = 100; n <= 150; ++n)
        many.publish(chain_of(n));
    EXPECT_EQ(many.check(header_on(newest_rules(chain_of(120), 1)[0])), Verdict::ok);
    EXPECT_EQ(many.check(header_on(newest_rules(chain_of(101), 1)[0])), Verdict::unknown_parent);

    c2pool::dgb::ForkBuffer fork;
    fork.parent = all[99].block_hash;
    fork.headers = {all[100]};   // an equal-work sibling of the tip's branch
    ParentRules forked;
    forked.publish(chain_of(100), fork);
    EXPECT_EQ(forked.check(header_on(newest_rules(chain_of(101), 1)[0])), Verdict::ok);
}

// main_dgb binds the hook behind the rules and publishes them from the header
// ingest.
TEST(DgbFoundBlockRules, MainBindsTheCheckedHook)
{
    std::ifstream f(DGB_MAIN_SRC);
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    ASSERT_FALSE(src.empty());
    EXPECT_NE(src.find("p2p_node.tracker().m_on_block_found = dgb::coin::check_found_block("), std::string::npos);
    EXPECT_NE(src.find("parent_rules->publish(header_chain, *header_fork);"), std::string::npos);
    const auto own = src.find("parent_rules->note_own(share_hash);");
    const auto unlock = src.find("lk.unlock();", own);
    EXPECT_NE(own, std::string::npos);
    EXPECT_NE(unlock, std::string::npos) << "marked while the mint holds the tracker lock";
}

} // namespace
