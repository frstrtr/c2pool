// SPDX-License-Identifier: AGPL-3.0-or-later
//
// bip110_header_chain_checks_kat -- bip110::coin::HeaderChain connect rules
// below the BLAKE2b fork (the shared Bitcoin Core pow.cpp / validation.cpp
// ContextualCheckBlockHeader rules), the BIP-110 twin of the btc
// BtcHeaderChainChecks suite:
//   [A] every header's hash meets its own nBits, and the target is in range;
//   [B] the nBits rule reads the ancestors of the header's own branch;
//   [C] a header whose rule reads a checkpoint root (stored without its header
//       fields) is accepted; any other header follows the rule;
//   [D] a stored ancestor that is missing, or stored at another height,
//       refuses the retarget that reads it;
//   [E] a retarget window that starts below a checkpoint root;
//   [F] the minimum-difficulty walk reads the header's own branch;
//   [G] a v2 header's proof of work is its BLAKE2b hash (the fork gate and
//       the committed height first);
//   [H] genesis roots carry their headers; the --fork-checkpoint root 961640
//       and the required 961641, 963648 are the fork's own blocks (its headers' bytes);
//   [I] a root with its header is rule-checked;
//   [J] a checkpoint height requires its block;
//   [K] [L] a store under an older rules version is cleared; a placeholder
//       root takes its pinned header in place;
//   [W] headers of a chain with too little work are not stored
//       (core/coin/header_work_floor.hpp).
// Synthetic v1 (SHA256d) chains on easy-target params (small retarget
// interval), mined in the test. Rides bip110_explorer_getblock_kat.

#include <impl/bip110/coin/header_chain.hpp>
#include <impl/bip110/coin/explorer_getblock.hpp>
#include <impl/bip110/coin/template_finality.hpp>

#include <core/hash.hpp>
#include <core/leveldb_store.hpp>
#include <core/pack.hpp>

#include <unistd.h>

#include <cstdint>
#include <ctime>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

using namespace bip110::coin;

namespace {

int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { std::printf("FAIL: %s\n", msg); ++g_fail; } \
    else         { std::printf("ok:   %s\n", msg); } \
} while (0)

constexpr uint32_t kEasyBits = 0x207fffffu;    // the pow limit
constexpr uint32_t kStartBits = 0x1f7fffffu;   // 1/256 of it: a retarget can go either way

uint256 root_hash()
{
    uint256 h;
    h.SetHex("00000000000000000000000000000000000000000000000000000000000c0ffe");
    return h;
}

// Easy pow limit, retargeting on, no min-difficulty, no fork; `interval`
// blocks a retarget window; the chain seeded at a root of height `root_height`.
BTCChainParams easy_params(int64_t interval, uint32_t root_height = 0)
{
    BTCChainParams p = BTCChainParams::regtest();
    p.blake2b_height = UINT32_MAX;
    p.target_spacing = 600;
    p.target_timespan = 600 * interval;
    p.allow_min_difficulty = false;
    p.no_retargeting = false;
    p.pow_limit.SetHex("7fffff0000000000000000000000000000000000000000000000000000000000");
    p.fast_start_checkpoint = BTCChainParams::Checkpoint{root_height, root_hash()};
    return p;
}

// A v1 header on `prev` at `time` with `bits`, its nonce searched until the
// hash meets the target (`meet`) or misses it (!`meet`).
BlockHeaderType make_header(const uint256& prev, uint32_t time, uint32_t bits, bool meet = true, uint32_t salt = 0)
{
    BlockHeaderType h;
    h.m_version = 0x20000000;
    h.m_previous_block = prev;
    h.m_merkle_root.SetHex("00000000000000000000000000000000000000000000000000000000000000aa");
    *h.m_merkle_root.begin() = static_cast<unsigned char>(salt);
    h.m_timestamp = time;
    h.m_bits = bits;
    uint256 target;
    target.SetCompact(bits);
    for (uint32_t n = 0; n < 1000000; ++n) {
        h.m_nonce = n;
        if ((block_hash(h) <= target) == meet)
            return h;
    }
    std::printf("FAIL: no nonce found\n");
    ++g_fail;
    return h;
}

IndexEntry entry_of(const BlockHeaderType& h, uint32_t height)
{
    IndexEntry e;
    e.header = h;
    e.block_hash = block_hash(h);
    e.height = height;
    return e;
}

// A branch of headers, kept as the rule sees it (entries by height).
struct Branch {
    std::vector<IndexEntry> entries;   // entries[i].height == base + i
    const BTCChainParams* params;

    uint32_t next_bits(uint32_t time) const
    {
        const IndexEntry& tip = entries.back();
        const uint32_t base = entries.front().height;
        return get_next_work_required(
            [this, base](uint32_t h) -> std::optional<IndexEntry> {
                if (h < base || h - base >= entries.size()) return std::nullopt;
                return entries[h - base];
            },
            tip.height, tip.header.m_bits, tip.header.m_timestamp, time, *params);
    }
    BlockHeaderType extend(uint32_t time, uint32_t salt = 0)
    {
        const auto h = make_header(entries.back().block_hash, time, next_bits(time), true, salt);
        entries.push_back(entry_of(h, entries.back().height + 1));
        return h;
    }
};

// The chain's first real header after the root, and the branch for the rule.
Branch start_branch(HeaderChain& chain, const BTCChainParams& p, uint32_t t0, uint32_t bits = kEasyBits)
{
    const auto root = chain.tip();
    const auto first = make_header(root->block_hash, t0, bits);
    CHECK(chain.add_header(first), "the first header on the root");
    return Branch{{entry_of(first, root->height + 1)}, &p};
}

std::string header_key(const uint256& hash)
{
    std::string k = "h";
    k.append(reinterpret_cast<const char*>(hash.data()), 32);
    return k;
}

void every_header_is_proof_checked()
{
    const auto p = easy_params(2016);
    HeaderChain chain(p);
    chain.init();
    Branch b = start_branch(chain, p, 1700000000);
    for (uint32_t i = 1; i <= 5; ++i)
        chain.add_header(b.extend(1700000000 + 600 * i));
    const uint32_t tip_height = chain.height();
    chain.set_peer_tip_height(tip_height + 1000000);   // paces the sync only
    const uint32_t t = 1700000000 + 600 * 6;
    const auto bits = b.next_bits(t);
    CHECK(bits == kEasyBits, "[A] the header follows the nBits rule");
    CHECK(!chain.add_header(make_header(b.entries.back().block_hash, t, bits, false)),
          "[A] a hash above its target is refused");
    CHECK(chain.height() == tip_height, "[A] the tip is unchanged");
    CHECK(chain.add_header(make_header(b.entries.back().block_hash, t, bits, true)), "[A] the mined header is admitted");
}

void target_range_is_checked_on_its_own()
{
    const auto p = easy_params(2016);
    uint256 low;
    low.SetHex("0000000000000000000000000000000000000000000000000000000000000001");
    CHECK(check_pow(low, kEasyBits, p.pow_limit), "[A] a hash under an in-range target");
    CHECK(!check_pow(low, 0x2100ffffu, p.pow_limit), "[A] a target above the pow limit");
    CHECK(!check_pow(low, 0x04923456u, p.pow_limit), "[A] a negative target");
    CHECK(!check_pow(low, 0xff123456u, p.pow_limit), "[A] an overflowing target");
    CHECK(!check_pow(low, 0u, p.pow_limit), "[A] a zero target");
    HeaderChain chain(p);
    chain.init();
    const auto root = chain.tip();
    CHECK(!chain.add_header(make_header(root->block_hash, 1700000000, 0x2100ffffu)),
          "[A] the first header on a root, above the pow limit, is refused");
    CHECK(chain.height() == 0, "[A] the tip is the root");
}

void side_branch_judged_on_its_own_ancestors()
{
    const auto p = easy_params(4);
    HeaderChain chain(p);
    chain.init();
    const uint32_t t0 = 1700000000;
    Branch main_b = start_branch(chain, p, t0, kStartBits);
    chain.add_header(main_b.extend(t0 + 600));
    Branch side_b = main_b;   // fork at 2
    bool ok = true;
    for (uint32_t h = 3; h <= 10; ++h) ok &= chain.add_header(main_b.extend(t0 + 600 * (h - 1)));
    for (uint32_t h = 3; h <= 7; ++h) ok &= chain.add_header(side_b.extend(t0 + 600 + 1200 * (h - 2), 7));
    CHECK(ok && chain.height() == 10, "[B] the main branch (10) and a side branch forked at 2 (to 7)");
    const uint32_t t8 = t0 + 600 + 1200 * 6;
    const uint32_t own = side_b.next_bits(t8);
    Branch mixed = side_b;
    mixed.entries[4 - 1] = main_b.entries[4 - 1];
    const uint32_t from_main = mixed.next_bits(t8);
    CHECK(own != from_main, "[B] the two windows give different nBits");
    CHECK(!chain.add_header(make_header(side_b.entries.back().block_hash, t8, from_main)),
          "[B] the main branch's window does not judge the side branch");
    CHECK(chain.add_header(side_b.extend(t8, 7)), "[B] the side branch's own window does");
}

void checkpoint_root_trusted_only_where_the_rule_reads_it()
{
    const auto p = easy_params(4);
    HeaderChain chain(p);
    chain.init();
    const uint32_t t0 = 1700000000;
    Branch b = start_branch(chain, p, t0);
    for (uint32_t h = 2; h <= 3; ++h) chain.add_header(b.extend(t0 + 600 * (h - 1)));
    const auto at4 = make_header(b.entries.back().block_hash, t0 + 600 * 3, 0x207000ffu);
    CHECK(chain.add_header(at4), "[C] the retarget at 4 reads the root: its nBits stand");
    b.entries.push_back(entry_of(at4, 4));
    const uint32_t t5 = t0 + 600 * 4;
    CHECK(!chain.add_header(make_header(b.entries.back().block_hash, t5, kEasyBits)),
          "[C] height 5 repeats its parent's nBits");
    CHECK(chain.add_header(b.extend(t5)), "[C] height 5 with them");
    chain.set_dynamic_checkpoint(100, root_hash() + uint256::ONE);
    const auto cp = chain.tip();
    CHECK(cp && cp->height == 100, "[C] a dynamic checkpoint at 100");
    const auto h101 = make_header(cp->block_hash, t0 + 600 * 100, kEasyBits);
    CHECK(chain.add_header(h101), "[C] the header on the checkpoint");
    CHECK(!chain.add_header(make_header(block_hash(h101), t0 + 600 * 101, 0x207000ffu)),
          "[C] the second header after the checkpoint follows the rule");
    CHECK(chain.add_header(make_header(block_hash(h101), t0 + 600 * 101, kEasyBits)), "[C] with its parent's nBits");
}

void missing_or_misplaced_ancestor_refuses_the_retarget()
{
    const auto p = easy_params(4);
    const char* what[] = {"[D] the whole window: the retarget at 8 is admitted",
                          "[D] height 5 missing: the retarget at 8 is refused",
                          "[D] height 5 stored at 9: the retarget at 8 is refused"};
    for (int variant = 0; variant < 3; ++variant) {
        const auto dir = (std::filesystem::temp_directory_path() /
                          ("bip110_hdr_gap_" + std::to_string(::getpid()))).string();
        std::filesystem::remove_all(dir);
        Branch b{{}, &p};
        {
            HeaderChain chain(p, dir);
            chain.init();
            b = start_branch(chain, p, 1700000000, kStartBits);
            for (uint32_t h = 2; h <= 7; ++h) chain.add_header(b.extend(1700000000 + 600 * (h - 1)));
        }
        const IndexEntry h5 = b.entries[5 - 1];
        if (variant > 0) {
            core::LevelDBOptions o;
            core::LevelDBStore st(dir, o);
            st.open();
            if (variant == 1) {
                st.remove(header_key(h5.block_hash));
            } else {
                IndexEntry moved = h5;
                moved.height = 9;
                auto packed = pack(IndexEntryDiskV1::from_entry(moved));
                std::vector<uint8_t> data(reinterpret_cast<const uint8_t*>(packed.data()),
                                          reinterpret_cast<const uint8_t*>(packed.data()) + packed.size());
                st.put(header_key(h5.block_hash), data);
            }
        }
        HeaderChain chain(p, dir);
        chain.init();
        const uint32_t tip_bits = b.entries.back().header.m_bits;
        const auto h8 = b.extend(1700000000 + 600 * 7);
        const bool added = chain.add_header(h8);
        CHECK(chain.height() >= 7 && h8.m_bits != tip_bits && added == (variant == 0), what[variant]);
        if (variant > 0) {
            // Nor with the tip's nBits, what the rule falls back to without
            // its window: the missing ancestor itself refuses the header.
            const auto fallback = make_header(h8.m_previous_block, h8.m_timestamp, tip_bits, true, 3);
            CHECK(!chain.add_header(fallback), "[D] ... nor with the tip's nBits");
        }
        std::filesystem::remove_all(dir);
    }
}

void retarget_window_below_a_checkpoint_root()
{
    const auto p = easy_params(4, /*root_height=*/101);
    HeaderChain chain(p);
    chain.init();
    CHECK(chain.height() == 101, "[E] a chain seeded at a checkpoint at 101");
    Branch b = start_branch(chain, p, 1700000000, kStartBits);   // 102
    chain.add_header(b.extend(1700000600));                       // 103
    const auto h104 = make_header(b.entries.back().block_hash, 1700001200, 0x2000f00fu);
    CHECK(chain.add_header(h104), "[E] the retarget at 104 reads below the root: its nBits stand");
    b.entries.push_back(entry_of(h104, 104));
    CHECK(!chain.add_header(make_header(b.entries.back().block_hash, 1700001800, kStartBits)),
          "[E] 105 repeats 104's nBits");
    CHECK(chain.add_header(b.extend(1700001800)), "[E] 105 with them");
}

void minimum_difficulty_walk_on_the_side_branch()
{
    auto p = easy_params(4);
    p.allow_min_difficulty = true;
    constexpr uint32_t kSideBits = 0x2000f00fu;
    HeaderChain chain(p);
    chain.init();
    const uint32_t t0 = 1700000000;
    Branch main_b = start_branch(chain, p, t0, kStartBits);
    chain.add_header(main_b.extend(t0 + 600));
    chain.add_header(main_b.extend(t0 + 1200));
    Branch side_b = main_b;   // fork at 3
    for (uint32_t h = 4; h <= 8; ++h) chain.add_header(main_b.extend(t0 + 600 * (h - 1)));
    auto side_add = [&](uint32_t time, uint32_t bits) {
        const auto h = make_header(side_b.entries.back().block_hash, time, bits, true, 5);
        side_b.entries.push_back(entry_of(h, side_b.entries.back().height + 1));
        return chain.add_header(h);
    };
    CHECK(side_add(t0 + 1800, kSideBits), "[F] side 4 reads the root: its own nBits");
    CHECK(side_add(t0 + 1800 + 1300, kEasyBits), "[F] side 5, late: at the minimum");
    CHECK(chain.height() == 8, "[F] the main branch is the best chain");
    const uint32_t t6 = t0 + 1800 + 1300 + 300;
    CHECK(side_b.next_bits(t6) == kSideBits, "[F] the walk reaches side 4");
    CHECK(!chain.add_header(make_header(side_b.entries.back().block_hash, t6, kStartBits, true, 6)),
          "[F] the main branch's last non-minimum nBits are refused");
    CHECK(chain.add_header(make_header(side_b.entries.back().block_hash, t6, kSideBits, true, 7)),
          "[F] the side branch's own are admitted");
}

// A v2 header (bit31; the BLAKE2b identity and proof of work) at `height` on
// `prev`, its nonce searched until its BLAKE2b hash meets `bits` and, so the
// check is seen to read BLAKE2b, its SHA256d misses them.
BlockHeaderType make_v2_header(const uint256& prev, uint32_t time, uint32_t bits, uint32_t height, uint8_t salt,
                               uint8_t flags = 0, uint32_t time_offset = 3)
{
    BlockHeaderType h;
    h.m_version = static_cast<int32_t>(0x80000000u | 0x20000000u);
    h.m_previous_block = prev;
    h.m_merkle_root.SetHex("00000000000000000000000000000000000000000000000000000000000000de");
    h.m_timestamp = time;
    h.m_bits = bits;
    h.m_nonce2 = 7;
    h.m_nonce3 = 9;
    h.m_extranonce.fill(salt);
    h.m_time_offset = time_offset;
    h.m_txcount = 1;
    h.m_flags = flags;
    h.m_clear_bits = 0;
    h.m_xor_key.fill(0x00);
    h.m_height = static_cast<int32_t>(height);
    h.m_mm_rhs.SetNull();
    uint256 target;
    target.SetCompact(bits);
    for (uint32_t n = 0; n < 1000000; ++n) {
        h.m_nonce = n;
        auto packed = pack(h);
        if (block_hash(h) <= target && !(Hash(packed.get_span()) <= target))
            return h;
    }
    std::printf("FAIL: no v2 nonce found\n");
    ++g_fail;
    return h;
}

void v2_header_is_proof_checked_on_blake2b()
{
    // The fork at height 3 (no one-off reset here: blake2b_target_shift 0).
    auto p = easy_params(2016);
    p.blake2b_height = 3;
    p.blake2b_target_shift = 0;
    HeaderChain chain(p);
    chain.init();
    const uint32_t t0 = 1700000000;
    Branch b = start_branch(chain, p, t0, kStartBits);   // 1 (v1)
    chain.add_header(b.extend(t0 + 600));               // 2 (v1)
    const uint256 tip = b.entries.back().block_hash;
    const uint32_t t3 = t0 + 1200;
    uint256 target;
    target.SetCompact(kStartBits);

    CHECK(!chain.add_header(make_header(tip, t3, kStartBits)), "[G] a v1 header at the fork height is refused");
    CHECK(!chain.add_header(make_v2_header(tip, t3, kStartBits, 4, 0x11)),
          "[G] a v2 header committing another height is refused");
    const auto v2 = make_v2_header(tip, t3, kStartBits, 3, 0xa5);
    CHECK(v2.is_v2() && block_hash(v2) <= target, "[G] the v2 header's BLAKE2b hash meets its nBits");
    BlockHeaderType changed = v2;
    for (int i = 0; i < 32 && block_hash(changed) <= target; ++i) {
        changed = v2;
        changed.m_extranonce[i % changed.m_extranonce.size()] ^= static_cast<uint8_t>(i + 1);
    }
    CHECK(!(block_hash(changed) <= target), "[G] one byte changed: its BLAKE2b hash misses");
    CHECK(!chain.add_header(changed), "[G] ... and the header is refused");
    CHECK(chain.add_header(v2), "[G] the v2 header (BLAKE2b proof of work) is admitted");
    CHECK(chain.height() == 3, "[G] at the fork height");
}

// Synced while the tip is at most 24 h older than the clock and at most 2 h
// (MAX_FUTURE_BLOCK_TIME) ahead of it. The exact boundaries are read on a fixed
// clock; rows on the real clock sit at least 15 s from any boundary.
void tip_age_synced_rule()
{
    const int64_t now = 1700000000;
    CHECK(HeaderChain::MAX_FUTURE_BLOCK_TIME == 7200, "[TA] MAX_FUTURE_BLOCK_TIME is 7200 s");
    CHECK(HeaderChain::tip_age_synced(now, now + 15), "[TA] a tip 15 s ahead is synced");
    CHECK(HeaderChain::tip_age_synced(now, now + 2 * 60 * 60), "[TA] a tip 2 h ahead is synced");
    CHECK(HeaderChain::tip_age_synced(now, now + 7200), "[TA] a tip 7200 s ahead is synced");
    CHECK(!HeaderChain::tip_age_synced(now, now + 7201), "[TA] a tip 7201 s ahead is not");
    CHECK(!HeaderChain::tip_age_synced(now, now + 3 * 24 * 60 * 60), "[TA] a tip 3 days ahead is not");
    CHECK(HeaderChain::tip_age_synced(now, now), "[TA] a tip 0 s old is synced");
    CHECK(HeaderChain::tip_age_synced(now, now - 24 * 60 * 60), "[TA] a tip 24 h old is synced");
    CHECK(!HeaderChain::tip_age_synced(now, now - 24 * 60 * 60 - 1), "[TA] a tip 24 h + 1 s old is not");

    const auto p = easy_params(2016);
    HeaderChain chain(p);
    CHECK(chain.init(), "[TA] init");
    const auto wall = static_cast<uint32_t>(std::time(nullptr));
    Branch b = start_branch(chain, p, wall - 25 * 60 * 60);
    CHECK(!chain.is_synced(), "[TA] the chain with a tip 25 h old is not synced");
    CHECK(chain.add_header(b.extend(wall + 15)), "[TA] a header 15 s ahead of the clock is admitted");
    CHECK(chain.is_synced(), "[TA] the chain with a tip 15 s ahead of the clock is synced");
    CHECK(chain.add_header(b.extend(wall + 7185)), "[TA] a header 7185 s ahead of the clock is admitted");
    CHECK(chain.is_synced(), "[TA] the chain with a tip 7185 s ahead of the clock is synced");

    HeaderChain far(p);
    CHECK(far.init(), "[TA] init");
    int64_t clock = 1700000000;
    far.set_clock([&clock] { return clock; });
    Branch fb = start_branch(far, p, static_cast<uint32_t>(clock - 60));
    CHECK(far.is_synced(), "[TA] the chain with a tip 60 s old is synced");
    CHECK(far.add_header(fb.extend(static_cast<uint32_t>(clock + 3600))), "[TA] a header 1 h ahead of the clock is admitted");
    CHECK(far.is_synced(), "[TA] the chain with a tip 1 h ahead of the clock is synced");
    clock -= 2 * 3600;
    CHECK(!far.is_synced(), "[TA] the same tip, 3 h ahead of the clock, is not synced");
}

// A header at most MAX_FUTURE_BLOCK_TIME (7200 s) after the clock is admitted;
// one later is refused with nothing recorded, and taken once the clock reaches it.
void time_too_new_rule()
{
    const auto p = easy_params(2016);
    const int64_t t0 = 1700000000;
    {
        HeaderChain chain(p);
        CHECK(chain.init(), "[TN] init");
        chain.set_clock([t0] { return t0; });
        Branch b = start_branch(chain, p, static_cast<uint32_t>(t0 - 600));
        CHECK(chain.add_header(b.extend(static_cast<uint32_t>(t0 + 7200))), "[TN] a header 7200 s ahead is admitted");
    }
    HeaderChain chain(p);
    CHECK(chain.init(), "[TN] init");
    int64_t clock = t0;
    chain.set_clock([&clock] { return clock; });
    Branch b = start_branch(chain, p, static_cast<uint32_t>(t0 - 600));
    const uint32_t height = chain.height();
    const uint256 tip = chain.tip()->block_hash;
    const uint32_t t = static_cast<uint32_t>(t0 + 7201);
    const auto far = make_header(b.entries.back().block_hash, t, b.next_bits(t));
    CHECK(!chain.add_header(far), "[TN] a header 7201 s ahead is refused");
    CHECK(chain.height() == height && chain.tip()->block_hash == tip, "[TN] ... the tip is unchanged");
    CHECK(!chain.has_header(block_hash(far)), "[TN] ... and nothing is recorded");
    clock += 1;
    CHECK(chain.add_header(far), "[TN] the same header is admitted once the clock is 1 s later");
    CHECK(chain.height() == height + 1, "[TN] ... on the tip");

    // The batch path (the headers message path): refused twice on the same
    // clock with nothing recorded, then the same header (same hash) is the tip.
    HeaderChain batch(p);
    CHECK(batch.init(), "[TN] init");
    int64_t bclock = t0;
    batch.set_clock([&bclock] { return bclock; });
    Branch bb = start_branch(batch, p, static_cast<uint32_t>(t0 - 600));
    const auto later = make_header(bb.entries.back().block_hash, t, bb.next_bits(t));
    const uint256 later_hash = block_hash(later);
    CHECK(batch.add_headers({later}) == 0, "[TN] batch: refused");
    CHECK(batch.add_headers({later}) == 0, "[TN] batch: refused again on the same clock");
    CHECK(!batch.has_header(later_hash), "[TN] batch: nothing recorded");
    bclock += 1;
    CHECK(batch.add_headers({later}) == 1 && batch.tip() && batch.tip()->block_hash == later_hash,
          "[TN] batch: the same header (same hash) is the tip once the clock is 1 s later");
}

// Headers of the fork chain, as a fork peer sends them (164 bytes, v2).
const char* const kFork961640 =
    "000000a0657e02138733654183a2c7320d85ca9d743fe139c4bb01000000000000000000c137a8515a0f6b3aaf6049cc7611"
    "787c022ad523d51094be0a0363d0dc0bc7684dca936a4f8d001a5671798c84daeb494dca936a00000000b1ccf00d03000000"
    "00000000000000001e0300000000000000000000000000000000000068ac0e00000000000000000000000000000000000000"
    "0000000000000000000000000000";
const char* const kFork961641 =
    "000000a0eb8ef1961354c8a8e794a4e5464fe13b2959f47296f6e5c150000000000000006639b797171dbe9c48f7d32714d7"
    "a3c7d850bfee30772864e4214ed9d80282fea5ce936a4f8d001a7c31a7570cb5e64aa5ce936a00000000b1ccf00d02000000"
    "0000000000000000120200000000000000000000000000000000000069ac0e00000000000000000000000000000000000000"
    "0000000000000000000000000000";
const char* const kFork961642 =
    "000000a0b6f7d73ece01f1b9bd60c30eaca12aa88e138cb07d1513ef1000000000000000436e2b1c96830528d1628746b9f3"
    "81e8af54387737bed44c0689721bbb3fe133a7cf936a4f8d001a710a300fb9b74033a7cf936a00000000b1ccf00d03000000"
    "00000000000000001b030000000000000000000000000000000000006aac0e00000000000000000000000000000000000000"
    "0000000000000000000000000000";
const char* const kFork963648 =
    "000000a0178fd589342b5e3f310dfbb3f9ebfbdf396f43e7e40bdb710d00000000000000ef036240aa70de401d6bd4cdd079"
    "93466bfe9fb62a6fd4df9b7794468c41ef4f60fe966ab5f0001a1ce2067c26cce64960fe966a00000000b14cf00d02000000"
    "0000000000000000ca0300000000000000000000000000000000000040b40e00000000000000000000000000000000000000"
    "0000000000000000000000000000";
const char* const kFork965663 =
    "000000a03fd397d0f308f1f62b44dd4700220a5974b925164bb891703e00000000000000a8ff65e8a1421ba6087e858e7e10"
    "b02266d87508e76af203148304105348fba6ebf4976ab5f0001af6f0d37aa625c795ebf4976a00000000b10cf00d02000000"
    "000000000000000009000000000000000000000000000000000000001fbc0e00000000000000000000000000000000000000"
    "0000000000000000000000000000";
const char* const kFork965664 =
    "000000a0e03b82d5b7bb66d7ebf6aa00b338039f7428d132150ac26e43000000000000009c4b74eaa9ea72648e2aa7120e10"
    "aab5056e562ffdf12d595e625366e463367cf9f4976a402d3c19dfc250aef7328b1ff9f4976a00000000b14cf00d01000000"
    "00000000000000000b0000000000000000000000000000000000000020bc0e00000000000000000000000000000000000000"
    "0000000000000000000000000000";

BlockHeaderType fork_header(const char* hex)
{
    std::vector<uint8_t> raw;
    for (const char* c = hex; c[0] && c[1]; c += 2)
        raw.push_back(static_cast<uint8_t>(std::stoul(std::string(c, 2), nullptr, 16)));
    PackStream ps(raw);
    BlockHeaderType h;
    ps >> h;
    return h;
}

void checkpoint_roots_carry_their_headers()
{
    bool genesis_ok = true;
    for (const auto& p : {BTCChainParams::mainnet(), BTCChainParams::testnet(), BTCChainParams::testnet4(),
                          BTCChainParams::regtest()})
        genesis_ok &= p.fast_start_checkpoint && p.fast_start_checkpoint->header
                      && block_hash(*p.fast_start_checkpoint->header) == p.genesis_hash;
    CHECK(genesis_ok, "[H] every network's genesis root carries its own header");
}

void fork_checkpoint_is_on_the_fork_chain()
{
    auto p = BTCChainParams::mainnet();
    BTCChainParams::use_fork_checkpoint(p);
    const auto& cp = *p.fast_start_checkpoint;
    const auto h640 = fork_header(kFork961640);
    uint256 last_sha256d;   // Knots chainparams.cpp:226, 961639
    last_sha256d.SetHex("00000000000000000001bbc439e13f749dca850d32c7a2834165338713027e65");
    CHECK(h640.m_previous_block == last_sha256d, "[H] the fork's 961640 is on the Knots checkpoint 961639");
    CHECK(cp.height == 961640 && cp.hash == block_hash(h640), "[H] --fork-checkpoint: the root is the fork's 961640");
    const auto h648 = fork_header(kFork963648);
    CHECK(p.checkpoints.size() == 2 && p.checkpoints[0].first == 961641
              && p.checkpoints[0].second == block_hash(fork_header(kFork961641)) && p.checkpoints[1].first == 963648
              && p.checkpoints[1].second == block_hash(h648),
          "[H] ... the fork's 961641 and 963648 are required");

    HeaderChain chain(p);
    chain.init();
    CHECK(chain.height() == cp.height && chain.tip()->block_hash == cp.hash, "[H] ... the chain starts at its root");
    CHECK(chain.add_headers({fork_header(kFork961641), fork_header(kFork961642)}) == 2 && chain.height() == 961642,
          "[H] the headers a fork peer sends after the root extend the chain");

    {
        HeaderChain rooted(easy_params(2016, 100));
        rooted.init();
        CHECK(!rooted.add_header(*BTCChainParams::regtest().fast_start_checkpoint->header) && rooted.height() == 100,
              "[H] a chain with a tip does not take the genesis header");
    }

    // The retarget at 965664, from the fork's own window 963648..965663.
    const auto first = h648, last = fork_header(kFork965663), next = fork_header(kFork965664);
    const uint32_t bits = get_next_work_required(
        [&](uint32_t h) -> std::optional<IndexEntry> {
            if (h == 963648) return entry_of(first, h);
            if (h == 965663) return entry_of(last, h);
            return std::nullopt;
        },
        965663, last.m_bits, last.m_timestamp, next.m_timestamp, p);
    CHECK(first.m_bits == 0x1a00f0b5u && bits == next.m_bits && bits == 0x193c2d40u,
          "[H] the fork's retarget at 965664 is its header's nBits");
}

void root_with_its_header_is_rule_checked()
{
    const uint32_t t0 = 1700000000;
    const auto root = make_header(uint256(), t0, kStartBits);
    auto p = easy_params(4);
    p.fast_start_checkpoint = BTCChainParams::Checkpoint{0, block_hash(root), root};
    HeaderChain chain(p);
    chain.init();
    CHECK(!chain.add_header(make_header(block_hash(root), t0 + 600, kEasyBits)),
          "[I] the header on a root with its header repeats the root's nBits");
    Branch b{{entry_of(root, 0)}, &p};
    bool ok = true;
    for (uint32_t h = 1; h <= 3; ++h) ok &= chain.add_header(b.extend(t0 + 300 * h));
    const uint32_t t4 = t0 + 1200;
    const uint32_t want = b.next_bits(t4);
    CHECK(ok && want != kStartBits, "[I] heights 1..3, then a retarget at 4");
    CHECK(!chain.add_header(make_header(b.entries.back().block_hash, t4, kStartBits, true, 9)),
          "[I] the retarget at 4 reads the root's time");
    CHECK(chain.add_header(b.extend(t4)), "[I] ... with the right nBits it is admitted");
}

void pinned_header_must_hash_to_its_checkpoint()
{
    // A checkpoint header that does not hash to the pinned hash is not
    // adopted: the root is a placeholder (its readers accepted, as before).
    const uint32_t t0 = 1700000000;
    auto p = easy_params(4);
    p.fast_start_checkpoint->header = make_header(uint256(), t0, kStartBits);   // pinned hash: root_hash()
    HeaderChain chain(p);
    chain.init();
    CHECK(chain.tip() && chain.tip()->block_hash == root_hash() && chain.tip()->header.m_bits == 0,
          "[I] a pinned header that does not hash to the checkpoint is not adopted");
    CHECK(chain.add_header(make_header(root_hash(), t0, kEasyBits)), "[I] ... the root stays a placeholder");
}

void checkpoint_height_requires_its_block()
{
    const uint32_t t0 = 1700000000;
    auto p = easy_params(2016);
    HeaderChain probe(p);
    probe.init();
    Branch b = start_branch(probe, p, t0);
    const auto two = b.extend(t0 + 600, 1);
    p.checkpoints = {{2u, block_hash(two)}};
    HeaderChain chain(p);
    chain.init();
    chain.add_header(b.entries[0].header);
    CHECK(!chain.add_header(make_header(b.entries[0].block_hash, t0 + 600, kEasyBits, true, 2)),
          "[J] another block at a checkpoint height is refused");
    CHECK(chain.add_header(two), "[J] the checkpoint's block is admitted");
}

void store_rules_and_root_upgrade()
{
    auto p = easy_params(2016);
    const auto dir = (std::filesystem::temp_directory_path() /
                      ("bip110_rules_store_" + std::to_string(::getpid()))).string();
    std::filesystem::remove_all(dir);
    {
        HeaderChain chain(p, dir);
        chain.init();
        Branch b = start_branch(chain, p, 1700000000);
        chain.add_header(b.extend(1700000600));
    }
    p.store_rules_version = 1;
    {
        HeaderChain chain(p, dir);
        chain.init();
        CHECK(chain.height() == 0, "[K] a store without the rules version is cleared");
        start_branch(chain, p, 1700000000);
    }
    {
        HeaderChain chain(p, dir);
        chain.init();
        CHECK(chain.height() == 1, "[K] a store with it keeps its headers");
    }
    std::filesystem::remove_all(dir);

    // A store whose chain has another checkpoint root is cleared; one that
    // holds the checkpoint, or starts at genesis, is kept.
    uint256 other_root;
    other_root.SetHex("0000000000000000000000000000000000000000000000000000000000000a11");
    auto at_100 = easy_params(2016);
    at_100.fast_start_checkpoint = BTCChainParams::Checkpoint{100, other_root, std::nullopt};
    auto at_108 = easy_params(2016);
    at_108.fast_start_checkpoint = BTCChainParams::Checkpoint{108, root_hash(), std::nullopt};
    {
        HeaderChain chain(at_100, dir);
        chain.init();
        CHECK(chain.add_header(make_header(other_root, 1700000000, kEasyBits)), "[K] a store rooted at 100");
    }
    {
        HeaderChain chain(at_108, dir);
        chain.init();
        CHECK(chain.height() == 108 && chain.tip()->block_hash == root_hash(),
              "[K] ... opened with the checkpoint at 108 is cleared and starts there");
        CHECK(chain.add_header(make_header(root_hash(), 1700000000, kEasyBits)), "[K] ... and extends it");
    }
    {
        HeaderChain chain(at_108, dir);
        chain.init();
        CHECK(chain.height() == 109, "[K] a store that holds the checkpoint is kept");
    }
    {
        auto required = at_108;
        required.checkpoints = {{109u, other_root}};
        HeaderChain chain(required, dir);
        chain.init();
        CHECK(chain.height() == 108, "[K] a store that holds another block at a required height is cleared");
    }
    std::filesystem::remove_all(dir);
    {
        HeaderChain chain(easy_params(2016), dir);
        chain.init();
        start_branch(chain, p, 1700000000);
    }
    {
        HeaderChain chain(at_108, dir);
        chain.init();
        CHECK(chain.height() == 1, "[K] a chain from genesis is kept");
    }
    std::filesystem::remove_all(dir);
    {
        HeaderChain chain(at_100, dir);
        chain.init();
        chain.add_header(make_header(other_root, 1700000000, kEasyBits));
    }
    {
        core::LevelDBOptions o;
        core::LevelDBStore st(dir, o);
        st.open();
        st.put("height", {0, 0, 0, 5});
        st.put(std::string("i\0\0\0\0", 5), std::vector<uint8_t>(32, 1));
    }
    {
        HeaderChain chain(at_100, dir);
        chain.init();
        CHECK(chain.height() == 100, "[K] a store that holds the checkpoint, its tip below it, is cleared");
    }
    std::filesystem::remove_all(dir);

    // A store seeded at a placeholder root takes the root's header when it is pinned.
    const uint32_t t0 = 1700000000;
    const auto root = make_header(uint256(), t0, kStartBits);
    auto with_header = easy_params(2016);
    with_header.fast_start_checkpoint = BTCChainParams::Checkpoint{0, block_hash(root), root};
    auto placeholder = with_header;
    placeholder.fast_start_checkpoint->header.reset();
    std::filesystem::remove_all(dir);
    {
        HeaderChain chain(placeholder, dir);
        chain.init();
        CHECK(chain.add_header(make_header(block_hash(root), t0 + 600, kEasyBits, true, 1)),
              "[L] on a placeholder root its readers are accepted");
    }
    {
        HeaderChain chain(with_header, dir);
        chain.init();
        CHECK(!chain.add_header(make_header(block_hash(root), t0 + 600, kEasyBits, true, 2)),
              "[L] with the header pinned, the stored root has its nBits");
        CHECK(chain.add_header(make_header(block_hash(root), t0 + 600, kStartBits, true, 3)),
              "[L] ... and a header repeating them is admitted");
    }
    std::filesystem::remove_all(dir);
}

// ── block time ────────────────────────────────────────────────────────────
// The block time of a v2 header whose flags set UseTimeOffset (4) is nTime on
// the wire plus m_time_offset, modulo 2^32 (Knots primitives/block.h:124);
// otherwise nTime. The retarget, the tip age and the explorer read it.

BlockHeaderType v2_fields(uint32_t time, uint8_t flags, uint32_t offset)
{
    BlockHeaderType h;
    h.m_version = static_cast<int32_t>(0x80000000u | 0x20000000u);
    h.m_timestamp = time;
    h.m_flags = flags;
    h.m_time_offset = offset;
    return h;
}

void block_time_values()
{
    CHECK(block_time(v2_fields(1800000000u, 0, 5)) == 1800000000u, "[BT] flags 0, offset 5: nTime");
    CHECK(block_time(v2_fields(1800000000u, 4, 5)) == 1800000005u, "[BT] flags 4, offset 5: nTime + 5");
    CHECK(block_time(v2_fields(1800000000u, 6, 5)) == 1800000005u, "[BT] flags 6 (bit 4 set), offset 5: nTime + 5");
    CHECK(block_time(v2_fields(1800000000u, 3, 5)) == 1800000000u, "[BT] flags 3 (bit 4 clear), offset 5: nTime");
    CHECK(block_time(v2_fields(0xffffff00u, 4, 0x200u)) == 0x00000100u,
          "[BT] wrap: nTime 0xffffff00 + offset 0x200 = 0x00000100 (mod 2^32)");
    BlockHeaderType v1 = v2_fields(1800000000u, 4, 5);
    v1.m_version = 0x20000000;
    CHECK(block_time(v1) == 1800000000u, "[BT] a v1 header: nTime");
}

// Interval 4, the fork at 1 (every header v2); the window of height 8 is
// heights 4..7. Times (t0 = 1700000000): 1..7 at t0 + 600 * (h - 1). nBits
// 1f01ffff: the target times the longest span (9600 s) stays below 2^256.
constexpr uint32_t kWindowBits = 0x1f01ffffu;
struct FlaggedWindow {
    uint8_t flags4, flags7;
    uint32_t offset4, offset7;
    uint32_t knots_bits, ntime_bits;
    const char* what;
};

void retarget_reads_block_time(const FlaggedWindow& w)
{
    auto p = easy_params(4);
    p.blake2b_height = 1;
    p.blake2b_target_shift = 0;
    HeaderChain chain(p);
    chain.init();
    const uint32_t t0 = 1700000000;
    uint256 prev = chain.tip()->block_hash;
    bool ok = true;
    for (uint32_t h = 1; h <= 7; ++h) {
        const uint8_t flags = h == 4 ? w.flags4 : h == 7 ? w.flags7 : 0;
        const uint32_t off = h == 4 ? w.offset4 : h == 7 ? w.offset7 : 0;
        const auto hdr = make_v2_header(prev, t0 + 600 * (h - 1), kWindowBits, h, static_cast<uint8_t>(h), flags, off);
        ok = chain.add_header(hdr) && ok;
        prev = block_hash(hdr);
    }
    std::printf("     %s\n", w.what);
    CHECK(ok && chain.height() == 7, "[BT] heights 1..7 admitted");
    const uint32_t t8 = t0 + 20000;
    CHECK(!chain.add_header(make_v2_header(prev, t8, w.ntime_bits, 8, 0x51)),
          "[BT] height 8 with the nBits of the nTime window: refused");
    CHECK(chain.add_header(make_v2_header(prev, t8, w.knots_bits, 8, 0x52)) && chain.height() == 8,
          "[BT] height 8 with the nBits of the block-time window (Knots pow.cpp:67,84): admitted");
}

// The window of height 971712 on the chain: 969696..971711 (970503 inside,
// flags 4, offset 1); mainnet parameters.
void retarget_replay_971712()
{
    const auto p = BTCChainParams::mainnet();
    auto entry = [](uint32_t height, int32_t version, uint32_t time, uint8_t flags, uint32_t offset, uint32_t bits) {
        IndexEntry e;
        e.height = height;
        e.header.m_version = version;
        e.header.m_timestamp = time;
        e.header.m_flags = flags;
        e.header.m_time_offset = offset;
        e.header.m_bits = bits;
        return e;
    };
    const IndexEntry first = entry(969696, static_cast<int32_t>(0xa0000010u), 1788831998u, 0, 0, 0x1903c2d4u);
    const IndexEntry inside = entry(970503, static_cast<int32_t>(0xa0000000u), 1789027898u, 4, 1, 0x1903c2d4u);
    const IndexEntry last = entry(971711, static_cast<int32_t>(0xa0000000u), 1789236217u, 0, 0, 0x1903c2d4u);
    CHECK(block_time(inside.header) == 1789027899u, "[BT] 970503: nTime 1789027898, flags 4, offset 1: block time 1789027899");
    auto anc = [&](uint32_t h) -> std::optional<IndexEntry> {
        if (h == first.height) return first;
        if (h == inside.height) return inside;
        if (h == last.height) return last;
        return std::nullopt;
    };
    const uint32_t bits = get_next_work_required(anc, last.height, last.header.m_bits, block_time(last.header),
                                                 1789236249u, p);
    CHECK(bits == 0x190141c0u, "[BT] 971712: nBits 190141c0 from the window 969696..971711");
}

// The minimum-difficulty rule reads the new header's block time: nTime
// tip + 600, flags 4, offset 1000 (block time tip + 1600 > tip + 2 * 600).
// time-too-new compares the block time (Knots validation.cpp:4739), on a
// fixed clock t0: a v2 header whose flags set bit 4 is judged at nTime +
// time_offset (mod 2^32).
void time_too_new_reads_block_time()
{
    auto p = easy_params(2016);
    p.blake2b_height = 1;
    p.blake2b_target_shift = 0;
    HeaderChain chain(p);
    chain.init();
    const int64_t t0 = 1700000000;
    chain.set_clock([t0] { return t0; });
    const uint32_t now = static_cast<uint32_t>(t0);
    const auto h1 = make_v2_header(chain.tip()->block_hash, now - 600, kWindowBits, 1, 0x81);
    CHECK(chain.add_header(h1), "[BT] time-too-new: height 1 admitted");
    const uint256 prev = block_hash(h1);
    CHECK(!chain.add_header(make_v2_header(prev, now + 7000, kWindowBits, 2, 0x82, 4, 1000)),
          "[BT] time-too-new: nTime now + 7000, flags 4, offset 1000 (block time now + 8000): refused");
    CHECK(chain.add_header(make_v2_header(prev, now + 7000, kWindowBits, 2, 0x83, 0, 1000)),
          "[BT] time-too-new: nTime now + 7000, flags 0, offset 1000 (block time now + 7000): admitted");
    CHECK(chain.add_header(make_v2_header(prev, now + 9000, kWindowBits, 2, 0x84, 4, 0u - 3600u)),
          "[BT] time-too-new: nTime now + 9000, flags 4, offset 2^32 - 3600 (block time now + 5400): admitted");
}

void min_difficulty_reads_block_time()
{
    auto p = easy_params(2016);
    p.allow_min_difficulty = true;
    p.blake2b_height = 1;
    p.blake2b_target_shift = 0;
    HeaderChain chain(p);
    chain.init();
    const uint32_t t0 = 1700000000;
    const auto h1 = make_v2_header(chain.tip()->block_hash, t0, kWindowBits, 1, 0x71);
    CHECK(chain.add_header(h1), "[BT] min-difficulty: height 1 admitted");
    const uint256 prev = block_hash(h1);
    CHECK(!chain.add_header(make_v2_header(prev, t0 + 600, kWindowBits, 2, 0x72, 4, 1000)),
          "[BT] min-difficulty: nTime tip + 600, flags 4, offset 1000, the tip's nBits 1f01ffff: refused");
    CHECK(chain.add_header(make_v2_header(prev, t0 + 600, 0x207fffffu, 2, 0x73, 4, 1000)) && chain.height() == 2,
          "[BT] min-difficulty: block time tip + 1600 > tip + 1200, the pow-limit nBits 207fffff: admitted");
}

// A tip whose nTime is 25 h old and whose block time is 23 h old.
void tip_age_reads_block_time()
{
    auto p = easy_params(2016);
    p.blake2b_height = 1;
    p.blake2b_target_shift = 0;
    const uint32_t wire = static_cast<uint32_t>(std::time(nullptr)) - 25 * 3600;
    for (const uint8_t flags : {uint8_t{4}, uint8_t{0}}) {
        HeaderChain chain(p);
        chain.init();
        const auto hdr = make_v2_header(chain.tip()->block_hash, wire, kStartBits, 1, 0x61, flags, 7200);
        const bool added = chain.add_header(hdr);
        if (flags == 4)
            CHECK(added && chain.is_synced(), "[BT] tip nTime 25 h old, flags 4, offset 7200 (block time 23 h old): synced");
        else
            CHECK(added && !chain.is_synced(), "[BT] tip nTime 25 h old, flags 0, offset 7200: not synced");
    }
}

// The full block JSON reads the block time.
void block_json_time_is_block_time()
{
    BlockType b;
    static_cast<BlockHeaderType&>(b) = v2_fields(1800000000u, 4, 5);
    b.m_bits = 0x1d00ffff;
    const ExplorerChainParams cp{"bc", 0x00, 0x05, "main"};
    const auto j = block_to_explorer_json(b, 970000, uint256(), cp);
    CHECK(j.value("time", uint32_t{0}) == 1800000005u && j.value("time_offset", uint32_t{0}) == 5u
              && j.value("header_flags", uint32_t{0}) == 4u,
          "[BT] block JSON: time 1800000005, time_offset 5, header_flags 4");
}

// The template's finality walk reads the block time.
void branch_times_read_block_time()
{
    uint256 tip;
    tip.SetHex("00000000000000000000000000000000000000000000000000000000000000b7");
    IndexEntry e;
    e.header = v2_fields(1800000000u, 4, 9);
    e.height = 0;
    BranchTimes<IndexEntry> times(tip, 0, [&](const uint256& h) -> std::optional<IndexEntry> {
        if (h == tip) return e;
        return std::nullopt;
    });
    const auto t = times(0);
    CHECK(t && *t == 1800000009, "[BT] finality walk: nTime 1800000000, flags 4, offset 9: 1800000009");
    IndexEntry z;
    z.header = v2_fields(0, 4, 1800000000u);
    z.height = 0;
    BranchTimes<IndexEntry> ztimes(tip, 0, [&](const uint256& h) -> std::optional<IndexEntry> {
        if (h == tip) return z;
        return std::nullopt;
    });
    const auto zt = ztimes(0);
    CHECK(zt && *zt == 1800000000, "[BT] finality walk: nTime 0, flags 4, offset 1800000000: 1800000000, not a null header");
}

void explorer_time_is_block_time()
{
    IndexEntry e;
    e.header = v2_fields(1800000000u, 4, 5);
    e.height = 970000;
    uint256 pow_limit;
    pow_limit.SetHex("00000000ffff0000000000000000000000000000000000000000000000000000");
    const auto j = explorer_header_partial(e, 970000, std::nullopt, pow_limit);
    CHECK(j.value("time", uint32_t{0}) == 1800000005u, "[BT] explorer time: the block time (Knots rpc/blockchain.cpp:196)");
    CHECK(j.value("time_offset", uint32_t{0}) == 5u && j.value("header_flags", uint32_t{0}) == 4u,
          "[BT] explorer time_offset and header_flags of a v2 header (rpc/blockchain.cpp:216-217)");
    IndexEntry v1 = e;
    v1.header.m_version = 0x20000000;
    const auto j1 = explorer_header_partial(v1, 970000, std::nullopt, pow_limit);
    CHECK(j1.value("time", uint32_t{0}) == 1800000000u && !j1.contains("time_offset"),
          "[BT] explorer, a v1 header: time nTime, no time_offset");
}

// `n` headers on `b`'s last one, 10 minutes apart.
std::vector<BlockHeaderType> extend_by(Branch& b, size_t n, uint32_t salt = 0)
{
    std::vector<BlockHeaderType> out;
    for (size_t i = 0; i < n; ++i)
        out.push_back(b.extend(b.entries.back().header.m_timestamp + 600, salt));
    return out;
}

void a_chain_needs_work_to_be_stored()
{
    const auto p = easy_params(2016);
    const uint32_t t0 = 1700000000;
    HeaderChain chain(p);
    CHECK(chain.init(), "[W] init");
    Branch b = start_branch(chain, p, t0, kStartBits);
    const auto low = make_header(root_hash(), t0, kEasyBits, true, 9);
    CHECK(chain.add_headers(extend_by(b, 299)) == 299 && chain.height() == 300, "[W] 300 headers");

    const auto tip = chain.tip()->block_hash;
    CHECK(chain.add_headers({low}) == 0 && !chain.add_header(low) && !chain.has_header(block_hash(low)),
          "[W] a header far below the tip's work is not stored");
    CHECK(chain.tip()->block_hash == tip, "[W] ... and the tip stays");

    Branch side{{b.entries.begin(), b.entries.begin() + (300 - 144)}, &p};
    bool all = true;
    for (const auto& h : extend_by(side, 145, 5))
        all = chain.add_header(h) && all;
    CHECK(all && chain.height() == 301 && chain.tip()->block_hash == side.entries.back().block_hash,
          "[W] a chain switch of 144 blocks is taken header by header");

    Branch deep{{b.entries.begin(), b.entries.begin() + 100}, &p};
    const auto headers = extend_by(deep, 202, 6);
    CHECK(!chain.add_header(headers[0]) && chain.add_headers(headers) == 202 && chain.height() == 302,
          "[W] a deeper one is taken in one message");

    CHECK(BTCChainParams::mainnet().minimum_chain_work.GetHex()
              == "0000000000000000000000000000000000000000dee8e2a309ad8a9820433c68",
          "[W] mainnet's pinned minimum (Knots chainparams.cpp:134)");
}

// A header at the BLAKE2b fork's rules is judged by the same work rule.
void a_v2_chain_needs_work_to_be_stored()
{
    auto p = easy_params(2016, 10);
    p.blake2b_height = 11;
    p.blake2b_target_shift = 0;
    const uint32_t t0 = 1700000000;
    HeaderChain chain(p);
    CHECK(chain.init(), "[W] v2: init");
    uint256 prev = root_hash();
    bool all = true;
    for (uint32_t i = 0; i < 200; ++i) {
        const auto h = make_v2_header(prev, t0 + 600 * i, kStartBits, static_cast<int32_t>(11 + i), 1);
        all = chain.add_header(h) && all;
        prev = block_hash(h);
    }
    CHECK(all && chain.height() == 210, "[W] v2: 200 headers");
    const auto low = make_v2_header(root_hash(), t0, kEasyBits, 11, 2);
    CHECK(!chain.add_header(low) && !chain.has_header(block_hash(low)),
          "[W] v2: a header far below the tip's work is not stored");

    // Work counts with the header format its height has: a v1 header past the
    // fork proves none.
    const auto v1 = make_header(block_hash(low), t0 + 600, 0x1f00ffffu);
    CHECK(get_block_proof(v1.m_bits) > get_block_proof(kStartBits), "[W] v2: the v1 header claims enough");
    CHECK(chain.add_headers({low, v1}) == 0 && !chain.has_header(block_hash(low)),
          "[W] v2: a v1 header past the fork proves no work");
}

} // namespace

int run_header_chain_checks_kat()
{
    g_fail = 0;
    std::printf("\n== bip110 header chain checks ==\n");
    every_header_is_proof_checked();
    target_range_is_checked_on_its_own();
    side_branch_judged_on_its_own_ancestors();
    checkpoint_root_trusted_only_where_the_rule_reads_it();
    missing_or_misplaced_ancestor_refuses_the_retarget();
    retarget_window_below_a_checkpoint_root();
    minimum_difficulty_walk_on_the_side_branch();
    v2_header_is_proof_checked_on_blake2b();
    tip_age_synced_rule();
    checkpoint_roots_carry_their_headers();
    fork_checkpoint_is_on_the_fork_chain();
    root_with_its_header_is_rule_checked();
    pinned_header_must_hash_to_its_checkpoint();
    checkpoint_height_requires_its_block();
    store_rules_and_root_upgrade();
    time_too_new_rule();
    block_time_values();
    retarget_reads_block_time({0, 4, 0, 4000, 0x1f04d552u, 0x1f017fffu,
                               "[BT] window 4..7, the LAST header flags 4, offset 4000: span 5800 s vs 1800 s"});
    retarget_reads_block_time({4, 0, 1000, 0, 0x1f00aaaau, 0x1f017fffu,
                               "[BT] window 4..7, the FIRST header flags 4, offset 1000: span 800 s vs 1800 s"});
    retarget_replay_971712();
    tip_age_reads_block_time();
    explorer_time_is_block_time();
    branch_times_read_block_time();
    min_difficulty_reads_block_time();
    time_too_new_reads_block_time();
    block_json_time_is_block_time();
    a_chain_needs_work_to_be_stored();
    a_v2_chain_needs_work_to_be_stored();
    return g_fail;
}
