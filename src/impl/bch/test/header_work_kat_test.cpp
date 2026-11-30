// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: header target range, per-header work and stored-chain rules (pure,
// network-free). Every chain here has peer_tip_height 1000000000.
//
//   HeadersOutsideTheTargetRangeAreRejected (regtest params, powLimit nBits
//     0x207fffff): nBits 0x21008000 (target 2^255, above powLimit), 0x04923456
//     (negative) and 0x00000000 (zero) are rejected; the tip stays at genesis.
//   EveryHeaderCarriesItsOwnWork: on mainnet params rooted at genesis, a header
//     on genesis with nBits 0x01010000 (target 1) and one with nBits 0x1d00ffff,
//     each with a hash above its target, are rejected; the tip stays at
//     genesis. On regtest params, 30 headers whose hashes meet their targets
//     are accepted.
//   StoredChainIsReverifiedOnLoad: a store holding a header with nBits
//     0x21008000, opened with regtest params, is moved aside
//     (embedded_headers.bad-<time>) and the chain is at its root.
//   OffChainRowsAreRemovedOnLoad: a store with a 10-header chain and a
//     2-header branch off height 5 reloads with the chain and without the
//     branch rows.
// Headers are synthetic; no chain data is read.
//
// Rides the allowlisted bch_asert_kat_test executable (its main() calls
// run_header_work_checks()).

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#include <unistd.h>

#include "../coin/header_chain.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ header_work_kat_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

namespace fs = std::filesystem;
using bch::coin::BCHChainParams;
using bch::coin::BlockHeaderType;
using bch::coin::HeaderChain;

constexpr uint32_t kPeerTipHeight = 1000000000u;
constexpr uint32_t kRegtestGenesisTime = 1296688602u;

// A header on `prev`. With `meet_target` the nonce is the first one whose hash
// is at or below the target of `bits`; otherwise the nonce is 0.
BlockHeaderType make_header(const uint256& prev, uint32_t time, uint32_t bits,
                            uint32_t salt, bool meet_target) {
    BlockHeaderType h;
    h.m_version = 0x20000000;
    h.m_previous_block = prev;
    h.m_merkle_root.SetHex(std::to_string(salt) + "0f0f");
    h.m_timestamp = time;
    h.m_bits = bits;
    h.m_nonce = 0;
    if (meet_target) {
        const uint256 target = bch::coin::target_from_bits(bits);
        while (!(bch::coin::block_hash(h) <= target))
            ++h.m_nonce;
    }
    return h;
}

bool meets_target(const BlockHeaderType& h) {
    return bch::coin::block_hash(h) <= bch::coin::target_from_bits(h.m_bits);
}

// `n` headers on `prev` at the powLimit nBits of `p`, 600 s apart, each hash
// meeting its target.
std::vector<BlockHeaderType> chain_run(const BCHChainParams& p, uint256 prev, uint32_t time,
                                       uint32_t n, uint32_t salt) {
    std::vector<BlockHeaderType> out;
    for (uint32_t i = 0; i < n; ++i) {
        time += 600;
        out.push_back(make_header(prev, time, p.pow_limit.GetCompact(), salt * 1000 + i, true));
        prev = bch::coin::block_hash(out.back());
    }
    return out;
}

void HeadersOutsideTheTargetRangeAreRejected() {
    const auto p = BCHChainParams::regtest();
    const uint32_t t1 = kRegtestGenesisTime + 600;
    HeaderChain chain(p);
    CHECK(chain.init());
    chain.set_peer_tip_height(kPeerTipHeight);

    const auto above = make_header(p.genesis_hash, t1, 0x21008000u, 3, true);
    CHECK(bch::coin::target_from_bits(0x21008000u) > p.pow_limit);
    CHECK(meets_target(above));
    CHECK(chain.add_headers({above}) == 0);
    CHECK(chain.add_headers({make_header(p.genesis_hash, t1, 0x04923456u, 4, false)}) == 0);
    CHECK(chain.add_headers({make_header(p.genesis_hash, t1, 0x00000000u, 5, false)}) == 0);
    CHECK(chain.height() == 0);
    CHECK(chain.tip() && chain.tip()->block_hash == p.genesis_hash);
}

void EveryHeaderCarriesItsOwnWork() {
    {
        const auto p = BCHChainParams::mainnet();
        HeaderChain chain(p);
        CHECK(chain.init());
        chain.set_peer_tip_height(kPeerTipHeight);
        CHECK(chain.height() == 0);

        const auto target_one = make_header(p.genesis_hash, 1231469665u, 0x01010000u, 1, false);
        CHECK(!meets_target(target_one));
        CHECK(chain.add_headers({target_one}) == 0);
        const auto at_pow_limit = make_header(p.genesis_hash, 1231469665u, 0x1d00ffffu, 2, false);
        CHECK(!meets_target(at_pow_limit));
        CHECK(chain.add_headers({at_pow_limit}) == 0);

        CHECK(chain.height() == 0);
        CHECK(chain.tip() && chain.tip()->block_hash == p.genesis_hash);
        CHECK(!chain.has_header(bch::coin::block_hash(target_one)));
    }
    {
        const auto p = BCHChainParams::regtest();
        HeaderChain chain(p);
        CHECK(chain.init());
        chain.set_peer_tip_height(kPeerTipHeight);
        const auto run = chain_run(p, p.genesis_hash, kRegtestGenesisTime, 30, 6);
        CHECK(chain.add_headers(run) == 30);
        CHECK(chain.height() == 30);
        CHECK(chain.tip() && chain.tip()->block_hash == bch::coin::block_hash(run.back()));
    }
}

int bad_copies(const fs::path& dir) {
    int n = 0;
    std::error_code ec;
    for (const auto& de : fs::directory_iterator(dir, ec))
        if (de.path().filename().string().rfind("embedded_headers.bad-", 0) == 0) ++n;
    return n;
}

void StoredChainIsReverifiedOnLoad(const fs::path& dir) {
    const std::string db = (dir / "embedded_headers").string();
    const auto regtest = BCHChainParams::regtest();
    {   // Written with powLimit 2^255: 3 headers at 0x207fffff, then one at 0x21008000.
        auto wide = regtest;
        wide.pow_limit = bch::coin::target_from_bits(0x21008000u);
        HeaderChain c(wide, db);
        CHECK(c.init());
        auto run = chain_run(regtest, wide.genesis_hash, kRegtestGenesisTime, 3, 7);
        const uint256 at3 = bch::coin::block_hash(run.back());
        run.push_back(make_header(at3, kRegtestGenesisTime + 4 * 600, 0x21008000u, 8, true));
        CHECK(c.add_headers(run) == 4);
        CHECK(c.height() == 4);
    }
    {   // Opened with regtest params.
        HeaderChain c(regtest, db);
        CHECK(c.init());
        CHECK(c.height() == 0);
        CHECK(c.tip() && c.tip()->block_hash == regtest.genesis_hash);
    }
    CHECK(bad_copies(dir) == 1);
}

void OffChainRowsAreRemovedOnLoad(const fs::path& dir) {
    const std::string db = (dir / "embedded_headers").string();
    fs::remove_all(db);
    const auto regtest = BCHChainParams::regtest();
    uint256 branch_tip, chain_tip;
    {   // A 10-header chain and a 2-header branch off height 5.
        HeaderChain c(regtest, db);
        CHECK(c.init());
        const auto run = chain_run(regtest, regtest.genesis_hash, kRegtestGenesisTime, 10, 9);
        CHECK(c.add_headers(run) == 10);
        chain_tip = bch::coin::block_hash(run.back());
        const auto branch = chain_run(regtest, bch::coin::block_hash(run[4]),
                                      kRegtestGenesisTime + 5 * 600 + 1, 2, 10);
        CHECK(c.add_headers(branch) == 2);
        branch_tip = bch::coin::block_hash(branch.back());
        CHECK(c.has_header(branch_tip));
        CHECK(c.height() == 10);
    }
    {
        HeaderChain c(regtest, db);
        CHECK(c.init());
        CHECK(c.height() == 10);
        CHECK(c.tip() && c.tip()->block_hash == chain_tip);
        CHECK(!c.has_header(branch_tip));
    }
}

} // namespace

int run_header_work_checks() {
    failures = 0;
    HeadersOutsideTheTargetRangeAreRejected();
    EveryHeaderCarriesItsOwnWork();
    const fs::path dir = fs::temp_directory_path()
                       / ("bch_header_work_kat_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    StoredChainIsReverifiedOnLoad(dir);
    OffChainRowsAreRemovedOnLoad(dir);
    CHECK(bad_copies(dir) == 1);
    fs::remove_all(dir);
    if (failures == 0)
        std::cout << "header_work_kat_test: ALL PASS\n";
    else
        std::cerr << "header_work_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
