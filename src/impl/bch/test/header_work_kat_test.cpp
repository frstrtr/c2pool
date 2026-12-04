// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: header target range, per-header work and stored-chain rules (pure,
// network-free).
//
//   HeadersOutsideTheTargetRangeAreRejected (regtest params, powLimit nBits
//     0x207fffff), each with a hash at or below the target its nBits decodes
//     to where one exists: nBits 0x20ffffff (negative, magnitude that of
//     0x207fffff),
//     0x217f00ff (overflow), 0x21008000 (target 2^255, above powLimit) and
//     0x00000000 (zero) are rejected; the tip stays at genesis.
//   EveryHeaderCarriesItsOwnWork: on mainnet params rooted at genesis, a header
//     on genesis with nBits 0x01010000 (target 1) and one with nBits 0x1d00ffff,
//     each with a hash above its target, are rejected; the tip stays at
//     genesis. On regtest params, 30 headers whose hashes meet their targets
//     are accepted.
//   StoredChainIsReverifiedOnLoad: a store holding a header with nBits
//     0x21008000, opened with regtest params, is moved aside
//     (embedded_headers.bad-<time>) and the chain is at its root.
//   StoredRowsAreCheckedRuleByRule: copies of a good regtest store, each with
//     one row changed, are moved aside with the rule named: row height, row
//     hash, header hash, prev link, hash above target, chain work, root chain
//     work, index contiguity.
//   StoreHeldByAnotherOpenIsNotSetAside: with the store open elsewhere, init()
//     fails with init_lock_held() and nothing is set aside; once released, the
//     chain loads at height 10.
//   StoreThatCannotBeMovedStays: a store that fails the check, in a directory
//     where it cannot be renamed, stays in place and init() fails without
//     init_lock_held(); with the directory writable it is set aside.
//   OffChainRowsAreRemovedOnLoad: a store with a 10-header chain and a
//     2-header branch off height 5 reloads with the chain and without the
//     branch rows; a third open keeps the chain, sets nothing aside and keeps
//     the store's "height" key.
// Headers are synthetic; no chain data is read.
//
// Rides the allowlisted bch_asert_kat_test executable (its main() calls
// run_header_work_checks()).

#include <cstdint>
#include <filesystem>
#include <functional>
#include <iostream>
#include <string>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

#include <core/leveldb_store.hpp>
#include <core/pack.hpp>

#include "../coin/header_chain.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ header_work_kat_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

namespace fs = std::filesystem;
using bch::coin::BCHChainParams;
using bch::coin::BlockHeaderType;
using bch::coin::HeaderChain;
using bch::coin::IndexEntryDiskV1;

constexpr uint32_t kPeerTipHeight = 1000000000u;
constexpr uint32_t kRegtestGenesisTime = 1296688602u;

bool meets_target(const BlockHeaderType& h) {
    return bch::coin::block_hash(h) <= bch::coin::target_from_bits(h.m_bits);
}

// A header on `prev`. With `meet_target` the nonce is the first one (of at most
// 2^22) whose hash is at or below the target of `bits`; otherwise the nonce is
// the first one whose hash is above it.
BlockHeaderType make_header(const uint256& prev, uint32_t time, uint32_t bits,
                            uint32_t salt, bool meet_target) {
    BlockHeaderType h;
    h.m_version = 0x20000000;
    h.m_previous_block = prev;
    h.m_merkle_root.SetHex(std::to_string(salt) + "0f0f");
    h.m_timestamp = time;
    h.m_bits = bits;
    h.m_nonce = 0;
    while (meets_target(h) != meet_target && h.m_nonce < (1u << 22))
        ++h.m_nonce;
    return h;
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

    CHECK(bch::coin::target_from_bits(0x20ffffffu) == bch::coin::target_from_bits(0x207fffffu));
    CHECK(!(bch::coin::target_from_bits(0x20ffffffu) > p.pow_limit));
    const auto negative = make_header(p.genesis_hash, t1, 0x20ffffffu, 3, true);
    CHECK(meets_target(negative));
    CHECK(chain.add_headers({negative}) == 0);

    CHECK(!bch::coin::target_from_bits(0x217f00ffu).IsNull());
    const auto overflow = make_header(p.genesis_hash, t1, 0x217f00ffu, 4, true);
    CHECK(meets_target(overflow));
    CHECK(chain.add_headers({overflow}) == 0);

    CHECK(bch::coin::target_from_bits(0x21008000u) > p.pow_limit);
    const auto above = make_header(p.genesis_hash, t1, 0x21008000u, 5, true);
    CHECK(meets_target(above));
    CHECK(chain.add_headers({above}) == 0);

    CHECK(chain.add_headers({make_header(p.genesis_hash, t1, 0x00000000u, 6, false)}) == 0);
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
        const auto run = chain_run(p, p.genesis_hash, kRegtestGenesisTime, 30, 7);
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

std::string row_key(const uint256& hash) {
    std::string k = "h";
    k.append(reinterpret_cast<const char*>(hash.data()), 32);
    return k;
}

std::string index_key(uint32_t h) {
    std::string k = "i";
    k.push_back(static_cast<char>((h >> 24) & 0xFF));
    k.push_back(static_cast<char>((h >> 16) & 0xFF));
    k.push_back(static_cast<char>((h >> 8) & 0xFF));
    k.push_back(static_cast<char>(h & 0xFF));
    return k;
}

std::vector<uint8_t> packed(const IndexEntryDiskV1& d) {
    auto ps = pack(d);
    return std::vector<uint8_t>(reinterpret_cast<const uint8_t*>(ps.data()),
                                reinterpret_cast<const uint8_t*>(ps.data()) + ps.size());
}

// Applies `fn` to the store at `db` (opened directly).
void edit_store(const std::string& db, const std::function<void(core::LevelDBStore&)>& fn) {
    core::LevelDBOptions o;
    core::LevelDBStore s(db, o);
    CHECK(s.open());
    fn(s);
    s.close();
}

// Rewrites the header row of `hash` through `fn`.
void edit_row(core::LevelDBStore& s, const uint256& hash,
              const std::function<void(IndexEntryDiskV1&)>& fn) {
    std::vector<uint8_t> v;
    CHECK(s.get(row_key(hash), v));
    PackStream ps(v);
    IndexEntryDiskV1 d;
    ps >> d;
    fn(d);
    CHECK(s.put(row_key(hash), packed(d)));
}

void StoredChainIsReverifiedOnLoad(const fs::path& dir) {
    const std::string db = (dir / "embedded_headers").string();
    const auto regtest = BCHChainParams::regtest();
    {   // Written with powLimit 2^255: 3 headers at 0x207fffff, then one at 0x21008000.
        auto wide = regtest;
        wide.pow_limit = bch::coin::target_from_bits(0x21008000u);
        HeaderChain c(wide, db);
        CHECK(c.init());
        auto run = chain_run(regtest, wide.genesis_hash, kRegtestGenesisTime, 3, 8);
        const uint256 at3 = bch::coin::block_hash(run.back());
        run.push_back(make_header(at3, kRegtestGenesisTime + 4 * 600, 0x21008000u, 9, true));
        CHECK(c.add_headers(run) == 4);
        CHECK(c.height() == 4);
    }
    {   // Opened with regtest params.
        HeaderChain c(regtest, db);
        CHECK(c.init());
        CHECK(c.height() == 0);
        CHECK(c.tip() && c.tip()->block_hash == regtest.genesis_hash);
        CHECK(c.stored_chain_verdict() == "height 4: nBits out of range");
    }
    CHECK(bad_copies(dir) == 1);
}

struct GoodStore {
    std::vector<uint256> chain;    // heights 0..10 (0 = genesis)
    std::vector<uint256> branch;   // heights 6, 7 (off height 5)
};

GoodStore write_good_store(const std::string& db) {
    const auto regtest = BCHChainParams::regtest();
    GoodStore g;
    HeaderChain c(regtest, db);
    CHECK(c.init());
    const auto run = chain_run(regtest, regtest.genesis_hash, kRegtestGenesisTime, 10, 10);
    CHECK(c.add_headers(run) == 10);
    g.chain.push_back(regtest.genesis_hash);
    for (const auto& h : run) g.chain.push_back(bch::coin::block_hash(h));
    const auto branch = chain_run(regtest, g.chain[5], kRegtestGenesisTime + 5 * 600 + 1, 2, 11);
    CHECK(c.add_headers(branch) == 2);
    for (const auto& h : branch) g.branch.push_back(bch::coin::block_hash(h));
    CHECK(c.height() == 10);
    return g;
}

// A copy of the good store with one change; it is moved aside with `rule`.
void one_rule(const fs::path& dir, const fs::path& good, const char* name, const std::string& rule,
              const std::function<void(core::LevelDBStore&)>& change) {
    const fs::path case_dir = dir / name;
    fs::create_directories(case_dir);
    const std::string db = (case_dir / "embedded_headers").string();
    fs::copy(good, db, fs::copy_options::recursive);
    edit_store(db, change);
    HeaderChain c(BCHChainParams::regtest(), db);
    CHECK(c.init());
    CHECK(c.height() == 0);
    const std::string verdict = c.stored_chain_verdict();
    if (verdict != rule)
        std::cerr << "  " << name << ": verdict \"" << verdict << "\"\n";
    CHECK(verdict == rule);
    CHECK(bad_copies(case_dir) == 1);
}

void StoredRowsAreCheckedRuleByRule(const fs::path& dir) {
    const fs::path good = dir / "good";
    fs::create_directories(good);
    const GoodStore g = write_good_store((good / "embedded_headers").string());
    const fs::path good_db = good / "embedded_headers";

    one_rule(dir, good_db, "row_height", "height 5: row height differs from the index height",
             [&](core::LevelDBStore& s) { edit_row(s, g.chain[5], [](IndexEntryDiskV1& d) { d.height = 6; }); });
    one_rule(dir, good_db, "row_hash", "height 5: row hash differs from its key",
             [&](core::LevelDBStore& s) { edit_row(s, g.chain[5], [&](IndexEntryDiskV1& d) { d.block_hash = g.chain[6]; }); });
    one_rule(dir, good_db, "header_hash", "height 5: header hash differs from its key",
             [&](core::LevelDBStore& s) { edit_row(s, g.chain[5], [](IndexEntryDiskV1& d) { d.header.m_nonce ^= 1u; }); });
    one_rule(dir, good_db, "prev_link", "height 7: prev is not the row below",
             [&](core::LevelDBStore& s) {
                 CHECK(s.put(index_key(7), std::vector<uint8_t>(g.branch[1].data(), g.branch[1].data() + 32)));
             });
    one_rule(dir, good_db, "chain_work", "height 5: chain work is not the row below's plus its proof",
             [&](core::LevelDBStore& s) { edit_row(s, g.chain[5], [](IndexEntryDiskV1& d) { d.chain_work = d.chain_work + uint256::ONE; }); });
    one_rule(dir, good_db, "root_work", "height 0: root chain work",
             [&](core::LevelDBStore& s) { edit_row(s, g.chain[0], [](IndexEntryDiskV1& d) { d.chain_work = d.chain_work + uint256::ONE; }); });
    one_rule(dir, good_db, "index_gap", "index not contiguous from the root to the tip",
             [&](core::LevelDBStore& s) { CHECK(s.remove(index_key(5))); });
    one_rule(dir, good_db, "above_target", "height 10: hash above its target",
             [&](core::LevelDBStore& s) {
                 // Row 10 replaced by a header on row 9 whose hash is above its target.
                 const auto regtest = BCHChainParams::regtest();
                 const auto h = make_header(g.chain[9], kRegtestGenesisTime + 10 * 600 + 7,
                                            regtest.pow_limit.GetCompact(), 12, false);
                 CHECK(!meets_target(h));
                 const uint256 hh = bch::coin::block_hash(h);
                 std::vector<uint8_t> v;
                 CHECK(s.get(row_key(g.chain[9]), v));
                 PackStream ps(v);
                 IndexEntryDiskV1 below;
                 ps >> below;
                 IndexEntryDiskV1 d = below;
                 d.header = h;
                 d.hash = hh;
                 d.block_hash = hh;
                 d.height = 10;
                 d.prev_hash = g.chain[9];
                 d.chain_work = below.chain_work
                     + bch::coin::get_block_proof(h.m_bits, regtest.pow_limit);
                 CHECK(s.put(row_key(hh), packed(d)));
                 CHECK(s.put(index_key(10), std::vector<uint8_t>(hh.data(), hh.data() + 32)));
                 CHECK(s.put("tip", std::vector<uint8_t>(hh.data(), hh.data() + 32)));
             });
}

void StoreHeldByAnotherOpenIsNotSetAside(const fs::path& dir) {
    const fs::path case_dir = dir / "held";
    fs::create_directories(case_dir);
    const std::string db = (case_dir / "embedded_headers").string();
    write_good_store(db);
    HeaderChain c(BCHChainParams::regtest(), db);
    {
        core::LevelDBOptions o;
        core::LevelDBStore other(db, o);
        CHECK(other.open());
        CHECK(!c.init());
        CHECK(c.init_lock_held());
        CHECK(bad_copies(case_dir) == 0);
        other.close();
    }
    CHECK(c.init());
    CHECK(!c.init_lock_held());
    CHECK(c.height() == 10);
}

void StoreThatCannotBeMovedStays(const fs::path& dir) {
    if (::geteuid() == 0)
        return;   // directory permissions do not bind root
    const fs::path case_dir = dir / "unmovable";
    fs::create_directories(case_dir);
    const std::string db = (case_dir / "embedded_headers").string();
    const GoodStore g = write_good_store(db);
    edit_store(db, [&](core::LevelDBStore& s) {
        edit_row(s, g.chain[5], [](IndexEntryDiskV1& d) { d.chain_work = d.chain_work + uint256::ONE; });
    });
    CHECK(::chmod(case_dir.c_str(), 0555) == 0);
    {
        HeaderChain c(BCHChainParams::regtest(), db);
        CHECK(!c.init());
        CHECK(!c.init_lock_held());
        CHECK(c.stored_chain_verdict() == "height 5: chain work is not the row below's plus its proof");
    }
    CHECK(fs::exists(db));
    CHECK(bad_copies(case_dir) == 0);
    CHECK(::chmod(case_dir.c_str(), 0755) == 0);
    {
        HeaderChain c(BCHChainParams::regtest(), db);
        CHECK(c.init());
        CHECK(c.height() == 0);
    }
    CHECK(bad_copies(case_dir) == 1);
}

void OffChainRowsAreRemovedOnLoad(const fs::path& dir) {
    const fs::path case_dir = dir / "off_chain";
    fs::create_directories(case_dir);
    const std::string db = (case_dir / "embedded_headers").string();
    const GoodStore g = write_good_store(db);
    for (int open = 0; open < 2; ++open) {
        HeaderChain c(BCHChainParams::regtest(), db);
        CHECK(c.init());
        CHECK(c.height() == 10);
        CHECK(c.tip() && c.tip()->block_hash == g.chain[10]);
        CHECK(!c.has_header(g.branch[0]));
        CHECK(!c.has_header(g.branch[1]));
        CHECK(c.stored_chain_verdict().empty());
    }
    CHECK(bad_copies(case_dir) == 0);
    edit_store(db, [](core::LevelDBStore& s) {
        std::vector<uint8_t> v;
        CHECK(s.get("height", v) && v.size() == 4 && v[3] == 10);
    });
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
    StoredRowsAreCheckedRuleByRule(dir);
    StoreHeldByAnotherOpenIsNotSetAside(dir);
    StoreThatCannotBeMovedStays(dir);
    OffChainRowsAreRemovedOnLoad(dir);
    fs::remove_all(dir);
    if (failures == 0)
        std::cout << "header_work_kat_test: ALL PASS\n";
    else
        std::cerr << "header_work_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
