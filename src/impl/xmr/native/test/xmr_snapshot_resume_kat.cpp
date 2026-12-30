// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/test/xmr_snapshot_resume_kat.cpp
//
// RESUME WITHOUT RE-IBD: the snapshot is the node's trust root for this
// session, and the boot has to know it.
//
// THE DEFECT THIS FILE PINS, as it was observed on a live regtest run. The node
// loaded its snapshot straight into the chain index (`index_.load_snapshot`)
// after gate 4 settled, announced READY, and then wiped itself: ChainBoot still
// had `booted_ == false`, so the FIRST inbound blob went to `try_seed_()`,
// which seeds row zero with `ChainIndex::seed_direct` -- and seed_direct
// RESETS the index. The log said everything and explained nothing:
//
//     [snapshot] RESUMED at height 600 ... no re-IBD from the anchor
//     [tip] height=1 ... [tip] height=600
//     randomx hashes=601 verified=600
//
// -- a resumed chain, destroyed, re-fetched and re-hashed block by block, with
// the pool's own status line reading "native tip feed: events=300 best=0" a
// moment after READY.
//
// THE FIX IS STRUCTURAL, not an ordering tweak: the load now runs THROUGH
// ChainBoot (`resume_from_snapshot`), which installs the image and records that
// the boot is discharged, on the verify thread, in that order. Because
// on_objects() and on_chain_entry() test booted() FIRST, try_seed_() is then
// unreachable, the serving half advertises the resumed tip rather than height
// 1, and the sync driver asks for the next block rather than for genesis.
//
// WHAT IS CHECKED HERE, and why each part is not vacuous:
//
//   A  FIXTURE    -- the genesis row is DERIVED by the production
//                    genesis_row_from_blob() from a real monerod genesis blob,
//                    and the chain on top of it is built with the production
//                    parser, priced at the consensus emission, and connected by
//                    the real index with the PoW gate armed. Nothing below
//                    rests on a hand-written row.
//   B  RESUME     -- a fresh index plus a fresh ChainBoot resumed from that
//                    snapshot: the boot is DISCHARGED, the frontier is the
//                    snapshot's, the serving reads advertise the resumed tip,
//                    and the model verifier counts ZERO hashes.
//   B' THE CONTROL -- the same sequence with the OLD wiring (load at the index,
//                    boot never told) is run in the same file and must still be
//                    BROKEN: the boot stays owed its seed, the serving half
//                    keeps advertising height 1 no matter what the index holds,
//                    and no inbound blob can get it out of that state. Without
//                    this control, every assertion in B could pass for the
//                    wrong reason. (It is broken differently now than it was in
//                    production: the belt added to try_seed_() refuses to seed
//                    row zero over a populated index, so the rows survive and
//                    the node is merely stuck at the frontier instead of wiped
//                    back to height 0. Stuck is not acceptable either, which is
//                    why the fix is the booted flag and not the belt.)
//   C  FALLBACK   -- absent, corrupt, foreign-network and different-anchor
//                    images are all REFUSED, the index is left as it was, the
//                    boot stays owed its seed, and the ordinary genesis boot
//                    still works afterwards. Fail-closed, in five directions.
//   D  GATE 4     -- an INSTALLED but UNCONFIRMED anchor refuses the resume,
//                    checked inside ChainBoot rather than left to the caller's
//                    line order; once the network confirms, the same image
//                    resumes and the node carries on from the frontier instead
//                    of re-walking from the anchor.
//   E  NODE       -- the whole NativeNode, started and stopped for real, with
//                    no peers and no daemon: a genesis boot over a good
//                    snapshot comes up AT the snapshot's frontier and NOT owed
//                    a genesis seed (the READY-over-a-wipeable-index pin), a
//                    missing or corrupt or foreign snapshot still starts on the
//                    boot path, and a gate-4 REFUSAL arms no saver -- proven by
//                    the good file on disk being byte-identical afterwards.
//   F  OUTPUT SET -- a genesis boot (no seeded set) resumes the image together
//                    with the boot overlay written beside it: ring resolution
//                    stays on, twice in a row (the clean stop writes both);
//                    an image without a usable overlay (a snapshot of a build
//                    that wrote none, an overlay of another image and none
//                    waiting) is not resumed: the boot re-walks from its root,
//                    and two later starts never resume with ring resolution
//                    off.
//   G  LATE REFUSAL -- an image refused by the row, evaluation or connection
//                    test leaves the index as it was (its rows, state, output
//                    counter, booking tail and seed table), with no event and
//                    no row-sink call, at the index, on the anchor row and at
//                    the node (whose refusal line names the image's sha256);
//                    a good image resumes with one seeded row-sink call plus
//                    one per tail block, also under a set clock.
//   H  ONE FILE    -- the synced write (node/xmr_synced_file.hpp) over a model
//                    of the disk: its calls in order, short writes continued,
//                    each call failing in turn (the old file stays, the step is
//                    named, no temporary is left), and a cut before every call:
//                    after a kill and after every state a power cut may leave,
//                    the file is the old one or the new one, whole.
//   I  THE PAIR    -- the image and its overlay: a cut before every call of two
//                    saves in a row, and then before every call of the next
//                    process's save, leaves one whole pair, after a kill and
//                    after every state a power cut may leave; so does every
//                    call that fails. The node: a start finishes the last step
//                    of a save that was cut, or takes the pair as it is when
//                    that step cannot be made (the stop then writes nothing
//                    over it); a save finishes it before it writes; saves asked
//                    for at once run one after the other on the snapshot's
//                    loop, the clean stop's too; an image alone never takes the
//                    place of a pair.
//   J  BEFORE IT   -- NativeNodeConfig::before_snapshot: called once for a save,
//                    with the node's index, off the caller's thread and off the
//                    one that connects blocks, when the capture is made and none
//                    of the files is written; what it throws is said and the
//                    snapshot is written; an image alone does not ask for it.
//   K  A START'S ASK -- the node with no peer asks for one block by its id: the
//                    ask ends without an answer inside gate 4's own bound, as
//                    a poll the caller goes on from; the rows, the boot and
//                    gate 4 stay as they were.
//   L  LEFT BEHIND -- an output set that does not take a block of the chain, or
//                    cannot give one back, is not used any more: ring checks go
//                    off, the log names the block, once.
//   M  NO MEMORY  -- a start that finds no memory for the image or for the
//                    overlay says so and goes on from its root.
//   N  THE PARTS ON THE DISK -- saves that make parts, the first from the file
//                    of a build that made none, then over the deepest switch the
//                    index allows: a cut before every call, and then before every
//                    call of the next process's save, leaves an image, an overlay
//                    and every part it lists, after a kill and after every state
//                    a power cut may leave; so does every call that fails. What
//                    no overlay lists goes with the next save, and only behind a
//                    pair that is done and synced. How far the blocks are final is
//                    asked once a save. A disk with no room for the parts and the
//                    pair behind them gets no part. A name ends in the digest of
//                    its file. A listed file that is gone is written again from
//                    what is served of it, if that is sound. A part that is missing, cut
//                    short, damaged or another one, or that cannot be read, is
//                    named and nothing is loaded.
//   O  THE NODE AND ITS PARTS -- a start over the files of a build that made no
//                    parts resumes and makes them before the first save, also when
//                    the pool holds every row; the save then writes the blocks
//                    above them, and the next start resumes with both. New blocks
//                    follow, the next part is made when it is due, and what is on
//                    the disk is the set of a chain that was walked. A release
//                    that keeps more rows takes the parts of the old number in,
//                    makes its own of the new one, and holds what lies in them
//                    final. A part that cannot be written costs the save nothing;
//                    one that is lost costs the resume: the start names it and
//                    goes on from its root. A file no overlay lists goes with the
//                    next save, and one that was taken away while the node ran is
//                    there again after it. A set left behind the chain gives no
//                    part. Each save reads one part again, in turn: a damaged one
//                    ends the ring checks.
//   P  KEPT       -- a pair that a start could not take for want of memory, or
//                    because the image, the overlay or a part could not be opened
//                    or read just then, stays on the disk with its parts: no save
//                    of the walk, the clean stop's neither, takes its place, and
//                    the next start resumes with it. It goes when the walk stands
//                    as high, when the next start cannot take it either, and at
//                    once when its bytes are wrong. A small file is the sign
//                    between the two starts.
//   Q  UNDER THE ANCHOR -- the difficulty rows under an image whose oldest block
//                    is the anchor are the anchor file's: a node that stopped 6,
//                    367 or 799 blocks above it, once or twice, judges a branch
//                    from any block since, and a side block on the anchor itself,
//                    as the index that never stopped does. The image's own window
//                    stays, as every build before kept it, when its oldest block
//                    is another one, by id or by height, and when the file's rows
//                    do not go with it: one row of the two is not the same, the
//                    file's last row is not the anchor's, or a held block's
//                    difficulty does not come out of them. The images it writes
//                    are the ones of the index that never stopped.
//
// No sockets are dialled (the node is configured with no peers and no seeds),
// no daemon is contacted, and no RandomX is linked: the PoW gate is driven by a
// model verifier whose hash counter is what the "no re-IBD" claim is measured
// with. Registered in BOTH `--target` lists in .github/workflows/build.yml -- a
// registered-but-unbuilt target reads as "***Not Run" and fails ctest with exit
// 8 (the #1539 lesson).
// ---------------------------------------------------------------------------

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#include "impl/xmr/native/anchor/xmr_anchor_codec.hpp"
#include "impl/xmr/native/anchor/xmr_anchor_load.hpp"
#include "impl/xmr/native/chain/xmr_chain_index.hpp"
#include "impl/xmr/native/chain/xmr_pow_gate.hpp"
#include "impl/xmr/native/consensus/xmr_block_id.hpp"
#include "impl/xmr/native/consensus/xmr_block_parse.hpp"
#include "impl/xmr/native/consensus/xmr_reward.hpp"
#include "impl/xmr/native/contracts/fakes/fake_fetcher.hpp"
#include "impl/xmr/native/node/xmr_chain_boot.hpp"
#include "impl/xmr/native/node/xmr_chain_snapshot_store.hpp"
#include "impl/xmr/native/node/xmr_native_node.hpp"
#include "impl/xmr/native/node/xmr_output_parts.hpp"
#include "impl/xmr/native/node/xmr_synced_file.hpp"
#include "impl/xmr/native/p2p/chain_seeds.hpp"
#include "xmr_failing_alloc.hpp"
#include "xmr_p2p_kat_util.hpp"

namespace native = c2pool::xmr::native;
namespace rt     = c2pool::xmr::native::rt;
namespace kat    = c2pool::xmr::native::kat;

using native::BlockEntry;
using native::ChainEntry;
using native::ChainRow;
using native::Hash;
using native::OfferOutcome;
using native::OfferResult;
using native::PeerRef;
using native::PeerSyncData;
using native::U128;

namespace {

// ===========================================================================
// 0. The genesis blob, and the model verifier the "no re-IBD" claim is
//    measured with
// ===========================================================================

// The genesis block of the Monero MAINNET chain, exactly as monerod 0.18.5.1
// returned it from get_block(height=0) -- the same bytes xmr_native_node_kat
// derives row zero from. A regtest (fakechain) daemon serves the SAME block at
// height 0, which is why the regtest boot path uses the mainnet genesis id.
constexpr const char* MAINNET_GENESIS_BLOB_HEX =
    "010000000000000000000000000000000000000000000000000000000000000000000010"
    "270000013c01ff0001ffffffffffff03029b2e4c0281c0b02e7c53291a94d1d0cbff8883"
    "f8024f5142ee494ffbbd08807121017767aafcde9be00dcfd098715ebcf7f410daebc582"
    "fda69d24a28e9d0bc890d100";

std::vector<std::uint8_t> from_hex(const std::string& h) {
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<std::uint8_t> out;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
        const int hi = nib(h[i]), lo = nib(h[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::vector<std::uint8_t> genesis_blob() { return from_hex(MAINNET_GENESIS_BLOB_HEX); }

// Shaped exactly like c2pool::xmr::LightVerifier, and counting. `hashes` is the
// whole measurement behind "no proof of work was re-run for a height at or
// below the resumed frontier".
class ModelVerifier {
public:
    enum class VerifyStatus { Accept, BelowTarget, SeedNotResident, NotInitialized };

    bool prefetch_epoch(const Hash& current, const std::optional<Hash>& next) {
        ++rekeys;
        cur_ = current;
        nxt_ = next;
        return true;
    }

    bool seed_resident(const Hash& s) const {
        if (cur_ && *cur_ == s) return true;
        return nxt_ && *nxt_ == s;
    }

    VerifyStatus verify(const std::uint8_t*, std::size_t, const Hash& seed,
                        std::uint64_t, std::uint64_t, std::uint8_t out[32]) {
        if (!seed_resident(seed)) return VerifyStatus::SeedNotResident;
        ++hashes;
        for (int i = 0; i < 32; ++i) out[i] = static_cast<std::uint8_t>(i);
        return VerifyStatus::Accept;
    }

    std::uint64_t rekeys = 0;
    std::uint64_t hashes = 0;

private:
    std::optional<Hash> cur_, nxt_;
};

PeerRef peer(const char* addr, std::uint64_t id) {
    PeerRef p;
    p.addr    = addr;
    p.peer_id = id;
    return p;
}

// ===========================================================================
// 0b. Building a block (xmr_reorg_follow_kat's shape: a structurally real
//     Monero block with one coinbase output and no transactions)
// ===========================================================================
void put_varint(std::vector<std::uint8_t>& o, std::uint64_t v) { native::blob_write_varint(o, v); }

BlockEntry make_block(std::uint8_t major, std::uint8_t minor, std::uint64_t timestamp,
                      const Hash& prev, std::uint32_t nonce, std::uint64_t height,
                      std::uint64_t reward, std::uint8_t salt = 0) {
    std::vector<std::uint8_t> b;
    put_varint(b, major);
    put_varint(b, minor);
    put_varint(b, timestamp);
    b.insert(b.end(), prev.begin(), prev.end());
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<std::uint8_t>((nonce >> (8 * i)) & 0xff));

    put_varint(b, 2);                       // miner_tx version
    put_varint(b, height + 60);             // unlock_time
    put_varint(b, 1);                       // one input
    b.push_back(0xFF);                      // TX_IN_GEN
    put_varint(b, height);
    put_varint(b, 1);                       // one output
    put_varint(b, reward);
    b.push_back(0x03);                      // TX_OUT_TO_TAGGED_KEY
    for (int i = 0; i < 32; ++i) b.push_back(static_cast<std::uint8_t>(0x10 + i));
    b.push_back(salt);                      // view tag doubles as the sibling salt
    put_varint(b, 33);                      // tx_extra length
    b.push_back(0x01);                      // TX_EXTRA_TAG_PUBKEY
    for (int i = 0; i < 32; ++i) b.push_back(static_cast<std::uint8_t>(0x40 + i));
    b.push_back(0x00);                      // rct type NULL

    put_varint(b, 0);                       // no transaction hashes

    BlockEntry e;
    e.block_blob = std::move(b);
    return e;
}

Hash id_of(const BlockEntry& e) {
    native::EvaluatedBlock ev;
    std::string            why;
    if (native::evaluate_block(e, ev, why) != native::EvalStatus::Ok) return Hash{};
    return ev.input.identity.id;
}

// A private chain runs at the newest implemented fork version from height 1
// (REGTEST_HARD_FORKS), so every block above genesis carries that version.
constexpr std::uint8_t kRegMajor = native::MAX_IMPLEMENTED_HF_VERSION;

// The un-penalised base reward at a given already_generated_coins, straight out
// of the consensus reward code: a young chain is not in tail emission, so each
// block has to be priced at the emission standing under it.
std::uint64_t base_at(std::uint64_t agc) {
    std::uint64_t base = 0;
    (void)native::get_block_reward(/*penalty_median=*/300'000, /*block_weight=*/300, agc,
                                   native::hf_rules_version(kRegMajor), base);
    return base;
}

std::uint64_t agc_at(const native::ChainIndex& idx, std::uint64_t height) {
    for (const ChainRow& r : idx.view().state().rows())
        if (r.height == height) return r.already_generated_coins;
    return 0;
}

native::ChainIndexOptions regtest_options() {
    native::ChainIndexOptions o;
    o.net         = native::XmrNet::Regtest;
    o.require_pow = true;    // the hash counter is the measurement; keep the gate armed
    return o;
}

// ===========================================================================
// 0c. The fixture: a from-genesis regtest chain, seeded THROUGH ChainBoot from
//     the real genesis blob and extended by the real index.
//
// Everything about it is production code: the row comes out of
// genesis_row_from_blob(), the seed happens because a peer handed the boot a
// blob, and every block above it is judged by ChainIndex::offer_block with the
// PoW gate armed.
// ===========================================================================
constexpr std::uint64_t kChainHeight = 6;

struct GenesisChain {
    ModelVerifier                                 mv;
    native::LightVerifierPowSource<ModelVerifier> src{mv};
    native::ChainIndex                            idx{regtest_options(), src};
    rt::ChainBoot boot{idx, rt::BootMode::Genesis, native::p2p::MAINNET_GENESIS,
                       native::XmrNet::Regtest};
    native::fakes::FakeFetcher fetcher;
    std::vector<BlockEntry>    blocks;    // index 0 == height 1
    std::vector<Hash>          ids;       // index 0 == height 1
    native::ChainOutputSet     outs{0};   // fed as the node feeds its own (the boot overlay's source)

    explicit GenesisChain(std::uint64_t n = kChainHeight) {
        idx.set_fetcher(&fetcher);
        idx.subscribe_txs([this](const native::BlockTxEvent& ev) {
            if (ev.kind == native::BlockTxEvent::Kind::Connected) outs.on_block_connected(ev);
            else                                          outs.on_block_disconnected(ev);
        });

        BlockEntry ge;
        ge.block_blob = genesis_blob();
        std::vector<BlockEntry> batch{ge};
        boot.on_objects(peer("127.0.0.1:18080", 1), std::move(batch), {}, 1);

        Hash prev = idx.tip() ? idx.tip()->id : Hash{};
        for (std::uint64_t h = 1; h <= n; ++h) {
            BlockEntry e = block_for(prev, h, agc_at(idx, h - 1));
            const OfferResult r = idx.offer_block(nullptr, e, /*own_mined=*/true);
            kat::checkf(r.outcome == OfferOutcome::Connected,
                        "fixture: block %llu became %s (%s)",
                        (unsigned long long)h, native::to_string(r.outcome), r.why.c_str());
            prev = r.id;
            blocks.push_back(std::move(e));
            ids.push_back(prev);
        }
    }

    // The genesis block's own timestamp is 0 (it is on mainnet), so the chain
    // above it is stamped from there at the two-minute target.
    static BlockEntry block_for(const Hash& prev, std::uint64_t height, std::uint64_t agc) {
        return make_block(kRegMajor, kRegMajor, /*timestamp=*/120 * height, prev,
                          static_cast<std::uint32_t>(height * 31), height, base_at(agc),
                          /*salt=*/0);
    }

    std::uint64_t tip_height() const { return idx.tip() ? idx.tip()->height : 0; }
    Hash          tip_id()     const { return idx.tip() ? idx.tip()->id : Hash{}; }
};

// The key a GENESIS boot on regtest computes for its envelope: this network's
// consensus id, height 0, and the pinned genesis id (NativeNode::snapshot_key_).
rt::SnapshotKey regtest_genesis_key() {
    rt::SnapshotKey k;
    k.net           = static_cast<std::uint64_t>(native::XmrNet::Regtest);
    k.anchor_height = 0;
    k.anchor_id     = native::p2p::MAINNET_GENESIS;
    return k;
}

bool write_file(const std::string& path, const std::vector<std::uint8_t>& bytes) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(reinterpret_cast<const char*>(bytes.data()),
            static_cast<std::streamsize>(bytes.size()));
    return static_cast<bool>(f);
}

std::vector<std::uint8_t> read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    return std::vector<std::uint8_t>((std::istreambuf_iterator<char>(f)),
                                     std::istreambuf_iterator<char>());
}

// ===========================================================================
// A. The fixture is honest before anything rests on it
// ===========================================================================
void test_fixture() {
    GenesisChain c;

    kat::check(c.boot.booted(), "fixture: the real genesis blob seeds the boot");
    kat::checkf(c.tip_height() == kChainHeight,
                "fixture: the chain reached height %llu, got %llu",
                (unsigned long long)kChainHeight, (unsigned long long)c.tip_height());
    kat::checkf(c.mv.hashes == kChainHeight,
                "fixture: building the chain ran %llu proofs of work, expected %llu "
                "(the gate is armed, so a zero here later means something)",
                (unsigned long long)c.mv.hashes, (unsigned long long)kChainHeight);

    // Row zero is the one every implementation of this network compiles in, and
    // it was derived, not asserted.
    const auto zero = c.idx.by_height(0);
    kat::check(zero.has_value() && zero->id == native::p2p::MAINNET_GENESIS,
               "fixture: row zero is the pinned genesis, derived from its blob");

    std::vector<std::uint8_t> image;
    std::string               why;
    kat::checkf(c.idx.save_snapshot(image, why), "fixture: save_snapshot failed (%s)",
                why.c_str());
    kat::check(!image.empty(), "fixture: the image is not empty");
}

// ===========================================================================
// B. THE RESUME, and B' THE WIPE IT REPLACES
// ===========================================================================
void test_genesis_resume() {
    GenesisChain src;
    std::vector<std::uint8_t> image;
    std::string               why;
    if (!src.idx.save_snapshot(image, why)) {
        kat::checkf(false, "resume: the fixture could not be snapshotted (%s)", why.c_str());
        return;
    }
    const std::uint64_t frontier = src.tip_height();
    const Hash          tip_id   = src.tip_id();

    // --- the resumed node ---------------------------------------------------
    ModelVerifier                                 mv;
    native::LightVerifierPowSource<ModelVerifier> pow{mv};
    native::ChainIndex                            idx(regtest_options(), pow);
    rt::ChainBoot boot(idx, rt::BootMode::Genesis, native::p2p::MAINNET_GENESIS,
                       native::XmrNet::Regtest);
    native::fakes::FakeFetcher fetcher;
    idx.set_fetcher(&fetcher);

    kat::check(!boot.booted(), "resume: a genesis boot starts owed its seed");

    std::string load_why;
    const bool  ok = boot.resume_from_snapshot(image, load_why);
    kat::checkf(ok, "resume: the snapshot loads through the boot (%s)", load_why.c_str());
    if (!ok) return;

    kat::check(boot.booted(),
               "resume: the boot is DISCHARGED by the load -- a snapshot carries its own "
               "trust root, so no genesis seed is owed and try_seed_() is unreachable");
    kat::check(boot.serving_ready(),
               "resume: and the node may serve (the genesis path's gate 4 is Disarmed)");
    kat::checkf(idx.tip() && idx.tip()->height == frontier,
                "resume: the index came back at height %llu, got %llu",
                (unsigned long long)frontier,
                (unsigned long long)(idx.tip() ? idx.tip()->height : 0));
    kat::check(idx.tip() && idx.tip()->id == tip_id, "resume: and at the same tip id");
    kat::checkf(mv.hashes == 0, "resume: the load re-ran %llu proofs of work",
                (unsigned long long)mv.hashes);
    kat::check(boot.stats().why.find("resumed from snapshot") != std::string::npos,
               "resume: the boot's own status line says where its root came from");

    // --- the SERVING half now describes the resumed chain --------------------
    // Pre-fix this answered current_height 1 / top_id genesis, which is how a
    // resumed node ended up being handed the whole chain again.
    const PeerSyncData sd = boot.our_sync_data();
    kat::checkf(sd.current_height == frontier + 1,
                "resume: we advertise the RESUMED tip (current_height %llu, expected %llu)",
                (unsigned long long)sd.current_height, (unsigned long long)(frontier + 1));
    kat::check(sd.top_id == tip_id, "resume: with the resumed tip id, not the genesis");
    kat::check(boot.have_block(tip_id), "resume: we hold the resumed tip");
    kat::check(boot.locator().size() > 1,
               "resume: the locator spans the resumed chain rather than the genesis alone");

    // --- THE REGRESSION: the genesis blob, delivered the way a peer delivers it
    // This is the exact sequence that used to destroy the resumed chain: a
    // monerod that sees a peer it thinks is behind pushes blocks, and the first
    // blob through the un-booted gate seeded row zero over the top of
    // everything.
    {
        BlockEntry ge;
        ge.block_blob = genesis_blob();
        std::vector<BlockEntry> batch{ge};
        boot.on_objects(peer("127.0.0.1:18080", 2), std::move(batch), {}, frontier + 1);
    }
    kat::checkf(idx.tip() && idx.tip()->height == frontier,
                "resume: the genesis blob did NOT reset the resumed index (height %llu, "
                "expected %llu)",
                (unsigned long long)(idx.tip() ? idx.tip()->height : 0),
                (unsigned long long)frontier);

    // --- and the re-IBD itself does not happen -------------------------------
    // Every block at or below the frontier is already known: Duplicate, decided
    // before the PoW gate is reached, so nothing is re-hashed.
    for (std::size_t i = 0; i < src.blocks.size(); ++i) {
        const OfferResult r = idx.offer_block(nullptr, src.blocks[i], /*own_mined=*/false);
        kat::checkf(r.outcome == OfferOutcome::Duplicate,
                    "resume: re-delivered block %llu became %s, expected Duplicate",
                    (unsigned long long)(i + 1), native::to_string(r.outcome));
    }
    kat::checkf(mv.hashes == 0,
                "resume: re-delivering the resumed prefix re-ran %llu proofs of work "
                "(the whole point is that it runs none)",
                (unsigned long long)mv.hashes);

    // --- and the chain still GROWS from the frontier --------------------------
    {
        const std::uint64_t h = frontier + 1;
        BlockEntry next = GenesisChain::block_for(tip_id, h, agc_at(idx, frontier));
        const OfferResult r = idx.offer_block(nullptr, next, /*own_mined=*/false);
        kat::checkf(r.outcome == OfferOutcome::Connected,
                    "resume: the next block extends the resumed chain (got %s: %s)",
                    native::to_string(r.outcome), r.why.c_str());
        kat::checkf(mv.hashes == 1,
                    "resume: exactly the ONE new block was hashed, not the prefix (%llu)",
                    (unsigned long long)mv.hashes);
    }
}

// B'. The control. If this stops failing the way it does here, every assertion
// above has stopped meaning anything.
void test_old_wiring_is_stuck() {
    GenesisChain src;
    std::vector<std::uint8_t> image;
    std::string               why;
    if (!src.idx.save_snapshot(image, why)) {
        kat::checkf(false, "control: the fixture could not be snapshotted (%s)", why.c_str());
        return;
    }
    const std::uint64_t frontier = src.tip_height();

    ModelVerifier                                 mv;
    native::LightVerifierPowSource<ModelVerifier> pow{mv};
    native::ChainIndex                            idx(regtest_options(), pow);
    rt::ChainBoot boot(idx, rt::BootMode::Genesis, native::p2p::MAINNET_GENESIS,
                       native::XmrNet::Regtest);
    native::fakes::FakeFetcher fetcher;
    idx.set_fetcher(&fetcher);

    // THE OLD WIRING, reproduced deliberately: the image goes into the index and
    // the boot is never told.
    kat::checkf(idx.load_snapshot(image, why), "control: the image loads at the index (%s)",
                why.c_str());
    kat::check(idx.tip() && idx.tip()->height == frontier,
               "control: the index is at the resumed frontier, and the node would announce "
               "READY here");
    kat::check(!boot.booted(),
               "control: but the boot is STILL OWED A SEED -- this is the whole defect");

    // One inbound blob later, the resumed chain is gone. The belt added to
    // try_seed_() refuses to seed over a populated index, so the chain
    // SURVIVES; what the control pins is that the boot is still un-booted, and
    // therefore that the node is stuck rather than merely slow.
    {
        BlockEntry ge;
        ge.block_blob = genesis_blob();
        std::vector<BlockEntry> batch{ge};
        boot.on_objects(peer("127.0.0.1:18080", 3), std::move(batch), {}, frontier + 1);
    }
    kat::check(!boot.booted(),
               "control: the old wiring cannot boot itself out of this state");
    kat::checkf(idx.tip() && idx.tip()->height == frontier,
                "control: and the belt in try_seed_() kept the rows (height %llu)",
                (unsigned long long)(idx.tip() ? idx.tip()->height : 0));
    kat::check(boot.stats().refusals >= 1,
               "control: the refusal to seed over a populated index is counted");

    // The serving half is the visible half of being stuck: a node that keeps
    // advertising height 1 gets handed the whole chain again, forever.
    kat::check(boot.our_sync_data().current_height == 1,
               "control: an un-booted gate advertises height 1 no matter what the index "
               "holds -- which is what made the resumed node re-IBD");
}

// ===========================================================================
// C. FALLBACK: every way a resume can fail leaves the boot path intact
// ===========================================================================
void test_resume_fallbacks() {
    // --- at the image level --------------------------------------------------
    {
        ModelVerifier                                 mv;
        native::LightVerifierPowSource<ModelVerifier> pow{mv};
        native::ChainIndex                            idx(regtest_options(), pow);
        rt::ChainBoot boot(idx, rt::BootMode::Genesis, native::p2p::MAINNET_GENESIS,
                           native::XmrNet::Regtest);

        std::string why;
        kat::check(!boot.resume_from_snapshot({}, why), "fallback: an empty image is refused");
        kat::check(!why.empty(), "fallback: and it says why");
        kat::check(!boot.booted(), "fallback: a refused resume does not discharge the boot");
        kat::check(!idx.tip().has_value(), "fallback: and leaves the index empty");

        GenesisChain              src;
        std::vector<std::uint8_t> image;
        std::string               w2;
        if (src.idx.save_snapshot(image, w2) && image.size() > 40) {
            std::vector<std::uint8_t> corrupt = image;
            corrupt[corrupt.size() / 2] ^= 0x01;
            kat::check(!boot.resume_from_snapshot(corrupt, why),
                       "fallback: a corrupt image is refused by the index's own digest");
            kat::check(!boot.booted(), "fallback: still owed its seed");

            std::vector<std::uint8_t> truncated(image.begin(), image.begin() + 30);
            kat::check(!boot.resume_from_snapshot(truncated, why),
                       "fallback: a truncated image is refused");

            // A snapshot from another NETWORK, at the index's own gate.
            native::ChainIndexOptions so;
            so.net = native::XmrNet::Stagenet;
            ModelVerifier                                 mv2;
            native::LightVerifierPowSource<ModelVerifier> pow2{mv2};
            native::ChainIndex                            other(so, pow2);
            rt::ChainBoot other_boot(other, rt::BootMode::Genesis,
                                     native::p2p::STAGENET_GENESIS, native::XmrNet::Stagenet);
            kat::check(!other_boot.resume_from_snapshot(image, why),
                       "fallback: a regtest image is refused by a stagenet index");
            kat::check(!other_boot.booted(), "fallback: and that boot is still owed its seed");
        }

        // The whole point of failing closed: the ORDINARY boot still works.
        BlockEntry ge;
        ge.block_blob = genesis_blob();
        std::vector<BlockEntry> batch{ge};
        boot.on_objects(peer("127.0.0.1:18080", 4), std::move(batch), {}, 1);
        kat::check(boot.booted(),
                   "fallback: after every refusal the genesis seed still boots the node");
        kat::check(idx.tip() && idx.tip()->height == 0,
                   "fallback: from row zero, exactly as a node with no snapshot does");
    }

    // --- at the envelope level (the file the node actually reads) -------------
    {
        GenesisChain              src;
        std::vector<std::uint8_t> image;
        std::string               why;
        if (!src.idx.save_snapshot(image, why)) return;

        const rt::SnapshotKey key  = regtest_genesis_key();
        const std::vector<std::uint8_t> file = rt::encode_snapshot_envelope(key, image);

        std::vector<std::uint8_t> back;
        kat::checkf(rt::decode_snapshot_envelope(file, key, back, why),
                    "envelope: a file written for this key decodes (%s)", why.c_str());
        kat::check(back == image, "envelope: and the image comes back byte-identical");

        rt::SnapshotKey foreign_net = key;
        foreign_net.net = static_cast<std::uint64_t>(native::XmrNet::Stagenet);
        kat::check(!rt::decode_snapshot_envelope(file, foreign_net, back, why),
                   "envelope: a file from another network is REFUSED");

        rt::SnapshotKey other_anchor = key;
        other_anchor.anchor_height = 2204000;
        kat::check(!rt::decode_snapshot_envelope(file, other_anchor, back, why),
                   "envelope: a file bound to a different trust anchor is REFUSED");

        std::vector<std::uint8_t> tampered = file;
        tampered[tampered.size() / 2] ^= 0x80;
        kat::check(!rt::decode_snapshot_envelope(tampered, key, back, why),
                   "envelope: a tampered file is REFUSED by the digest, before any length "
                   "inside it is trusted");
    }
}

// ===========================================================================
// D. GATE 4: a resume may not fast-forward along an UNCONFIRMED anchor
// ===========================================================================
constexpr std::uint64_t kAnchorHeight = 2204000;

// The same builder the gate-4 KAT uses, with the parent made explicit so a
// child of the anchor can be built.
struct AnchorBlockSpec {
    std::uint64_t height    = kAnchorHeight;
    std::uint64_t timestamp = 1788965550;
    std::uint64_t major     = 16;
    std::uint64_t minor     = 16;
    std::uint32_t nonce     = 0x0badc0de;
    std::uint64_t reward    = 600000000000ull;   // tail emission
    std::uint8_t  flavour   = 0x11;
    bool          pin_prev  = false;
    Hash          prev{};
};

std::vector<std::uint8_t> build_anchor_blob(const AnchorBlockSpec& spec) {
    std::vector<std::uint8_t> b;
    put_varint(b, spec.major);
    put_varint(b, spec.minor);
    put_varint(b, spec.timestamp);
    if (spec.pin_prev) {
        b.insert(b.end(), spec.prev.begin(), spec.prev.end());
    } else {
        for (std::size_t i = 0; i < 32; ++i)
            b.push_back(static_cast<std::uint8_t>((spec.height - 1 + i) ^ spec.flavour));
    }
    b.push_back(static_cast<std::uint8_t>(spec.nonce & 0xff));
    b.push_back(static_cast<std::uint8_t>((spec.nonce >> 8) & 0xff));
    b.push_back(static_cast<std::uint8_t>((spec.nonce >> 16) & 0xff));
    b.push_back(static_cast<std::uint8_t>((spec.nonce >> 24) & 0xff));

    put_varint(b, 2);                                        // miner_tx version
    put_varint(b, spec.height + 60);                         // unlock_time
    put_varint(b, 1);                                        // one input
    b.push_back(native::TX_IN_GEN);
    put_varint(b, spec.height);
    put_varint(b, 1);                                        // one output
    put_varint(b, spec.reward);
    b.push_back(native::TX_OUT_TO_TAGGED_KEY);
    for (std::size_t i = 0; i < 33; ++i)
        b.push_back(static_cast<std::uint8_t>((i * 7u) ^ spec.flavour));
    {
        std::vector<std::uint8_t> extra;
        extra.push_back(0x01);                               // TX_EXTRA_TAG_PUBKEY
        for (std::size_t i = 0; i < 32; ++i)
            extra.push_back(static_cast<std::uint8_t>((i * 3u) + spec.flavour));
        put_varint(b, extra.size());
        b.insert(b.end(), extra.begin(), extra.end());
    }
    b.push_back(0x00);                                       // rct type NULL
    put_varint(b, 0);                                        // no transaction hashes
    return b;
}

Hash model_hash(std::uint64_t seed, std::uint8_t tag) {
    Hash h{};
    for (std::size_t i = 0; i < 8; ++i) h[i] = static_cast<std::uint8_t>(seed >> (8 * i));
    for (std::size_t i = 8; i < h.size(); ++i) h[i] = static_cast<std::uint8_t>(tag + i);
    return h;
}

// A valid stagenet bundle at a real stagenet height and fork version, with the
// id of a block this file built -- the gate-4 KAT's fixture, because the point
// here is the ORDER of the two gates, not the bundle format.
native::AnchorBundle make_bundle(std::uint64_t height, const Hash& id) {
    native::AnchorBundle b;
    b.network       = "stagenet";
    b.height        = height;
    b.id            = id;
    b.prev_id       = model_hash(height - 1, 0x10);
    b.timestamp     = 1788965550;
    b.major_version = 16;
    b.cumulative_difficulty.hi = 0;
    b.cumulative_difficulty.lo = 0xc3772e00dbull;
    b.already_generated_coins  = 18163913490712907281ull;

    const std::uint64_t seed_h = native::rx_seedheight(b.height + 1);
    b.seed_ids.emplace_back(seed_h, model_hash(seed_h, 0x20));

    U128 cd{};
    cd.lo = 0xc2cb6d9d38ull;
    for (std::size_t i = 0; i < native::ANCHOR_DIFFICULTY_WINDOW; ++i) {
        b.difficulty_window.emplace_back(1788876380ull + i * 37ull, cd);
        cd = native::u128_add(cd, U128{0, 3766353ull});
    }
    for (std::size_t i = 0; i < native::ANCHOR_SHORT_TERM_WEIGHTS; ++i)
        b.short_term_weights.push_back(87ull + (i % 5));
    b.long_term_weights.assign(native::ANCHOR_LONG_TERM_WEIGHTS, 176470ull);
    b.monerod_checkpoints.emplace_back(b.height + 4096, model_hash(b.height + 4096, 0x30));
    b.digest = native::anchor_digest(b);
    return b;
}

bool write_bundle(const std::string& path, const native::AnchorBundle& b) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f << native::write_anchor_inc(b, "snapshot-resume KAT bundle");
    return static_cast<bool>(f);
}

native::ChainIndexOptions stagenet_options() {
    native::ChainIndexOptions o;
    o.net         = native::XmrNet::Stagenet;
    o.require_pow = false;   // this suite is about the two gates' order, not hashes
    return o;
}

void test_anchor_resume_is_behind_gate4() {
    AnchorBlockSpec spec;
    const std::vector<std::uint8_t> anchor_blob = build_anchor_blob(spec);
    native::ParsedBlock pb;
    if (native::parse_block(anchor_blob, pb) != native::BlockParseStatus::Ok) {
        kat::check(false, "anchor: the fixture blob parses");
        return;
    }
    const Hash anchor_id = native::block_identity(anchor_blob.data(), pb).id;

    const std::string path = "snapres_kat_anchor.inc";
    if (!write_bundle(path, make_bundle(kAnchorHeight, anchor_id))) {
        kat::check(false, "anchor: the KAT can write its bundle");
        return;
    }

    // --- the session that WROTE the snapshot ---------------------------------
    // It booted on the anchor, had it confirmed, and then advanced. Its image is
    // what the next session is handed.
    std::vector<std::uint8_t> image;
    std::uint64_t             written_frontier = 0;
    {
        native::NoPowSource pow;
        native::ChainIndex  idx(stagenet_options(), pow);
        rt::ChainBoot       boot(idx, rt::BootMode::Anchor,
                                 native::p2p::genesis_id(native::p2p::XmrNet::Stagenet),
                                 native::XmrNet::Stagenet);
        std::string why;
        if (!boot.boot_from_anchor(path, native::XmrNet::Stagenet, {}, why)) {
            kat::checkf(false, "anchor: gates 1..3 accept the bundle (%s)", why.c_str());
            std::remove(path.c_str());
            return;
        }
        std::vector<BlockEntry> blocks;
        BlockEntry              e;
        e.block_blob = anchor_blob;
        blocks.push_back(std::move(e));
        boot.on_objects(peer("198.51.100.1:38080", 1001), std::move(blocks), {},
                        kAnchorHeight + 1);
        kat::check(boot.serving_ready(), "anchor: the writing session confirmed its anchor");

        // One block on top, so the image describes progress the next session
        // must not throw away.
        AnchorBlockSpec child;
        child.height   = kAnchorHeight + 1;
        child.pin_prev = true;
        child.prev     = anchor_id;
        child.timestamp = spec.timestamp + 120;
        child.flavour  = 0x33;
        BlockEntry ce;
        ce.block_blob = build_anchor_blob(child);
        const OfferResult r = idx.offer_block(nullptr, ce, /*own_mined=*/false);
        kat::checkf(r.outcome == OfferOutcome::Connected,
                    "anchor: the writing session extended past its anchor (got %s: %s)",
                    native::to_string(r.outcome), r.why.c_str());

        if (!idx.save_snapshot(image, why)) {
            kat::checkf(false, "anchor: the writing session could not snapshot (%s)",
                        why.c_str());
            std::remove(path.c_str());
            return;
        }
        written_frontier = idx.tip() ? idx.tip()->height : 0;
    }

    // --- the session that READS it -------------------------------------------
    native::NoPowSource pow;
    native::ChainIndex  idx(stagenet_options(), pow);
    rt::ChainBoot       boot(idx, rt::BootMode::Anchor,
                             native::p2p::genesis_id(native::p2p::XmrNet::Stagenet),
                             native::XmrNet::Stagenet);
    std::string why;
    const bool  installed = boot.boot_from_anchor(path, native::XmrNet::Stagenet, {}, why);
    std::remove(path.c_str());
    kat::checkf(installed, "anchor: gates 1..3 accept the bundle (%s)", why.c_str());
    if (!installed) return;

    kat::check(boot.booted() && !boot.serving_ready(),
               "anchor: INSTALLED IS NOT TRUSTED -- gate 4 is pending");

    // THE ORDER, pinned inside ChainBoot rather than left to start()'s line
    // order: resuming here would fast-forward the node along a chain the
    // network has not vouched for.
    std::string resume_why;
    kat::check(!boot.resume_from_snapshot(image, resume_why),
               "anchor: a resume over an UNCONFIRMED anchor is REFUSED");
    kat::check(resume_why.find("unconfirmed") != std::string::npos,
               "anchor: and the refusal names the unconfirmed anchor");
    kat::checkf(idx.tip() && idx.tip()->height == kAnchorHeight,
                "anchor: the refused resume left the index on the anchor row (height %llu)",
                (unsigned long long)(idx.tip() ? idx.tip()->height : 0));

    // The network confirms, exactly as it does in production (the block arrives
    // as the answer to our GET_OBJECTS).
    {
        std::vector<BlockEntry> blocks;
        BlockEntry              e;
        e.block_blob = anchor_blob;
        blocks.push_back(std::move(e));
        boot.on_objects(peer("198.51.100.2:38080", 1002), std::move(blocks), {},
                        kAnchorHeight + 1);
    }
    kat::check(boot.serving_ready(), "anchor: the network CONFIRMS the anchor");

    // And only now does the same image resume.
    kat::checkf(boot.resume_from_snapshot(image, resume_why),
                "anchor: after the confirm the snapshot resumes (%s)", resume_why.c_str());
    kat::checkf(idx.tip() && idx.tip()->height == written_frontier,
                "anchor: the node carries on from the frontier (height %llu, expected %llu) "
                "instead of re-walking from the anchor",
                (unsigned long long)(idx.tip() ? idx.tip()->height : 0),
                (unsigned long long)written_frontier);
    kat::check(boot.booted() && boot.serving_ready(),
               "anchor: the resume neither disarms nor re-arms gate 4");
}

// ===========================================================================
// E. THE NODE ITSELF: start(), stop(), and the file on disk
//
// No peers (`connect` empty, `use_seeds` false) and no daemon, so nothing is
// dialled; RandomX is not linked into this target, so the PoW gate is the null
// source and no block is connected here anyway. What is exercised is exactly
// the ordering start() owns: gate 4, then the resume, then the saver.
// ===========================================================================
// The image file and the boot overlay beside it (`<path>.outset`: sha256 of the image, then the fixture set's
// overlay), as a node's save writes them.
bool write_pair(const std::string& path, const native::ChainOutputSet& outs, const std::vector<std::uint8_t>& image) {
    std::vector<std::uint8_t> ovl;
    std::string               why;
    if (!outs.serialize_overlay(ovl, why)) return false;
    native::anchor_hash::Sha256 h;
    h.update(image.data(), image.size());
    const std::array<std::uint8_t, 32> d = h.finish();
    std::vector<std::uint8_t> ofile(d.begin(), d.end());
    ofile.insert(ofile.end(), ovl.begin(), ovl.end());
    return write_file(path, rt::encode_snapshot_envelope(regtest_genesis_key(), image)) && write_file(path + ".outset", ofile);
}
bool write_pair(const std::string& path, GenesisChain& src, const std::vector<std::uint8_t>& image) {
    return write_pair(path, src.outs, image);
}

rt::NativeNodeConfig node_cfg(const std::string& snap_path) {
    rt::NativeNodeConfig c;
    c.net              = rt::NativeNet::Regtest;
    c.boot             = rt::BootMode::Genesis;
    c.snapshot_path    = snap_path;
    c.snapshot_every_s = 0;        // only on a clean stop: no timer races in a KAT
    c.parity           = false;
    c.use_seeds        = false;
    c.driver_tick_ms   = 100;
    c.allow_unverified_pow = true; // no RandomX in this target; say so rather than pretend
    return c;
}

bool log_has(const std::vector<std::string>& lines, const char* needle) {
    for (const std::string& l : lines)
        if (l.find(needle) != std::string::npos) return true;
    return false;
}

void test_node_resumes_without_reibd() {
    GenesisChain              src;
    std::vector<std::uint8_t> image;
    std::string               why;
    if (!src.idx.save_snapshot(image, why)) {
        kat::checkf(false, "node: the fixture could not be snapshotted (%s)", why.c_str());
        return;
    }
    const std::uint64_t frontier = src.tip_height();
    const Hash          tip_id   = src.tip_id();

    const std::string path = "snapres_kat_node.snap";
    if (!write_pair(path, src, image)) {
        kat::check(false, "node: the KAT can write its snapshot file and its output-set overlay");
        return;
    }

    rt::NativeNode node(node_cfg(path));
    std::string    start_why;
    const bool     started = node.start(start_why);
    kat::checkf(started, "node: a genesis boot with a good snapshot starts (%s)",
                start_why.c_str());
    if (!started) { std::remove(path.c_str()); return; }

    const rt::NodeStatus st = node.status();
    kat::checkf(st.sync.header_frontier == frontier,
                "node: READY at the resumed frontier %llu, got %llu",
                (unsigned long long)frontier, (unsigned long long)st.sync.header_frontier);
    kat::check(st.boot.booted,
               "node: and NOT owed a genesis seed -- the node never announces READY over "
               "an index that the next inbound blob would wipe");
    kat::check(st.boot.why.find("resumed from snapshot") != std::string::npos,
               "node: the boot's status line names the snapshot as its root");
    kat::check(node.index().tip() && node.index().tip()->id == tip_id,
               "node: the resumed tip is the one the snapshot recorded");
    kat::checkf(node.mainchain_events_seen() == 0,
                "node: the resume emitted %llu mainchain event(s); a resumed chain is not "
                "re-announced block by block",
                (unsigned long long)node.mainchain_events_seen());

    const std::vector<std::string> log = node.take_log();
    kat::check(log_has(log, "[snapshot] RESUMED"), "node: the run says it resumed");
    bool plain = false;
    for (const std::string& l : log)
        plain = plain || (l.find("[snapshot] RESUMED") != std::string::npos && l.ends_with("ring resolution intact"));
    kat::check(plain && !log_has(log, "rows under the anchor"),
               "node: that line ends there: a boot without an anchor file has no word on the rows under an anchor");

    node.stop();

    // The clean stop wrote the image back. It must still be the resumed chain,
    // which is the other half of "no re-IBD": a node that had wiped itself
    // would have saved a one-row index over the good file.
    std::vector<std::uint8_t> after;
    kat::checkf(rt::read_snapshot_file(path, after, why), "node: the file survives (%s)",
                why.c_str());
    std::vector<std::uint8_t> back;
    kat::checkf(rt::decode_snapshot_envelope(after, regtest_genesis_key(), back, why),
                "node: and still decodes for this node's key (%s)", why.c_str());
    {
        ModelVerifier                                 mv;
        native::LightVerifierPowSource<ModelVerifier> pow{mv};
        native::ChainIndex                            check(regtest_options(), pow);
        kat::checkf(check.load_snapshot(back, why), "node: the written image loads (%s)",
                    why.c_str());
        kat::checkf(check.tip() && check.tip()->height == frontier,
                    "node: the file written on the clean stop is still at height %llu, got "
                    "%llu -- the good image was not clobbered",
                    (unsigned long long)frontier,
                    (unsigned long long)(check.tip() ? check.tip()->height : 0));
    }
    std::remove(path.c_str());
    std::remove((path + ".outset").c_str());
}

void test_node_falls_back_when_the_snapshot_is_unusable() {
    // --- absent --------------------------------------------------------------
    {
        const std::string path = "snapres_kat_absent.snap";
        std::remove(path.c_str());
        rt::NativeNode node(node_cfg(path));
        std::string    why;
        kat::checkf(node.start(why), "node: a missing snapshot still starts (%s)", why.c_str());
        const rt::NodeStatus st = node.status();
        kat::check(st.sync.header_frontier == 0, "node: on the ordinary genesis boot path");
        kat::check(!st.boot.booted,
                   "node: still owed its genesis seed, which is what a fresh node is");
        kat::check(log_has(node.take_log(), "[snapshot] no resume"),
                   "node: and it says there was nothing to resume from");
        node.stop();
        std::remove(path.c_str());
    }

    // --- corrupt -------------------------------------------------------------
    {
        GenesisChain              src;
        std::vector<std::uint8_t> image;
        std::string               why;
        if (!src.idx.save_snapshot(image, why)) return;
        std::vector<std::uint8_t> file =
            rt::encode_snapshot_envelope(regtest_genesis_key(), image);
        file[file.size() / 2] ^= 0x40;

        const std::string path = "snapres_kat_corrupt.snap";
        if (!write_file(path, file)) return;
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        kat::checkf(node.start(start_why), "node: a corrupt snapshot still starts (%s)",
                    start_why.c_str());
        const rt::NodeStatus st = node.status();
        kat::check(st.sync.header_frontier == 0 && !st.boot.booted,
                   "node: fail-closed onto the genesis boot path");
        kat::check(log_has(node.take_log(), "[snapshot] REFUSED"),
                   "node: and the refusal is on the record");
        node.stop();
        std::remove(path.c_str());
    }

    // --- foreign: a good file, written by a node on another network ----------
    {
        GenesisChain              src;
        std::vector<std::uint8_t> image;
        std::string               why;
        if (!src.idx.save_snapshot(image, why)) return;
        rt::SnapshotKey foreign = regtest_genesis_key();
        foreign.net = static_cast<std::uint64_t>(native::XmrNet::Stagenet);

        const std::string path = "snapres_kat_foreign.snap";
        if (!write_file(path, rt::encode_snapshot_envelope(foreign, image))) return;
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        kat::checkf(node.start(start_why), "node: a foreign snapshot still starts (%s)",
                    start_why.c_str());
        const rt::NodeStatus st = node.status();
        kat::check(st.sync.header_frontier == 0 && !st.boot.booted,
                   "node: a file written for another network is REFUSED, not adapted");
        node.stop();
        std::remove(path.c_str());
    }
}

// A gate-4 REFUSAL must arm no saver: the session that could not confirm its
// anchor is exactly the session whose index is worthless, and it must not be
// allowed to write that index over a good file.
void test_refused_gate4_writes_nothing() {
    GenesisChain              src;
    std::vector<std::uint8_t> image;
    std::string               why;
    if (!src.idx.save_snapshot(image, why)) return;

    const std::string path = "snapres_kat_gate4.snap";
    // A file that is GOOD for some other node -- what an operator's real
    // snapshot looks like to a node that is about to refuse to start.
    const std::vector<std::uint8_t> before =
        rt::encode_snapshot_envelope(regtest_genesis_key(), image);
    if (!write_file(path, before)) {
        kat::check(false, "gate4: the KAT can write its sentinel file");
        return;
    }

    rt::NativeNodeConfig c;
    c.net           = rt::NativeNet::Stagenet;   // the embedded bundle's network
    c.boot          = rt::BootMode::Anchor;      // gates 1..3 on the embedded anchor
    c.anchor_path   = "";                        // the release-pinned bundle
    c.snapshot_path = path;
    c.snapshot_every_s = 0;
    c.parity        = false;
    c.use_seeds     = false;                     // no peers at all: the gate must refuse
    c.driver_tick_ms = 100;
    c.allow_unverified_pow = true;
    c.anchor_confirm.peers       = 1;
    c.anchor_confirm.per_peer_ms = 100;
    c.anchor_confirm.timeout_ms  = 500;

    rt::NativeNode node(c);
    std::string    start_why;
    const bool     started = node.start(start_why);
    kat::check(!started,
               "gate4: with no peer able to serve the anchor block, the node REFUSES to "
               "start -- fail-closed, not silent trust");
    // WHICH refusal it was, so this cannot pass because gates 1..3 rejected the
    // bundle (or because the bundle could not be found at all): the anchor must
    // have been INSTALLED and gate 4 must be the thing that said no.
    const rt::NodeStatus st = node.status();
    kat::checkf(st.boot.booted,
                "gate4: the embedded bundle passed gates 1..3 and was installed (%s)",
                start_why.c_str());
    kat::checkf(st.boot.anchor.state == rt::AnchorConfirmState::Refused,
                "gate4: and it is GATE 4 that refused, not an earlier gate (state %s, %s)",
                rt::to_string(st.boot.anchor.state), start_why.c_str());
    kat::check(start_why.find("gate 4") != std::string::npos,
               "gate4: and the refusal says the network confirm is why");
    node.stop();

    const std::vector<std::uint8_t> after = read_file(path);
    kat::check(after == before,
               "gate4: a refused start armed NO saver -- the snapshot on disk is "
               "byte-identical, so a session that could not confirm its anchor cannot "
               "clobber a good image");
    std::remove(path.c_str());
}

} // namespace

// ===========================================================================
// F. THE OUTPUT SET RESUMES WITH THE IMAGE (a genesis boot, no seeded set)
//    The image and the boot overlay beside it (`<snapshot>.outset`: sha256 of
//    the image, then the set the boot built) resume together: ring resolution
//    stays on. The node's clean stop writes both again, and the next start
//    resumes with them. Without a usable overlay the image is not resumed: the
//    boot re-walks from its root.
// ===========================================================================
void test_node_resumes_the_output_set() {
    GenesisChain              src;
    std::vector<std::uint8_t> image, ovl;
    std::string               why;
    const bool img_ok = src.idx.save_snapshot(image, why);
    const bool ovl_ok = src.outs.serialize_overlay(ovl, why);
    kat::checkf(img_ok && ovl_ok, "outset: the fixture's image and its set's overlay are written (%s)", why.c_str());
    if (!img_ok || !ovl_ok) return;
    const std::string path = "snapres_kat_outset.snap";
    std::vector<std::uint8_t> ofile;
    {
        native::anchor_hash::Sha256 h;
        h.update(image.data(), image.size());
        const std::array<std::uint8_t, 32> d = h.finish();
        ofile.assign(d.begin(), d.end());
        ofile.insert(ofile.end(), ovl.begin(), ovl.end());
    }
    kat::check(write_file(path, rt::encode_snapshot_envelope(regtest_genesis_key(), image))
                       && write_file(path + ".outset", ofile),
               "outset: the KAT writes the image and the overlay");
    for (int run = 1; run <= 2; ++run) {
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        const bool     started = node.start(start_why);
        kat::checkf(started, "outset: run %d starts (%s)", run, start_why.c_str());
        if (!started) break;
        const std::vector<std::string> log = node.take_log();
        kat::checkf(log_has(log, "[snapshot] RESUMED") && log_has(log, "ring resolution intact")
                            && !log_has(log, "ring resolution disabled"),
                    "outset: run %d resumed the image together with its output set: ring resolution intact", run);
        kat::checkf(node.index().tip() && node.index().tip()->id == src.tip_id(),
                    "outset: run %d at the snapshot's tip", run);
        std::remove((path + ".outset").c_str());   // what run 2 finds is what this run's stop writes
        node.stop();   // the clean stop writes the image and the overlay again, for run 2
    }
    // An image the boot cannot pair with an overlay is not resumed: the boot re-walks from its root (on the boot
    // path, not booted, nothing resumed), and ring resolution is never off after a resume.
    const auto rewalks = [&](const char* what) {
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        const bool     started = node.start(start_why);
        const std::vector<std::string> log = started ? node.take_log() : std::vector<std::string>{};
        const rt::NodeStatus st = started ? node.status() : rt::NodeStatus{};
        kat::checkf(started && !log_has(log, "[snapshot] RESUMED") && log_has(log, "re-walk")
                            && !log_has(log, "ring resolution disabled") && st.sync.header_frontier == 0 && !st.boot.booted,
                    "outset: %s: the image is not resumed; the boot re-walks from genesis", what);
        if (started) node.stop();
    };
    // (1) an image with no overlay beside it (a snapshot of a build that wrote none, a lost overlay)
    std::remove((path + ".outset").c_str());
    rewalks("no overlay file (a snapshot of a build that wrote none)");
    // (2) an overlay of another image and none waiting (a save of an earlier build cut between its two writes)
    {
        (void)write_pair(path, src, image);
        std::vector<std::uint8_t> ofile = read_file(path + ".outset");
        if (!ofile.empty()) ofile[0] ^= 0x01;   // bound to another image
        kat::check(!ofile.empty() && write_file(path + ".outset", ofile), "outset: the KAT writes an overlay of another image");
        rewalks("an overlay of another image, none waiting (an earlier build's save cut between its two writes)");
    }
    // (3) two later starts: each resumes with ring resolution intact or re-walks; none resumes with it off
    for (int run = 4; run <= 5; ++run) {
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        const bool     started = node.start(start_why);
        const std::vector<std::string> log = started ? node.take_log() : std::vector<std::string>{};
        const bool intact = log_has(log, "[snapshot] RESUMED") && log_has(log, "ring resolution intact");
        const bool rewalk = !log_has(log, "[snapshot] RESUMED") && log_has(log, "re-walk");
        kat::checkf(started && (intact || rewalk) && !log_has(log, "ring resolution disabled"),
                    "outset: later start %d resumes with ring resolution intact or re-walks (never resumed with it off)", run);
        if (started) node.stop();
    }
    // (4) the pair written again: the next start resumes with ring resolution intact
    kat::check(write_pair(path, src, image), "outset: the KAT writes the image with its overlay again");
    {
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        const bool     started = node.start(start_why);
        const std::vector<std::string> log = started ? node.take_log() : std::vector<std::string>{};
        kat::check(started && log_has(log, "[snapshot] RESUMED") && log_has(log, "ring resolution intact"),
                   "outset: an image with its overlay resumes with ring resolution intact");
        if (started) node.stop();
    }
    std::remove(path.c_str());
    std::remove((path + ".outset").c_str());
}

// ===========================================================================
// G. LATE REFUSAL: an image refused by the row, evaluation or connection test
//    leaves the index as it was: no reset, no event, no row-sink call
// ===========================================================================
namespace {

constexpr std::size_t kNpos = static_cast<std::size_t>(-1);

// The image header: magic, version, network, anchor height, anchor id, base height, depth.
constexpr std::size_t kImageBaseOff  = 8 + 8 + 8 + 8 + 32;
constexpr std::size_t kImageDepthOff = kImageBaseOff + 8;

constexpr std::uint64_t kClock    = 1;
constexpr std::uint64_t kClockLen = 61;

std::vector<std::uint8_t> le64(std::uint64_t v) {
    std::vector<std::uint8_t> o;
    for (int i = 0; i < 8; ++i) o.push_back(static_cast<std::uint8_t>((v >> (8 * i)) & 0xff));
    return o;
}

std::uint64_t image_u64(const std::vector<std::uint8_t>& img, std::size_t off) {
    std::uint64_t v = 0;
    if (off + 8 > img.size()) return v;
    for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(img[off + static_cast<std::size_t>(i)]) << (8 * i);
    return v;
}

// The offset of the one occurrence of `pat` in hay[0, len); kNpos when it occurs zero times or more than once.
std::size_t find_once(const std::vector<std::uint8_t>& hay, std::size_t len, const std::vector<std::uint8_t>& pat) {
    if (pat.empty() || len > hay.size()) return kNpos;
    const auto end = hay.begin() + static_cast<std::ptrdiff_t>(len);
    std::size_t at = kNpos;
    for (auto it = std::search(hay.begin(), end, pat.begin(), pat.end()); it != end;
         it = std::search(it + 1, end, pat.begin(), pat.end())) {
        if (at != kNpos) return kNpos;
        at = static_cast<std::size_t>(it - hay.begin());
    }
    return at;
}

// In an image body (the trailing digest excluded).
std::size_t find_in_image(const std::vector<std::uint8_t>& img, const std::vector<std::uint8_t>& pat) {
    return img.size() < 32 ? kNpos : find_once(img, img.size() - 32, pat);
}

void redigest(std::vector<std::uint8_t>& img) {
    const std::size_t n = img.size() - 32;
    native::anchor_hash::Sha256 h;
    h.update(img.data(), n);
    const std::array<std::uint8_t, 32> d = h.finish();
    std::copy(d.begin(), d.end(), img.begin() + static_cast<std::ptrdiff_t>(n));
}

std::string sha256_hex(const std::vector<std::uint8_t>& b) {
    native::anchor_hash::Sha256 h;
    h.update(b.data(), b.size());
    return native::anchor_codec::to_hex(h.finish());
}

std::vector<std::uint8_t> row_pattern(std::uint64_t height, const Hash& id, const Hash& prev) {
    std::vector<std::uint8_t> p = le64(height);
    p.insert(p.end(), id.begin(), id.end());
    p.insert(p.end(), prev.begin(), prev.end());
    return p;
}

std::vector<std::uint8_t> blob_pattern(const BlockEntry& e) {
    std::vector<std::uint8_t> p = le64(e.block_blob.size());
    p.insert(p.end(), e.block_blob.begin(), e.block_blob.end());
    return p;
}

struct IndexPrint {
    bool          has_tip = false;
    std::uint64_t tip_h   = 0;
    Hash          tip_id{};
    std::uint64_t header_frontier = 0, verified_frontier = 0, anchor_height = 0, rows = 0, alt_rows = 0;
    std::uint64_t best_lo = 0, best_hi = 0;
    bool          synced = false;
    std::uint64_t rct = 0;
    std::uint64_t state_rows = 0, state_anchor = 0, state_epoch = 0, state_agc = 0;
    std::uint64_t tail_kept = 0, tail_dropped = 0, tail_lowest = 0;
    bool          has_seed = false;
    Hash          seed{};
    std::vector<std::pair<std::uint64_t, Hash>> held;
};

IndexPrint print_of(const native::ChainIndex& idx) {
    IndexPrint p;
    const auto t = idx.tip();
    p.has_tip = t.has_value();
    if (t) {
        p.tip_h  = t->height;
        p.tip_id = t->id;
    }
    const native::SyncState s = idx.sync_state();
    p.header_frontier   = s.header_frontier;
    p.verified_frontier = s.verified_frontier;
    p.anchor_height     = s.anchor_height;
    p.rows              = s.rows;
    p.alt_rows          = s.alt_rows;
    p.best_lo           = s.best_cumulative_difficulty.lo;
    p.best_hi           = s.best_cumulative_difficulty.hi;
    p.synced            = s.synced;
    p.rct               = idx.view().rct_output_count();
    const native::ConsensusState& st = idx.view().state();
    p.state_rows   = st.rows().size();
    p.state_anchor = st.anchor_height();
    p.state_epoch  = st.epoch_seq();
    p.state_agc    = st.already_generated_coins();
    const auto bt = idx.booking_tail_stats();
    p.tail_kept    = bt.kept;
    p.tail_dropped = bt.dropped;
    p.tail_lowest  = bt.lowest;
    const auto sd = idx.seed_hash_for_height(p.tip_h + 1);
    p.has_seed = sd.has_value();
    if (sd) p.seed = *sd;
    if (p.has_tip) {
        const std::uint64_t lo = s.rows > p.tip_h ? 0 : p.tip_h + 1 - s.rows;
        for (std::uint64_t h = lo; h <= p.tip_h; ++h)
            if (const auto r = idx.by_height(h)) p.held.emplace_back(h, r->id);
    }
    return p;
}

// The fields that differ, comma-separated; empty when none does.
std::string print_diff(const IndexPrint& a, const IndexPrint& b) {
    std::string d;
    const auto f = [&d](bool same, const char* name) {
        if (same) return;
        if (!d.empty()) d += ", ";
        d += name;
    };
    f(a.has_tip == b.has_tip && a.tip_h == b.tip_h && a.tip_id == b.tip_id, "tip");
    f(a.header_frontier == b.header_frontier, "header_frontier");
    f(a.verified_frontier == b.verified_frontier, "verified_frontier");
    f(a.anchor_height == b.anchor_height, "anchor_height");
    f(a.rows == b.rows, "rows");
    f(a.alt_rows == b.alt_rows, "alt_rows");
    f(a.best_lo == b.best_lo && a.best_hi == b.best_hi, "best_cumulative_difficulty");
    f(a.synced == b.synced, "synced");
    f(a.rct == b.rct, "rct_output_count");
    f(a.state_rows == b.state_rows, "state.rows");
    f(a.state_anchor == b.state_anchor, "state.anchor_height");
    f(a.state_epoch == b.state_epoch, "state.epoch_seq");
    f(a.state_agc == b.state_agc, "state.already_generated_coins");
    f(a.tail_kept == b.tail_kept && a.tail_dropped == b.tail_dropped && a.tail_lowest == b.tail_lowest,
      "booking_tail_stats");
    f(a.has_seed == b.has_seed && a.seed == b.seed, "seed_hash_for_height(tip + 1)");
    f(a.held == b.held, "by_height");
    return d;
}

struct Seen {
    std::uint64_t events = 0, tx_events = 0, row_calls = 0, seeded = 0;
};

void watch(native::ChainIndex& idx, Seen& s) {
    idx.subscribe([&s](const auto&) { ++s.events; });
    idx.subscribe_txs([&s](const auto&) { ++s.tx_events; });
    idx.subscribe_rows([&s](const auto&, const auto&, bool seeded) {
        ++s.row_calls;
        if (seeded) ++s.seeded;
    });
}

bool starts_with(const std::string& s, const std::string& prefix) { return s.rfind(prefix, 0) == 0; }

// Source: GenesisChain(snapshot_depth + 1). Row 0 (below the base) takes the base's height.
bool image_rows_broken(GenesisChain& src, std::vector<std::uint8_t>& img) {
    std::string why;
    if (!src.idx.save_snapshot(img, why)) {
        kat::checkf(false, "late-rows: the source could not be snapshotted (%s)", why.c_str());
        return false;
    }
    const std::uint64_t base_h = image_u64(img, kImageBaseOff);
    kat::checkf(base_h == 1 && image_u64(img, kImageDepthOff) == regtest_options().snapshot_depth,
                "late-rows: the source image is based at 1 with row 0 below (base %llu, depth %llu)",
                (unsigned long long)base_h, (unsigned long long)image_u64(img, kImageDepthOff));
    const auto r0 = src.idx.by_height(0);
    const std::size_t at = r0 ? find_in_image(img, row_pattern(0, r0->id, r0->prev_id)) : kNpos;
    kat::check(at != kNpos, "late-rows: row 0 occurs exactly once in the image");
    if (at == kNpos) return false;
    const std::vector<std::uint8_t> h = le64(base_h);
    std::copy(h.begin(), h.end(), img.begin() + static_cast<std::ptrdiff_t>(at));
    redigest(img);
    return true;
}

// Source: GenesisChain(). The last tail block's major version := the first one this build does not implement.
bool image_eval_broken(GenesisChain& src, std::vector<std::uint8_t>& img) {
    std::string why;
    if (!src.idx.save_snapshot(img, why)) {
        kat::checkf(false, "late-eval: the source could not be snapshotted (%s)", why.c_str());
        return false;
    }
    kat::checkf(image_u64(img, kImageDepthOff) == kChainHeight,
                "late-eval: the image carries the whole chain as its tail (depth %llu)",
                (unsigned long long)image_u64(img, kImageDepthOff));
    const std::size_t at = find_in_image(img, blob_pattern(src.blocks.back()));
    kat::check(at != kNpos && img[at + 8] == kRegMajor,
               "late-eval: the last tail block occurs exactly once, its first byte the major version");
    if (at == kNpos) return false;
    const unsigned next_major = static_cast<unsigned>(native::MAX_IMPLEMENTED_HF_VERSION) + 1;
    kat::check(next_major < 0x80, "late-eval: the next major version still encodes in one varint byte");
    img[at + 8] = static_cast<std::uint8_t>(next_major);
    redigest(img);
    return true;
}

// Source: GenesisChain(). One bit of the last tail block's prev id flipped.
bool image_connect_broken(GenesisChain& src, std::vector<std::uint8_t>& img) {
    std::string why;
    if (!src.idx.save_snapshot(img, why)) {
        kat::checkf(false, "late-connect: the source could not be snapshotted (%s)", why.c_str());
        return false;
    }
    kat::checkf(image_u64(img, kImageDepthOff) == kChainHeight,
                "late-connect: the image carries the whole chain as its tail (depth %llu)",
                (unsigned long long)image_u64(img, kImageDepthOff));
    const BlockEntry& last = src.blocks.back();
    const Hash&       prev = src.ids[src.ids.size() - 2];
    const std::size_t at   = find_in_image(img, blob_pattern(last));
    const std::size_t in   = find_once(last.block_blob, last.block_blob.size(),
                                       std::vector<std::uint8_t>(prev.begin(), prev.end()));
    kat::check(at != kNpos && in != kNpos,
               "late-connect: the last tail block occurs exactly once, and its prev id once inside it");
    if (at == kNpos || in == kNpos) return false;
    img[at + 8 + in] ^= 0x01;
    redigest(img);
    return true;
}

// The target holds row zero, as an anchor or local-genesis node does at the moment of the load.
void expect_refused_as_it_was(const char* what, const std::vector<std::uint8_t>& img, const std::string& text,
                              bool exact) {
    Seen         seen;
    GenesisChain tgt(0);
    watch(tgt.idx, seen);
    const IndexPrint before        = print_of(tgt.idx);
    const bool       booted_before = tgt.boot.booted();

    std::string why;
    const bool  ok = tgt.boot.resume_from_snapshot(img, why);
    kat::checkf(!ok, "%s: refused", what);
    kat::checkf(exact ? why == text : starts_with(why, text), "%s: the refusal text is the pre-check's (%s)", what,
                why.c_str());
    const std::string d = print_diff(before, print_of(tgt.idx));
    kat::checkf(d.empty(), "%s: the index is as it was (changed: %s)", what, d.c_str());
    kat::checkf(seen.events == 0 && seen.tx_events == 0 && seen.row_calls == 0,
                "%s: no event (%llu), tx event (%llu) or row-sink call (%llu)", what,
                (unsigned long long)seen.events, (unsigned long long)seen.tx_events,
                (unsigned long long)seen.row_calls);
    kat::checkf(tgt.boot.booted() == booted_before, "%s: booted() unchanged", what);
}

void test_late_refusal_rows() {
    GenesisChain              src(regtest_options().snapshot_depth + 1);
    std::vector<std::uint8_t> img;
    if (!image_rows_broken(src, img)) return;
    expect_refused_as_it_was("late-rows", img, "snapshot rows are not contiguous", true);
}

void test_late_refusal_eval() {
    GenesisChain              src;
    std::vector<std::uint8_t> img;
    if (!image_eval_broken(src, img)) return;
    expect_refused_as_it_was("late-eval", img, "a snapshotted block no longer evaluates", false);
}

void test_late_refusal_connect() {
    GenesisChain              src;
    std::vector<std::uint8_t> img;
    if (!image_connect_broken(src, img)) return;
    expect_refused_as_it_was("late-connect", img, "a snapshotted block no longer connects", false);
}

// The node: the image and its overlay (bound to the refused image) on disk, a genesis boot.
void node_late_refusal(const char* what, GenesisChain& src, const std::vector<std::uint8_t>& img,
                       const std::string& text) {
    const std::string path = std::string("snapres_kat_late_") + what + ".snap";
    if (!write_pair(path, src, img)) {
        kat::checkf(false, "node-late %s: the KAT writes the image and its overlay", what);
        return;
    }
    std::atomic<std::uint64_t> row_calls{0};
    rt::NativeNodeConfig c = node_cfg(path);
    c.row_sink = [&row_calls](const native::ConsensusState&, const ChainRow&, bool) { ++row_calls; };
    {
        rt::NativeNode node(c);
        std::string    start_why;
        const bool     started = node.start(start_why);
        kat::checkf(started, "node-late %s: the node starts (%s)", what, start_why.c_str());
        if (started) {
            const std::vector<std::string> log  = node.take_log();
            const std::string              head = "[snapshot] REFUSED: " + text;
            const std::string tail = "; image sha256 " + sha256_hex(img) + "; starting from the genesis";
            bool found = false;
            for (const std::string& l : log)
                if (l.find(head) != std::string::npos && l.find(tail) != std::string::npos) found = true;
            kat::checkf(found, "node-late %s: the log has \"%s ...%s\"", what, head.c_str(), tail.c_str());
            const rt::NodeStatus st = node.status();
            kat::checkf(st.sync.header_frontier == 0 && !st.boot.booted && !node.index().tip().has_value(),
                        "node-late %s: the node is on its genesis boot path, as the log says (frontier %llu, "
                        "booted %d, tip %d)",
                        what, (unsigned long long)st.sync.header_frontier, st.boot.booted ? 1 : 0,
                        node.index().tip().has_value() ? 1 : 0);
            kat::checkf(node.mainchain_events_seen() == 0, "node-late %s: no mainchain event (%llu)", what,
                        (unsigned long long)node.mainchain_events_seen());
            kat::checkf(row_calls.load() == 0, "node-late %s: no row-sink call (%llu)", what,
                        (unsigned long long)row_calls.load());
            node.stop();
        }
    }
    std::remove(path.c_str());
    std::remove((path + ".outset").c_str());
}

void test_node_late_refusals() {
    {
        GenesisChain              src(regtest_options().snapshot_depth + 1);
        std::vector<std::uint8_t> img;
        if (image_rows_broken(src, img)) node_late_refusal("rows", src, img, "snapshot rows are not contiguous");
    }
    {
        GenesisChain              src;
        std::vector<std::uint8_t> img;
        if (image_eval_broken(src, img))
            node_late_refusal("eval", src, img, "a snapshotted block no longer evaluates");
    }
    {
        GenesisChain              src;
        std::vector<std::uint8_t> img;
        if (image_connect_broken(src, img))
            node_late_refusal("connect", src, img, "a snapshotted block no longer connects");
    }
}

// The anchor shape: the image of a session that booted on the anchor and connected one block above it (base = the
// anchor + 1, the anchor row below it); the anchor row takes the base's height. Read after the confirm.
void test_anchor_late_refusal() {
    AnchorBlockSpec spec;
    const std::vector<std::uint8_t> anchor_blob = build_anchor_blob(spec);
    native::ParsedBlock pb;
    if (native::parse_block(anchor_blob, pb) != native::BlockParseStatus::Ok) {
        kat::check(false, "anchor-late: the fixture blob parses");
        return;
    }
    const Hash anchor_id = native::block_identity(anchor_blob.data(), pb).id;

    const std::string path = "snapres_kat_late_anchor.inc";
    if (!write_bundle(path, make_bundle(kAnchorHeight, anchor_id))) {
        kat::check(false, "anchor-late: the KAT can write its bundle");
        return;
    }

    std::vector<std::uint8_t> image;
    {
        native::NoPowSource pow;
        native::ChainIndex  idx(stagenet_options(), pow);
        rt::ChainBoot       boot(idx, rt::BootMode::Anchor,
                                 native::p2p::genesis_id(native::p2p::XmrNet::Stagenet), native::XmrNet::Stagenet);
        std::string why;
        if (!boot.boot_from_anchor(path, native::XmrNet::Stagenet, {}, why)) {
            kat::checkf(false, "anchor-late: gates 1..3 accept the bundle (%s)", why.c_str());
            std::remove(path.c_str());
            return;
        }
        std::vector<BlockEntry> blocks;
        BlockEntry              e;
        e.block_blob = anchor_blob;
        blocks.push_back(std::move(e));
        boot.on_objects(peer("198.51.100.1:38080", 1001), std::move(blocks), {}, kAnchorHeight + 1);

        AnchorBlockSpec child;
        child.height    = kAnchorHeight + 1;
        child.pin_prev  = true;
        child.prev      = anchor_id;
        child.timestamp = spec.timestamp + 120;
        child.flavour   = 0x33;
        BlockEntry ce;
        ce.block_blob = build_anchor_blob(child);
        const OfferResult r = idx.offer_block(nullptr, ce, /*own_mined=*/false);
        kat::checkf(r.outcome == OfferOutcome::Connected, "anchor-late: the writing session extended past its "
                    "anchor (got %s: %s)", native::to_string(r.outcome), r.why.c_str());
        if (!idx.save_snapshot(image, why)) {
            kat::checkf(false, "anchor-late: the writing session could not snapshot (%s)", why.c_str());
            std::remove(path.c_str());
            return;
        }
        const std::uint64_t base_h = image_u64(image, kImageBaseOff);
        kat::checkf(base_h == kAnchorHeight + 1 && image_u64(image, kImageDepthOff) == 0,
                    "anchor-late: the image is based at the anchor + 1 with no tail (base %llu, depth %llu)",
                    (unsigned long long)base_h, (unsigned long long)image_u64(image, kImageDepthOff));
        const auto ar = idx.by_height(kAnchorHeight);
        const std::size_t at = ar ? find_in_image(image, row_pattern(kAnchorHeight, ar->id, ar->prev_id)) : kNpos;
        kat::check(at != kNpos && ar && ar->id == anchor_id,
                   "anchor-late: the anchor row occurs exactly once in the image");
        if (at == kNpos) {
            std::remove(path.c_str());
            return;
        }
        const std::vector<std::uint8_t> h = le64(base_h);
        std::copy(h.begin(), h.end(), image.begin() + static_cast<std::ptrdiff_t>(at));
        redigest(image);
    }

    Seen                seen;
    native::NoPowSource pow;
    native::ChainIndex  idx(stagenet_options(), pow);
    rt::ChainBoot       boot(idx, rt::BootMode::Anchor, native::p2p::genesis_id(native::p2p::XmrNet::Stagenet),
                             native::XmrNet::Stagenet);
    std::string why;
    const bool  installed = boot.boot_from_anchor(path, native::XmrNet::Stagenet, {}, why);
    std::remove(path.c_str());
    kat::checkf(installed, "anchor-late: gates 1..3 accept the bundle (%s)", why.c_str());
    if (!installed) return;
    {
        std::vector<BlockEntry> blocks;
        BlockEntry              e;
        e.block_blob = anchor_blob;
        blocks.push_back(std::move(e));
        boot.on_objects(peer("198.51.100.2:38080", 1002), std::move(blocks), {}, kAnchorHeight + 1);
    }
    kat::check(boot.serving_ready(), "anchor-late: the network confirms the anchor");

    watch(idx, seen);
    const IndexPrint before = print_of(idx);
    std::string      resume_why;
    kat::check(!boot.resume_from_snapshot(image, resume_why), "anchor-late: refused");
    kat::checkf(resume_why == "snapshot rows are not contiguous", "anchor-late: the refusal text is the pre-check's (%s)",
                resume_why.c_str());
    kat::checkf(idx.tip() && idx.tip()->height == kAnchorHeight && idx.tip()->id == anchor_id,
                "anchor-late: the index is on the confirmed anchor row (height %llu)",
                (unsigned long long)(idx.tip() ? idx.tip()->height : 0));
    const std::string d = print_diff(before, print_of(idx));
    kat::checkf(d.empty(), "anchor-late: the index is as it was (changed: %s)", d.c_str());
    kat::checkf(seen.events == 0 && seen.tx_events == 0 && seen.row_calls == 0,
                "anchor-late: no event (%llu), tx event (%llu) or row-sink call (%llu)",
                (unsigned long long)seen.events, (unsigned long long)seen.tx_events,
                (unsigned long long)seen.row_calls);
    kat::check(boot.booted() && boot.serving_ready(), "anchor-late: booted and serving, as before the load");
}

// A good image into a target holding row zero: one seeded row-sink call, then one per tail block; no event.
void good_image_into_root(const char* what, std::uint64_t n, std::uint64_t want_base, std::uint64_t want_k) {
    GenesisChain              src(n);
    std::vector<std::uint8_t> img;
    std::string               why;
    if (!src.idx.save_snapshot(img, why)) {
        kat::checkf(false, "%s: the source could not be snapshotted (%s)", what, why.c_str());
        return;
    }
    const std::uint64_t base_h = image_u64(img, kImageBaseOff);
    const std::uint64_t k      = image_u64(img, kImageDepthOff);
    kat::checkf(base_h == want_base && k == want_k, "%s: the image is based at %llu with a tail of %llu (got %llu, %llu)",
                what, (unsigned long long)want_base, (unsigned long long)want_k, (unsigned long long)base_h,
                (unsigned long long)k);

    Seen         seen;
    GenesisChain tgt(0);
    watch(tgt.idx, seen);
    const bool ok = tgt.boot.resume_from_snapshot(img, why);
    kat::checkf(ok, "%s: resumes (%s)", what, why.c_str());
    kat::checkf(tgt.idx.tip() && tgt.idx.tip()->height == src.tip_height() && tgt.idx.tip()->id == src.tip_id(),
                "%s: at the image's tip", what);
    kat::checkf(seen.row_calls == 1 + k && seen.seeded == 1,
                "%s: row sinks called 1 + k = %llu times, one seeded (got %llu, %llu seeded)", what,
                (unsigned long long)(1 + k), (unsigned long long)seen.row_calls, (unsigned long long)seen.seeded);
    kat::checkf(seen.events == 0 && seen.tx_events == 0, "%s: no event (%llu) or tx event (%llu)", what,
                (unsigned long long)seen.events, (unsigned long long)seen.tx_events);
}

void test_good_image_sinks() {
    good_image_into_root("good-image", kChainHeight, 0, kChainHeight);
    good_image_into_root("good-image (row below the base)", regtest_options().snapshot_depth + 1, 1,
                         regtest_options().snapshot_depth);
}

// A good image whose last tail block is stamped beyond the future limit of the target's clock.
void test_clock_not_judged() {
    GenesisChain              src(kClockLen);
    std::vector<std::uint8_t> img;
    std::string               why;
    if (!src.idx.save_snapshot(img, why)) {
        kat::checkf(false, "clock: the source could not be snapshotted (%s)", why.c_str());
        return;
    }
    const std::uint64_t last_stamp = src.idx.tip() ? src.idx.tip()->timestamp : 0;
    kat::checkf(last_stamp > kClock + native::CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT,
                "clock: the last tail block (stamp %llu) is beyond clock %llu + the future limit",
                (unsigned long long)last_stamp, (unsigned long long)kClock);
    kat::checkf(image_u64(img, kImageDepthOff) == kClockLen && find_in_image(img, blob_pattern(src.blocks.back())) != kNpos,
                "clock: the last block is in the image's tail (depth %llu)",
                (unsigned long long)image_u64(img, kImageDepthOff));

    GenesisChain tgt(0);
    tgt.idx.set_clock([] { return kClock; });
    const bool ok = tgt.boot.resume_from_snapshot(img, why);
    kat::checkf(ok, "clock: resumes under a set clock (%s)", why.c_str());
    kat::checkf(tgt.idx.tip() && tgt.idx.tip()->height == src.tip_height() && tgt.idx.tip()->id == src.tip_id(),
                "clock: at the image's tip");
}

} // namespace

// ===========================================================================
// H. ONE FILE, WHOLE AT EVERY CUT (node/xmr_synced_file.hpp)
// ===========================================================================
namespace {

struct CutHere {};   // thrown in place of a call: the writer ends there

// The system calls of a synced write, made on real files and followed in a small model of the disk. A leg can end the
// writer before any call and then look at what a kill leaves (the files as they are) and at what a power cut may
// leave: each name given or taken since the last sync of the directory may or may not be on the disk, in any
// combination, and bytes that were never synced are gone.
struct ModelSys {
    struct File {
        std::vector<std::uint8_t> bytes;
        bool                      synced = false;
    };
    using FileP = std::shared_ptr<File>;
    using Names = std::map<std::string, FileP>;
    struct Op {
        std::string gone;   // the name that leaves the directory ("": none)
        std::string name;   // the name that stands for `file` from here on (no file: none)
        FileP       file;
    };
    static constexpr std::size_t kNever = static_cast<std::size_t>(-1);

    std::vector<std::string> calls;                // every call made, by name
    std::size_t              cut_at    = kNever;   // the index of the first call that is not made
    std::size_t              write_max = 0;        // the most bytes one write takes (0: all it is given)
    std::string              fail;                 // the call that fails, by name
    std::size_t              fail_at   = kNever;   // the call that fails, by index
    std::size_t              fail_dir  = kNever;   // the sync of the directory that fails, counted on its own
    std::size_t              dirs      = 0;        // the syncs of the directory asked for so far
    int                      fail_err  = EIO;      // what a failing call answers
    Names                    now, disk;            // the names as the system has them, and as of the last directory sync
    std::vector<Op>          since;                // what happened to them since that sync
    std::map<int, FileP>     open;
    std::size_t              looks_again = 0;      // files looked at once more because they could not be read
    std::uint64_t            free_room   = static_cast<std::uint64_t>(-1);   // what the disk says it can still take
    std::function<void()>    meanwhile;            // what happens between the two looks
    rt::SyncedFileSys        real;

    // A file that was on the disk before the writer began.
    void had(const std::string& path, const std::vector<std::uint8_t>& bytes) {
        kat::check(write_file(path, bytes), "model: the KAT writes the file that was there");
        auto f    = std::make_shared<File>();
        f->bytes  = bytes;
        f->synced = true;
        now[path]  = f;
        disk[path] = f;
    }

    bool step(const char* name) {   // true: this call fails
        if (calls.size() == cut_at) {
            for (const auto& o : open) (void)real.close(o.first);
            open.clear();
            throw CutHere{};
        }
        calls.push_back(name);
        return fail == name || calls.size() - 1 == fail_at;
    }

    int open_trunc(const std::string& path, int& err) {
        if (step("open")) { err = fail_err; return -1; }
        const int fd = real.open_trunc(path, err);
        if (fd < 0) return fd;
        FileP& f = now[path];
        if (!f) {
            f = std::make_shared<File>();
            since.push_back(Op{"", path, f});
        }
        f->bytes.clear();
        f->synced = false;
        open[fd]  = f;
        return fd;
    }
    std::ptrdiff_t write_some(int fd, const unsigned char* p, std::size_t n, int& err) {
        if (step("write")) { err = fail_err; return -1; }
        const std::ptrdiff_t w = real.write_some(fd, p, write_max == 0 ? n : std::min(n, write_max), err);
        if (w > 0) {
            File& f = *open[fd];
            f.bytes.insert(f.bytes.end(), p, p + w);
            f.synced = false;
        }
        return w;
    }
    int sync(int fd) {   // the model's own: no disk is waited for here
        if (step("sync")) return fail_err;
        open[fd]->synced = true;
        return 0;
    }
    int close(int fd) {
        const bool bad = step("close");
        const int  e   = real.close(fd);
        open.erase(fd);
        return bad ? fail_err : e;
    }
    int rename_over(const std::string& from, const std::string& to) {
        if (step("rename")) return fail_err;
        const int e = real.rename_over(from, to);
        if (e != 0) return e;
        const FileP f = now[from];
        now.erase(from);
        now[to] = f;
        since.push_back(Op{from, to, f});
        return 0;
    }
    int sync_dir(const std::string&) {
        const bool bad = step("dir");
        if (dirs++ == fail_dir || bad) return fail_err;
        disk = now;
        since.clear();
        return 0;
    }
    void remove(const std::string& path) {
        if (step("remove")) return;
        real.remove(path);
        now.erase(path);
        since.push_back(Op{path, "", nullptr});
    }
    void look_again(const std::string&) {   // no call to the system: not a step
        ++looks_again;
        if (meanwhile) meanwhile();
    }
    std::uint64_t room(const std::string&) { return free_room; }   // nor is this

    // Lays out every state a power cut may leave at this point, the names that begin with `from` under `to`, and asks
    // `good` about each; false at the first state that is not.
    template <class Good>
    bool every_power_cut(const std::string& from, const std::string& to, Good good) const {
        bool all = true;
        for (std::size_t mask = 0; all && mask < (std::size_t{1} << since.size()); ++mask) {
            Names left = disk;
            for (std::size_t i = 0; i < since.size(); ++i) {
                if (((mask >> i) & 1u) == 0) continue;
                if (!since[i].gone.empty()) left.erase(since[i].gone);
                if (since[i].file) left[since[i].name] = since[i].file;
            }
            std::vector<std::string> laid;
            for (const auto& nf : left) {
                laid.push_back(to + nf.first.substr(from.size()));
                all = write_file(laid.back(), nf.second->synced ? nf.second->bytes : std::vector<std::uint8_t>{}) && all;
            }
            all = good() && all;
            for (const std::string& f : laid) std::remove(f.c_str());
        }
        return all;
    }
};

std::string joined(const std::vector<std::string>& v) {
    std::string out;
    for (const std::string& s : v) out += (out.empty() ? "" : " ") + s;
    return out;
}

} // namespace

void test_one_file_is_whole() {
    namespace fs = std::filesystem;
    const std::string path = "snapres_kat_file.snap", tmp = path + ".tmp", cut = "snapres_kat_filecut.snap";
    // the old bytes and the new ones, both built from what this file has: the genesis blob, and its envelope
    const std::vector<std::uint8_t> was = genesis_blob();
    const std::vector<std::uint8_t> is  = rt::encode_snapshot_envelope(regtest_genesis_key(), was);
    const std::size_t               one = sizeof(Hash);   // a short write: the bytes of one digest at a time

    {   // the order, with every write short
        ModelSys sys;
        sys.had(path, was);
        sys.write_max = one;
        std::string why;
        const bool  ok = rt::write_snapshot_file(path, is, why, sys);
        std::vector<std::string> want{"open"};
        for (std::size_t n = 0; n < is.size(); n += one) want.push_back("write");
        for (const char* c : {"sync", "close", "rename", "dir"}) want.push_back(c);
        kat::checkf(ok && read_file(path) == is && !fs::exists(tmp),
                    "file: short writes are continued to the last byte (%s)", why.c_str());
        kat::checkf(sys.calls == want, "file: written, synced, closed, renamed, the directory synced, in this order (%s)",
                    joined(sys.calls).c_str());
    }
    {   // each call failing in turn
        struct Case { const char* call; const char* says; bool in_place; };
        for (const Case& c : {Case{"open", "cannot open ", false}, Case{"write", "short write on ", false},
                              Case{"sync", "cannot sync snapres", false}, Case{"close", "cannot close ", false},
                              Case{"rename", "cannot rename ", false}, Case{"dir", "cannot sync the directory of ", true}}) {
            ModelSys sys;
            sys.had(path, was);
            sys.fail = c.call;
            std::string why, unsynced;
            const bool  ok = rt::write_snapshot_file(path, is, why, sys, &unsynced);
            kat::checkf(ok == c.in_place && (ok ? unsynced : why).find(c.says) == 0 && (ok ? why : unsynced).empty(),
                        "file: a failed '%s' %s (%s)", c.call,
                        c.in_place ? "does not end the write, and what is missing is said" : "is an error that names it",
                        (ok ? unsynced : why).c_str());
            kat::checkf(read_file(path) == (c.in_place ? is : was) && !fs::exists(tmp),
                        "file: after a failed '%s' the file is the %s one and no temporary is left", c.call,
                        c.in_place ? "new" : "old");
        }
    }
    {   // a directory whose sync fails once is asked again
        ModelSys sys;
        sys.had(path, was);
        sys.fail_dir = 0;
        std::string why, unsynced;
        const bool  ok = rt::write_snapshot_file(path, is, why, sys, &unsynced);
        kat::checkf(ok && unsynced.empty() && sys.dirs == 2 && sys.since.empty(),
                    "file: one failed sync of the directory is made good by the next, nothing is missing (%s)",
                    unsynced.c_str());
    }
    {   // a cut before every call
        std::size_t points = 0;
        bool        kill = true, power = true, ended = false;
        for (std::size_t k = 0; !ended && kill && power; ++k, ++points) {
            ModelSys sys;
            sys.had(path, was);
            sys.cut_at = k;
            std::string why;
            try {
                ended = rt::write_snapshot_file(path, is, why, sys);
            } catch (const CutHere&) {
            }
            const auto whole = [&](const std::string& p) {
                const std::vector<std::uint8_t> got = read_file(p);
                return ended ? got == is : (got == was || got == is);
            };
            kill  = whole(path);
            power = sys.every_power_cut(path, cut, [&] { return whole(cut); });
            std::remove(tmp.c_str());
        }
        kat::checkf(ended && kill, "file: a kill before any call leaves the old file or the new one, whole (point %llu)",
                    (unsigned long long)points);
        kat::checkf(ended && power, "file: so does a power cut, whatever it keeps of the names not yet synced (point %llu)",
                    (unsigned long long)points);
    }
    {   // the system's own calls: the mode, and a refused open
        std::remove(path.c_str());
        std::string why;
#if !defined(_WIN32)
        const mode_t umask_was = ::umask(0);   // the widest one: what the writer asks for is what the file has
#endif
        const bool written = rt::write_snapshot_file(path, was, why);
#if !defined(_WIN32)
        (void)::umask(umask_was);
        kat::check((fs::status(path).permissions() & fs::perms::mask) == static_cast<fs::perms>(0644),
                   "file: nobody but its owner can write a new file, whatever the umask");
#endif
        kat::checkf(written && read_file(path) == was, "file: written through the system's own calls (%s)", why.c_str());
        std::error_code ec;
        fs::create_directory(tmp, ec);   // nothing can be opened for writing under this name
        kat::checkf(!rt::write_snapshot_file(path, is, why) && why.find("cannot open ") == 0 && read_file(path) == was,
                    "file: a temporary that cannot be opened is refused, the old file stays (%s)", why.c_str());
        fs::remove(tmp, ec);
    }
    std::remove(path.c_str());
}

// ===========================================================================
// I. THE PAIR: ONE WHOLE PAIR ON THE DISK AT EVERY CUT
// ===========================================================================
namespace {

struct PairBytes {
    std::vector<std::uint8_t> image, overlay, envelope;
};

// The n-th pair: the genesis blob n times as the image, and as its overlay the image's digest and the blob.
PairBytes pair_bytes(std::size_t n) {
    PairBytes p;
    const std::vector<std::uint8_t> blob = genesis_blob();
    for (std::size_t i = 0; i < n; ++i) p.image.insert(p.image.end(), blob.begin(), blob.end());
    const Hash d = rt::snapshot_image_digest(p.image);
    p.overlay.assign(d.begin(), d.end());
    p.overlay.insert(p.overlay.end(), blob.begin(), blob.end());
    p.envelope = rt::encode_snapshot_envelope(regtest_genesis_key(), p.image);
    return p;
}

// Which of `all` (from 1) is on the disk at `path`, image and overlay whole, the overlay under either name; 0: none.
std::size_t pair_at(const std::string& path, const std::vector<PairBytes>& all) {
    std::vector<std::uint8_t> file, image;
    std::string               why;
    if (!rt::read_snapshot_file(path, file, why)) return 0;
    if (!rt::decode_snapshot_envelope(file, regtest_genesis_key(), image, why)) return 0;
    const rt::SnapshotOverlay at = rt::snapshot_overlay_of(path, rt::snapshot_image_digest(image));
    if (at != rt::SnapshotOverlay::InPlace && at != rt::SnapshotOverlay::Waiting) return 0;
    const std::vector<std::uint8_t> overlay = read_file(
        at == rt::SnapshotOverlay::InPlace ? rt::snapshot_overlay_path(path) : rt::snapshot_overlay_next_path(path));
    for (std::size_t i = 0; i < all.size(); ++i)
        if (all[i].image == image && all[i].overlay == overlay) return i + 1;
    return 0;
}

// A save as the node makes one: first what an earlier save left open, then the pair. true: all of it was done.
// `unsynced` and `unread` as the node keeps them.
bool save_pair(const std::string& path, const PairBytes& p, ModelSys& sys, std::string& why, std::string& unsynced,
               bool& unread) {
    bool finished = false;
    return rt::settle_snapshot_pair(path, regtest_genesis_key(), finished, unread, why, unsynced, sys)
           && rt::write_snapshot_pair(path, regtest_genesis_key(), p.overlay, p.envelope, why, unsynced, sys)
                      == rt::SnapshotPairSave::Done;
}
bool save_pair(const std::string& path, const PairBytes& p, ModelSys& sys, std::string& why) {
    std::string unsynced;
    bool        unread = false;
    return save_pair(path, p, sys, why, unsynced, unread);
}

void forget(const std::string& path) {   // every name a save of `path` uses
    for (const char* s : {"", ".tmp", ".outset", ".outset.tmp", ".outset.next", ".outset.next.tmp", ".kept", ".kept.tmp"}) {
        std::error_code ec;
        std::filesystem::remove(path + s, ec);
    }
    rt::SyncedFileSys sys;   // and the parts, whatever lists them
    (void)rt::sweep_output_parts(path, {}, rt::SnapshotPairSave::Done, "", sys);
}

} // namespace

void test_the_pair_at_every_cut() {
    const std::string path = "snapres_kat_pair.snap", cut = "snapres_kat_paircut.snap";
    std::vector<PairBytes> all;
    for (std::size_t n = 1; n <= 4; ++n) all.push_back(pair_bytes(n));   // 1: on the disk; 2 to 4: the three saves below

    {   // One process saves 2 and 3 in a row and ends before its call k; the next one saves 4 (its start makes the same
        // last step first, with the same calls) and ends before its call j. After each end: a pair no older than the
        // last save that was through.
        bool        kill = true, power = true, through = false;
        std::size_t k = 0, states = 0;
        std::string at;   // the first point with no whole pair
        for (; !through && kill && power; ++k) {
            bool through2 = false;
            for (std::size_t j = 0; !through2 && kill && power; ++j) {
                forget(path);
                ModelSys sys;
                sys.had(path, all[0].envelope);
                sys.had(rt::snapshot_overlay_path(path), all[0].overlay);
                std::size_t least = 1;
                std::string why;
                const auto  judge = [&](const char* who) {
                    const auto good = [&](const std::string& p) { return pair_at(p, all) >= least; };
                    kill  = good(path);
                    power = sys.every_power_cut(path, cut, [&] { return good(cut); });
                    ++states;
                    if (at.empty() && !(kill && power))
                        at = std::string(who) + " process, k=" + std::to_string(k) + " j=" + std::to_string(j)
                             + (kill ? ", power cut" : ", kill") + " after: " + joined(sys.calls);
                };
                sys.cut_at = k;
                try {
                    if (save_pair(path, all[1], sys, why)) least = 2;
                    if (save_pair(path, all[2], sys, why)) least = 3;
                    through = true;
                } catch (const CutHere&) {
                }
                judge("the first");
                if (!kill || !power) break;
                sys.cut_at = sys.calls.size() + j;
                try {
                    if (save_pair(path, all[3], sys, why)) least = 4;
                    through2 = true;
                } catch (const CutHere&) {
                }
                judge("the next");
            }
        }
        kat::checkf(through && kill, "pair: a kill before any call of two saves in a row and of the next process's save "
                    "leaves one whole pair (%llu states) %s", (unsigned long long)states, at.c_str());
        kat::checkf(through && power, "pair: so does a power cut, whatever it keeps of the names not yet synced "
                    "(%llu states) %s", (unsigned long long)states, at.c_str());
    }
    {   // each call of a save failing in turn: the pair stays whole, and the next save goes through
        bool        whole = true, next = true, through = false;
        std::size_t n = 0;
        std::string at;
        for (; !through && whole && next; ++n) {
            forget(path);
            ModelSys sys;
            sys.had(path, all[0].envelope);
            sys.had(rt::snapshot_overlay_path(path), all[0].overlay);
            sys.fail_at = n;
            std::string why;
            through = save_pair(path, all[1], sys, why) && sys.calls.size() <= n;   // past the last call: nothing failed
            whole   = pair_at(path, all) >= 1 && sys.every_power_cut(path, cut, [&] { return pair_at(cut, all) >= 1; });
            sys.fail_at = ModelSys::kNever;
            next = save_pair(path, all[2], sys, why) && pair_at(path, all) == 3
                   && !std::filesystem::exists(rt::snapshot_overlay_next_path(path));
            if (!whole || !next) at = "call " + std::to_string(n) + ": " + why;
        }
        kat::checkf(through && whole, "pair: a failed call anywhere in a save leaves one whole pair (%llu calls) %s",
                    (unsigned long long)n, at.c_str());
        kat::checkf(through && next, "pair: and the next save goes through and leaves its own pair, nothing waiting (%s)",
                    at.c_str());
    }
    const auto lay_the_first = [&](ModelSys& sys) {
        forget(path);
        sys.had(path, all[0].envelope);
        sys.had(rt::snapshot_overlay_path(path), all[0].overlay);
    };
    {   // a last step that cannot be made: the save writes nothing over the only overlay the image has
        forget(path);
        ModelSys sys;
        sys.had(path, all[1].envelope);
        sys.had(rt::snapshot_overlay_path(path), all[0].overlay);
        sys.had(rt::snapshot_overlay_next_path(path), all[1].overlay);
        sys.fail = "rename";
        std::string why;
        const bool  saved   = save_pair(path, all[2], sys, why);
        const bool  no_open = std::count(sys.calls.begin(), sys.calls.end(), std::string("open")) == 0;
        kat::checkf(!saved && no_open && pair_at(path, all) == 2 && !why.empty(),
                    "pair: while the last step cannot be made a save writes nothing and says so (%s)", why.c_str());
    }
    {   // A directory whose sync fails ONCE, at any of them, and then a cut before any call: the rule above holds. The
        // failure is in the two saves of one process, or in the save of the next one after a cut of the first.
        bool        kill = true, power = true;
        std::size_t states = 0, syncs = 0;   // the syncs that failed in turn
        std::string at;
        for (const bool in_first : {true, false}) {
            bool met = true;
            for (std::size_t d = 0; met && kill && power; ++d) {
                met = false;
                bool through = false;
                for (std::size_t k = 0; !through && kill && power; ++k) {
                    bool through2 = false;
                    for (std::size_t j = 0; !through2 && kill && power; ++j) {
                        ModelSys sys;
                        lay_the_first(sys);
                        std::size_t least = 1;
                        std::string why;
                        if (in_first) sys.fail_dir = d;
                        sys.cut_at = k;
                        try {
                            if (save_pair(path, all[1], sys, why)) least = 2;
                            if (save_pair(path, all[2], sys, why)) least = 3;
                            through = true;
                        } catch (const CutHere&) {
                        }
                        through2 = in_first;
                        if (!in_first) {
                            sys.fail_dir = sys.dirs + d;
                            sys.cut_at   = sys.calls.size() + j;
                            try {
                                if (save_pair(path, all[3], sys, why)) least = 4;
                                through2 = true;
                            } catch (const CutHere&) {
                            }
                        }
                        met = met || sys.dirs > sys.fail_dir;
                        const auto good = [&](const std::string& p) { return pair_at(p, all) >= least; };
                        kill  = good(path);
                        power = sys.every_power_cut(path, cut, [&] { return good(cut); });
                        ++states;
                        if (!kill || !power)
                            at = "sync " + std::to_string(d) + (in_first ? " of the first" : " of the next")
                                 + " process, k=" + std::to_string(k) + " j=" + std::to_string(j)
                                 + (kill ? ", power cut" : ", kill") + " after: " + joined(sys.calls);
                    }
                }
                if (met) ++syncs;
            }
        }
        kat::checkf(syncs > 1 && kill && power,
                    "pair: a directory whose sync fails once keeps one whole pair at every kill and power cut "
                    "(%llu syncs, %llu states) %s", (unsigned long long)syncs, (unsigned long long)states, at.c_str());
    }
    {   // A directory whose sync fails EVERY time: the saves go through, and a kill before any call leaves a whole pair,
        // from which the next process's save goes through too.
        bool        kill = true, next = true, through = false;
        std::size_t k = 0;
        std::string unsynced, at;
        for (; !through && kill && next; ++k) {
            ModelSys sys;
            lay_the_first(sys);
            sys.fail   = "dir";
            sys.cut_at = k;
            std::size_t least = 1;
            std::string why;
            bool        unread = false;
            try {
                if (save_pair(path, all[1], sys, why, unsynced, unread)) least = 2;
                if (save_pair(path, all[2], sys, why, unsynced, unread)) least = 3;
                through = true;
            } catch (const CutHere&) {
            }
            kill       = pair_at(path, all) >= least && (!through || least == 3);
            sys.cut_at = ModelSys::kNever;
            next       = save_pair(path, all[3], sys, why) && pair_at(path, all) == 4
                   && !std::filesystem::exists(rt::snapshot_overlay_next_path(path));
            if (!kill || !next) at = "k=" + std::to_string(k) + " " + why + " after: " + joined(sys.calls);
        }
        kat::checkf(through && kill, "pair: a directory whose sync fails every time gets its saves, whole after a kill "
                    "before any call (%llu points) %s", (unsigned long long)k, at.c_str());
        kat::checkf(through && next, "pair: and the next process's save goes through there too, nothing waiting (%s)",
                    at.c_str());
        rt::SnapshotUnsyncedLine said;
        const std::string        nothing = said.once(""), line = said.once(unsynced), again = said.once(unsynced);
        kat::checkf(nothing.empty() && again.empty() && line.find("cannot sync the directory of " + path) != std::string::npos
                            && line.find("a power cut may cost the snapshot") != std::string::npos,
                    "pair: the log's line says once what is missing (%s)", line.c_str());
    }
    {   // The room. A new image that finds none leaves the old pair, says what a save needs, and its overlay gives its
        // room back, unless that overlay is the only one the image on the disk has.
        for (const bool same_image : {false, true}) {
            std::size_t second_write = 0;
            for (const bool full : {false, true}) {
                forget(path);
                ModelSys sys;
                sys.had(path, all[same_image ? 1 : 0].envelope);
                sys.had(rt::snapshot_overlay_path(path), all[0].overlay);
                if (full) {
                    sys.fail_at  = second_write;
                    sys.fail_err = ENOSPC;
                }
                std::string why;
                const bool  saved = save_pair(path, all[1], sys, why);
                if (!full) {   // where the image's write stands in a save
                    const auto first = std::find(sys.calls.begin(), sys.calls.end(), std::string("write"));
                    const auto image = first == sys.calls.end() ? first
                                                                : std::find(first + 1, sys.calls.end(), std::string("write"));
                    second_write     = static_cast<std::size_t>(image - sys.calls.begin());
                    continue;
                }
                kat::checkf(!saved && why.find("short write on " + path) == 0
                                    && why.find("room for a second image and a second overlay") != std::string::npos,
                            "room: a save with no room for the new image says what it needs (%s)", why.c_str());
                kat::checkf(pair_at(path, all) == (same_image ? 2u : 1u)
                                    && std::filesystem::exists(rt::snapshot_overlay_next_path(path)) == same_image,
                            "room: a whole pair is left, and the new overlay %s",
                            same_image ? "stays: it is the only one of the image on the disk" : "gives its room back");
            }
        }
        ModelSys sys;   // an overlay left by a save that was cut before its switch
        lay_the_first(sys);
        sys.had(rt::snapshot_overlay_next_path(path), all[1].overlay);
        sys.fail = "open";
        std::string why;
        const bool  saved = save_pair(path, all[2], sys, why);
        kat::checkf(!saved && pair_at(path, all) == 1 && !std::filesystem::exists(rt::snapshot_overlay_next_path(path)),
                    "room: an overlay that belongs to no image is taken away before a new one is written (%s)", why.c_str());
    }
#if !defined(_WIN32)
    const std::string in_place = rt::snapshot_overlay_path(path), waits = rt::snapshot_overlay_next_path(path);
    const auto shut = [](const std::string& name) {   // a name that cannot be read now: a link to itself
        std::error_code ec;
        std::filesystem::create_symlink(name, name, ec);
        return !ec;
    };
    const auto is = [](const std::string& name, std::filesystem::file_type t) {   // the name itself, no link followed
        std::error_code ec;
        return std::filesystem::symlink_status(name, ec).type() == t;
    };
    constexpr auto kLink = std::filesystem::file_type::symlink, kNothing = std::filesystem::file_type::not_found;
    for (const bool image : {true, false}) {   // The image cannot be read now, or neither of the two overlays can: one
        // save writes nothing, the next one goes on.
        forget(path);
        ModelSys sys;
        bool     laid = true;
        if (image) {
            laid = shut(path);
            sys.had(in_place, all[0].overlay);
            sys.had(waits, all[1].overlay);
        } else {
            sys.had(path, all[1].envelope);
            laid = shut(in_place) && shut(waits);
        }
        const bool  may_be = laid && rt::snapshot_pair_on_disk(path, regtest_genesis_key());
        std::string why, unsynced;
        bool        unread  = false;
        const bool  first   = save_pair(path, all[2], sys, why, unsynced, unread);
        const bool  no_open = std::count(sys.calls.begin(), sys.calls.end(), std::string("open")) == 0;
        kat::checkf(may_be && !first && no_open && unread && is(image ? path : waits, kLink)
                            && why.find("may be the only overlay of the image") != std::string::npos,
                    "unread: while the %s cannot be read a save writes nothing over it and says so (%s)",
                    image ? "image" : "two overlays", why.c_str());
        const bool second = save_pair(path, all[2], sys, why, unsynced, unread);
        kat::checkf(second && pair_at(path, all) == 3 && is(waits, kNothing),
                    "unread: what cannot be read at the next save either is written anew (%s)", why.c_str());
    }
    for (const bool image : {true, false}) {   // The same, but the second look, made at once, can read them: that save is
        // made, after the last step that waited.
        forget(path);
        ModelSys sys;
        bool     laid = true;
        if (image) {
            laid = shut(path);
            sys.had(in_place, all[0].overlay);
            sys.had(waits, all[1].overlay);
        } else {
            sys.had(path, all[1].envelope);
            laid = shut(in_place) && shut(waits);
        }
        sys.meanwhile = [&] {
            if (image) {
                std::remove(path.c_str());
                sys.had(path, all[1].envelope);
                return;
            }
            std::remove(in_place.c_str());
            std::remove(waits.c_str());
            sys.had(in_place, all[0].overlay);
            sys.had(waits, all[1].overlay);
        };
        std::string why, unsynced;
        bool        finished = false, unread = false;
        const bool  settled  = rt::settle_snapshot_pair(path, regtest_genesis_key(), finished, unread, why, unsynced, sys);
        kat::checkf(laid && settled && finished && !unread && sys.looks_again == 1 && pair_at(path, all) == 2
                            && is(waits, kNothing),
                    "unread: one failed read of the %s costs no save: the second look is made at once (%s)",
                    image ? "image" : "two overlays", why.c_str());
    }
    for (const bool waiting : {true, false}) {   // One overlay cannot be read now and the other was read and is not the
        // image's. The one that waits is then finished, never taken away; the one in place stays and the other one goes.
        forget(path);
        ModelSys sys;
        sys.had(path, all[1].envelope);
        sys.had(waiting ? in_place : waits, all[0].overlay);
        const bool  laid = shut(waiting ? waits : in_place);
        std::string why, unsynced;
        bool        finished = false, unread = false;
        const bool  settled  = rt::settle_snapshot_pair(path, regtest_genesis_key(), finished, unread, why, unsynced, sys);
        kat::checkf(laid && settled && finished == waiting && !unread && is(in_place, kLink) && is(waits, kNothing),
                    "unread: an overlay that cannot be read %s (%s)",
                    waiting ? "and waits is finished when the one in place is not the image's, and is not taken away"
                            : "and is in place stays, and the one that waits and is not the image's goes",
                    why.c_str());
        const bool saved = rt::write_snapshot_pair(path, regtest_genesis_key(), all[2].overlay, all[2].envelope, why,
                                                   unsynced, sys) == rt::SnapshotPairSave::Done;
        kat::checkf(settled && saved && pair_at(path, all) == 3 && is(waits, kNothing),
                    "unread: and that save is not refused (%s)", why.c_str());
    }
#endif
    forget(path);
    forget(cut);
}

void test_node_pair_on_the_disk() {
    namespace fs = std::filesystem;
    const std::string path = "snapres_kat_nodepair.snap";
    const std::string overlay = rt::snapshot_overlay_path(path), next = rt::snapshot_overlay_next_path(path);
    GenesisChain              src;
    std::vector<std::uint8_t> image;
    std::string               why;
    if (!src.idx.save_snapshot(image, why)) {
        kat::checkf(false, "nodepair: the fixture could not be snapshotted (%s)", why.c_str());
        return;
    }
    const auto resumed = [&](const std::vector<std::string>& log) {
        return log_has(log, "[snapshot] RESUMED") && log_has(log, "ring resolution intact");
    };
    // the disk after a save cut between the switch and its last step; the old overlay: one bound to another image
    const auto cut_after_the_switch = [&]() -> std::vector<std::uint8_t> {
        forget(path);
        if (!write_pair(path, src, image)) return {};
        const std::vector<std::uint8_t> good = read_file(overlay);
        std::vector<std::uint8_t>       old  = good;
        if (!old.empty()) old[0] ^= 0x01;
        return write_file(next, good) && write_file(overlay, old) ? good : std::vector<std::uint8_t>{};
    };
    {   // (1) the start makes the last step and resumes
        const std::vector<std::uint8_t> good = cut_after_the_switch();
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        const bool     started = node.start(start_why);
        const std::vector<std::string> log = node.take_log();
        kat::checkf(started && !good.empty() && resumed(log) && log_has(log, "finished the last step"),
                    "nodepair: a start after a save cut behind its switch resumes the new image with its overlay (%s)",
                    start_why.c_str());
        kat::check(read_file(overlay) == good && !fs::exists(next), "nodepair: and the overlay has its own name now");
        node.stop();
        const rt::NativeNode::SnapshotStats st = node.snapshot_stats();
        kat::checkf(st.ok == 1 && st.failed == 0 && st.off_loop == 0,
                    "nodepair: the clean stop's save runs on the snapshot's own loop (ok %llu, failed %llu, off the loop %llu)",
                    (unsigned long long)st.ok, (unsigned long long)st.failed, (unsigned long long)st.off_loop);
    }
    {   // (2) the last step cannot be made (a directory stands under the overlay's name): the start takes the pair as it
        // is, the stop writes nothing over it, and once the way is free the next start makes the step
        const std::vector<std::uint8_t> good = cut_after_the_switch();
        const std::vector<std::uint8_t> file = read_file(path);
        std::error_code ec;
        fs::remove(overlay, ec);
        fs::create_directory(overlay, ec);
        {
            rt::NativeNode node(node_cfg(path));
            std::string    start_why;
            const bool     started = node.start(start_why);
            const std::vector<std::string> log = node.take_log();
            kat::checkf(started && resumed(log) && log_has(log, "takes the overlay where it is"),
                        "nodepair: a last step that cannot be made does not cost the resume (%s)", start_why.c_str());
            node.stop();
            const rt::NativeNode::SnapshotStats st = node.snapshot_stats();
            kat::checkf(st.ok == 0 && st.failed == 1 && st.last_failure.find("cannot rename") != std::string::npos
                                && read_file(path) == file && read_file(next) == good,
                        "nodepair: the stop writes nothing over that pair and says why (%s)", st.last_failure.c_str());
        }
        fs::remove(overlay, ec);
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        const bool     started = node.start(start_why);
        kat::checkf(started && resumed(node.take_log()) && read_file(overlay) == good && !fs::exists(next),
                    "nodepair: the next start makes the step and resumes (%s)", start_why.c_str());
        node.stop();
    }
    {   // (3) a save finds the last step open: it makes it before it writes (here the new overlay cannot be written)
        forget(path);
        const bool laid = write_pair(path, src, image);
        const std::vector<std::uint8_t> good = read_file(overlay), file = read_file(path);
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        const bool     started = node.start(start_why);
        std::error_code ec;
        fs::rename(overlay, next, ec);
        fs::create_directory(next + ".tmp", ec);
        node.stop();
        const rt::NativeNode::SnapshotStats st = node.snapshot_stats();
        kat::checkf(laid && started && read_file(overlay) == good && !fs::exists(next) && read_file(path) == file,
                    "nodepair: a save makes the open last step before it writes; its own failure leaves that pair (%s)",
                    st.last_failure.c_str());
        kat::checkf(st.ok == 0 && st.failed == 1 && st.last_failure.find("cannot open") != std::string::npos,
                    "nodepair: and that failure is counted and named (%s)", st.last_failure.c_str());
    }
    {   // (4) saves asked for at once run one after the other on the snapshot's loop, the clean stop's last
        forget(path);
        const bool laid = write_pair(path, src, image);
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        const bool     started = node.start(start_why);
        bool           first = false, second = false;
        std::thread    a([&] { first = node.save_snapshot_now("asked for at once"); });
        std::thread    b([&] { second = node.save_snapshot_now("asked for at once"); });
        a.join();
        b.join();
        node.stop();
        const rt::NativeNode::SnapshotStats st = node.snapshot_stats();
        kat::checkf(laid && started && first && second && st.ok == 3 && st.failed == 0 && st.off_loop == 0,
                    "nodepair: two saves asked for at once and the clean stop's: three on the snapshot's loop (ok %llu, "
                    "failed %llu, off the loop %llu)", (unsigned long long)st.ok, (unsigned long long)st.failed,
                    (unsigned long long)st.off_loop);
        kat::check(!node.save_snapshot_now("after the stop"), "nodepair: after the stop no save runs, and the caller is told");
        rt::NativeNode again(node_cfg(path));
        kat::check(again.start(start_why) && resumed(again.take_log()) && !fs::exists(next),
                   "nodepair: what they left resumes, nothing waiting");
        again.stop();
    }
    // (5) an index whose output set is not at its tip has only an image to save: it is written where there is no pair
    // and never over one
    for (const bool pair : {true, false}) {
        forget(path);
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        const bool     started = node.start(start_why);                      // nothing on the disk: the boot path
        const bool     loaded  = node.index().load_snapshot(image, why);     // the index moves, the output set does not
        GenesisChain              older(kChainHeight - 1);
        std::vector<std::uint8_t> older_image;
        const bool laid = !pair || (older.idx.save_snapshot(older_image, why) && write_pair(path, older, older_image));
        const std::vector<std::uint8_t> file = read_file(path), ovl = read_file(overlay);
        node.stop();
        const rt::NativeNode::SnapshotStats st = node.snapshot_stats();
        if (pair)
            kat::checkf(started && loaded && laid && st.ok == 0 && st.failed == 1 && read_file(path) == file
                                && read_file(overlay) == ovl,
                        "nodepair: an image alone does not take the place of a pair (%s)", st.last_failure.c_str());
        else
            kat::checkf(started && loaded && st.ok == 1 && st.failed == 0 && fs::exists(path) && !fs::exists(overlay),
                        "nodepair: with no pair on the disk the image alone is written, as before (%s)",
                        st.last_failure.c_str());
    }
    forget(path);
    {   // (6) a directory that can be written and not read, so its sync fails every time: the saves go on and the log
        // says once what is missing. A user who reads every directory syncs this one: then nothing is said.
        const std::string dir = "snapres_kat_shut", in = dir + "/node.snap";
        std::error_code   ec;
        fs::remove_all(dir, ec);
        fs::create_directory(dir, ec);
        const bool     laid = write_pair(in, src, image);
        rt::NativeNode node(node_cfg(in));
        std::string    start_why;
        const bool     started = node.start(start_why);
        fs::permissions(dir, fs::perms::owner_write | fs::perms::owner_exec, ec);
        std::error_code                  shut;
        const fs::directory_iterator     look(dir, shut);
        const bool first = node.save_snapshot_now("in a shut directory"), second = node.save_snapshot_now("and once more");
        node.stop();
        fs::permissions(dir, fs::perms::owner_all, ec);
        std::size_t said = 0;
        for (const std::string& l : node.take_log())
            if (l.find("a power cut may cost the snapshot") != std::string::npos) ++said;
        const rt::NativeNode::SnapshotStats st = node.snapshot_stats();
        kat::checkf(laid && started && first && second && st.ok == 3 && st.failed == 0 && said == (shut ? 1u : 0u),
                    "nodepair: a directory that cannot be synced gets its saves, and the log says so once (ok %llu, failed "
                    "%llu, said %llu; %s)", (unsigned long long)st.ok, (unsigned long long)st.failed,
                    (unsigned long long)said, shut ? "shut" : "this user reads every directory");
        rt::NativeNode again(node_cfg(in));
        kat::check(again.start(start_why) && resumed(again.take_log()), "nodepair: what they left there resumes");
        again.stop();
        fs::remove_all(dir, ec);
    }
}

void test_node_calls_before_it_writes_a_snapshot() {
    const std::string path = "snapres_kat_before.snap";
    const std::string overlay = rt::snapshot_overlay_path(path);
    GenesisChain              src, older(kChainHeight - 1);
    std::vector<std::uint8_t> image, older_image;
    std::string               why;
    if (!src.idx.save_snapshot(image, why) || !older.idx.save_snapshot(older_image, why)) {
        kat::checkf(false, "beforesnap: the fixtures could not be snapshotted (%s)", why.c_str());
        return;
    }
    {   // (1) between the capture and the files. At the call the index moves and the output set does not: a capture made
        // later would hold no pair. Nothing stands on the disk then, so a file written earlier would be seen.
        forget(path);
        const bool laid = write_pair(path, older, older_image);
        int             calls = 0;
        bool            its_index = false, none_yet = false, moved = false;
        std::thread::id on, connects;
        rt::NativeNode* self = nullptr;
        rt::NativeNodeConfig c = node_cfg(path);
        // the start loads the snapshot on the loop that connects blocks: the first row it reports tells that thread
        c.row_sink = [&connects](const native::ConsensusState&, const native::ChainRow&, bool) {
            if (connects == std::thread::id{}) connects = std::this_thread::get_id();
        };
        c.before_snapshot = [&](const native::ChainIndex& ix) {
            ++calls;
            on = std::this_thread::get_id();
            its_index = &ix == &self->index();
            none_yet = true;
            for (const char* s : {"", ".tmp", ".outset", ".outset.tmp", ".outset.next", ".outset.next.tmp"})
                none_yet = none_yet && !std::filesystem::exists(path + s);
            std::string w;
            moved = self->index().load_snapshot(image, w);
        };
        rt::NativeNode node(c);
        self = &node;
        std::string start_why;
        const bool  started = node.start(start_why);
        forget(path);
        node.stop();
        const rt::NativeNode::SnapshotStats st = node.snapshot_stats();
        kat::checkf(laid && started && calls == 1 && its_index && none_yet && moved,
                    "beforesnap: a save calls once, with the node's index, before any file of it is there (%d calls; %s)",
                    calls, start_why.c_str());
        kat::check(on != std::thread::id{} && on != std::this_thread::get_id() && connects != std::thread::id{} && on != connects,
                   "beforesnap: neither the stop's thread nor the one that connects blocks makes the call");
        rt::NativeNode again(node_cfg(path));
        const bool     resumed = again.start(start_why) && log_has(again.take_log(), "[snapshot] RESUMED");
        const auto     tip = again.index().tip();
        kat::checkf(st.ok == 1 && st.failed == 0 && std::filesystem::exists(overlay) && resumed && tip
                            && tip->height == kChainHeight - 1,
                    "beforesnap: and writes the pair it captured before the call (ok %llu, failed %llu; %s)",
                    (unsigned long long)st.ok, (unsigned long long)st.failed, st.last_failure.c_str());
        again.stop();
    }
    {   // (2) what the call throws is said; the snapshot is written all the same
        forget(path);
        const bool laid = write_pair(path, src, image);
        rt::NativeNodeConfig c = node_cfg(path);
        c.before_snapshot = [](const native::ChainIndex&) { throw std::runtime_error("no room for it"); };
        rt::NativeNode node(c);
        std::string    start_why;
        const bool     started = node.start(start_why);
        forget(path);
        node.stop();
        const rt::NativeNode::SnapshotStats st = node.snapshot_stats();
        kat::checkf(laid && started && st.ok == 1 && st.failed == 0 && std::filesystem::exists(path)
                            && std::filesystem::exists(overlay),
                    "beforesnap: a call that throws does not cost the snapshot (ok %llu, failed %llu; %s)",
                    (unsigned long long)st.ok, (unsigned long long)st.failed, st.last_failure.c_str());
        kat::check(log_has(node.take_log(), "what goes to the disk before it FAILED: no room for it"),
                   "beforesnap: and the log says what it threw");
    }
    {   // (3) an index whose output set is not at its tip has an image alone to save: that one resumes nothing
        forget(path);
        int calls = 0;
        rt::NativeNodeConfig c = node_cfg(path);
        c.before_snapshot = [&calls](const native::ChainIndex&) { ++calls; };
        rt::NativeNode node(c);
        std::string    start_why;
        const bool     started = node.start(start_why);
        const bool     loaded  = node.index().load_snapshot(image, why);
        node.stop();
        const rt::NativeNode::SnapshotStats st = node.snapshot_stats();
        kat::checkf(started && loaded && st.ok == 1 && !std::filesystem::exists(overlay) && calls == 0,
                    "beforesnap: an image without its overlay asks for nothing (%d calls, ok %llu)", calls,
                    (unsigned long long)st.ok);
    }
    forget(path);
}

// ===========================================================================
// K. A START'S ASK FOR ONE BLOCK, on the whole node
// ===========================================================================
void test_node_block_ask() {
    GenesisChain              src;
    std::vector<std::uint8_t> image;
    std::string               why;
    const std::string         path = "snapres_kat_ask.snap";
    if (!src.idx.save_snapshot(image, why) || !write_pair(path, src, image)) {
        kat::checkf(false, "ask: the KAT writes its snapshot (%s)", why.c_str());
        return;
    }
    rt::NativeNodeConfig c = node_cfg(path);
    c.anchor_confirm.peers       = 1;
    c.anchor_confirm.per_peer_ms = 100;
    c.anchor_confirm.timeout_ms  = 500;
    {
        rt::NativeNode node(c);
        kat::check(node.poll_block_ask().state == rt::BlockAskState::NoAnswer,
                   "ask: a node that is not running answers nothing, at once");
        std::string start_why;
        const bool  started = node.start(start_why);
        kat::checkf(started, "ask: the node starts (%s)", start_why.c_str());
        if (started) {
            kat::check(node.poll_block_ask().state == rt::BlockAskState::NoAnswer, "ask: no ask begun, no answer");
            node.begin_block_ask(1, src.ids.front());
            rt::BlockAsk a = node.poll_block_ask();
            for (int i = 0; i < 100 && a.state == rt::BlockAskState::Pending; ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                a = node.poll_block_ask();
            }
            kat::checkf(a.state == rt::BlockAskState::NoAnswer && a.asked == 0,
                        "ask: with no peer to ask it ends without an answer, by its own bound (state %d, asked %llu)",
                        static_cast<int>(a.state), (unsigned long long)a.asked);
            node.begin_block_ask(1, src.ids.front());
            node.end_block_ask();
            kat::check(node.poll_block_ask().state == rt::BlockAskState::NoAnswer,
                       "ask: an ask that its caller ended is over at once, with no bound to wait for");
            const rt::NodeStatus st = node.status();
            kat::check(st.boot.booted && st.boot.anchor.state == rt::AnchorConfirmState::Disarmed
                           && node.index().tip() && node.index().tip()->id == src.tip_id(),
                       "ask: the rows, the boot and gate 4 stay as they were");
            kat::check(log_has(node.take_log(), "[start] asking the Monero peers for block"), "ask: the node's log says what it asks");
        }
        node.stop();
    }
    std::remove(path.c_str());
    std::remove((path + ".outset").c_str());
}

// ===========================================================================
// L. AN OUTPUT SET THAT IS LEFT BEHIND THE CHAIN
// ===========================================================================
void test_node_output_set_left_behind() {
    GenesisChain              src;
    std::vector<std::uint8_t> image;
    std::string               why;
    if (!src.idx.save_snapshot(image, why)) {
        kat::checkf(false, "behind: the fixture could not be snapshotted (%s)", why.c_str());
        return;
    }
    const std::string path = "snapres_kat_behind.snap";
    for (const bool gives_back : {false, true}) {
        forget(path);
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        const bool     started = node.start(start_why);                    // nothing on the disk: the set is empty
        const bool     loaded  = node.index().load_snapshot(image, why);   // the index moves, the output set does not
        const bool     before  = node.status().rings_resolve;
        (void)node.take_log();
        // Two blocks more: over the tip, or over its parent, so that the tip leaves the chain.
        const std::uint64_t at   = gives_back ? kChainHeight : kChainHeight + 1;
        Hash                prev = src.ids[static_cast<std::size_t>(at - 2)];
        bool                gone = true;
        for (std::uint64_t h = at; h < at + 2; ++h) {
            const std::uint64_t agc = agc_at(h - 1 <= kChainHeight ? src.idx : node.index(), h - 1);
            const BlockEntry    e   = make_block(kRegMajor, kRegMajor, /*timestamp=*/120 * h, prev,
                                                 static_cast<std::uint32_t>(h * 31), h, base_at(agc), gives_back ? 1 : 0);
            const OfferResult   r   = node.index().offer_block(nullptr, e, /*own_mined=*/true);
            gone = gone && r.outcome != OfferOutcome::Rejected;
            prev = id_of(e);
        }
        const auto tip = node.index().tip();
        kat::checkf(started && loaded && before && gone && tip && tip->height == at + 1 && tip->id == prev,
                    "behind: the fixture: the index follows both blocks (%s%s)", start_why.c_str(), why.c_str());
        const std::string says = gives_back
            ? "the output set cannot give back the block at height " + std::to_string(at)
            : "the output set did not take the block at height " + std::to_string(at);
        std::size_t said = 0;
        bool        first = false;
        for (const std::string& l : node.take_log()) {
            if (l.find("[output-set] ALARM") == std::string::npos) continue;
            first = said++ == 0 && l.find(says) != std::string::npos;
        }
        kat::checkf(first && said == 1, "behind: the log says once that %s (said %llu)", says.c_str(),
                    (unsigned long long)said);
        kat::checkf(!node.status().rings_resolve, "behind: no ring is resolved against a set that %s",
                    gives_back ? "still holds a block the chain gave up" : "lacks a block of the chain");
        node.stop();
    }
    forget(path);
}

// ===========================================================================
// M. A START THAT FINDS NO MEMORY FOR ONE OF THE TWO FILES
// ===========================================================================
void test_node_no_memory_for_a_file() {
    GenesisChain              src;
    std::vector<std::uint8_t> image;
    std::string               why;
    if (!src.idx.save_snapshot(image, why)) {
        kat::checkf(false, "nomem: the fixture could not be snapshotted (%s)", why.c_str());
        return;
    }
    const std::string path = "snapres_kat_nomem.snap";
    // The file is made longer than anything else a start asks memory for: by the ids of one full chain entry.
    const std::size_t pad = native::MAX_CHAIN_ENTRY_IDS * sizeof(Hash);
    for (const bool overlay : {false, true}) {
        forget(path);
        const std::string name = overlay ? rt::snapshot_overlay_path(path) : path;
        bool              laid = write_pair(path, src, image);
        std::vector<std::uint8_t> file = read_file(name);
        file.resize(file.size() + pad);
        laid = laid && write_file(name, file);
        rt::NativeNode node(node_cfg(path));
        std::string    start_why;
        bool           started = false, threw = false;
        failing_alloc::arm(pad / 2);   // a file read piece by piece grows its room by doubling
        try {
            started = node.start(start_why);
        } catch (const std::exception& e) {
            threw     = true;
            start_why = e.what();
        }
        const bool failed = failing_alloc::disarm();
        const std::vector<std::string> log = node.take_log();
        kat::checkf(laid && failed && started && !threw && log_has(log, ("cannot take in the snapshot at " + path).c_str()),
                    "nomem: a start with no memory for the %s goes on and says so (threw %d, %s)",
                    overlay ? "overlay" : "image", threw ? 1 : 0, start_why.c_str());
        const rt::NodeStatus st = started ? node.status() : rt::NodeStatus{};
        kat::checkf(started && st.sync.header_frontier == 0 && !st.boot.booted && !log_has(log, "[snapshot] RESUMED"),
                    "nomem: and is on its boot path, with no memory for the %s (frontier %llu)",
                    overlay ? "overlay" : "image", (unsigned long long)st.sync.header_frontier);
        node.stop();
    }
    forget(path);
}

// ===========================================================================
// N. THE PARTS ON THE DISK (node/xmr_output_parts.hpp)
// ===========================================================================
namespace {

using PartRef = native::ChainOutputSet::PartRef;

constexpr std::uint64_t kRows = 4;   // the rows an index would keep, and the blocks of a part

Hash tagged(std::uint64_t h, std::uint8_t fork, std::uint8_t what) {
    Hash x{};
    for (std::size_t i = 0; i < 8; ++i) x[i] = static_cast<std::uint8_t>((h >> (8 * i)) & 0xff);
    x[8]  = fork;
    x[9]  = what;
    x[31] = 0x77;
    return x;
}

// A chain by the branch of each of its blocks, from height 1.
using Branches = std::vector<std::uint8_t>;

// A process that holds an output set and follows a chain, with the row store that tells what is final.
struct SetProcess {
    native::ChainOutputSet set{0};
    native::RowStore       rows;
    Branches               at;

    SetProcess() { rows.set_retention(kRows); }

    void push_row(std::uint64_t h) {
        ChainRow row;
        row.height = h;
        row.id     = tagged(h, at[static_cast<std::size_t>(h - 1)], 0);
        rows.push(row, false, Hash{});
    }
    // To the end of `to`: what differs leaves first. false: the set did not follow.
    bool follow(const Branches& to) {
        std::size_t common = 0;
        while (common < at.size() && common < to.size() && at[common] == to[common]) ++common;
        bool ok = at.empty() || common >= rows.final_height();   // no switch goes deeper
        while (at.size() > common) {
            native::BlockTxEvent ev;
            ev.kind   = native::BlockTxEvent::Kind::Disconnected;
            ev.height = at.size();
            ok = set.on_block_disconnected(ev) && ok;
            native::RowRecord gone;
            rows.pop(gone);
            at.pop_back();
        }
        while (at.size() < to.size()) {
            const std::uint8_t fork = to[at.size()];
            at.push_back(fork);
            const std::uint64_t h = at.size();
            native::BlockTxEvent ev;
            ev.height             = h;
            ev.block_id           = tagged(h, fork, 0);
            ev.first_output_index = set.frontier();
            for (std::uint8_t i = 1; i <= 2; ++i) {
                native::OutputRecord o;
                o.pubkey     = tagged(h, fork, i);
                o.commitment = tagged(h, fork, static_cast<std::uint8_t>(i + 2));
                o.height     = h;
                ev.outputs.push_back(o);
            }
            ev.key_images.push_back(tagged(h, fork, 5));
            ok = set.on_block_connected(ev) && ok;
            push_row(h);
        }
        return ok;
    }
};

// The image that goes with a chain: any bytes that tell it from another one.
std::vector<std::uint8_t> image_of(const Branches& c) {
    std::vector<std::uint8_t> image = genesis_blob();
    image.insert(image.end(), c.begin(), c.end());
    return image;
}
std::vector<std::uint8_t> bound_overlay(const std::vector<std::uint8_t>& image, const native::ChainOutputSet& set) {
    std::vector<std::uint8_t> ovl;
    std::string               why;
    if (!set.serialize_overlay(ovl, why)) return {};
    const Hash                d = rt::snapshot_image_digest(image);
    std::vector<std::uint8_t> out(d.begin(), d.end());
    out.insert(out.end(), ovl.begin(), ovl.end());
    return out;
}

// The set of the files at `path`, laid on the empty one `set` with its parts, and their image. false: `why`.
bool set_from(const std::string& path, native::ChainOutputSet& set, std::vector<std::uint8_t>& image, std::string& why) {
    std::vector<std::uint8_t> file;
    if (!rt::read_snapshot_file(path, file, why) || !rt::decode_snapshot_envelope(file, regtest_genesis_key(), image, why))
        return false;
    const rt::SnapshotOverlay at = rt::snapshot_overlay_of(path, rt::snapshot_image_digest(image));
    const std::vector<std::uint8_t> overlay = read_file(
        at == rt::SnapshotOverlay::Waiting ? rt::snapshot_overlay_next_path(path) : rt::snapshot_overlay_path(path));
    if (at == rt::SnapshotOverlay::None || overlay.size() < 32) { why = "no overlay of the image"; return false; }
    std::vector<PartRef> listed;
    if (!native::ChainOutputSet::overlay_parts(overlay.data() + 32, overlay.size() - 32, listed, why)) return false;
    std::vector<native::ChainOutputSet::ReadyPart> parts(listed.size());
    for (std::size_t i = 0; i < listed.size(); ++i)
        if (!rt::open_output_part(path, listed[i], parts[i], why)) return false;
    return set.load_overlay(overlay.data() + 32, overlay.size() - 32, parts, why);
}

// What a start at `path` takes in: the image's chain in `at` and the set under it with its parts. false: `why`.
bool start_from(const std::string& path, SetProcess& p, std::string& why) {
    std::vector<std::uint8_t> image;
    if (!set_from(path, p.set, image, why)) return false;
    p.at.assign(image.begin() + static_cast<std::ptrdiff_t>(genesis_blob().size()), image.end());
    for (std::uint64_t h = 1; h <= p.at.size(); ++h) p.push_row(h);
    p.rows.hold_final(p.set.parts_end_height());
    return true;
}

// The room a save of `p` takes with its parts, as the node counts it.
std::uint64_t room_of(const std::string& path, const SetProcess& p) {
    std::error_code      ec;
    const std::uintmax_t image = std::filesystem::file_size(path, ec);
    return p.set.overlay_room() + (ec ? 0 : static_cast<std::uint64_t>(image));
}

// A save as the node makes one: the last step of an earlier one, the parts that are due, the pair, the sweep. true:
// all of it was done.
bool save_with_parts(const std::string& path, SetProcess& p, ModelSys& sys, std::string& why) {
    std::string unsynced;
    bool        finished = false, unread = false;
    if (!rt::settle_snapshot_pair(path, regtest_genesis_key(), finished, unread, why, unsynced, sys)) return false;
    const rt::OutputPartsMade made = rt::write_due_parts(
        path,
        [&] { return p.rows.final_height(); },
        [&](std::uint64_t height, native::ChainOutputSet::PartDraft& d, std::string&) {
            return p.set.copy_part(height, kRows, d);
        },
        [&](native::ChainOutputSet::ReadyPart& part, std::string& w) { return p.set.take_part(part, w); },
        [&] { return room_of(path, p); }, sys);
    const std::vector<std::uint8_t> image = image_of(p.at);
    unsynced.clear();
    const rt::SnapshotPairSave saved = rt::write_snapshot_pair(
        path, regtest_genesis_key(), bound_overlay(image, p.set), rt::encode_snapshot_envelope(regtest_genesis_key(), image),
        why, unsynced, sys);
    (void)rt::sweep_output_parts(path, p.set.parts(), saved, unsynced, sys);
    if (!made.why.empty()) why = made.why;
    return made.why.empty() && saved == rt::SnapshotPairSave::Done;
}

// The names on the disk that begin as a part of the snapshot at `path` does.
std::vector<std::string> part_files(const std::string& path) {
    std::vector<std::string> out;
    std::error_code          ec;
    for (std::filesystem::directory_iterator it(".", ec), end; !ec && it != end; it.increment(ec)) {
        const std::string name = it->path().filename().string();
        if (starts_with(name, rt::output_part_prefix(path))) out.push_back(name);
    }
    std::sort(out.begin(), out.end());
    return out;
}
std::vector<std::string> listed_files(const std::string& path, const native::ChainOutputSet& set) {
    std::vector<std::string> out;
    for (const PartRef& r : set.parts()) out.push_back(rt::output_part_path(path, r));
    std::sort(out.begin(), out.end());
    return out;
}

} // namespace

void test_the_parts_at_every_cut() {
    const std::string path = "snapres_kat_parts.snap", cut = "snapres_kat_partscut.snap";
    // 1: on the disk, written by a build that made no parts, with two of them due. 2: three blocks more. 3: the deepest
    // switch from there, two parts more, the first of them over the fork point. 4: the next process, when it starts from
    // 3. 5: the next process, when it does not: another branch, so that the parts a cut save of 3 left are nobody's.
    std::vector<Branches> chain{Branches(11, 0), Branches(14, 0), Branches(11, 0), {}, Branches(11, 0)};
    chain[2].resize(20, 1);
    chain[3] = chain[2];
    chain[3].resize(23, 1);
    chain[4].resize(23, 2);
    std::vector<native::ChainOutputSet::bytes32> digest;   // of a set that walked each of them, all blocks in its heap
    bool walked = true;
    for (const Branches& c : chain) {
        SetProcess w;
        walked = w.follow(c) && walked;
        digest.push_back(w.set.set_digest());
    }
    SetProcess first;
    walked = first.follow(chain[0]) && walked;
    const std::vector<std::uint8_t> image0 = image_of(chain[0]), overlay0 = bound_overlay(image0, first.set),
                                    file0  = rt::encode_snapshot_envelope(regtest_genesis_key(), image0);
    const auto lay_the_first = [&](ModelSys& sys) {
        forget(path);
        sys.had(path, file0);
        sys.had(rt::snapshot_overlay_path(path), overlay0);
    };
    // Which of the five a start at `p` finds, whole; 0: it finds none.
    const auto found = [&](const std::string& p) -> std::size_t {
        SetProcess  s;
        std::string why;
        if (!start_from(p, s, why)) return 0;
        for (std::size_t i = 0; i < chain.size(); ++i)
            if (s.at == chain[i] && s.set.set_digest() == digest[i]) return i + 1;
        return 0;
    };
    {   // the saves themselves: what each leaves
        ModelSys sys;
        lay_the_first(sys);
        SetProcess  p;
        std::string why;
        bool ok = walked && start_from(path, p, why) && p.set.parts().empty();
        ok = ok && p.follow(chain[1]) && save_with_parts(path, p, sys, why) && p.set.parts().size() == 2 && found(path) == 2;
        ok = ok && p.follow(chain[2]) && save_with_parts(path, p, sys, why) && p.set.parts().size() == 4 && found(path) == 3;
        kat::checkf(ok && p.set.parts_end_height() == 16 && part_files(path) == listed_files(path, p.set),
                    "parts: a save from a file without parts makes the two that are due, one over the deepest switch two more; "
                    "a start finds each (%llu parts, found %llu: %s)", (unsigned long long)p.set.parts().size(),
                    (unsigned long long)found(path), why.c_str());
    }
    {   // One process saves 2 and 3 and ends before its call k; the next one starts from what is there, saves 4 or 5 and
        // ends before its call j. After each end: a whole set of files no older than the last save that was through.
        bool        kill = true, power = true, starts = true, clean = true, through = false;
        std::size_t k = 0, states = 0;
        std::string at;
        for (; !through && kill && power && starts; ++k) {
            bool through2 = false;
            for (std::size_t j = 0; !through2 && kill && power && starts; ++j) {
                ModelSys sys;
                lay_the_first(sys);
                std::size_t least = 1;
                std::string why;
                const auto  judge = [&](const char* who) {
                    kill  = found(path) >= least;
                    power = sys.every_power_cut(path, cut, [&] { return found(cut) >= least; });
                    ++states;
                    if (at.empty() && !(kill && power))
                        at = std::string(who) + " process, k=" + std::to_string(k) + " j=" + std::to_string(j)
                             + (kill ? ", power cut" : ", kill") + " after: " + joined(sys.calls);
                };
                {
                    SetProcess p;
                    starts     = start_from(path, p, why);
                    sys.cut_at = k;
                    try {
                        if (p.follow(chain[1]) && save_with_parts(path, p, sys, why)) least = 2;
                        if (p.follow(chain[2]) && save_with_parts(path, p, sys, why)) least = 3;
                        through = true;
                    } catch (const CutHere&) {
                    }
                }
                judge("the first");
                if (!kill || !power) break;
                SetProcess q;
                starts     = starts && start_from(path, q, why);
                sys.cut_at = sys.calls.size() + j;
                try {
                    const Branches& to = q.at == chain[2] ? chain[3] : chain[4];
                    if (starts && q.follow(to) && save_with_parts(path, q, sys, why)) least = 4;
                    through2 = true;
                    clean    = clean && part_files(path) == listed_files(path, q.set);
                } catch (const CutHere&) {
                }
                judge("the next");
            }
        }
        kat::checkf(through && kill && starts, "parts: a kill before any call of two saves that make parts, and of the next "
                    "process's save, leaves an image, its overlay and every part it lists (%llu states) %s",
                    (unsigned long long)states, at.c_str());
        kat::checkf(through && power, "parts: so does a power cut, whatever it keeps of the names not yet synced (%llu states) %s",
                    (unsigned long long)states, at.c_str());
        kat::checkf(through && clean, "parts: a save that is through leaves no part that its overlay does not list, wherever "
                    "the one before it was cut");
    }
    {   // each call of a save failing in turn: a whole set of files, and the next save goes through
        bool        whole = true, next = true, through = false;
        std::size_t n = 0;
        std::string at;
        for (; !through && whole && next; ++n) {
            ModelSys sys;
            lay_the_first(sys);
            SetProcess  p;
            std::string why;
            const bool  ready = start_from(path, p, why) && p.follow(chain[1]);
            sys.fail_at = n;
            through = save_with_parts(path, p, sys, why) && sys.calls.size() <= n;   // past the last call: nothing failed
            whole   = ready && found(path) >= 1 && sys.every_power_cut(path, cut, [&] { return found(cut) >= 1; });
            sys.fail_at = ModelSys::kNever;
            next = p.follow(chain[2]) && save_with_parts(path, p, sys, why) && found(path) == 3
                   && part_files(path) == listed_files(path, p.set);
            if (!whole || !next) at = "call " + std::to_string(n) + ": " + why;
        }
        kat::checkf(through && whole, "parts: a failed call anywhere in a save leaves a whole set of files (%llu calls) %s",
                    (unsigned long long)n, at.c_str());
        kat::checkf(through && next, "parts: and the next save goes through, with the parts the failed one could not make (%s)",
                    at.c_str());
    }
    {   // what no overlay lists: it goes behind a pair that is done and synced, and stays otherwise
        ModelSys sys;
        lay_the_first(sys);
        SetProcess  p;
        std::string why;
        const bool  saved = start_from(path, p, why) && p.follow(chain[1]) && save_with_parts(path, p, sys, why);
        const std::vector<std::string> own = listed_files(path, p.set);
        const std::string stray = rt::output_part_prefix(path) + "1-of-another-chain", half = own.empty() ? stray : own[0] + ".tmp";
        const bool  laid = write_file(stray, genesis_blob()) && write_file(half, genesis_blob());
        const bool  kept = rt::sweep_output_parts(path, p.set.parts(), rt::SnapshotPairSave::Failed, "", sys) == 0
                          && rt::sweep_output_parts(path, p.set.parts(), rt::SnapshotPairSave::LastStepOpen, "", sys) == 0
                          && rt::sweep_output_parts(path, p.set.parts(), rt::SnapshotPairSave::Done, "not synced", sys) == 0
                          && std::filesystem::exists(stray) && std::filesystem::exists(half);
        kat::checkf(saved && laid && kept, "parts: nothing is removed behind a pair that is not done or whose directory was not "
                    "synced: the older overlay may come back (%s)", why.c_str());
        const std::size_t gone = rt::sweep_output_parts(path, p.set.parts(), rt::SnapshotPairSave::Done, "", sys);
        kat::checkf(gone == 2 && part_files(path) == own && found(path) == 2,
                    "parts: behind one that is, every file of this name that its overlay does not list goes, and no other (%llu gone)",
                    (unsigned long long)gone);

        bool named = !own.empty();
        for (const std::string& f : own) {
            const std::string sha = sha256_hex(read_file(f));
            named = named && f.size() > sha.size() && f.compare(f.size() - sha.size(), sha.size(), sha) == 0;
        }
        kat::check(named, "parts: the name of each ends in the digest of its bytes");

        // a listed file that is gone is written again from what is served of it, unless that is damaged
        const auto served = p.set.served_parts();
        if (!own.empty()) std::remove(own[0].c_str());
        const rt::OutputPartsMade again = rt::write_gone_parts(path, served, sys);
        kat::checkf(again.parts == 1 && again.why.empty() && part_files(path) == own && found(path) == 2,
                    "parts: one whose file is gone is written again, and only that one (%llu written: %s)",
                    (unsigned long long)again.parts, again.why.c_str());
        auto spoiled = served;
        for (auto& [ref, bytes] : spoiled) {
            const auto keep = std::make_shared<std::vector<std::uint8_t>>(bytes.data.get(), bytes.data.get() + bytes.size);
            keep->back() ^= 0x01;
            bytes.data = std::shared_ptr<const std::uint8_t>(keep, keep->data());
        }
        if (!own.empty()) std::remove(own[0].c_str());
        const rt::OutputPartsMade worse = rt::write_gone_parts(path, spoiled, sys);
        kat::checkf(worse.parts == 0 && worse.why.find("is damaged") != std::string::npos && part_files(path).size() + 1 == own.size(),
                    "parts: what does not give the digest any more is not written (%s)", worse.why.c_str());
        (void)rt::write_gone_parts(path, served, sys);

        // a start over a part that is not what the overlay lists: named, and nothing is loaded
        const std::vector<std::uint8_t> good = own.empty() ? std::vector<std::uint8_t>{} : read_file(own[0]);
        const std::vector<std::uint8_t> other = own.size() < 2 ? std::vector<std::uint8_t>{} : read_file(own[1]);
        const auto told = [&](const char* what, const char* says) {
            SetProcess  s;
            std::string w;
            const bool  ok = start_from(path, s, w);
            kat::checkf(!own.empty() && !ok && w.find(says) != std::string::npos && w.find(own[0]) != std::string::npos
                            && s.set.overlay_block_count() == 0,
                        "parts: a part that is %s is named and nothing is loaded (%s)", what, w.c_str());
        };
        if (own.empty() || good.empty()) return;
        std::remove(own[0].c_str());
        told("missing", "cannot open the part");
        std::vector<std::uint8_t> bad(good.begin(), good.end() - 1);
        (void)write_file(own[0], bad);
        told("cut short", "cut short or damaged");
        bad = good;
        bad[bad.size() / 2] ^= 0x01;
        (void)write_file(own[0], bad);
        told("damaged by one bit", "cut short or damaged");
        (void)write_file(own[0], other);
        told("another part of the same set", "cut short or damaged");
        std::remove(own[0].c_str());
        std::error_code ec;
        std::filesystem::create_directory(own[0], ec);
        told("not a file that can be read", "cannot read the part");
        std::filesystem::remove(own[0], ec);
        kat::check(write_file(own[0], good) && found(path) == 2, "parts: with its own bytes back the set of files is whole again");
    }
    {   // the height is asked once, although it rises while the parts are written
        ModelSys sys;
        lay_the_first(sys);
        SetProcess  p;
        std::string why;
        const bool  ready = start_from(path, p, why) && p.follow(chain[1]);
        std::size_t asked = 0;
        const rt::OutputPartsMade made = rt::write_due_parts(
            path,
            [&]() -> std::uint64_t { return asked++ == 0 ? 2 * kRows : chain[1].size(); },   // two parts; then one more
            [&](std::uint64_t height, native::ChainOutputSet::PartDraft& d, std::string&) {
                return p.set.copy_part(height, kRows, d);
            },
            [&](native::ChainOutputSet::ReadyPart& part, std::string& w) { return p.set.take_part(part, w); },
            [&] { return room_of(path, p); }, sys);
        kat::checkf(ready && asked == 1 && made.parts == 2 && made.why.empty(),
                    "parts: how far the blocks are final is asked once a save (%llu times, %llu parts: %s)",
                    (unsigned long long)asked, (unsigned long long)made.parts, made.why.c_str());
    }
    for (const bool enough : {false, true}) {   // the room: one byte less than the parts and the pair take, or just that
        ModelSys sys;
        lay_the_first(sys);
        SetProcess  p;
        std::string why;
        const bool  ready = start_from(path, p, why) && p.follow(chain[1]);
        sys.free_room = room_of(path, p) - (enough ? 0 : 1);
        const bool  all = save_with_parts(path, p, sys, why);
        if (enough)
            kat::checkf(ready && all && p.set.parts().size() == 2 && found(path) == 2,
                        "room: a disk that can take the parts and the snapshot behind them gets both (%s)", why.c_str());
        else
            kat::checkf(ready && !all && why.find("the disk has room for ") == 0 && p.set.parts().empty()
                            && part_files(path).empty() && found(path) == 2,
                        "room: one that cannot gets no part, and the save writes every block as before (%s)", why.c_str());
    }
    {   // a directory that can never be synced
        ModelSys sys;
        lay_the_first(sys);
        SetProcess        p;
        std::string       why;
        const std::string stray = rt::output_part_prefix(path) + "1-of-another-chain";
        const bool        ready = start_from(path, p, why) && p.follow(chain[1]) && write_file(stray, genesis_blob());
        sys.fail = "dir";
        const bool        all = save_with_parts(path, p, sys, why);
        kat::checkf(ready && all && p.set.parts().size() == 2 && found(path) == 2 && std::filesystem::exists(stray),
                    "parts: where no directory can be synced they are made and listed, and nothing is removed (%s)", why.c_str());
    }
    {   // the second and the third of four parts are damaged on the disk, and a key image casts doubt on the third while it
        // is the second one's turn: blocks 5 to 8 and 9 to 12, two outputs and one key image a block, numbered from 0
        ModelSys sys;
        lay_the_first(sys);
        SetProcess  p;
        std::string why;
        bool ready = start_from(path, p, why) && p.follow(chain[1]) && save_with_parts(path, p, sys, why)
                     && p.follow(chain[2]) && save_with_parts(path, p, sys, why);
        const std::vector<PartRef> parts = p.set.parts();
        ready = ready && parts.size() == 4;
        for (std::size_t i = 1; ready && i <= 2; ++i) {
            std::vector<std::uint8_t> bytes = read_file(rt::output_part_path(path, parts[i]));
            ready = !bytes.empty();
            if (ready) bytes[bytes.size() / 2] ^= 0x01;
            ready = ready && write_file(rt::output_part_path(path, parts[i]), bytes);   // the same file, as the mapping has it
        }
        // like the key image of the block at `h` in its first eight bytes, and not in the rest
        const auto alike = [&](std::uint64_t h) { return tagged(h, chain[2][static_cast<std::size_t>(h - 1)], 7); };
        const auto own   = [&](std::uint64_t h) { return tagged(h, chain[2][static_cast<std::size_t>(h - 1)], 5); };
        std::vector<std::string> said;
        const auto  say    = [&said](const std::string& line) { said.push_back(line); };
        const auto  alarms = [&said] {
            std::size_t n = 0;
            for (const std::string& l : said) n += starts_with(l, "[output-set] ALARM: the part ") ? 1 : 0;
            return n;
        };
        std::size_t turn   = 1;
        const bool  casts  = ready && p.set.is_spent(alike(9));   // called spent, and it casts its doubt
        if (ready) rt::read_parts_again(path, p.set, turn, say);
        kat::checkf(casts && turn == 2 && alarms() == 2 && p.set.damaged_parts() == 2,
                    "again: a part in doubt is read beside the one whose turn it is, and takes nobody's (%llu alarms: %s)",
                    (unsigned long long)alarms(), why.c_str());
        const auto resolves = [&](std::vector<std::uint64_t> ring) {
            std::vector<native::OutputRecord> members;
            return p.set.resolve(0, ring, members) && members.size() == ring.size();
        };
        kat::check(ready && resolves({0, 7}) && resolves({24, 31, 32, 39}) && !resolves({8}) && !resolves({15}) && !resolves({16})
                       && !resolves({0, 23, 39}),
                   "again: no ring with a member in a damaged part is resolved, and every other one is");
        // blocks 1, 5, 9 and 13 stand in the four parts, 18 in the heap, 99 nowhere
        bool eight = ready;
        for (const std::uint64_t h : {1, 5, 9, 13}) eight = eight && p.set.is_spent(own(h)) && p.set.is_spent(alike(h));
        kat::check(eight && p.set.is_spent(own(18)) && !p.set.is_spent(alike(18)) && !p.set.is_spent(tagged(99, 0, 5)),
                   "again: eight bytes alike with a part's are spent, damaged or not, and in the heap all of them are asked");
        (void)p.set.take_doubted_part();
        const bool known = ready && p.set.is_spent(alike(9)) && !p.set.take_doubted_part();
        const bool sound = ready && p.set.is_spent(alike(1)) && p.set.take_doubted_part() == parts[0];
        kat::check(known && sound, "again: a part that is known to be damaged is in doubt no more, a sound one is");
        for (std::size_t i = 0; ready && i < parts.size(); ++i) rt::read_parts_again(path, p.set, turn, say);
        kat::checkf(ready && turn == 6 && alarms() == 2 && p.set.damaged_parts() == 2,
                    "again: it is said once of each, and a sound part is not damaged for a doubt (%llu alarms)",
                    (unsigned long long)alarms());
    }
    forget(path);
    forget(cut);
}

// ===========================================================================
// O. THE NODE AND ITS PARTS
// ===========================================================================
// Blocks more on the fixture's chain, in the fixture and in the node. false: one of them did not connect.
bool go_on(GenesisChain& chain, rt::NativeNode& node, std::uint64_t blocks) {
    bool ok = true;
    for (std::uint64_t i = 0; i < blocks; ++i) {
        const std::uint64_t h = chain.tip_height() + 1;
        const BlockEntry    e = GenesisChain::block_for(chain.tip_id(), h, agc_at(chain.idx, h - 1));
        ok = chain.idx.offer_block(nullptr, e, true).outcome == OfferOutcome::Connected
             && node.index().offer_block(nullptr, e, true).outcome == OfferOutcome::Connected && ok;
    }
    return ok;
}

void test_node_makes_parts() {
    const std::string path = "snapres_kat_nodeparts.snap";
    constexpr std::uint64_t kLong = 20;   // four parts and four blocks over them, at kRows rows
    GenesisChain              src(kLong);
    std::vector<std::uint8_t> image;
    std::string               why;
    if (!src.idx.save_snapshot(image, why)) {
        kat::checkf(false, "nodeparts: the fixture could not be snapshotted (%s)", why.c_str());
        return;
    }
    const auto cfg = [&](std::size_t rows) {
        rt::NativeNodeConfig c = node_cfg(path);
        c.row_retention = rows;
        return c;
    };
    const auto on = [&](rt::NativeNode& node, std::uint64_t blocks) { return go_on(src, node, blocks); };
    // The blocks of each part the files list, in order, when the files hold the set of the fixture's chain; empty: no.
    const auto parts_on_disk = [&] {
        std::vector<std::uint64_t> blocks;
        native::ChainOutputSet     set(0);
        std::vector<std::uint8_t>  img;
        if (!set_from(path, set, img, why) || set.set_digest() != src.outs.set_digest()
            || set.spent_count() != src.outs.spent_count() || part_files(path) != listed_files(path, set))
            return blocks;
        for (const PartRef& r : set.parts()) blocks.push_back(r.blocks);
        return blocks;
    };
    using Blocks = std::vector<std::uint64_t>;

    {   // (1) the files of a build that made no parts; every row held for the pool
        forget(path);
        const bool laid = write_pair(path, src, image);
        rt::NativeNodeConfig c = cfg(kRows);
        c.rows_floor = 0;
        rt::NativeNode node(c);
        std::string    start_why;
        const bool     started = node.start(start_why);
        const std::vector<std::string> log = node.take_log();
        const std::size_t made = part_files(path).size();
        const auto        row  = node.index().oldest_row();
        kat::checkf(laid && started && log_has(log, "[snapshot] RESUMED") && log_has(log, "ring resolution intact"),
                    "nodeparts: the files of a build without parts resume (%s)", start_why.c_str());
        kat::checkf(made == 4 && log_has(log, "[snapshot] 4 parts of 4 final output-set blocks each written"),
                    "nodeparts: the start makes the parts that are due, before the first save (%llu files)",
                    (unsigned long long)made);
        kat::checkf(row && row->height == 0 && node.index().final_height() == kLong + 1 - kRows,
                    "nodeparts: although the index holds every row for its pool, from height %llu",
                    (unsigned long long)(row ? row->height : kLong));
        node.stop();
        const rt::NativeNode::SnapshotStats st = node.snapshot_stats();
        kat::checkf(st.ok == 1 && st.failed == 0 && parts_on_disk() == Blocks(4, kRows),
                    "nodeparts: the save after it leaves the same set in four parts and the blocks above them (ok %llu: %s)",
                    (unsigned long long)st.ok, why.c_str());
    }
    {   // (2) the next process: it resumes with the parts, follows the chain, and makes the next part when it is due
        rt::NativeNode node(cfg(kRows));
        std::string    start_why;
        const bool     started = node.start(start_why);
        const std::vector<std::string> log = node.take_log();
        kat::checkf(started && log_has(log, "[snapshot] RESUMED") && log_has(log, "4 parts of them on the disk")
                            && log_has(log, "ring resolution intact") && !log_has(log, "each written beside"),
                    "nodeparts: the next start resumes with the parts and makes none anew (%s)", start_why.c_str());
        const std::string stray = rt::output_part_prefix(path) + "1-of-another-chain";
        const bool        laid  = write_file(stray, genesis_blob());
        const bool        two   = on(node, 2) && node.save_snapshot_now("no part is due") && parts_on_disk() == Blocks(4, kRows);
        kat::checkf(two && laid && !std::filesystem::exists(stray) && log_has(node.take_log(), "1 files of parts it does not list"),
                    "nodeparts: a save with no part due lists the ones there are, and what nobody lists goes (%s)", why.c_str());
        const bool one = on(node, 1) && node.save_snapshot_now("one part is due");
        const std::vector<std::string> said = node.take_log();
        kat::checkf(one && parts_on_disk() == Blocks(5, kRows) && log_has(said, "[snapshot] 1 part of 4 final"),
                    "nodeparts: with its last block final the next part is made, and the files are the set of the chain (%s)",
                    why.c_str());
        node.stop();
        const rt::NativeNode::SnapshotStats st = node.snapshot_stats();
        kat::checkf(started && st.ok == 3 && st.failed == 0 && st.off_loop == 0, "nodeparts: every save goes through (ok %llu, "
                    "failed %llu: %s)", (unsigned long long)st.ok, (unsigned long long)st.failed, st.last_failure.c_str());
    }
    {   // (3) a release that keeps twice the rows, over the files of one that kept every row for its pool
        forget(path);
        std::vector<std::uint8_t> img;
        bool laid = src.idx.save_snapshot(img, why) && write_pair(path, src, img);
        for (const std::size_t rows : {static_cast<std::size_t>(kRows), static_cast<std::size_t>(2 * kRows)}) {
            rt::NativeNodeConfig c = cfg(rows);
            c.rows_floor = 0;
            rt::NativeNode node(c);
            std::string    start_why;
            const bool     started = node.start(start_why);
            if (rows != kRows) {
                kat::checkf(laid && started && log_has(node.take_log(), "[snapshot] RESUMED"),
                            "nodeparts: a release that keeps more rows resumes over parts of the old number (%s)", start_why.c_str());
                kat::checkf(node.index().final_height() == 5 * kRows, "nodeparts: what lies in them stays final for it (%llu)",
                            (unsigned long long)node.index().final_height());
                laid = on(node, 4 * kRows) && laid;
            }
            node.stop();
        }
        Blocks want(5, kRows);
        want.push_back(2 * kRows);
        kat::checkf(laid && parts_on_disk() == want, "nodeparts: and makes its own of the new number above them (%s)", why.c_str());
    }
    {   // (4) a part that cannot be written: the save goes on with every block; then the way is free again
        std::vector<std::string> own = part_files(path);
        forget(path);
        std::vector<std::uint8_t> img;
        bool laid = !own.empty() && src.idx.save_snapshot(img, why) && write_pair(path, src, img);
        // the first part of kRows blocks of this chain has the name it had above: nothing can be written under it
        std::error_code ec;
        const std::string first = rt::output_part_prefix(path) + "1-";
        for (const std::string& name : own)
            if (starts_with(name, first)) std::filesystem::create_directory(name + ".tmp", ec);
        {
            rt::NativeNode node(cfg(kRows));
            std::string    start_why;
            laid = node.start(start_why) && laid;
            const std::vector<std::string> log = node.take_log();
            node.stop();
            const rt::NativeNode::SnapshotStats st = node.snapshot_stats();
            native::ChainOutputSet    set(0);
            std::vector<std::uint8_t> back;
            const bool whole = set_from(path, set, back, why) && set.parts().empty() && set.set_digest() == src.outs.set_digest();
            kat::checkf(laid && log_has(log, "a part of final output-set blocks was not written") && st.ok == 1 && whole,
                        "nodeparts: a part that cannot be written is told and costs the save nothing: its blocks are in the "
                        "overlay (ok %llu: %s)", (unsigned long long)st.ok, st.last_failure.c_str());
        }
        for (const std::string& name : own) std::filesystem::remove(name + ".tmp", ec);
        rt::NativeNode node(cfg(kRows));
        std::string    start_why;
        const bool     started = node.start(start_why);
        node.stop();
        const Blocks blocks = parts_on_disk();
        kat::checkf(started && !blocks.empty() && blocks == Blocks(blocks.size(), kRows),
                    "nodeparts: once the way is free the next start makes them (%llu parts: %s)", (unsigned long long)blocks.size(),
                    why.c_str());
    }
    {   // (5) a part is gone: the start names it and goes on from its root, as after a torn overlay
        const std::vector<std::string> own = part_files(path);
        const bool     lost = !own.empty() && std::remove(own.back().c_str()) == 0;
        rt::NativeNode node(cfg(kRows));
        std::string    start_why;
        const bool     started = node.start(start_why);
        const std::vector<std::string> log = node.take_log();
        const rt::NodeStatus st = started ? node.status() : rt::NodeStatus{};
        kat::checkf(lost && started && log_has(log, ("cannot open the part " + own.back()).c_str()) && log_has(log, "re-walk")
                            && !log_has(log, "[snapshot] RESUMED") && st.sync.header_frontier == 0 && !st.boot.booted,
                    "nodeparts: a start that misses a part names it and goes on from its root (frontier %llu, %s)",
                    (unsigned long long)st.sync.header_frontier, start_why.c_str());
        node.stop();
    }
    {   // (6) a part is taken away while the node runs: its next save has it on the disk again, and a start finds it
        forget(path);
        std::vector<std::uint8_t> img;
        const bool     laid = src.idx.save_snapshot(img, why) && write_pair(path, src, img);
        rt::NativeNode node(cfg(kRows));
        std::string    start_why;
        const bool     started = node.start(start_why);
        const std::vector<std::string> own = part_files(path);
        const bool     taken = !own.empty() && std::remove(own.front().c_str()) == 0;
        (void)node.take_log();
        const bool     saved = node.save_snapshot_now("a part is gone");
        const Blocks   blocks = parts_on_disk();
        kat::checkf(laid && started && taken && saved && part_files(path) == own && !blocks.empty()
                            && log_has(node.take_log(), "had lost the file beside"),
                    "nodeparts: a part taken away while the node runs is there again after its next save (%llu parts: %s)",
                    (unsigned long long)blocks.size(), why.c_str());
        node.stop();
    }
    {   // (7) the index goes on without the set, until the oldest four blocks the set's heap holds are final: they give no
        // part, for a set left behind the chain may hold other blocks than the chain does
        forget(path);
        std::vector<std::uint8_t> img;
        GenesisChain   at(kLong + 2), more(kLong + 2 + 2 * kRows);   // four parts and six blocks over them; two parts' worth more
        const bool     laid = at.idx.save_snapshot(img, why) && write_pair(path, at, img);
        rt::NativeNode node(cfg(kRows));
        std::string    start_why;
        const bool     started = laid && node.start(start_why) && log_has(node.take_log(), "[snapshot] RESUMED");
        const std::vector<std::string> before = part_files(path);
        const bool     alone = more.idx.save_snapshot(img, why) && node.index().load_snapshot(img, why)
                           && node.index().final_height() >= kLong;
        (void)node.save_snapshot_now("a set left behind");
        kat::checkf(started && alone && before.size() == kLong / kRows - 1 && part_files(path) == before,
                    "nodeparts: a set that is not at the index's tip gives no part (%llu files, then %llu: %s%s)",
                    (unsigned long long)before.size(), (unsigned long long)part_files(path).size(), start_why.c_str(), why.c_str());
        node.stop();
    }
    {   // (8) the second part is damaged while the node runs: the first save looks at the first part, the next one at it
        forget(path);
        std::vector<std::uint8_t> img;
        GenesisChain   at(kLong);
        const bool     laid = at.idx.save_snapshot(img, why) && write_pair(path, at, img);
        rt::NativeNode node(cfg(kRows));
        std::string    start_why;
        const bool     started = laid && node.start(start_why);
        std::string    second;
        for (const std::string& f : part_files(path))
            if (starts_with(f, rt::output_part_prefix(path) + std::to_string(kRows + 1) + "-")) second = f;
        std::vector<std::uint8_t> bytes = read_file(second);
        if (!bytes.empty()) bytes[bytes.size() / 2] ^= 0x01;
        const bool spoiled = !bytes.empty() && write_file(second, bytes);   // the same file, as the mapping has it
        const bool first   = node.save_snapshot_now("looks at the first part") && node.status().damaged_parts == 0;
        (void)node.take_log();
        const bool next    = node.save_snapshot_now("looks at the second");
        const rt::NodeStatus st = node.status();
        kat::checkf(started && spoiled && first && next && st.damaged_parts == 1 && st.rings_resolve
                            && log_has(node.take_log(), ("[output-set] ALARM: the part " + second + " is cut short or damaged").c_str()),
                    "nodeparts: a part damaged while the node runs is found in its turn, and it alone is asked no more (%s)",
                    start_why.c_str());
        node.stop();
    }
    forget(path);
}

// ===========================================================================
// P. A PAIR THAT COULD NOT BE TAKEN NOW
// ===========================================================================
void test_node_keeps_what_it_could_not_take() {
    namespace fs = std::filesystem;
    const std::string path = "snapres_kat_kept.snap";
    const std::string overlay = rt::snapshot_overlay_path(path), sign = rt::snapshot_kept_path(path);
    constexpr std::uint64_t kHigh = 3 * kRows;   // two parts and four blocks over them
    GenesisChain              src(kHigh);
    std::vector<std::uint8_t> image;
    std::string               why;
    // A set of the same blocks, the newest with so many outputs that its overlay is larger than anything else a start
    // asks memory for (part M's measure): it can be made to find none for that file alone.
    const std::size_t      large = native::MAX_CHAIN_ENTRY_IDS * sizeof(Hash);
    native::ChainOutputSet outs(0);
    bool fed = src.idx.save_snapshot(image, why);
    for (std::uint64_t h = 1; h <= kHigh; ++h) {
        native::BlockTxEvent ev;
        ev.height             = h;
        ev.block_id           = src.ids[static_cast<std::size_t>(h - 1)];
        ev.first_output_index = outs.frontier();
        ev.outputs.resize(h == kHigh ? large / sizeof(native::OutputRecord) : 1);
        for (native::OutputRecord& o : ev.outputs) {
            o.pubkey = tagged(h, 0, 1);
            o.height = h;
        }
        fed = outs.on_block_connected(ev) && fed;
    }
    rt::NativeNodeConfig cfg = node_cfg(path);
    cfg.row_retention = kRows;
    cfg.boot          = rt::BootMode::LocalGenesis;   // so that the node can walk without a peer
    std::map<std::string, std::vector<std::uint8_t>> files;   // the pair and its parts, as a clean stop leaves them
    {
        forget(path);
        fed = write_pair(path, outs, image) && fed;
        rt::NativeNode node(cfg);
        std::string    start_why;
        fed = node.start(start_why) && log_has(node.take_log(), "[snapshot] RESUMED") && fed;
        node.stop();
        for (const std::string& f : part_files(path)) files[f] = read_file(f);
        fed = files.size() == 2 && fed;
        files[path]    = read_file(path);
        files[overlay] = read_file(overlay);
    }
    kat::checkf(fed && !fs::exists(sign), "kept: the fixture: a pair with two parts (%llu files: %s)", (unsigned long long)files.size(),
                why.c_str());
    if (!fed) { forget(path); return; }
    {   // the height of a kept image: off its first bytes, the depth of the tip over the base counted
        const std::size_t               n = native::ChainIndex::IMAGE_HEAD;
        const std::vector<std::uint8_t> head(image.begin(), image.begin() + static_cast<std::ptrdiff_t>(n));
        const std::vector<std::uint8_t> on_disk = rt::snapshot_image_head(path, n);
        kat::check(image_u64(image, kImageDepthOff) == kHigh && native::ChainIndex::image_tip_height(head) == kHigh
                       && native::ChainIndex::image_tip_height(on_disk) == kHigh && !native::ChainIndex::image_tip_height({}),
                   "kept: the height an image stands at is read off its first bytes");
    }
    const std::string first_part = files.lower_bound(rt::output_part_prefix(path))->first;
    const auto lay = [&] {
        forget(path);
        for (const auto& f : files) (void)write_file(f.first, f.second);
    };
    const auto as_they_were = [&](const std::string& but) {   // every file but the one the leg spoiled
        bool same = true;
        for (const auto& f : files) same = same && (f.first == but || read_file(f.first) == f.second);
        return same;
    };
    const auto walked_pair = [&](GenesisChain& walk) {   // the files are the walk's own set, and nothing else is left
        native::ChainOutputSet    set(0);
        std::vector<std::uint8_t> img;
        return set_from(path, set, img, why) && set.set_digest() == walk.outs.set_digest()
               && part_files(path) == listed_files(path, set) && !fs::exists(sign);
    };
    std::error_code ec;

    enum class How { NoMemory, NotOpened, NotRead };
    struct Cause { const char* what; std::string name; How how; };
    const Cause causes[] = {{"finds no memory for the overlay", "", How::NoMemory},
                            {"cannot open the image", path, How::NotOpened},
                            {"cannot open the overlay", overlay, How::NotOpened},
                            {"cannot open a part", first_part, How::NotOpened},
                            {"cannot read a part", first_part, How::NotRead}};
    for (const Cause& c : causes) {
        lay();
        if (c.how != How::NoMemory) fs::remove(c.name, ec);
        if (c.how == How::NotOpened) fs::create_symlink(c.name, c.name, ec);   // a link to itself is there and does not open
        if (c.how == How::NotRead) fs::create_directory(c.name, ec);           // a directory opens and does not read
        {
            GenesisChain   walk(0);
            rt::NativeNode node(cfg);
            std::string    start_why;
            bool           started = false;
            if (c.how == How::NoMemory) failing_alloc::arm(large / 2);
            try {
                started = node.start(start_why);
            } catch (const std::exception& e) {
                start_why = e.what();
            }
            const bool failed  = c.how != How::NoMemory || failing_alloc::disarm();
            const std::vector<std::string> log = node.take_log();
            const bool went = go_on(walk, node, kRows + 1) && node.save_snapshot_now("below it");
            kat::checkf(started && failed && !log_has(log, "[snapshot] RESUMED") && log_has(log, "[snapshot] KEPT: ") && fs::exists(sign)
                            && node.keeps_a_snapshot(),   // what its owner saves beside a snapshot waits too
                        "kept: a start that %s keeps the pair and says so (%s)", c.what, start_why.c_str());
            kat::checkf(went && as_they_were(c.name), "kept: no save of its walk takes the pair's place (it %s)", c.what);
            node.stop();
            kat::checkf(as_they_were(c.name) && fs::exists(sign), "kept: nor does its clean stop (it %s)", c.what);
        }
        if (c.how != How::NoMemory) {
            fs::remove(c.name, ec);
            (void)write_file(c.name, files[c.name]);
        }
        rt::NativeNode again(cfg);
        std::string    start_why;
        const bool     started = again.start(start_why);
        kat::checkf(started && log_has(again.take_log(), ("[snapshot] RESUMED at height " + std::to_string(kHigh)).c_str())
                            && !fs::exists(sign) && !again.keeps_a_snapshot(),
                    "kept: the next start takes it, its parts too (after one that %s: %s)", c.what, start_why.c_str());
        again.stop();
    }
    {   // the walk stands as high: only then does a save take its place
        lay();
        fs::remove(first_part, ec);
        fs::create_symlink(first_part, first_part, ec);
        GenesisChain   walk(0);
        rt::NativeNode node(cfg);
        std::string    start_why;
        const bool     below = node.start(start_why) && go_on(walk, node, kHigh - 1) && node.save_snapshot_now("one below it")
                           && as_they_were(first_part) && fs::exists(sign);
        // a save that may take its place and fails: a directory stands where its overlay is to be written
        const std::string in_the_way = rt::snapshot_overlay_next_path(path) + ".tmp";
        const bool     level = go_on(walk, node, 1);
        fs::create_directory(in_the_way, ec);
        const bool     tried = node.save_snapshot_now("as high, and it fails") && node.snapshot_stats().failed == 1;
        fs::remove(in_the_way, ec);
        kat::checkf(below && level && tried && as_they_were(first_part) && node.keeps_a_snapshot(),
                    "kept: a save that fails puts nothing in its place, and what its owner holds back waits on (%s)", start_why.c_str());
        const bool     saved = node.save_snapshot_now("as high");
        kat::checkf(below && level && saved && walked_pair(walk) && !node.keeps_a_snapshot()
                        && log_has(node.take_log(), "as high as the snapshot that was kept"),
                    "kept: a walk that stands as high takes its place, and its parts go (%s%s)", start_why.c_str(), why.c_str());
        node.stop();
    }
    for (const bool opens : {true, false}) {   // the image itself does not open: the pair tells no height
        lay();
        fs::remove(path, ec);
        fs::create_symlink(path, path, ec);
        GenesisChain   walk(0);
        rt::NativeNode node(cfg);
        std::string    start_why;
        const bool     held = node.start(start_why)
                          && log_has(node.take_log(), "until this walk stands at the network's tip, or its image opens")
                          && go_on(walk, node, kRows + 1) && node.save_snapshot_now("no height is known") && as_they_were(path)
                          && node.keeps_a_snapshot();
        bool goes = held;
        if (opens) {   // the next save reads the height off it, and it stays until the walk stands there
            fs::remove(path, ec);
            goes = goes && write_file(path, files[path]) && node.save_snapshot_now("it opens again") && as_they_were("")
                   && log_has(node.take_log(), ("as high as it, at " + std::to_string(kHigh)).c_str())
                   && go_on(walk, node, kHigh - kRows - 1);
        } else {       // no height to wait for: a walk at the network's tip stands as high as any
            node.force_synced(true);
        }
        goes = goes && node.save_snapshot_now("as high") && walked_pair(walk) && !node.keeps_a_snapshot();
        if (opens)
            kat::checkf(goes, "kept: an image that opens again says how high it stands, and a walk as high takes its place (%s%s)",
                        start_why.c_str(), why.c_str());
        else
            kat::checkf(goes, "kept: one whose image never opens goes when the walk is at the network's tip (%s%s)",
                        start_why.c_str(), why.c_str());
        node.stop();
    }
    {   // the next start cannot take it either
        lay();
        fs::remove(first_part, ec);
        fs::create_symlink(first_part, first_part, ec);
        std::string start_why;
        bool        once = false;
        {
            rt::NativeNode node(cfg);
            once = node.start(start_why) && log_has(node.take_log(), "[snapshot] KEPT: ");
            node.stop();
        }
        GenesisChain   walk(0);
        rt::NativeNode node(cfg);
        const bool     twice = node.start(start_why) && log_has(node.take_log(), "could not take the snapshot either")
                               && node.keeps_a_snapshot();   // until its first save has taken the place
        const bool     went  = go_on(walk, node, kRows + 1) && node.save_snapshot_now("after a second look");
        kat::checkf(once && twice && went && walked_pair(walk) && !node.keeps_a_snapshot(),
                    "kept: no longer than to the next start: its saves take the place (%s%s)",
                    start_why.c_str(), why.c_str());
        node.stop();
    }
    {   // bytes that are wrong are not worth keeping
        lay();
        std::vector<std::uint8_t> bad = files[first_part];
        bad[bad.size() / 2] ^= 0x01;
        (void)write_file(first_part, bad);
        GenesisChain   walk(0);
        rt::NativeNode node(cfg);
        std::string    start_why;
        const bool     started = node.start(start_why) && !log_has(node.take_log(), "[snapshot] KEPT: ") && !fs::exists(sign);
        const bool     went    = go_on(walk, node, kRows + 1) && node.save_snapshot_now("over a damaged one");
        kat::checkf(started && went && walked_pair(walk), "kept: a pair with a damaged part is not kept (%s%s)", start_why.c_str(),
                    why.c_str());
        node.stop();
    }
    forget(path);
}

// ===========================================================================
// Q. THE ROWS UNDER THE ANCHOR
//
// A branch is judged by the difficulty rows (time, summed difficulty) of the
// kWindow = 735 blocks that end at its parent. Above the anchor those are the
// rows of the held blocks; under it only the anchor file has them. An image
// carries the held blocks from the anchor up and one window that ends at its
// base. The index that wrote the image goes on and is asked the same questions
// as the one that loaded it, through ChainBoot and with the file at hand.
//
// The stops, in blocks above the anchor, from the constants:
//   kChainHeight                6  the rows do not hold the 100 weights that an
//                                  earlier base reads, so the image is based at
//                                  its tip;
//   kWindow / 2               367  based snapshot_depth = 64 under the tip, at
//                                  303: 431 rows of its window lie under the
//                                  anchor and are the file's too, 304 are held;
//   kWindow + snapshot_depth  799  based at 735: its window begins above the
//                                  anchor and has no row of the file; all 734
//                                  held blocks with a row under the anchor in
//                                  their window are there.
//
// A difficulty is made from two sums of its window, those of the places
// DIFFICULTY_CUT = 60 and DIFFICULTY_WINDOW - DIFFICULTY_CUT - 1 = 659 from the
// oldest on, and from the two times that stand there after sorting (here the
// times rise). So of the file's rows, the oldest one being row 0:
//   0 .. 59   no block above the anchor is judged from their sums;
//   60        only the first block above the anchor is;
//   658       only the block 599 above the anchor is, and no row waits for a
//             later one;
//   659 on    two blocks are.
// No proof of work is run (NoPowSource). One clock is read, for a line that says
// how long a load takes; nothing is judged by it.
// ===========================================================================
namespace {

constexpr std::uint64_t kWindow = native::ANCHOR_DIFFICULTY_WINDOW;
using RowsUnder                 = native::ChainIndex::RowsUnder;
// The image header's fourth number: the height at which the index that wrote it began.
constexpr std::size_t kImageBeganOff = 8 + 8 + 8;

// make_bundle's bundle with a window that is the anchor's: the last row is the anchor's own, a row every 120 s under it as
// the blocks stand above it, and the difficulty of each one more than the one before it (from make_bundle's step of
// 3,766,353), so that a window that is one block off gives another difficulty.
native::AnchorBundle rows_bundle(const Hash& id) {
    native::AnchorBundle b = make_bundle(kAnchorHeight, id);
    U128                 cd = b.difficulty_window.front().second;
    for (std::uint64_t i = 0; i < kWindow; ++i) {
        b.difficulty_window[static_cast<std::size_t>(i)] = {b.timestamp - 120 * (kWindow - 1 - i), cd};
        U128 step{};
        step.lo = 3766353ull + i;
        cd      = native::u128_add(cd, step);
    }
    b.cumulative_difficulty = b.difficulty_window.back().second;
    b.digest                = native::anchor_digest(b);
    return b;
}

// The block at a height above the anchor, 120 s after the one under it. Another flavour is another block.
BlockEntry rows_block(std::uint64_t height, const Hash& prev, std::uint8_t flavour = 0x33) {
    AnchorBlockSpec s;
    s.timestamp += 120 * (height - s.height);
    s.height   = height;
    s.flavour  = flavour;
    s.pin_prev = true;
    s.prev     = prev;
    BlockEntry e;
    e.block_blob = build_anchor_blob(s);
    return e;
}

// One life of a node's chain: booted on the anchor file, the anchor's block served by a peer.
struct AnchorNode {
    native::NoPowSource pow;
    native::ChainIndex  idx;
    rt::ChainBoot       boot;

    AnchorNode(const native::AnchorBundle& b, const std::vector<std::uint8_t>& blob,
               const native::ChainIndexOptions& o = stagenet_options())
        : idx(o, pow),
          boot(idx, rt::BootMode::Anchor, native::p2p::genesis_id(native::p2p::XmrNet::Stagenet), native::XmrNet::Stagenet) {
        const std::string path = "snapres_kat_rows.inc";
        std::string       why  = "the file is not written";
        const bool ok = write_bundle(path, b) && boot.boot_from_anchor(path, native::XmrNet::Stagenet, {}, why);
        std::remove(path.c_str());
        if (ok) {
            BlockEntry e;
            e.block_blob = blob;
            std::vector<BlockEntry> served;
            served.push_back(std::move(e));
            boot.on_objects(peer("198.51.100.1:38080", 1001), std::move(served), {}, b.height + 1);
        }
        kat::checkf(ok && boot.serving_ready(), "rows: a node boots on its anchor and a peer confirms it (%s)", why.c_str());
    }
    std::uint64_t above() const { return idx.tip() ? idx.tip()->height - kAnchorHeight : 0; }
    // Blocks on the tip, until it stands `to` above the anchor.
    bool walk(std::uint64_t to) {
        while (above() < to) {
            const auto        t = idx.tip();
            const OfferResult r = idx.offer_block(nullptr, rows_block(t->height + 1, t->id), /*own_mined=*/false);
            if (r.outcome == OfferOutcome::Connected) continue;
            kat::checkf(false, "rows: the block %llu above the anchor connects (%s: %s)", (unsigned long long)(above() + 1),
                        native::to_string(r.outcome), r.why.c_str());
            return false;
        }
        return true;
    }
};

std::string from_anchor(std::uint64_t height) {
    return std::to_string(static_cast<long long>(height) - static_cast<long long>(kAnchorHeight)) + " from the anchor";
}

// Where two indexes at one tip answer otherwise about the block that would follow a held one: its difficulty, its RandomX
// key, its height. "" when nowhere from the anchor to the tip.
std::string judged_otherwise(const native::ChainIndex& whole, const native::ChainIndex& again) {
    std::string   first;
    std::uint64_t n = 0;
    for (std::uint64_t h = kAnchorHeight; h <= whole.tip()->height; ++h) {
        const auto    b = whole.by_height(h);
        U128          d1{}, d2{};
        Hash          s1{}, s2{};
        std::uint64_t h1 = 0, h2 = 0;
        std::string   w1 = "not held", w2;
        const auto    major = static_cast<std::uint8_t>(AnchorBlockSpec{}.major);
        const bool    ok1   = b && whole.context_target(b->id, {}, major, d1, s1, h1, w1);
        const bool    ok2   = b && again.context_target(b->id, {}, major, d2, s2, h2, w2);
        if (ok1 && ok2 && d1 == d2 && s1 == s2 && h1 == h2) continue;
        if (n++ == 0)
            first = from_anchor(h) + ": " + (!ok1 ? "the one that never stopped: " + w1 : !ok2 ? w2 : "another answer");
    }
    return n == 0 ? std::string() : std::to_string(n) + " blocks, the first " + first;
}

// The difficulty row of a height as the index that never stopped has it: from the file up to the anchor, else its block's.
std::optional<native::DifficultyRow> row_of(const native::ChainIndex& whole, std::uint64_t h) {
    if (const auto s = whole.seeded_row_at(h)) return s;
    const auto b = whole.by_height(h);
    const auto r = b ? whole.held_row(b->id) : std::nullopt;
    if (!r) return std::nullopt;
    return native::DifficultyRow{r->timestamp, r->cumulative_difficulty};
}

// Where the rows seeded in `idx` are not the kWindow rows that end at `end`, neither more nor fewer. "" when nowhere.
std::string seeded_otherwise(const native::ChainIndex& idx, const native::ChainIndex& whole, std::uint64_t end) {
    std::string   first;
    std::uint64_t n = 0;
    for (std::uint64_t h = end - kWindow; h <= end + 1; ++h) {
        std::optional<native::DifficultyRow> want;
        if (h > end - kWindow && h <= end) want = row_of(whole, h);
        const auto got = idx.seeded_row_at(h);
        if (got.has_value() == want.has_value()
            && (!got || (got->timestamp == want->timestamp && got->cumulative_difficulty == want->cumulative_difficulty)))
            continue;
        if (n++ == 0) first = from_anchor(h) + (got ? "" : ": no row");
    }
    return n == 0 ? std::string() : std::to_string(n) + " heights, the first " + first;
}

// The index that loaded an image against the one that never stopped, both at one tip.
void expect_as_never_stopped(const char* what, native::ChainIndex& whole, AnchorNode& again) {
    const unsigned long long at    = again.above();
    const std::string        words = again.boot.rows_words();
    kat::checkf(again.idx.rows_under() == RowsUnder::AnchorFile
                    && words == "the " + std::to_string(kWindow) + " rows under the anchor are the anchor file's",
                "rows: %s at %llu: the rows under the anchor are taken from the anchor file (it says: %s)", what, at,
                words.c_str());
    std::string d = seeded_otherwise(again.idx, whole, kAnchorHeight);
    kat::checkf(d.empty(), "rows: %s at %llu: they are the rows of the index that never stopped (%s)", what, at, d.c_str());
    d = judged_otherwise(whole, again.idx);
    kat::checkf(d.empty(), "rows: %s at %llu: a branch from any block since the anchor is judged alike (%s)", what, at,
                d.c_str());
    const BlockEntry  side = rows_block(kAnchorHeight + 1, whole.by_height(kAnchorHeight)->id, AnchorBlockSpec{}.flavour);
    const Hash        id   = id_of(side);
    (void)whole.offer_block(nullptr, side, /*own_mined=*/false);   // from the second time on it holds it
    const OfferResult r = again.idx.offer_block(nullptr, side, /*own_mined=*/false);
    const auto        a = whole.held_row(id), b = again.idx.held_row(id);
    kat::checkf(r.outcome == OfferOutcome::StoredAsAlt && a && b && a->cumulative_difficulty == b->cumulative_difficulty,
                "rows: %s at %llu: a side block on the anchor is held, with the same work under it (%s: %s)", what, at,
                native::to_string(r.outcome), r.why.c_str());
}

// How long a load of `image` takes without the anchor file and with it: the difference is the proof of the file's rows,
// at its longest when kWindow - 1 held blocks are judged again.
void say_load_times(const std::vector<std::uint8_t>& image, const native::AnchorBundle& file) {
    const auto load_ms = [&image](const native::AnchorBundle* anchor) {
        native::NoPowSource pow;
        native::ChainIndex  idx(stagenet_options(), pow);
        std::string         why;
        const auto          t0 = std::chrono::steady_clock::now();
        const bool          ok = idx.load_snapshot(image, why, anchor);
        const std::chrono::duration<double, std::milli> took = std::chrono::steady_clock::now() - t0;
        return ok ? took.count() : -1.0;
    };
    const double without = load_ms(nullptr), with = load_ms(&file);
    std::printf("  rows: a load took %.1f ms without the anchor file and %.1f ms with it, %llu blocks judged again\n", without,
                with, (unsigned long long)(kWindow - 1));
}

} // namespace

void test_rows_under_the_anchor() {
    const std::vector<std::uint8_t> blob = build_anchor_blob(AnchorBlockSpec{});
    BlockEntry                      first;
    first.block_blob = blob;
    const native::AnchorBundle file  = rows_bundle(id_of(first));
    const std::uint64_t        depth = stagenet_options().snapshot_depth;

    AnchorNode whole(file, blob);
    for (const std::uint64_t at : {kChainHeight, kWindow / 2, kWindow + depth}) {
        if (!whole.walk(at)) return;
        const std::uint64_t       based = at == kChainHeight ? at : at - depth;
        std::vector<std::uint8_t> image, second, third;
        std::string               why;
        const bool                saved = whole.idx.save_snapshot(image, why);
        kat::checkf(saved && image_u64(image, kImageBaseOff) == kAnchorHeight + based,
                    "rows: the image of %llu blocks above the anchor is based at %llu (%llu%s)", (unsigned long long)at,
                    (unsigned long long)based, (unsigned long long)image_u64(image, kImageBaseOff), why.c_str());
        AnchorNode once(file, blob);
        if (!saved || !once.boot.resume_from_snapshot(image, why) || once.above() != at) {
            kat::checkf(false, "rows: the image of %llu blocks resumes (%s)", (unsigned long long)at, why.c_str());
            return;
        }
        expect_as_never_stopped("a restart", whole.idx, once);
        AnchorNode twice(file, blob);
        if (!once.idx.save_snapshot(second, why) || !twice.boot.resume_from_snapshot(second, why) || twice.above() != at) {
            kat::checkf(false, "rows: and so does the image it writes itself at %llu (%s)", (unsigned long long)at, why.c_str());
            return;
        }
        expect_as_never_stopped("a second restart", whole.idx, twice);
        // The images' bytes: at one tip each of the three indexes writes the same one, but for the height it began at.
        std::vector<std::uint8_t>       want  = image;
        const std::vector<std::uint8_t> began = le64(kAnchorHeight + based);
        std::copy(began.begin(), began.end(), want.begin() + static_cast<std::ptrdiff_t>(kImageBeganOff));
        redigest(want);
        kat::checkf(second == want, "rows: the image written after a restart at %llu is the one of the index that never stopped",
                    (unsigned long long)at);
        const bool again = twice.idx.save_snapshot(third, why);
        kat::checkf(again && third == second, "rows: the image written after a second restart at %llu is the one it came from (%s)",
                    (unsigned long long)at, why.c_str());
        if (at > kWindow) say_load_times(image, file);
    }
}

void test_rows_that_stay_the_images() {
    const std::vector<std::uint8_t> blob = build_anchor_blob(AnchorBlockSpec{});
    BlockEntry                      first;
    first.block_blob = blob;
    const native::AnchorBundle      file = rows_bundle(id_of(first));
    const native::ChainIndexOptions usual = stagenet_options();

    AnchorNode                whole(file, blob);
    std::vector<std::uint8_t> image;
    std::string               why;
    std::string               said;   // by the last start of stays()
    // The image is resumed on another file: its own window is what lies under the held rows, up to its base.
    const auto stays = [&](const char* what, RowsUnder want, const native::AnchorBundle& b,
                           const std::vector<std::uint8_t>& block, const native::ChainIndexOptions& o) {
        AnchorNode        n(b, block, o);
        std::string       w;
        const bool        ok    = n.boot.resume_from_snapshot(image, w);
        const std::string words = n.boot.rows_words();
        kat::checkf(ok && n.idx.rows_under() == want
                        && (want == RowsUnder::Image
                                ? words.empty()
                                : starts_with(words, "the anchor file's " + std::to_string(kWindow)
                                                         + " rows do not go with the snapshot")),
                    "rows: %s: the image's own window stays (%sit says: %s)", what, w.c_str(), words.c_str());
        const std::string d = seeded_otherwise(n.idx, whole.idx, image_u64(image, kImageBaseOff));
        kat::checkf(ok && d.empty(), "rows: %s: the rows are its window's, row for row (%s)", what, d.c_str());
        said = words;
    };
    // The file with its row `i` (the oldest one is 0) changed.
    const auto with_row = [&file](std::size_t i, const auto& change) {
        native::AnchorBundle b = file;
        change(b.difficulty_window[i]);
        b.digest = native::anchor_digest(b);
        return b;
    };
    // Its sum as high as the next row's, the highest one that a loader lets pass. It is off by the difficulty of a block:
    // one that is off by less than 599, the blocks between the two sums, can round away.
    const auto sum_of_the_next = [&](std::size_t i) {
        const U128 next = file.difficulty_window[i + 1].second;
        return with_row(i, [&next](std::pair<std::uint64_t, U128>& row) { row.second = next; });
    };

    // At kWindow / 2 the image's window meets the file's rows.
    if (!whole.walk(kWindow / 2)) return;
    if (!whole.idx.save_snapshot(image, why)) {
        kat::checkf(false, "rows: the image of %llu blocks is written (%s)", (unsigned long long)whole.above(), why.c_str());
        return;
    }
    {   // every number of the file is the same, its block is not (a node's own file never gets here: the envelope's key)
        AnchorBlockSpec s;
        s.flavour = 0x33;
        BlockEntry other;
        other.block_blob = build_anchor_blob(s);
        stays("another block at the anchor's height", RowsUnder::Image, rows_bundle(id_of(other)), other.block_blob, usual);
    }
    {   // a file made kChainHeight blocks later on the same chain: its block is held, and is not the oldest
        const std::uint64_t  h   = kAnchorHeight + kChainHeight;
        const auto           row = whole.idx.by_height(h);
        native::AnchorBundle b   = make_bundle(h, row->id);
        b.prev_id                = row->prev_id;
        b.timestamp              = row->timestamp;
        for (std::uint64_t i = 0; i < kWindow; ++i) {
            const auto r = row_of(whole.idx, h + 1 - kWindow + i);
            b.difficulty_window[static_cast<std::size_t>(i)] = {r->timestamp, r->cumulative_difficulty};
        }
        b.cumulative_difficulty = b.difficulty_window.back().second;
        b.digest                = native::anchor_digest(b);
        stays("an anchor above the oldest block", RowsUnder::Image, b, rows_block(h, row->prev_id).block_blob, usual);
    }
    // The highest and the lowest row under the anchor that both windows have, by one in the sum: here no held block's
    // difficulty shows it, only the comparison row by row. The image's window begins at the file's row `lowest`.
    const std::size_t lowest = static_cast<std::size_t>(kWindow / 2 - usual.snapshot_depth);
    stays("a row of the file that is not the image's", RowsUnder::FileDiffers,
          with_row(static_cast<std::size_t>(kWindow - 2), [](auto& row) { row.second.lo -= 1; }), blob, usual);
    stays("the lowest row that both windows have", RowsUnder::FileDiffers,
          with_row(lowest, [](auto& row) { row.second.lo += 1; }), blob, usual);
    // The next one down is the file's alone: the block 243 above the anchor is judged from it.
    stays("the row under the image's window", RowsUnder::FileDiffers, sum_of_the_next(lowest - 1), blob, usual);

    // At kWindow + snapshot_depth it meets none of them: only the anchor's own row is on both sides.
    if (!whole.walk(kWindow + usual.snapshot_depth)) return;
    if (!whole.idx.save_snapshot(image, why)) {
        kat::checkf(false, "rows: the image of %llu blocks is written (%s)", (unsigned long long)whole.above(), why.c_str());
        return;
    }
    // by one second in its time: a held block is judged from the anchor's own row, so no difficulty shows it
    stays("a last row that is not the anchor's", RowsUnder::FileDiffers,
          with_row(static_cast<std::size_t>(kWindow - 1), [](auto& row) { row.first += 1; }), blob, usual);
    kat::checkf(said == "the anchor file's " + std::to_string(kWindow)
                            + " rows do not go with the snapshot: its own window stays, a side block near the anchor may not be "
                              "judged, and this node may not be able to join a young pool",
                "rows: a start on such a file says in full what the node cannot do (%s)", said.c_str());
    // Under it a row far below everything that the two have in common: the first and the last one that one held block alone
    // is judged from.
    constexpr std::size_t kFirstRead = native::DIFFICULTY_CUT;                                   // row 60
    constexpr std::size_t kLastOnce  = native::DIFFICULTY_WINDOW - native::DIFFICULTY_CUT - 2;   // row 658
    stays("a row that the first block above the anchor is judged from", RowsUnder::FileDiffers, sum_of_the_next(kFirstRead),
          blob, usual);
    stays("a row that the block 599 above the anchor is judged from", RowsUnder::FileDiffers, sum_of_the_next(kLastOnce), blob,
          usual);
    {   // The highest of the rows that the cut leaves out of every window: nothing on the node shows it, and it changes no
        // answer.
        native::AnchorBundle b = sum_of_the_next(kFirstRead - 1);
        b.difficulty_window[kFirstRead - 1].first += 1;
        b.digest = native::anchor_digest(b);
        AnchorNode        n(b, blob);
        std::string       w;
        const bool        ok = n.boot.resume_from_snapshot(image, w);
        const std::string d  = ok ? judged_otherwise(whole.idx, n.idx) : w;
        kat::checkf(ok && n.idx.rows_under() == RowsUnder::AnchorFile && d.empty(),
                    "rows: a row that no difficulty is made from: the file is taken, and a branch from any block since the "
                    "anchor is judged alike (%s)",
                    d.c_str());
    }
    {   // an index that keeps no more rows than one window: at this height the anchor's is gone, and so are rows that the
        // window of the usual base reads: the image is based at its tip
        native::ChainIndexOptions few = usual;
        few.row_retention             = static_cast<std::size_t>(kWindow);
        AnchorNode n(file, blob, few);
        const bool ok = n.walk(whole.above()) && n.idx.save_snapshot(image, why) && n.idx.oldest_row()
                        && n.idx.oldest_row()->height > kAnchorHeight;
        kat::checkf(ok && image_u64(image, kImageBaseOff) == n.idx.tip()->height,
                    "rows: an index that keeps one window of rows has let the anchor's go (%s)", why.c_str());
        if (ok) stays("the anchor's row is gone", RowsUnder::Image, file, blob, few);
    }
}

int main() {
    test_fixture();
    test_genesis_resume();
    test_old_wiring_is_stuck();
    test_resume_fallbacks();
    test_anchor_resume_is_behind_gate4();
    test_node_resumes_without_reibd();
    test_node_falls_back_when_the_snapshot_is_unusable();
    test_refused_gate4_writes_nothing();
    test_node_resumes_the_output_set();
    test_late_refusal_rows();
    test_late_refusal_eval();
    test_late_refusal_connect();
    test_node_late_refusals();
    test_anchor_late_refusal();
    test_good_image_sinks();
    test_clock_not_judged();
    test_one_file_is_whole();
    test_the_pair_at_every_cut();
    test_node_pair_on_the_disk();
    test_node_calls_before_it_writes_a_snapshot();
    test_node_block_ask();
    test_node_output_set_left_behind();
    test_node_no_memory_for_a_file();
    test_the_parts_at_every_cut();
    test_node_makes_parts();
    test_node_keeps_what_it_could_not_take();
    test_rows_under_the_anchor();
    test_rows_that_stay_the_images();
    return kat::report("xmr_native_snapshot_resume_kat");
}
