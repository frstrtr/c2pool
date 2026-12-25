// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/node/xmr_chain_boot.hpp
//
// M0: WHERE THE INDEX'S HISTORY IS ALLOWED TO START, and the gate that puts it
// there before a single peer message reaches the index.
//
// C2c's index refuses to judge anything until it has a trust root: `offer_block`
// parks a block whose parent it does not know, and `on_chain_entry` refuses an
// entry whose splice point `ids[0]` is not a block it already holds. Both are
// correct and both mean the SAME thing at boot: something has to seed row zero.
// There are two honest ways to do that and this file implements both.
//
// ANCHOR (the production path, plan M0..M5). `load_anchor()` gives a
// self-checked AnchorBundle -- a release-pinned or daemon-minted statement of
// what the chain looked like at H_a, carrying the five windows the consensus
// state needs -- and `ChainIndex::boot_from_anchor()` installs it. Nothing below
// H_a is ever verified or reorgable, which is what bounds a cold start to the
// anchor's AGE rather than the chain's LENGTH.
//
// GENESIS (the private-chain path). A regtest chain is younger than the anchor
// format can describe: `generate_anchor()` refuses any height below the
// 100 000-block long-term weight window, and a fresh fakechain has ten blocks.
// So on regtest the trust root is the block the whole network agrees on for
// free -- height 0 -- and the useful part is that it can be obtained WITHOUT
// A DAEMON RPC: the genesis id is pinned per network in chain_seeds.hpp (it has
// to be, it is the mandatory terminus of every locator we send), so the node
// asks its peer for that one id over levin `NOTIFY_REQUEST_GET_OBJECTS` and
// derives every number in the row from the bytes that come back.
//
// DERIVED, NOT TAKEN. The only thing this gate accepts from the wire is the
// BLOB. The id is recomputed from it and compared against the pinned genesis id
// (a peer that answers with different bytes is refused, not believed); the
// weight, the coinbase sum and therefore already_generated_coins come out of
// this repository's own parser. That is the same discipline the anchor loader
// applies to a bundle, and it is why the boot path cannot be used to walk the
// node onto a chain of the peer's choosing.
//
// WHY IT IS A GATE AND NOT A FUNCTION. The blob arrives as a normal
// `on_objects` callback, which the index would answer by parking a block with
// an unknown parent. So the boot sits IN FRONT of the index on the same
// (verify) thread, watches for the one id it is waiting for, seeds, and from
// then on is a transparent forwarder. Everything before the seed is dropped
// with a counter rather than queued: the sync driver re-asks, and holding an
// unbounded pre-boot backlog is the same unbounded allocation the queue caps
// exist to prevent.
//
// GATE 4 (anchor path only): INSTALLED IS NOT TRUSTED. load_anchor() runs three
// gates that judge the bundle against ITSELF, and says in its own banner that
// the fourth -- fetch the block at bundle.height from peers and refuse to start
// unless it hashes to bundle.id -- is the CALLER's, because it is the only one
// that can catch a bundle which is internally perfect and names a block that is
// not on this network. boot_from_anchor() below therefore does two things where
// it used to do one: it installs the bundle in the index AND it arms
// AnchorNetworkConfirm (node/xmr_anchor_confirm.hpp) with the height and id the
// bundle pinned.
//
// While that gate is PENDING this class is transparent to nothing. Every
// inbound blob is offered to the confirm and then DROPPED rather than forwarded
// -- a node that connected blocks onto an unconfirmed trust root would be doing
// exactly the work gate 4 exists to refuse -- and the serving reads that would
// hand a block or a chain splice to a peer answer with nothing. The one read
// that stays truthful and live is our_sync_data(): a levin handshake is a
// PRECONDITION of the very fetch this gate needs, so advertising the anchor tip
// we really did install is both honest and necessary. NativeNode::start() does
// not return true until the confirm settles, so nothing above this class --
// stratum, templates, settlement -- is ever offered an unconfirmed chain.
//
// SCOPE FENCE (standing XMR-lane rule): everything under src/impl/xmr/. No
// consensus digest, no src/sharechain/v37.
//
// Header-only. STL only (plus the tree's own consensus primitives, which link
// xmr_coin for keccak and the tree hash).
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "impl/xmr/native/anchor/xmr_anchor_load.hpp"
#include "impl/xmr/native/chain/xmr_chain_index.hpp"
#include "impl/xmr/native/node/xmr_anchor_confirm.hpp"
#include "impl/xmr/native/consensus/xmr_block_id.hpp"
#include "impl/xmr/native/consensus/xmr_block_parse.hpp"
#include "impl/xmr/native/consensus/xmr_hf_table.hpp"
#include "impl/xmr/native/contracts/chain_index.hpp"
#include "impl/xmr/native/contracts/serving.hpp"
#include "impl/xmr/native/contracts/types.hpp"

namespace c2pool::xmr::native::rt {

enum class BootMode : std::uint8_t {
    Genesis = 0,   // seed row 0 from the genesis blob, fetched over levin
    Anchor,        // seed from a loaded, self-checked AnchorBundle
    // The SOLO path: the same row 0, through the same gate, with the blob
    // assembled locally (xmr_genesis_blob.hpp) instead of asked for. A node
    // with no peer has nobody to ask; the id check is identical either way.
    LocalGenesis,
};

inline const char* to_string(BootMode m) noexcept {
    switch (m) {
        case BootMode::Genesis:      return "genesis";
        case BootMode::Anchor:       return "anchor";
        case BootMode::LocalGenesis: return "local-genesis";
    }
    return "?";
}

// ---------------------------------------------------------------------------
// The genesis row, derived from the genesis blob.
//
// difficulty and cumulative_difficulty are 1 because monerod's own
// `get_difficulty_for_next_block` answers 1 at db height 0 and the genesis
// block's stored cumulative difficulty is that same 1 -- which
// `get_block_header_by_height(0)` reports on every network, and which the
// parity oracle re-checks against the daemon at every sampled height, so a
// wrong constant here cannot pass unnoticed.
// ---------------------------------------------------------------------------
inline bool genesis_row_from_blob(const std::vector<std::uint8_t>& blob,
                                  const Hash& expected_id, ChainRow& out,
                                  std::string& why) {
    out = ChainRow{};
    why.clear();

    ParsedBlock pb;
    const BlockParseStatus ps = parse_block(blob, pb);
    if (ps != BlockParseStatus::Ok) {
        why = std::string("genesis blob does not parse: ") + to_string(ps);
        return false;
    }
    const BlockIdentity id = block_identity(blob.data(), pb);
    if (id.id != expected_id) {
        why = "the block a peer answered with is not this network's genesis block";
        return false;
    }
    CoinbaseFields cb;
    if (!parse_coinbase_fields(blob.data(), pb, cb)) {
        why = "genesis coinbase fields do not read back";
        return false;
    }
    if (cb.height != 0 || !pb.tx_hashes.empty()) {
        why = "the genesis block must be height 0 with no transactions";
        return false;
    }

    out.height           = 0;
    out.id               = id.id;
    out.prev_id          = pb.header.prev_id;
    out.timestamp        = pb.header.timestamp;
    out.major_version    = static_cast<std::uint8_t>(pb.header.major_version);
    out.minor_version    = static_cast<std::uint8_t>(pb.header.minor_version);
    out.block_weight     = pb.miner_tx.weight;
    out.long_term_weight = pb.miner_tx.weight;
    out.difficulty            = U128{1, 0};
    out.cumulative_difficulty = U128{1, 0};
    out.base_reward      = cb.output_sum;
    out.fees             = 0;
    out.reward           = cb.output_sum;
    out.already_generated_coins = cb.output_sum;
    // The trust root is verified by agreement, not by work: it is the one block
    // every implementation of this network compiles in.
    out.pow_verified     = true;
    return true;
}

// ---------------------------------------------------------------------------
// ChainBoot
//
// It is BOTH halves of the boot, and the second half is the one that is easy to
// miss until a real daemon is on the other end of the socket.
//
// THE INBOUND HALF is the obvious one: watch for the genesis blob, seed, then
// forward.
//
// THE SERVING HALF is what keeps the connection alive long enough for that to
// happen. monerod's process_payload_sync_data asks `m_core.have_block(top_id)`
// about the tip its peer advertised; when the answer is no it moves the
// connection to state_synchronizing and sends NOTIFY_REQUEST_CHAIN. An index
// with no rows advertises an ALL-ZERO top id -- a block no daemon has -- so
// every peer immediately asks us for a chain we cannot supply, our
// find_supplement answers nullopt, and monerod's own rule (no common block =>
// close) drops the connection before the boot fetch can be issued. Observed
// exactly that way on the first live regtest run: `handshakes=2` and
// `last_close=... (no common block for a chain request)`.
//
// So before the seed lands this class answers the io-thread serving reads
// ITSELF, with the truthful description of a node that holds only the block
// every implementation of this network compiles in:
//
//     current_height = 1, top_id = <pinned genesis id>, cumulative_difficulty = 1
//
// which is byte-for-byte what a freshly initialised monerod on the same network
// advertises. Once the index is seeded every one of these calls is a plain
// forward and this class stops having an opinion.
// ---------------------------------------------------------------------------
class ChainBoot final : public IChainIndexInbound, public IChainServing {
public:
    // What a RESPONSE_CHAIN_ENTRY said, recorded whether or not the index was
    // ready to consume it. This is the read-only probe's whole evidence: a
    // daemon that answers a genesis-terminated locator with its own height and
    // a run of ids has accepted our network id, our handshake and our locator
    // terminus -- the three things a levin client can get wrong and see nothing
    // but silence for.
    struct ChainEntryNote {
        bool          have         = false;
        std::uint64_t start_height = 0;
        std::uint64_t total_height = 0;
        std::size_t   ids          = 0;
        Hash          first_id{};
        Hash          last_id{};
        bool          first_block_present = false;
        std::size_t   first_block_size    = 0;
    };

    struct Stats {
        bool          booted           = false;
        std::uint64_t blobs_inspected  = 0;
        std::uint64_t dropped_preboot  = 0;
        std::uint64_t refusals         = 0;   // a blob that claimed to be genesis and was not
        std::uint64_t chain_entries    = 0;
        std::string   why;                    // the last refusal, or the boot's own note
        ChainEntryNote last_entry{};
        // GATE 4. Disarmed on the genesis path; Pending/Confirmed/Refused on the
        // anchor path. `dropped_unconfirmed` is counted apart from
        // `dropped_preboot` because the two mean different things: one is "we do
        // not have a trust root yet", the other is "we have one and have not yet
        // been allowed to believe it".
        AnchorNetworkConfirm::Stats anchor{};
        std::uint64_t dropped_unconfirmed = 0;
    };

    ChainBoot(ChainIndex& index, BootMode mode, Hash genesis_id, XmrNet net)
        : index_(index), mode_(mode), genesis_id_(genesis_id), net_(net) {}

    // The SOLO boot. `blob` is whatever the caller believes the genesis block
    // of this network to be -- normally rt::local_genesis_blob(). It is fed to
    // the SAME try_seed_() the levin path feeds, so the id is recomputed from
    // the bytes and compared against the pinned genesis id, and a wrong blob is
    // a refusal rather than a chain of somebody's choosing. Nothing about this
    // path trusts the caller more than the wire path trusts a peer; it only
    // removes the need for there to BE a peer.
    bool boot_from_local_genesis(const std::vector<std::uint8_t>& blob, std::string& why) {
        why.clear();
        if (booted()) return true;
        if (blob.empty()) {
            why = "no local genesis blob for this network (malformed literal)";
            return false;
        }
        if (!try_seed_(blob)) {
            std::lock_guard<std::mutex> lk(mu_);
            why = stats_.why.empty()
                      ? std::string("the local genesis blob is not this network's genesis block")
                      : stats_.why;
            return false;
        }
        std::lock_guard<std::mutex> lk(mu_);
        stats_.why = "genesis row seeded from the locally assembled blob (no peer asked)";
        return true;
    }

    // The anchor path boots before the network is touched at all -- and is NOT
    // trusted when it returns. Gates 1..3 run inside load_anchor(); gate 4 is
    // ARMED here and settled later, against peers, by AnchorConfirmDriver.
    // Returning true means "installed and now owed a network confirm", which is
    // why serving_ready() and not booted() is what the serving half consults.
    bool boot_from_anchor(const std::string& path_or_empty, XmrNet net,
                          const std::vector<std::uint64_t>& timestamps_60,
                          std::string& why) {
        AnchorBundle b;
        if (!load_anchor(path_or_empty, net, b, why)) return false;
        if (!index_.boot_from_anchor(b, timestamps_60, why)) return false;
        // Armed BEFORE booted_ is published: on_objects() reads booted() first,
        // and a blob that arrived in between must find the gate already up
        // rather than a booted node with no gate at all.
        confirm_.arm(b);
        std::lock_guard<std::mutex> lk(mu_);
        booted_ = true;
        stats_.booted = true;
        stats_.why = "anchor at height " + std::to_string(b.height)
                   + " installed; " + anchor_boot_duty();
        anchor_ = b;   // kept so the node can seed the output set from format-2 roots
        return true;
    }

    // The bundle the node booted from, or nullptr when it did not anchor-boot.
    // Read on the start path only, after boot_from_anchor() returned true.
    const AnchorBundle* anchor() const {
        std::lock_guard<std::mutex> lk(mu_);
        return anchor_ ? &*anchor_ : nullptr;
    }

    // ── RESUME: the third way a trust root arrives, and the reason it is HERE
    // rather than at the index.
    //
    // A snapshot already contains the trust root -- it is the whole chain from
    // the base the previous session booted on up to the frontier it reached --
    // so a node that loads one is not owed a genesis seed. Loading it straight
    // into the index left that fact where nobody could see it: this class kept
    // `booted_ == false`, so the FIRST inbound blob went to try_seed_(), which
    // seeds row zero with `ChainIndex::seed_direct` -- and seed_direct RESETS
    // the index. The resumed chain was wiped to height 0 and re-walked from
    // genesis, with every proof of work below the old frontier re-run. Observed
    // exactly that way: "RESUMED at 600" and then "[tip] height=1..600" with
    // "randomx hashes=601 verified=600" in the same run.
    //
    // Routing the load through the boot closes it structurally rather than by
    // ordering: on_objects() and on_chain_entry() test booted() FIRST, so once
    // this returns true try_seed_() is unreachable, the serving half forwards
    // to the index (advertising the resumed tip instead of height 1), and the
    // sync driver's booted predicate flips, so it asks for the next block
    // rather than for genesis.
    //
    // GATE 4 IS NOT WEAKENED, and the check is repeated here rather than
    // trusted to the caller's line order: an anchor that has been installed and
    // NOT yet confirmed refuses the resume, because fast-forwarding along a
    // chain the network has not vouched for is the work the gate exists to
    // refuse. On the genesis path the confirm is Disarmed -- therefore ready()
    // -- so nothing changes; on the anchor path this only ever runs after the
    // confirm settled, and if it somehow does not, it fails closed.
    //
    // On ANY failure (a corrupt, foreign or otherwise unloadable image) the
    // index is left as it was and `booted_` is untouched, so the caller falls
    // back to the ordinary boot path: the genesis seed, or the anchor the
    // network just confirmed.
    bool resume_from_snapshot(const std::vector<std::uint8_t>& image, std::string& why) {
        why.clear();
        if (booted() && !confirm_.ready()) {
            why = "refusing to resume over an unconfirmed anchor";
            return false;
        }
        if (!index_.load_snapshot(image, why, anchor())) return false;   // the anchor's rows go under it
        const auto t = index_.tip();
        std::lock_guard<std::mutex> lk(mu_);
        booted_       = true;
        stats_.booted = true;
        stats_.why    = "resumed from snapshot at height "
                      + std::to_string(t ? t->height : 0) + "; no genesis seed owed";
        return true;
    }

    // What a resume says of the difficulty rows under the anchor; "" when the anchor file was not asked for them.
    std::string rows_words() const {
        const AnchorBundle* a = anchor();
        const std::string   n = std::to_string(a ? a->difficulty_window.size() : 0);
        switch (index_.rows_under()) {
            case ChainIndex::RowsUnder::Image: break;
            case ChainIndex::RowsUnder::AnchorFile: return "the " + n + " rows under the anchor are the anchor file's";
            case ChainIndex::RowsUnder::FileDiffers:
                return "the anchor file's " + n + " rows do not go with the snapshot: its own window stays, a side block near "
                       "the anchor may not be judged, and this node may not be able to join a young pool";
        }
        return {};
    }

    bool booted() const {
        std::lock_guard<std::mutex> lk(mu_);
        return booted_;
    }

    // GATE 4, the question the rest of this class asks before it does anything
    // on a peer's behalf: is there a trust root AND has the network agreed to
    // it? On the genesis path the confirm is Disarmed and ready() is true, so
    // this is exactly booted() and nothing changes.
    bool serving_ready() const { return booted() && confirm_.ready(); }

    // The gate itself, for the driver that asks peers and for the status line.
    AnchorNetworkConfirm&       anchor_confirm()       noexcept { return confirm_; }
    const AnchorNetworkConfirm& anchor_confirm() const noexcept { return confirm_; }

    // A START'S ASK for one block by its id (BlockAsker drives it): a second
    // judge, armed long after gate 4 settled. It withholds nothing and serves
    // nothing: it only reads what the peers answer.
    AnchorNetworkConfirm& arm_block_ask(std::uint64_t height, const Hash& id) {
        block_ask_.arm(height, id);
        std::lock_guard<std::mutex> lk(mu_);
        ask_missed_.clear();
        return block_ask_;
    }
    // The ask is over, answered or not: the peers' later answers go to the
    // index alone again, and none is parsed here a second time. An ask that
    // nobody ends is ended by its own bound, and only while it is polled.
    void end_block_ask() {
        block_ask_.disarm();
        std::lock_guard<std::mutex> lk(mu_);
        ask_missed_.clear();
    }
    const AnchorNetworkConfirm& block_ask() const noexcept { return block_ask_; }
    // The peers whose answer named the asked block as one they do not hold.
    std::vector<std::string> take_ask_missed() {
        std::vector<std::string> out;
        std::lock_guard<std::mutex> lk(mu_);
        out.swap(ask_missed_);
        return out;
    }

    Stats stats() const {
        Stats out;
        {
            std::lock_guard<std::mutex> lk(mu_);
            out = stats_;
        }
        out.anchor = confirm_.stats();
        return out;
    }

    // The one id the genesis path is waiting for; the sync driver asks for it.
    const Hash& wanted_genesis() const noexcept { return genesis_id_; }
    BootMode    mode()           const noexcept { return mode_; }

    // --- IChainIndexInbound ------------------------------------------------
    // Peer bookkeeping is never gated: the cohort height (and the synced flag
    // derived from it) must track peers from the first handshake, boot or no
    // boot.
    void on_peer_sync_data(const PeerRef& p, const PeerSyncData& d) override {
        index_.on_peer_sync_data(p, d);
    }

    void on_peer_gone(const PeerRef& p) override { index_.on_peer_gone(p); }

    void on_objects(const PeerRef& p, std::vector<BlockEntry>&& blocks,
                    std::vector<Hash>&& missed, std::uint64_t peer_height) override {
        if (!booted()) {
            for (const BlockEntry& b : blocks) {
                if (try_seed_(b.block_blob)) break;
            }
            if (!booted()) {
                drop_("pre-boot objects");
                return;
            }
        }
        // GATE 4. This is the ONLY path the anchor block can arrive on, so the
        // offer happens before any forwarding decision -- and the answer is
        // dropped either way while the gate is unsettled, because a block
        // connected onto an unconfirmed anchor is work done on a chain we have
        // not yet earned the right to believe in.
        if (!confirm_.ready()) {
            const Hash wanted = confirm_.wanted();
            for (const BlockEntry& b : blocks) {
                if (confirm_.offer_blob(b.block_blob)) break;
            }
            for (const Hash& m : missed) {
                if (m == wanted) { confirm_.note_missed(p.addr); break; }
            }
            if (!confirm_.ready()) {
                drop_unconfirmed_("objects while the anchor is unconfirmed");
                return;
            }
        }
        if (block_ask_.pending()) take_ask_answer_(p, blocks, missed);
        index_.on_objects(p, std::move(blocks), std::move(missed), peer_height);
    }

    void on_chain_entry(const PeerRef& p, ChainEntry&& e) override {
        note_entry_(e);
        if (booted() && !confirm_.ready()) {
            drop_unconfirmed_("chain entry while the anchor is unconfirmed");
            return;
        }
        if (!booted()) {
            // monerod puts the blob of the block at `start_height` in
            // `first_block`, so a locator that terminates at genesis gets the
            // genesis block for free with the very first answer. Taking it here
            // saves a round trip; the object request is still the path that is
            // guaranteed to work (an older daemon may leave the field empty).
            if (!e.first_block.empty()) (void)try_seed_(e.first_block);
            if (!booted()) {
                drop_("pre-boot chain entry");
                return;
            }
        }
        index_.on_chain_entry(p, std::move(e));
    }

    void on_new_block(const PeerRef& p, BlockEntry&& block, std::uint64_t peer_height,
                      bool fluffy) override {
        if (!booted()) { drop_("pre-boot block push"); return; }
        if (!confirm_.ready()) {
            // A push is not an answer to our fetch, but it is still a block off
            // this network, and if it happens to BE the anchor it settles the
            // gate just as well.
            (void)confirm_.offer_blob(block.block_blob);
            if (!confirm_.ready()) {
                drop_unconfirmed_("block push while the anchor is unconfirmed");
                return;
            }
        }
        index_.on_new_block(p, std::move(block), peer_height, fluffy);
    }

    // --- IChainServing (io thread) -----------------------------------------
    PeerSyncData our_sync_data() const override {
        if (booted()) return index_.our_sync_data();
        PeerSyncData d;
        d.current_height        = 1;             // one PAST the tip, monerod's spelling
        d.cumulative_difficulty = U128{1, 0};    // the genesis block's own
        d.top_id                = genesis_id_;
        d.top_version           = hf_version_for_height(net_, 0);
        d.pruning_seed          = 0;
        d.support_flags         = 1;             // fluffy blocks
        return d;
    }

    bool have_block(const Hash& id) const override {
        if (booted()) return index_.have_block(id);
        return id == genesis_id_;
    }

    std::vector<Hash> locator() const override {
        if (booted()) return index_.locator();
        return {genesis_id_};
    }

    std::optional<ChainEntry> find_supplement(const std::vector<Hash>& peer_locator) const override {
        // GATE 4: we do not splice a peer onto a chain we have not been allowed
        // to believe in yet. The cost is stated honestly: monerod closes a
        // connection it can find no common block with, so an UNCONFIRMABLE
        // anchor loses peers here. That is the correct direction of failure --
        // the anchor that peers can serve is the one they already have at our
        // advertised top_id, and for it this branch is never taken.
        if (booted() && !confirm_.ready()) return std::nullopt;
        if (booted()) return index_.find_supplement(peer_locator);
        for (const Hash& id : peer_locator) {
            if (id != genesis_id_) continue;
            ChainEntry e;
            e.start_height = 0;
            e.total_height = 1;
            e.cumulative_difficulty_hint = U128{1, 0};
            e.ids.push_back(genesis_id_);
            return e;
        }
        return std::nullopt;
    }

    // We know the genesis ID before we hold its BYTES, and serving a block we
    // cannot produce is worse than reporting it missed.
    std::optional<BlockEntry> get_block_entry(const Hash& id, bool prune) const override {
        // GATE 4: serving a block is the most literal reading of "before it
        // serves", so it is the first thing the unconfirmed state withholds.
        if (booted() && confirm_.ready()) return index_.get_block_entry(id, prune);
        return std::nullopt;
    }

private:
    // An answer while a start's ask is open: the block asked for goes to its
    // judge. One below the rows the index holds is of no use there and is not
    // handed on; any other goes on with the rest of the answer, because the
    // index's own walk may have asked for it too.
    void take_ask_answer_(const PeerRef& p, std::vector<BlockEntry>& blocks,
                          const std::vector<Hash>& missed) {
        const Hash wanted = block_ask_.wanted();
        for (auto it = blocks.begin(); it != blocks.end(); ++it) {
            if (!block_ask_.offer_blob(it->block_blob)) continue;
            const auto oldest = index_.oldest_row();
            if (oldest && block_ask_.wanted_height() < oldest->height) blocks.erase(it);
            break;
        }
        if (std::find(missed.begin(), missed.end(), wanted) != missed.end()) {
            std::lock_guard<std::mutex> lk(mu_);
            ask_missed_.push_back(p.addr);
        }
    }

    void drop_unconfirmed_(const char* what) {
        std::lock_guard<std::mutex> lk(mu_);
        ++stats_.dropped_unconfirmed;
        stats_.why = what;
    }

    bool try_seed_(const std::vector<std::uint8_t>& blob) {
        if (blob.empty()) return false;
        // BELT, not the fix. seed_direct() RESETS the index, so seeding row zero
        // into an index that already holds rows destroys them. On the real
        // pre-boot path the index is empty and this is never taken; it is here
        // so that any future caller that reaches the seed with a populated
        // index is refused instead of being quietly destructive. The guard is
        // deliberately NOT in ChainIndex::seed_direct: the KATs and the parity
        // replay re-seed a populated index on purpose.
        if (index_.tip().has_value()) {
            std::lock_guard<std::mutex> lk(mu_);
            ++stats_.refusals;
            stats_.why = "refusing to seed genesis over an index that already holds rows";
            return false;
        }
        {
            std::lock_guard<std::mutex> lk(mu_);
            ++stats_.blobs_inspected;
        }
        ChainRow    row;
        std::string why;
        if (!genesis_row_from_blob(blob, genesis_id_, row, why)) {
            std::lock_guard<std::mutex> lk(mu_);
            ++stats_.refusals;
            stats_.why = why;
            return false;
        }
        index_.seed_direct(row,
                           /*difficulty_window=*/{DifficultyRow{row.timestamp,
                                                                row.cumulative_difficulty}},
                           /*short_term_weights=*/{row.block_weight},
                           /*long_term_weights=*/{row.long_term_weight},
                           /*timestamps_60=*/{row.timestamp},
                           /*seed_ids=*/{{0, row.id}});
        std::lock_guard<std::mutex> lk(mu_);
        booted_       = true;
        stats_.booted = true;
        stats_.why    = "genesis row seeded from the levin-delivered blob";
        return true;
    }

    void note_entry_(const ChainEntry& e) {
        std::lock_guard<std::mutex> lk(mu_);
        ++stats_.chain_entries;
        ChainEntryNote n;
        n.have                = true;
        n.start_height        = e.start_height;
        n.total_height        = e.total_height;
        n.ids                 = e.ids.size();
        if (!e.ids.empty()) { n.first_id = e.ids.front(); n.last_id = e.ids.back(); }
        n.first_block_present = !e.first_block.empty();
        n.first_block_size    = e.first_block.size();
        stats_.last_entry     = n;
    }

    void drop_(const char* what) {
        std::lock_guard<std::mutex> lk(mu_);
        ++stats_.dropped_preboot;
        stats_.why = what;
    }

    ChainIndex&           index_;
    BootMode              mode_;
    Hash                  genesis_id_;
    XmrNet                net_;
    // GATE 4. Internally locked (it is fed on the verify thread and read from
    // the consumer's), and Disarmed -- therefore ready() -- unless
    // boot_from_anchor() armed it.
    AnchorNetworkConfirm  confirm_{};
    // A start's ask: gate 4's judge in an object of its own. Disarmed until one
    // begins, and never read by ready(), serving_ready() or the snapshot key.
    AnchorNetworkConfirm  block_ask_{};
    std::vector<std::string> ask_missed_;   // mu_
    mutable std::mutex    mu_;
    bool                  booted_ = false;
    Stats                 stats_{};
    std::optional<AnchorBundle> anchor_;   // kept after an anchor boot (format-2 roots)
};

// ---------------------------------------------------------------------------
// BlockAsker -- one ask for one block, driven.
//
// Gate 4's driver over ChainBoot's second judge, under the bound gate 4 runs
// with (peers, one peer's turn, the wall deadline), with the transactions
// pruned. A peer that answers that it does not hold the block ends its turn at
// once. A POLL like the driver's, on the verify thread like the driver's.
// ---------------------------------------------------------------------------
class BlockAsker {
public:
    BlockAsker(ChainBoot& boot, IChainFetcher& fetcher, const AnchorConfirmConfig& bound,
               AnchorConfirmDriver::ClockMs now_ms, std::uint64_t height, const Hash& id)
        : boot_(boot),
          driver_(fetcher, boot.arm_block_ask(height, id), pruned_(bound), std::move(now_ms)) {}

    BlockAsk poll() {
        for (const std::string& peer : boot_.take_ask_missed()) driver_.on_missed(peer);
        (void)driver_.poll();
        return block_ask_of(boot_.block_ask().stats());
    }

private:
    static AnchorConfirmConfig pruned_(AnchorConfirmConfig c) {
        c.prune = true;
        return c;
    }

    ChainBoot&          boot_;
    AnchorConfirmDriver driver_;
};

} // namespace c2pool::xmr::native::rt
