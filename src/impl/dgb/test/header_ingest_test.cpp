// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// dgb_header_ingest_test -- guards c2pool::dgb::wire_header_ingest, the
// connector that feeds the embedded P2P header-download feed
// (dgb::interfaces::Node::new_headers, fired by coin/p2p_node.hpp's
// ADD_P2P_HANDLER(headers)) into HeaderChain::validate_and_append through the
// make_header_sample SSOT. This is what turns the HeaderChain from a unit-test
// fixture into a chain that advances on LIVE wire headers (lighting up
// tip_hash() -> previousblockhash for the embedded work template).
//
// What it pins:
//   1. Routing -- a header announced on new_headers lands in the chain via
//      make_header_sample (block_hash = sha256d(header)) + validate_and_append.
//   2. Batch fidelity -- a multi-header batch is ingested in arrival order; the
//      tip is the LAST header and the chain grew by the full batch length.
//   3. The connector is the driver -- an un-wired node ingests nothing
//      (no hidden side path appends headers).
//   4. Disposition is DELEGATED, not overridden -- a header validate_and_append
//      REJECTS (unknown algo bits) never reaches the chain; the connector adds
//      no policy of its own and never force-appends.
//
// LIVE PoW gate: make_header_sample now fills pow_hash = scrypt(header) for
// Scrypt-algo headers, so validate_and_append's satisfaction check (pow_hash <=
// target) fires on the ingest path. The Scrypt fixtures below therefore carry
// GENUINE PoW: an easy max-compact target plus a nonce searched until the real
// scrypt digest satisfies it (~2 scrypt evaluations). This keeps the WIRING
// assertions deterministic without hand-mining a hard block -- the sha256d
// block-id KAT (Bitcoin genesis) lives in dgb_header_sample_build_test.
//
// Pulls dgb::interfaces::Node (block.hpp codec) + header_chain.hpp + the
// make_header_sample SSOT, so it links the proven dgb OBJECT-lib SCC set like
// dgb_header_sample_build_test. MUST also appear in BOTH build.yml --target
// allowlists (#143 NOT_BUILT trap).
// ---------------------------------------------------------------------------

#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

#include <core/hash.hpp>

#include <impl/dgb/coin/dgb_checkpoint.hpp>
#include <impl/dgb/coin/p2p_node.hpp>
#include <impl/dgb/coin/header_ingest.hpp>
#include <impl/dgb/coin/node_interface.hpp>
#include <impl/dgb/coin/header_chain.hpp>
#include <impl/dgb/coin/header_sample_build.hpp>
#include <impl/dgb/coin/hash_format.hpp>
#include <impl/dgb/coin/dgb_block_algo.hpp>

using c2pool::dgb::HeaderChain;
using c2pool::dgb::make_header_fields;
using c2pool::dgb::make_header_sample;
using c2pool::dgb::wire_header_ingest;
using dgb::coin::BlockHeaderType;
using dgb::coin::u256_be_display_hex;
using dgb::coin::DGB_BLOCK_VERSION_ALGO;

namespace {

// An easy max-compact target: nBits 0x207fffff expands (compact_to_target,
// arith_uint256::SetCompact) to ~2^255, comfortably below the unconfigured
// chain's (absent) pow_limit ceiling. A uniformly-random scrypt digest lands at
// or under it with ~1/2 probability, so the nonce search below terminates in a
// couple of evaluations.
constexpr uint32_t EASY_BITS = 0x207fffffu;

// Build a Scrypt header (version 1 -> algo nibble 0 == SCRYPT) carrying real,
// satisfiable PoW: starting from seed_nonce, advance the nonce until the live
// make_header_sample scrypt(header) digest is <= the declared target. Returns a
// header validate_and_append's now-live satisfaction gate accepts.
BlockHeaderType satisfiable_scrypt_header(uint32_t seed_nonce, uint32_t timestamp,
                                          const uint256& prev = uint256())
{
    BlockHeaderType h;
    h.m_version = 1;
    h.m_previous_block = prev;
    h.m_merkle_root.SetHex(
        "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
    h.m_timestamp = timestamp;
    h.m_bits      = EASY_BITS;

    for (uint32_t n = seed_nonce; n < seed_nonce + 1000000u; ++n) {
        h.m_nonce = n;
        auto s = make_header_sample(h);
        if (!(s.pow_hash > s.target))   // pow_hash <= target -> PoW satisfied
            return h;
    }
    ADD_FAILURE() << "no satisfiable nonce found for EASY_BITS (astronomically "
                     "unlikely -- check compact_to_target / scrypt wiring)";
    return h;
}

// An unknown-algo header: algo nibble 1 (0x0100) maps to no DigiByte algo, so
// dgb_header_disposition() -> REJECT. validate_and_append must drop it.
BlockHeaderType unknown_algo_header()
{
    BlockHeaderType h = satisfiable_scrypt_header(0, 1231006505u);
    h.m_version = 1 | 0x0100;  // nibble 1 == ALGO_UNKNOWN
    return h;
}

} // namespace

// A fresh HeaderChain is empty -- no tip height, no tip hash.
TEST(HeaderIngest, EmptyChainHasNoTip)
{
    HeaderChain chain;
    EXPECT_FALSE(chain.tip_height().has_value());
    EXPECT_FALSE(chain.tip_hash().has_value());
}

// 1. A Scrypt header announced on new_headers is ingested through
//    make_header_sample + validate_and_append: the chain grows and tip_hash()
//    is the header's sha256d block id. The live scrypt PoW gate accepts it
//    because the fixture carries genuine (easy-target) PoW.
TEST(HeaderIngest, AnnouncedScryptHeaderIsIngested)
{
    HeaderChain chain;
    dgb::interfaces::Node node;
    auto sub = wire_header_ingest(node, chain);

    BlockHeaderType h = satisfiable_scrypt_header(0, 1231006505u);
    node.new_headers.happened(std::vector<BlockHeaderType>{ h });

    ASSERT_TRUE(chain.tip_height().has_value());
    ASSERT_TRUE(chain.tip_hash().has_value());
    EXPECT_EQ(u256_be_display_hex(*chain.tip_hash()),
              u256_be_display_hex(make_header_sample(h).block_hash));
}

// 2. A multi-header batch (each header on the previous one) is ingested in
//    arrival order: the tip is the LAST
//    header, and the chain grew by the full batch length (height delta == 1
//    versus a single-header chain). The second header's nTime is strictly
//    greater (MTP monotonicity gate) and its nonce-search seed distinct, so it
//    is a different, independently-satisfiable Scrypt block.
TEST(HeaderIngest, BatchIngestedInArrivalOrder)
{
    BlockHeaderType h1 = satisfiable_scrypt_header(0, 1231006505u);
    // Linked: the ingest appends a header only onto its parent.
    auto packed1 = pack(h1);
    BlockHeaderType h2 = satisfiable_scrypt_header(1000, 1231006506u, Hash(packed1.get_span()));

    HeaderChain one;
    dgb::interfaces::Node node_one;
    auto sub_one = wire_header_ingest(node_one, one);
    node_one.new_headers.happened(std::vector<BlockHeaderType>{ h1 });

    HeaderChain two;
    dgb::interfaces::Node node_two;
    auto sub_two = wire_header_ingest(node_two, two);
    node_two.new_headers.happened(std::vector<BlockHeaderType>{ h1, h2 });

    ASSERT_TRUE(one.tip_height().has_value());
    ASSERT_TRUE(two.tip_height().has_value());
    // The two-header chain is exactly one block taller than the one-header chain.
    EXPECT_EQ(*two.tip_height(), *one.tip_height() + 1u);
    // Tip is the LAST header of the batch, not the first.
    ASSERT_TRUE(two.tip_hash().has_value());
    EXPECT_EQ(u256_be_display_hex(*two.tip_hash()),
              u256_be_display_hex(make_header_sample(h2).block_hash));
    EXPECT_NE(u256_be_display_hex(*two.tip_hash()),
              u256_be_display_hex(make_header_sample(h1).block_hash));
}

// 3. The connector is the driver: a node with NO ingest subscription appends
//    nothing when headers are announced.
TEST(HeaderIngest, UnwiredNodeIngestsNothing)
{
    HeaderChain chain;
    dgb::interfaces::Node node;  // deliberately NOT wired

    node.new_headers.happened(
        std::vector<BlockHeaderType>{ satisfiable_scrypt_header(0, 1231006505u) });

    EXPECT_FALSE(chain.tip_height().has_value());
    EXPECT_FALSE(chain.tip_hash().has_value());
}

// 4. Disposition is delegated to validate_and_append, not overridden by the
//    connector: an unknown-algo header (REJECT) never reaches the chain.
TEST(HeaderIngest, RejectedHeaderIsNotAppended)
{
    HeaderChain chain;
    dgb::interfaces::Node node;
    auto sub = wire_header_ingest(node, chain);

    // Sanity: this header really is on the unknown-algo (reject) path.
    ASSERT_EQ(unknown_algo_header().m_version & DGB_BLOCK_VERSION_ALGO, 0x0100);

    node.new_headers.happened(std::vector<BlockHeaderType>{ unknown_algo_header() });

    EXPECT_FALSE(chain.tip_height().has_value());
    EXPECT_FALSE(chain.tip_hash().has_value());
}
// 5. A headers message of more than 20000 (DigiByte Core v9.26.7
//    MAX_HEADERS_RESULTS, a full getheaders answer) is ignored whole; one of
//    20000, a chain of parents, is ingested. (SHA256D headers: below the
//    Odo height they extend the chain by continuity, no PoW digest.)
TEST(HeaderIngest, AMessageOfMoreThan20000HeadersIsIgnored)
{
    std::vector<BlockHeaderType> run;
    uint256 prev;
    for (uint32_t i = 0; i < 20001; ++i) {
        BlockHeaderType h;
        h.m_version = 0x20000202;   // SHA256D
        h.m_previous_block = prev;
        h.m_timestamp = 1600000000u + 15u * i;
        h.m_bits = 0x1b0404cbu;
        h.m_nonce = i;
        run.push_back(h);
        auto packed = pack(h);
        prev = Hash(packed.get_span());
    }
    {
        HeaderChain chain;
        dgb::interfaces::Node node;
        auto sub = wire_header_ingest(node, chain);
        node.new_headers.happened(run);
        EXPECT_FALSE(chain.tip_height().has_value());
    }
    {
        HeaderChain chain;
        dgb::interfaces::Node node;
        auto sub = wire_header_ingest(node, chain);
        run.pop_back();
        node.new_headers.happened(run);
        EXPECT_EQ(chain.tip_height(), std::optional<uint32_t>(19999u));
    }
    EXPECT_EQ(c2pool::dgb::kMaxHeadersPerMessage, 20000u);
}

// ── A coin peer's misbehaviour on headers (DigiByte Core v9.26.7
// MaybePunishNodeForBlock / Misbehaving, 100 to disconnect) ─────────────────
namespace {
// A Scrypt header on `prev` whose scrypt digest does NOT meet its target
// (EASY_BITS: about one nonce in two fails).
BlockHeaderType unmet_scrypt_header(uint32_t timestamp, const uint256& prev = uint256())
{
    BlockHeaderType h = satisfiable_scrypt_header(0, timestamp, prev);
    for (uint32_t n = 1; n < 1000000u; ++n) {
        h.m_nonce = n;
        const auto s = make_header_sample(h);
        if (s.pow_hash > s.target)
            return h;
    }
    ADD_FAILURE() << "no failing nonce";
    return h;
}
struct Wired {
    HeaderChain chain;
    dgb::interfaces::Node node;
    std::shared_ptr<c2pool::dgb::HeaderIngestState> state = std::make_shared<c2pool::dgb::HeaderIngestState>();
    std::vector<std::string> disconnects;
    std::shared_ptr<EventDisposable> sub;
    bool redial = true;   // the next peer dialled at once (main_dgb: posted)
    void wire()
    {
        c2pool::dgb::HeaderIngestOptions o;
        o.state = state;
        o.on_misbehaving = [this](const std::string& why) {
            disconnects.push_back(why);
            if (redial)
                state->new_peer();
        };
        sub = wire_header_ingest(node, chain, o);
    }
};
} // namespace

// A header whose PoW digest does not meet its target: the peer is asked to
// be disconnected (100), the header kept refused; sent again it is refused
// without its digest (and the peer punished again).
TEST(HeaderIngestMisbehaviour, AnInvalidPowHeaderDisconnectsThePeer)
{
    Wired w;
    w.wire();
    const BlockHeaderType bad = unmet_scrypt_header(1231006505u);
    w.node.new_headers.happened(std::vector<BlockHeaderType>{bad});
    EXPECT_FALSE(w.chain.tip_height().has_value());
    ASSERT_EQ(w.disconnects.size(), 1u);
    EXPECT_NE(w.disconnects[0].find("high-hash"), std::string::npos) << w.disconnects[0];
    EXPECT_TRUE(w.state->is_refused(make_header_sample(bad).block_hash));
    EXPECT_EQ(w.state->digests, 1u);
    EXPECT_EQ(w.state->misbehavior, 0) << "the score starts again for the next peer";
    // Sent again: no digest.
    w.node.new_headers.happened(std::vector<BlockHeaderType>{bad});
    EXPECT_EQ(w.state->digests, 1u) << "a refused id hashed again";
    EXPECT_EQ(w.disconnects.size(), 2u);
    // Its child: refused without a digest too.
    BlockHeaderType child = satisfiable_scrypt_header(0, 1231006600u, c2pool::dgb::wire_hash(make_header_sample(bad).block_hash));
    w.node.new_headers.happened(std::vector<BlockHeaderType>{child});
    EXPECT_EQ(w.state->digests, 1u);
    EXPECT_EQ(w.disconnects.size(), 3u);
    EXPECT_FALSE(w.chain.tip_height().has_value());
}

// time-too-new: refused, not kept, the peer not punished (Core
// BLOCK_TIME_FUTURE; the clock may be off).
TEST(HeaderIngestMisbehaviour, ATimeFutureHeaderIsRefusedWithoutPunishment)
{
    Wired w;
    w.chain.set_clock([] { return int64_t(1'231'000'000); });
    w.wire();
    const BlockHeaderType h = satisfiable_scrypt_header(0, 1'231'000'000u + 7201u);
    w.node.new_headers.happened(std::vector<BlockHeaderType>{h});
    EXPECT_FALSE(w.chain.tip_height().has_value());
    EXPECT_TRUE(w.disconnects.empty());
    EXPECT_EQ(w.state->misbehavior, 0);
    EXPECT_FALSE(w.state->is_refused(make_header_sample(h).block_hash)) << "kept refused";
    EXPECT_EQ(w.state->digests, 0u) << "time-too-new is a check before the digest";
    // Once the clock reaches it: taken.
    w.chain.set_clock([] { return int64_t(1'231'000'000 + 7201); });
    w.node.new_headers.happened(std::vector<BlockHeaderType>{h});
    EXPECT_TRUE(w.chain.tip_height().has_value());
}

// The checks that need no digest refuse before any is computed: an unknown
// algo (bad-algo) and a target above powLimit, each 100.
TEST(HeaderIngestMisbehaviour, ACheapRefusalComesBeforeAnyDigest)
{
    {
        Wired w;
        w.wire();
        w.node.new_headers.happened(std::vector<BlockHeaderType>{unknown_algo_header()});
        EXPECT_EQ(w.state->digests, 0u);
        ASSERT_EQ(w.disconnects.size(), 1u);
        EXPECT_NE(w.disconnects[0].find("bad-algo"), std::string::npos);
    }
    {
        Wired w;
        w.chain = HeaderChain(c2pool::dgb::dgb_live_header_params(false), 0);   // powLimit 0x1e0fffff
        w.wire();
        BlockHeaderType h = satisfiable_scrypt_header(0, 1231006505u);   // EASY_BITS 0x207fffff: above it
        w.node.new_headers.happened(std::vector<BlockHeaderType>{h});
        EXPECT_EQ(w.state->digests, 0u);
        ASSERT_EQ(w.disconnects.size(), 1u);
        EXPECT_NE(w.disconnects[0].find("bad target"), std::string::npos);
    }
}

// A message: not a chain of parents, or more than 20000 headers: 20 points,
// nothing ingested. Ten in a row whose first header does not connect: 20
// points.
TEST(HeaderIngestMisbehaviour, MalformedAndUnconnectingMessagesCost20)
{
    Wired w;
    w.wire();
    const BlockHeaderType a = satisfiable_scrypt_header(0, 1231006505u);
    const BlockHeaderType b = satisfiable_scrypt_header(7, 1231006600u);   // not on a
    w.node.new_headers.happened(std::vector<BlockHeaderType>{a, b});
    EXPECT_EQ(w.state->misbehavior, 20);
    EXPECT_FALSE(w.chain.tip_height().has_value());
    w.node.new_headers.happened(std::vector<BlockHeaderType>(20001, a));
    EXPECT_EQ(w.state->misbehavior, 40);
    EXPECT_EQ(w.state->digests, 0u);
    // On a chain: messages whose first header's parent is unknown.
    w.state->new_peer();
    w.node.new_headers.happened(std::vector<BlockHeaderType>{a});
    ASSERT_TRUE(w.chain.tip_height().has_value());
    uint256 other;
    other.SetHex("c0ffee");
    const BlockHeaderType off = satisfiable_scrypt_header(0, 1231006700u, other);
    for (int i = 1; i <= 9; ++i)
        w.node.new_headers.happened(std::vector<BlockHeaderType>{off});
    EXPECT_EQ(w.state->misbehavior, 0);
    w.node.new_headers.happened(std::vector<BlockHeaderType>{off});
    EXPECT_EQ(w.state->misbehavior, 20) << "the 10th unconnecting message";
    EXPECT_TRUE(w.disconnects.empty());
}

// A tip child whose nBits are not the V4 next bits (on the seeded mainnet
// chain: a full window): bad-diffbits, 100, before any digest.
TEST(HeaderIngestMisbehaviour, ABadDiffbitsHeaderCosts100BeforeItsDigest)
{
    Wired w;
    ASSERT_TRUE(c2pool::dgb::seed_mainnet_checkpoint(w.chain));
    w.wire();
    const auto bits = w.chain.next_bits(dgb::coin::DgbAlgo::SCRYPT);
    ASSERT_TRUE(bits.has_value());
    BlockHeaderType h;
    h.m_version = 0x20000002;
    h.m_previous_block = c2pool::dgb::wire_hash(*w.chain.tip_hash());
    h.m_timestamp = static_cast<uint32_t>(w.chain.median_time_past() + 30);
    h.m_bits = *bits + 1;
    w.node.new_headers.happened(std::vector<BlockHeaderType>{h});
    EXPECT_EQ(w.state->digests, 0u);
    ASSERT_EQ(w.disconnects.size(), 1u);
    EXPECT_NE(w.disconnects[0].find("bad-diffbits"), std::string::npos) << w.disconnects[0];
    EXPECT_TRUE(w.state->is_refused(make_header_fields(h).block_hash));
}

// time-too-old (a chain holding genesis checks every header): 100, as
// Core's BLOCK_INVALID_HEADER.
TEST(HeaderIngestMisbehaviour, ATimeTooOldHeaderCosts100)
{
    Wired w;
    w.wire();
    const BlockHeaderType a = satisfiable_scrypt_header(0, 1231006505u);
    w.node.new_headers.happened(std::vector<BlockHeaderType>{a});
    ASSERT_TRUE(w.chain.tip_height().has_value());
    const BlockHeaderType old = satisfiable_scrypt_header(3, 1231006505u, c2pool::dgb::wire_hash(*w.chain.tip_hash()));
    w.node.new_headers.happened(std::vector<BlockHeaderType>{old});
    ASSERT_EQ(w.disconnects.size(), 1u);
    EXPECT_NE(w.disconnects[0].find("time-too-old"), std::string::npos);
    EXPECT_EQ(w.state->digests, 1u) << "only the first header's";
}

// A fork from below the checkpoint: refused, the peer not punished (Core
// refuses only below its own last checkpoint, 23,500,000), its id not kept
// refused; at the checkpoint's height and below it alike.
TEST(HeaderIngestMisbehaviour, AForkBelowTheCheckpointIsNotPunished)
{
    EXPECT_EQ(c2pool::dgb::header_refusal_points(c2pool::dgb::HeaderRefusal::FORK_BELOW_CHECKPOINT), 0);
    Wired w;
    ASSERT_TRUE(c2pool::dgb::seed_mainnet_checkpoint(w.chain));
    w.wire();
    const auto cp = c2pool::dgb::mainnet_checkpoint_samples();
    for (const std::size_t parent : {cp.size() - 2, std::size_t(100)}) {
        BlockHeaderType h;
        h.m_version = 0x20000002;
        h.m_previous_block = c2pool::dgb::wire_hash(cp[parent].block_hash);
        h.m_timestamp = static_cast<uint32_t>(cp[parent].n_time + 30);
        h.m_bits = cp[parent].n_bits;
        w.node.new_headers.happened(std::vector<BlockHeaderType>{h});
        EXPECT_FALSE(w.state->is_refused(make_header_fields(h).block_hash)) << parent;
    }
    EXPECT_TRUE(w.disconnects.empty());
    EXPECT_EQ(w.state->misbehavior, 0);
    EXPECT_EQ(w.state->digests, 0u);
    EXPECT_EQ(w.chain.size(), cp.size());
}

// A message whose first header is a refused header's child: refused (100)
// without its digest, the rest of the message with it.
TEST(HeaderIngestMisbehaviour, AMessageOnARefusedHeaderIsRefused)
{
    Wired w;
    w.wire();
    const BlockHeaderType bad = unmet_scrypt_header(1231006505u);
    w.node.new_headers.happened(std::vector<BlockHeaderType>{bad});
    ASSERT_EQ(w.disconnects.size(), 1u);
    const BlockHeaderType child =
        satisfiable_scrypt_header(0, 1231006600u, c2pool::dgb::wire_hash(make_header_sample(bad).block_hash));
    const BlockHeaderType grandchild =
        satisfiable_scrypt_header(0, 1231006700u, c2pool::dgb::wire_hash(make_header_sample(child).block_hash));
    const uint64_t digests = w.state->digests;
    w.node.new_headers.happened(std::vector<BlockHeaderType>{child, grandchild});
    EXPECT_EQ(w.disconnects.size(), 2u);
    EXPECT_EQ(w.state->digests, digests);
    EXPECT_TRUE(w.state->is_refused(make_header_sample(child).block_hash));
    EXPECT_FALSE(w.chain.tip_height().has_value());
}

// A drop asked for and not done yet (main_dgb posts it): the dropped peer's
// further headers are ignored, so they cannot ask for a second drop (of the
// next peer); the next peer's are read.
TEST(HeaderIngestMisbehaviour, OneDropPerMisbehavingPeer)
{
    Wired w;
    w.redial = false;
    w.wire();
    w.node.new_headers.happened(std::vector<BlockHeaderType>{unmet_scrypt_header(1231006505u)});
    ASSERT_EQ(w.disconnects.size(), 1u);
    EXPECT_TRUE(w.state->drop_pending);
    const uint64_t digests = w.state->digests;
    w.node.new_headers.happened(std::vector<BlockHeaderType>{unmet_scrypt_header(1231007000u)});
    EXPECT_EQ(w.disconnects.size(), 1u) << "a second drop for one misbehaviour";
    EXPECT_EQ(w.state->digests, digests);
    w.state->new_peer();   // the next peer dialled
    EXPECT_FALSE(w.state->drop_pending);
    w.node.new_headers.happened(std::vector<BlockHeaderType>{unmet_scrypt_header(1231007000u)});
    EXPECT_EQ(w.disconnects.size(), 2u);
}

// A peer's score is per connection: a message under a new connection
// generation (the coin node's) starts a new score and ends a pending drop;
// one read on the dropped connection is not the current peer's
// (from_current_peer: the coin node drops it), so it is never charged to
// the next peer.
TEST(HeaderIngestMisbehaviour, AScoreIsPerConnection)
{
    using dgb::coin::p2p::from_current_peer;
    // Two sockets' own address members: the dropped connection's and the
    // next one's, to the same IP:port.
    const NetService old_socket(std::string("10.0.0.1"), 12024), next_socket(std::string("10.0.0.1"), 12024);
    ASSERT_TRUE(old_socket == next_socket) << "the same IP:port";
    EXPECT_TRUE(from_current_peer(&next_socket, next_socket));
    EXPECT_FALSE(from_current_peer(&next_socket, old_socket))
        << "a message of the dropped connection, after a re-dial to the same address";
    EXPECT_FALSE(from_current_peer(nullptr, old_socket)) << "no peer connected";

    HeaderChain chain;
    dgb::interfaces::Node node;
    auto state = std::make_shared<c2pool::dgb::HeaderIngestState>();
    uint64_t gen = 1;
    int drops = 0;
    c2pool::dgb::HeaderIngestOptions o;
    o.state = state;
    o.connection_generation = [&gen] { return gen; };
    o.on_misbehaving = [&drops](const std::string&) { ++drops; };   // the drop is posted: not done here
    auto sub = wire_header_ingest(node, chain, o);
    // Connection 1 misbehaves: a drop is pending; its further headers are ignored.
    node.new_headers.happened(std::vector<BlockHeaderType>{unmet_scrypt_header(1231006505u)});
    EXPECT_EQ(drops, 1);
    EXPECT_TRUE(state->drop_pending);
    node.new_headers.happened(std::vector<BlockHeaderType>{unmet_scrypt_header(1231007000u)});
    EXPECT_EQ(drops, 1) << "a queued message of connection 1 asked for a second drop";
    // Connection 2: its own score, the pending drop over; its header taken.
    gen = 2;
    node.new_headers.happened(std::vector<BlockHeaderType>{satisfiable_scrypt_header(0, 1231006505u)});
    EXPECT_FALSE(state->drop_pending);
    EXPECT_EQ(state->misbehavior, 0);
    EXPECT_TRUE(chain.tip_height().has_value());
    EXPECT_EQ(state->generation, 2u);
}
