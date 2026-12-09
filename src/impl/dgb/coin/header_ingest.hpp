// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ===========================================================================
// c2pool::dgb::wire_header_ingest -- connect the embedded P2P header-download
// feed to the HeaderChain so validate_and_append runs on LIVE headers.
//
// The embedded coin P2P layer (coin/p2p_node.hpp, ADD_P2P_HANDLER(headers))
// parses each received `headers` batch into BlockHeaderType records and fires
// dgb::interfaces::Node::new_headers (coin/node_interface.hpp). Until this
// slice nothing consumed that event for the HeaderChain, so validate_and_append
// never ran on live headers: the chain stayed empty and EmbeddedCoinNode
// reported is_synced()==false / tip_hash()==nullopt regardless of P2P traffic.
//
// wire_header_ingest subscribes the chain to that feed. Every announced header
// is converted through the make_header_sample SSOT (coin/header_sample_build.hpp
// -- the SAME pure builder the ingest scaffold pins: block_hash =
// sha256d(80-byte header), target = SetCompact(nBits), pow_hash left 0 for the
// daemon-port scrypt boundary) and handed to HeaderChain::validate_and_append.
//
// LINKAGE (ingest_linked): a header is appended only onto its parent; known
// headers are skipped; a fork branch from any retained header switches the
// tip only once it carries strictly more Scrypt work than the branch it
// replaces (HeaderChain::header_credit: 2^256/(target+1) for a Scrypt header
// that meets its target within pow_limit, 0 for any other), with the chain
// restored on a rejection; a zero or unretained parent is dropped; an empty
// chain takes only the header on genesis. A header more than 2 hours ahead
// of the chain's clock and a fork from below the chain's trusted checkpoint
// are refused, and a headers message of more than 20000 is ignored
// (DigiByte Core MAX_HEADERS_RESULTS).
//
// CONSENSUS DISCIPLINE: beyond the linkage this connector adds NO policy. Disposition
// (VALIDATED_SCRYPT / ACCEPTED_CONTINUITY / REJECTED), the Scrypt-only PoW gate
// and the work-neutral continuity accounting all live inside
// validate_and_append -- the single validation SSOT. Routing the live path
// through it is what makes "the live header feed cannot bypass the Scrypt-only
// gate" concrete rather than theoretical. The batch is ingested in arrival
// order, exactly as the wire delivered it.
//
// LIFETIME: the handler captures `chain` by reference, so `chain` MUST outlive
// `node`. The returned EventDisposable lets a caller tear the subscription down
// explicitly; while it (and the node) live, every new_headers batch is ingested.
// ===========================================================================

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <core/events.hpp>
#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/uint256.hpp>

#include "node_interface.hpp"        // dgb::interfaces::Node (new_headers feed)
#include "header_chain.hpp"          // c2pool::dgb::HeaderChain / HeaderSample
#include "header_sample_build.hpp"   // c2pool::dgb::make_header_sample SSOT

namespace c2pool::dgb
{

// What ingest_linked did with one header.
enum class LinkResult {
    APPENDED,      // onto the tip (or the first header of an empty chain)
    KNOWN,         // already in the retained window: skipped
    BUFFERED,      // a fork header kept aside: its branch has no more Scrypt work yet
    REORGED,       // its branch has more Scrypt work: the tip switched to it
    UNCONNECTED,   // its parent is not retained, or zero, or not genesis on an empty chain: dropped
    REJECTED,      // validate_and_append refused it (the chain is unchanged)
};

// A fork branch below the tip is kept here until it carries more Scrypt work
// than the branch above its fork point (equal work: the first seen keeps the
// tip). At most kMaxForkHeaders headers: one less than the retained window,
// so a switch never evicts its own fork point.
inline constexpr std::size_t kMaxForkHeaders = HeaderChain::HEADER_WINDOW_CAP - 1;

// The most headers one message may carry (DigiByte Core v9.26.7
// net_processing.cpp:128 MAX_HEADERS_RESULTS, the size of a getheaders
// answer; a larger one is a protocol violation there): a larger batch is
// ignored.
inline constexpr std::size_t kMaxHeadersPerMessage = 20000;
struct ForkBuffer {
    u256 parent = 0;
    std::vector<HeaderSample> headers;
    u256 work = 0;   // the Scrypt work the headers are credited with
};

// What a refusal of ingest_linked was for: the reason, the refused header's
// height (0 when not placed), and the ids refused with it (the header; on a
// fork's switch, the fork's header that failed and those after it).
struct LinkRefusal {
    HeaderRefusal why = HeaderRefusal::NONE;
    uint32_t height = 0;
    std::vector<u256> ids;
};

// One header, linked: appended only onto its parent. Rules:
//   - an empty chain with a known `genesis` takes only the header on it,
//     at height 1;
//   - the tip's child is appended (validate_and_append);
//   - a header more than 2 hours ahead of the chain's clock is refused
//     (REJECTED; Core "time-too-new", not kept);
//   - a zero parent on a non-empty chain is refused (UNCONNECTED);
//   - a fork from below the chain's trusted checkpoint is refused
//     (REJECTED; Core "bad-fork-prior-to-checkpoint");
//   - a fork header failing its PoW (CheckProofOfWork), its median time or
//     its V4 nBits in the fork's own context is refused where it arrives
//     (REJECTED), as Core checks every header against its own parent;
//   - a header onto any retained header starts or extends a fork branch,
//     kept aside until that branch carries strictly more Scrypt work
//     (HeaderChain::header_credit) than the branch above its fork point;
//     then the tip switches to it, every header validated in the fork's own
//     context, and on any rejection the chain is restored exactly;
//   - anything else is dropped.
// `cut_depth`, when given, receives the depth of a switch; `refusal`, what a
// REJECTED was for.
inline LinkResult ingest_linked(HeaderChain& chain, ForkBuffer& fork, const HeaderSample& s,
                                const u256& genesis = 0, std::size_t* cut_depth = nullptr,
                                LinkRefusal* refusal = nullptr)
{
    const auto refuse = [refusal](HeaderRefusal why, uint32_t height, std::vector<u256> ids) {
        if (refusal)
            *refusal = LinkRefusal{why, height, std::move(ids)};
        return LinkResult::REJECTED;
    };
    if (chain.time_too_new(s))
        return refuse(HeaderRefusal::TIME_TOO_NEW, 0, {});
    const auto tip = chain.tip_hash();
    const auto append = [&]() {
        const uint32_t height = chain.next_block_height();
        if (chain.validate_and_append(s) == IngestResult::REJECTED)
            return refuse(chain.last_refusal(), height, {s.block_hash});
        return LinkResult::APPENDED;
    };
    if (!tip) {
        if (chain.size() == 0 && !genesis.is_zero()) {
            if (!(s.prev_hash == genesis))
                return LinkResult::UNCONNECTED;
            if (chain.base_height() == 0)
                chain.set_base_height(1);
        }
        return append();
    }
    if (s.prev_hash.is_zero())
        return LinkResult::UNCONNECTED;
    if (s.prev_hash == *tip)
        return append();
    if (chain.find_index(s.block_hash))
        return LinkResult::KNOWN;
    // A fork header's PoW (CheckProofOfWork) at its height; a continuity
    // header (Scrypt-only rules) has none.
    const auto pow_refusal = [&](uint32_t height) {
        const HeaderDisposition d = chain.disposition(s.n_version, height);
        if (d == HeaderDisposition::REJECT)
            return HeaderRefusal::BAD_VERSION_OR_ALGO;
        if (d == HeaderDisposition::ACCEPT_BY_CONTINUITY || chain.pow_ok(s, height))
            return HeaderRefusal::NONE;
        return chain.target_ok(s) ? HeaderRefusal::BAD_POW : HeaderRefusal::BAD_TARGET;
    };
    // A fork header's work in the fork's own context: the chain up to the
    // fork point and the fork's earlier headers (HeaderChain::credit_on).
    if (!fork.headers.empty() && s.prev_hash == fork.headers.back().block_hash) {
        if (fork.headers.size() >= kMaxForkHeaders) {
            fork = ForkBuffer{};
            return LinkResult::UNCONNECTED;
        }
        const auto fp = chain.find_index(fork.parent);
        if (fp) {
            const uint32_t height = static_cast<uint32_t>(chain.base_height() + *fp + 1 + fork.headers.size());
            if (const auto why = pow_refusal(height); why != HeaderRefusal::NONE)
                return refuse(why, height, {s.block_hash});
            if (const auto why = chain.context_refusal(*fp, fork.headers, s); why != HeaderRefusal::NONE)
                return refuse(why, height, {s.block_hash});
        }
        const u256 credit = fp ? chain.credit_on(*fp, fork.headers, s) : chain.header_credit(s);
        fork.headers.push_back(s);
        fork.work = saturating_add(fork.work, credit);
    } else if (const auto pp = chain.find_index(s.prev_hash)) {
        const uint32_t height = static_cast<uint32_t>(chain.base_height() + *pp + 1);
        if (!chain.fork_allowed_from(*pp))
            return refuse(HeaderRefusal::FORK_BELOW_CHECKPOINT, height, {s.block_hash});
        if (const auto why = pow_refusal(height); why != HeaderRefusal::NONE)
            return refuse(why, height, {s.block_hash});
        if (const auto why = chain.context_refusal(*pp, {}, s); why != HeaderRefusal::NONE)
            return refuse(why, height, {s.block_hash});
        fork.parent = s.prev_hash;
        fork.headers.assign(1, s);
        fork.work = chain.credit_on(*pp, {}, s);
    } else {
        return LinkResult::UNCONNECTED;
    }
    const auto p = chain.find_index(fork.parent);
    if (!p) {   // the fork point left the retained window
        fork = ForkBuffer{};
        return LinkResult::UNCONNECTED;
    }
    const std::size_t above = chain.size() - 1 - *p;
    if (!(fork.work > chain.work_after(*p)))
        return LinkResult::BUFFERED;
    // Switch: the fork onto its parent, validated there; restored on reject.
    // The parent is tracked by height (an append may evict the window front).
    const uint64_t parent_height = chain.base_height() + *p;
    const std::vector<HeaderSample> tail = chain.tail_after(*p);
    chain.truncate_after(*p);
    for (std::size_t k = 0; k < fork.headers.size(); ++k) {
        if (chain.validate_and_append(fork.headers[k]) == IngestResult::REJECTED) {
            const HeaderRefusal why = chain.last_refusal();
            std::vector<u256> ids;
            for (std::size_t r = k; r < fork.headers.size(); ++r)
                ids.push_back(fork.headers[r].block_hash);
            // The fork point is still retained (kMaxForkHeaders); guarded all the same.
            if (parent_height >= chain.base_height()) {
                chain.truncate_after(static_cast<std::size_t>(parent_height - chain.base_height()));
                chain.restore_tail(tail);
            }
            fork = ForkBuffer{};
            return refuse(why, static_cast<uint32_t>(parent_height + 1 + k), std::move(ids));
        }
    }
    fork = ForkBuffer{};
    if (cut_depth)
        *cut_depth = above;
    return LinkResult::REORGED;
}

// The wire uint256 of a u256 block id (from_le_bytes inverted).
inline uint256 wire_hash(const u256& v)
{
    std::vector<unsigned char> b(32);
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 8; ++j)
            b[i * 8 + j] = static_cast<unsigned char>((v.limb[i] >> (8 * j)) & 0xffu);
    return uint256(b);
}

// The getheaders locator for `chain` (HeaderChain::locator: the tip, 10 below
// it, then doubling steps), ending with `genesis` when given; [genesis] for
// an empty chain. While a fork branch is kept aside (`fork`), its last header
// comes first, as Core's best header: the answer continues that branch, so a
// branch longer than one answer (up to 20000 headers) is followed.
inline std::vector<uint256> getheaders_locator(const HeaderChain& chain, const uint256& genesis,
                                               const ForkBuffer* fork = nullptr)
{
    std::vector<uint256> out;
    if (fork && !fork->headers.empty())
        out.push_back(wire_hash(fork->headers.back().block_hash));
    for (const auto& h : chain.locator())
        out.push_back(wire_hash(h));
    if (!genesis.IsNull() && (out.empty() || out.back() != genesis))
        out.push_back(genesis);
    return out;
}

// The live ingest's options (main_dgb): the genesis the first header sits
// on, a getheaders request with the chain's locator (an unconnected or a
// buffered fork header: the coin node is asked from the fork point, as Core
// does), the tip height published after each batch (for other threads), the
// depth of a tip switch, and the fork buffer (shared with the locator; one
// is made when none is given).
// The network's nOdoShapechangeInterval: mainnet and regtest 10 days,
// testnet 1 day (chainparams.cpp).
inline uint32_t dgb_odo_interval(DgbNetwork net)
{
    return net == DgbNetwork::TESTNET ? ::dgb::coin::kOdoShapechangeTestnet : ::dgb::coin::kOdoShapechangeMainnet;
}

// A coin peer's misbehaviour on headers, as DigiByte Core v9.26.7
// (net_processing.cpp Misbehaving, DISCOURAGEMENT_THRESHOLD 100): the score
// of the peer the headers come from (reset for a new peer); at 100 the ingest
// asks for it to be disconnected (HeaderIngestOptions::on_misbehaving). And
// the headers refused as invalid (a bounded set): one sent again is refused
// without its PoW digest, and so is a child of one.
inline constexpr int kDiscouragementThreshold = 100;
inline constexpr int kMaxUnconnectingHeadersMsgs = 10;   // MAX_NUM_UNCONNECTING_HEADERS_MSGS
struct HeaderIngestState {
    static constexpr std::size_t kRefusedCap = 4096;
    int misbehavior = 0;          // the coin peer's score
    int unconnecting_msgs = 0;    // headers messages in a row whose first header does not connect
    uint64_t digests = 0;         // PoW digests computed (fill_pow_hash)
    uint64_t disconnects = 0;     // peers the ingest asked to disconnect
    // A disconnect asked for and not done yet (the next peer not connected):
    // the headers still arriving from the dropped peer are ignored, so they
    // cannot ask for a second drop, of the next peer.
    bool drop_pending = false;
    // The connection the score is for (HeaderIngestOptions::
    // connection_generation): a new connection starts a new score.
    uint64_t generation = 0;
    std::set<u256> refused;
    std::deque<u256> refused_order;

    bool is_refused(const u256& id) const { return refused.count(id) != 0; }
    void refuse(const u256& id)
    {
        if (!refused.insert(id).second)
            return;
        refused_order.push_back(id);
        if (refused_order.size() > kRefusedCap) {
            refused.erase(refused_order.front());
            refused_order.pop_front();
        }
    }
    // A new coin peer: its own score.
    void new_peer()
    {
        misbehavior = 0;
        unconnecting_msgs = 0;
        drop_pending = false;
    }

    // Several coin peers at once (the coin peer pool,
    // HeaderIngestOptions::peer): the score above is the peer's whose
    // headers are read (peer); the others' are kept aside, each its own (at
    // most kScoresCap of them).
    static constexpr std::size_t kScoresCap = 256;
    struct Score {
        int misbehavior = 0;
        int unconnecting_msgs = 0;
        bool drop_pending = false;
    };
    std::string peer;
    std::map<std::string, Score> scores;

    // The headers read next are `key`'s: its own score.
    void use_peer(const std::string& key)
    {
        if (key == peer)
            return;
        if (misbehavior != 0 || unconnecting_msgs != 0 || drop_pending) {
            if (scores.size() >= kScoresCap && !scores.count(peer))
                scores.erase(scores.begin());
            scores[peer] = Score{misbehavior, unconnecting_msgs, drop_pending};
        } else {
            scores.erase(peer);
        }
        const auto it = scores.find(key);
        const Score next = it == scores.end() ? Score{} : it->second;
        if (it != scores.end())
            scores.erase(it);
        misbehavior = next.misbehavior;
        unconnecting_msgs = next.unconnecting_msgs;
        drop_pending = next.drop_pending;
        peer = key;
    }

    // `key` is gone (or kept after misbehaving): its score starts again.
    void forget(const std::string& key)
    {
        scores.erase(key);
        if (key == peer)
            new_peer();
    }
};

// The misbehaviour points a header refusal costs the peer that sent it,
// as Core's MaybePunishNodeForBlock: an invalid header (high-hash, a target
// out of range, bad-diffbits, bad-algo, bad-version, time-too-old: Core's
// BLOCK_INVALID_HEADER / BLOCK_INVALID_ALGO) 100; time-too-new (the clock;
// BLOCK_TIME_FUTURE) nothing; a fork from below this chain's checkpoint
// nothing: Core refuses a fork only below its own last checkpoint
// (mainnet 23,500,000), which the retained window never reaches, so the
// floor here is stricter than Core's (a fork between them is a side branch
// there). time-too-old is checked only where it is Core's (a chain holding
// genesis, or 11 headers retained below the header).
inline int header_refusal_points(HeaderRefusal why)
{
    switch (why) {
    case HeaderRefusal::BAD_VERSION_OR_ALGO:
    case HeaderRefusal::BAD_TARGET:
    case HeaderRefusal::BAD_POW:
    case HeaderRefusal::BAD_DIFFBITS:
    case HeaderRefusal::TIME_TOO_OLD:
        return 100;
    default:
        return 0;
    }
}

inline const char* header_refusal_name(HeaderRefusal why)
{
    switch (why) {
    case HeaderRefusal::BAD_VERSION_OR_ALGO: return "bad-version or bad-algo";
    case HeaderRefusal::BAD_TARGET: return "bad target";
    case HeaderRefusal::BAD_POW: return "high-hash";
    case HeaderRefusal::TIME_TOO_OLD: return "time-too-old";
    case HeaderRefusal::BAD_DIFFBITS: return "bad-diffbits";
    case HeaderRefusal::TIME_TOO_NEW: return "time-too-new";
    case HeaderRefusal::FORK_BELOW_CHECKPOINT: return "bad-fork-prior-to-checkpoint";
    default: return "none";
    }
}

struct HeaderIngestOptions {
    u256 genesis = 0;
    // The network's nOdoShapechangeInterval (mainnet 10 days, testnet 1 day).
    uint32_t odo_interval = ::dgb::coin::kOdoShapechangeMainnet;
    std::shared_ptr<ForkBuffer> fork;
    std::function<void()> request_headers;
    std::function<void(uint32_t)> on_tip;
    std::function<void(std::size_t)> on_reorg;
    // The misbehaviour state (one is made when none is given) and the
    // disconnect of the peer once its score reaches 100 (the reason).
    std::shared_ptr<HeaderIngestState> state;
    std::function<void(const std::string&)> on_misbehaving;
    // The coin peer connection's generation (NodeP2P::
    // connection_generation): a message under a new one starts a new score
    // (and ends a pending drop: the dropped peer is gone).
    std::function<uint64_t()> connection_generation;
    // The coin peer the headers come from (the coin peer pool's key): each
    // peer has its own score (HeaderIngestState::use_peer); on_misbehaving
    // is for state->peer.
    std::function<std::string()> peer;
};

// Subscribe `chain` to `node.new_headers`. Returns the subscription handle so
// the caller controls teardown; the subscription persists for the node's life
// if the handle is dropped (EventDisposable does not auto-dispose on destruction).
// A message: refused whole when larger than 20000 headers or not a chain of
// parents (Core: 20 points each); its first header not connecting counts
// toward Core's unconnecting rule (20 points every 10th in a row). Each
// header: an id refused before, or a child of one, refused without its PoW
// digest (100); its place found; the checks needing no digest
// (HeaderChain::cheap_refusal, and a fork from below the checkpoint) before
// the digest is computed (a fork header's median time and V4 nBits in the
// fork's own context too); then linked (ingest_linked). A refusal costs the
// peer its points (header_refusal_points); at 100 the rest of the message is
// dropped and on_misbehaving asked to disconnect it.
inline std::shared_ptr<EventDisposable>
wire_header_ingest(::dgb::interfaces::Node& node, HeaderChain& chain, HeaderIngestOptions opts = {})
{
    auto fork = opts.fork ? opts.fork : std::make_shared<ForkBuffer>();
    auto state = opts.state ? opts.state : std::make_shared<HeaderIngestState>();
    auto fill_logged = std::make_shared<bool>(false);
    return node.new_headers.subscribe(
        [&chain, fork, state, opts, fill_logged](const std::vector<::dgb::coin::BlockHeaderType>& headers)
        {
            // Misbehaving: true once the score reaches the threshold (the
            // peer is to be disconnected; its score starts again).
            const auto punish = [&](int points, const std::string& why) {
                if (points <= 0)
                    return false;
                state->misbehavior += points;
                LOG_WARNING << "[DGB-HEADERS] coin peer misbehaving (+" << points << ", " << state->misbehavior
                            << "): " << why;
                if (state->misbehavior < kDiscouragementThreshold)
                    return false;
                state->new_peer();
                ++state->disconnects;
                if (opts.on_misbehaving) {
                    state->drop_pending = true;   // cleared by the next peer's new_peer()
                    opts.on_misbehaving(why);
                }
                return true;
            };
            // A refused header: its points; an invalid one (100) is kept
            // refused. The unpunished ones are logged once per message.
            std::size_t quiet = 0;
            HeaderRefusal quiet_why = HeaderRefusal::NONE;
            uint32_t quiet_height = 0;
            const auto refused = [&](HeaderRefusal why, uint32_t height, const std::vector<u256>& ids) {
                const int points = header_refusal_points(why);
                if (points >= kDiscouragementThreshold) {
                    for (const auto& id : ids)
                        state->refuse(id);
                } else if (quiet++ == 0) {
                    quiet_why = why;
                    quiet_height = height;
                }
                return punish(points, std::string(header_refusal_name(why)) + " at " + std::to_string(height));
            };
            if (opts.peer)
                state->use_peer(opts.peer());
            if (opts.connection_generation) {
                const uint64_t gen = opts.connection_generation();
                if (gen != state->generation) {
                    state->new_peer();   // a new connection, its own score
                    state->generation = gen;
                }
            }
            if (state->drop_pending)
                return;   // from the peer being dropped
            if (headers.size() > kMaxHeadersPerMessage) {
                punish(20, "headers message size = " + std::to_string(headers.size()));
                return;
            }
            if (headers.empty())
                return;
            // The ids (sha256d, no PoW digest) and the parents' ids; a
            // message is a chain of parents (Core CheckHeadersAreContinuous).
            std::vector<u256> ids(headers.size()), prevs(headers.size());
            for (std::size_t i = 0; i < headers.size(); ++i) {
                auto packed = pack(headers[i]);
                uint256 id = Hash(packed.get_span());
                ids[i] = u256::from_le_bytes(reinterpret_cast<const unsigned char*>(id.begin()));
                uint256 prev_id = headers[i].m_previous_block;
                prevs[i] = u256::from_le_bytes(reinterpret_cast<const unsigned char*>(prev_id.begin()));
                if (i > 0 && !(prevs[i] == ids[i - 1])) {
                    punish(20, "non-continuous headers sequence");
                    return;
                }
            }
            // The first header connecting: onto the tip, a retained header,
            // the kept fork branch, or genesis on an empty chain; or known.
            {
                const auto tip = chain.tip_hash();
                const bool connects =
                    !tip ? (opts.genesis.is_zero() || prevs[0] == opts.genesis)
                         : (prevs[0] == *tip || chain.find_index(prevs[0]).has_value() ||
                            chain.find_index(ids[0]).has_value() ||
                            (!fork->headers.empty() && prevs[0] == fork->headers.back().block_hash) ||
                            state->is_refused(prevs[0]) || state->is_refused(ids[0]));
                if (!connects) {
                    ++state->unconnecting_msgs;
                    LOG_INFO << "[DGB-HEADERS] a batch of " << headers.size()
                             << " header(s) does not connect to the retained chain: dropped";
                    if (opts.request_headers)
                        opts.request_headers();
                    if (state->unconnecting_msgs % kMaxUnconnectingHeadersMsgs == 0)
                        punish(20, std::to_string(state->unconnecting_msgs) + " non-connecting headers");
                    return;
                }
                state->unconnecting_msgs = 0;
            }
            const uint64_t unchecked_before = chain.bits_unchecked();
            std::size_t reorged = 0, unconnected = 0, buffered = 0, deepest = 0;
            for (std::size_t i = 0; i < headers.size(); ++i) {
                const auto& h = headers[i];
                const u256& block_hash = ids[i];
                const u256& prev = prevs[i];
                // Refused before (Core BLOCK_CACHED_INVALID, an outbound peer),
                // or the child of one (BLOCK_INVALID_PREV): no digest.
                if (state->is_refused(block_hash)) {
                    if (punish(100, "a refused header sent again"))
                        return;
                    continue;
                }
                if (state->is_refused(prev)) {
                    state->refuse(block_hash);
                    if (punish(100, "the child of a refused header"))
                        return;
                    continue;
                }
                // Its place: on the tip (or the empty chain), or a fork.
                const auto tip = chain.tip_hash();
                uint32_t height = chain.next_block_height();
                bool on_tip = true;
                std::optional<std::size_t> fork_at;   // a fork header's parent position
                bool fork_extends = false;
                if (!tip) {
                    if (chain.size() == 0 && !opts.genesis.is_zero() && chain.base_height() == 0)
                        height = 1;
                } else if (!(prev == *tip)) {
                    on_tip = false;
                    if (prev.is_zero()) {
                        ++unconnected;
                        continue;
                    }
                    if (chain.find_index(block_hash))
                        continue;
                    const bool extends_fork = !fork->headers.empty() && prev == fork->headers.back().block_hash;
                    if (extends_fork) {
                        const auto fp = chain.find_index(fork->parent);
                        if (!fp) {
                            ++unconnected;
                            continue;
                        }
                        height = static_cast<uint32_t>(chain.base_height() + *fp + 1 + fork->headers.size());
                        fork_at = fp;
                        fork_extends = true;
                    } else if (const auto pp = chain.find_index(prev)) {
                        height = static_cast<uint32_t>(chain.base_height() + *pp + 1);
                        fork_at = pp;
                        if (!chain.fork_allowed_from(*pp)) {
                            if (refused(HeaderRefusal::FORK_BELOW_CHECKPOINT, height, {block_hash}))
                                return;
                            continue;
                        }
                    } else {
                        ++unconnected;
                        continue;
                    }
                }
                // The checks that need no digest first.
                HeaderSample s = make_header_fields(h);
                HeaderRefusal cheap = chain.cheap_refusal(s, height, on_tip);
                if (cheap == HeaderRefusal::NONE && fork_at)
                    cheap = fork_extends ? chain.context_refusal(*fork_at, fork->headers, s)
                                         : chain.context_refusal(*fork_at, {}, s);
                if (cheap != HeaderRefusal::NONE) {
                    if (refused(cheap, height, {block_hash}))
                        return;
                    continue;
                }
                // A non-Scrypt header's own PoW digest only where the chain
                // could place it under the all-algos rules: no header is
                // placed more than the window above the tip.
                const HeaderPolicy& pol = chain.policy();
                const bool algo_digest = pol.all_algos && uint64_t(chain.next_block_height()) +
                                                              HeaderChain::HEADER_WINDOW_CAP >=
                                                          pol.all_algos_from_height;
                fill_pow_hash(s, h, opts.odo_interval, algo_digest);
                ++state->digests;
                std::size_t depth = 0;
                LinkRefusal why;
                switch (ingest_linked(chain, *fork, s, opts.genesis, &depth, &why)) {
                case LinkResult::REORGED: ++reorged; deepest = std::max(deepest, depth); break;
                case LinkResult::BUFFERED: ++buffered; break;
                case LinkResult::UNCONNECTED: ++unconnected; break;
                case LinkResult::REJECTED:
                    if (refused(why.why, why.height, why.ids))
                        return;
                    break;
                default: break;
                }
            }
            if (quiet)
                LOG_INFO << "[DGB-HEADERS] " << quiet << " header(s) refused, the peer not punished (first: "
                         << header_refusal_name(quiet_why) << " at " << quiet_height << ")";
            if (chain.bits_unchecked() > unchecked_before && !*fill_logged) {
                *fill_logged = true;
                LOG_INFO << "[DGB-HEADERS] the MultiShield V4 window is filling: headers are accepted without the"
                            " nBits check until 61 are retained";
            }
            if (reorged) {
                LOG_WARNING << "[DGB-HEADERS] the tip switched to a branch with more work (cut " << deepest
                            << " header(s) deep)";
                if (opts.on_reorg)
                    opts.on_reorg(deepest);
            }
            if ((unconnected || buffered) && opts.request_headers)
                opts.request_headers();
            if (opts.on_tip)
                opts.on_tip(chain.tip_height().value_or(0));
        });
}

} // namespace c2pool::dgb