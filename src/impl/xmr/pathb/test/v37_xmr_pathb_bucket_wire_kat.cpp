// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// v37_xmr_pathb_bucket_wire_kat (pathb_bucket_wire.hpp; ruling 31 P-7; E-8,
// E-9; C25, C27, C43):
//   codec   FC_GETBUCKETS 54 B and FC_BUCKETS round trips; the not-served
//           frame (213 B); every byte refusal; S (160 B) decode; P-14 / P-39 /
//           P-41 / P-42 defaults.
//   honest  the dense FR-B1 chain served from the bin store at `at` = c4
//           (H = b0 + 99) and verified against c4's header: leaf_count(tip(at))
//           = 3 leaves (H(tip) = b0 + 98), the root, the empty leaf, the
//           references, S adopted once at's carried ids are held; the bin
//           sealed at `at` itself (leaf_count(at) = 4) neither served nor
//           accepted (ruling 38); the FR-B1 golden payloads (root dc6ff5da...)
//           through the proof check.
//   lying   wrong leaf_count; a bucket subset (a bin skipped, a row
//           withheld); a forged sum in a row (rows only, and with the payload
//           recomputed); a wrong key reference (missing, stray, out of order,
//           not a point); proofs against the wrong prefix root (peaks, path);
//           the shifted index; a two-bin leaf; rows whose weights pass 2^256 in
//           sum (the largest sum that fits is taken); rows_total above raw_sum /
//           K02 (no row allocated), d_min above raw_sum; an honest server's bins with d_min 0 and
//           with d_min above the receipts' work, taken without a strike; S_parent with one byte
//           changed (pending, then struck; refused when at's body is held).
//   paging  a 5-row bin over 3 pages reassembled; a missing page asked from a
//           second server; pages out of order; every frame within the buffer
//           for a range of buffers.
//   serving `at` off the best chain, unknown, without S -> n = 0 (no strike);
//           an ancestor of the tip served; a prefix up to the first bin
//           without its references; a joiner's prefix MMR serves the leaves
//           after its prefix, and older ones by the siblings kept with their
//           bodies; the per-peer budget (in flight, bytes per minute).
//   refuse  refuse() resets the server's pending S: a server refused after an
//           accepted frame is struck once and none of its S is adopted.
//   P-48    a request over 2,000 bins at max_bytes = one frame: a prefix of
//           whole bins within max_bytes (the next bin would pass it); a first
//           bin above max_bytes -> n = 0; the receiver asks on from the next
//           bin at another server and assembles the uncapped run's bins;
//           bin_hi = 2^64 - 1 at max_bytes = one frame: the same prefix, the
//           bins proved and read = the bins served + 1;
//           BucketServeBudget::remaining = P-42 minus the minute's bytes.
//   rule    a ClaimView double: leaf_servable false for a bin -> the prefix
//           stops before it (n = 0 when it is first); at_servable false -> n = 0;
//           the requester strikes nobody; a double answering as a full node
//           and claims == nullptr serve the same bytes; an `at` held only as
//           an unbound HeaderIndex variant -> n = 0.
//   forged  a self-consistent forged 3-leaf MMR against chain A's anchor -> Peaks.
// ---------------------------------------------------------------------------
#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <stdexcept>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "impl/xmr/pathb/pathb_bin_store.hpp"
#include "impl/xmr/pathb/pathb_bucket_wire.hpp"
#include "impl/xmr/pathb/pathb_buckets.hpp"
#include "impl/xmr/pathb/pathb_claim_view.hpp"
#include "impl/xmr/pathb/pathb_header_index.hpp"
#include "impl/xmr/pathb/pathb_lane_rules.hpp"
#include "pathb_kat_bodies.hpp"
#include "pathb_kat_check.hpp"

using namespace pathb_kat;
namespace pb = ::c2pool::xmr::pathb;

// A request with no P-48 cap (a KAT parameter).
constexpr std::uint64_t kNoServeCap = UINT64_MAX;

namespace {

constexpr std::uint64_t kB0 = 3500000;
constexpr std::uint32_t kChain = 7;
const pb::LaneParams P = pb::kRuledLaneParams;
const std::uint64_t F = P.open_bins;
constexpr std::uint64_t kServerA = 1;
constexpr std::uint64_t kServerB = 2;
const std::uint64_t kFrame = pb::bucket_wire_policy_default(16, pb::zone(16))->frame_bytes;

pb::Hash32 rep(std::uint8_t b) {
    pb::Hash32 h{};
    h.fill(b);
    return h;
}

std::string hx(const pb::Hash32& h) { return hex(h.data(), h.size()); }

pb::Hash32 cid(std::uint8_t tag, std::uint64_t n) {
    pb::Hash32 h{};
    h[0] = tag;
    for (int i = 0; i < 8; ++i) h[1 + i] = static_cast<std::uint8_t>(n >> (8 * i));
    return h;
}

// A placement of `ref` in bin `bin` (own position p_own), optionally with an owner share.
pb::Placement rc(std::uint64_t n, std::uint64_t bin, std::uint64_t p_own, const pb::XmrKeyRef& ref, std::uint64_t work,
                 std::optional<pb::XmrKeyRef> owner = std::nullopt, std::uint16_t p = 0, bool with_ref = true) {
    pb::Placement x;
    x.id = cid(0xEE, n);
    x.bin = bin;
    x.p_own = p_own;
    x.payee = pb::key_ref_identity(ref);
    if (with_ref) x.payee_ref = ref;
    x.work = work;
    if (owner) {
        x.owner = pb::key_ref_identity(*owner);
        x.owner_ref = *owner;
        x.p = p;
    }
    return x;
}

bool step(pb::BinStore& s, const pb::Hash32& id, const pb::Hash32& parent, std::uint64_t h,
          const std::vector<pb::Placement>& pls, bool best = true) {
    bool ok = s.add_carrier(id, parent, h) == pb::AddVerdict::Added;
    for (const pb::Placement& x : pls) ok = ok && s.ingest(id, x) == pb::Ingest::Accepted;
    ok = ok && s.seal(id).has_value();
    if (best) ok = ok && s.switch_best(id) == pb::SwitchVerdict::Switched;
    return ok;
}

// The ratchet state at `at`'s parent and at's carried ids / receipts_root.
pb::RatchetState s_at() {
    pb::RatchetState s = pb::genesis_ratchet_state(pb::kGenesisRulesDigestMainnet);
    s.all = pb::RsWork(36360);
    s.levels = {0, 1, 0, 2};
    s.remembered.front() = pb::kLevelNext;
    s.remembered.back() = pb::kLevelNext;
    return s;
}
const pb::RatchetStateBytes kS = pb::encode_ratchet_state(s_at());
const std::vector<pb::Hash32> kCarried{seq32(0x90), seq32(0xB0)};

// at's header: the record of its tip (its parent) and the mmr_root it commits
// (the root over leaf_count(tip(at)) leaves, as an honest carrier at at commits).
pb::BucketsAnchor anchor_of(const pb::BinStore& s, const pb::Hash32& at, bool with_ids = false) {
    const pb::LaneView v = s.view_at(at);
    pb::BucketsAnchor a;
    a.header_held = true;
    a.s_at = pb::StateAt{pb::kRuledRatchetParams, pb::kRuledLaneParams.r_max, v.pos() - 1};
    a.tip_record = v.record(v.pos() - 1);
    a.mmr_root = v.mmr_root_at(v.pos() - 1);
    a.receipts_root = pb::carrier_receipts_root_over(kCarried, s_at());
    if (with_ids) a.carried_ids = kCarried;
    return a;
}

bool refused(const pb::FrameOutcome& o, pb::BucketsFault f) {
    return o.verdict == pb::BucketsFrameVerdict::Refused && o.fault == f && o.strike == 1;
}

pb::FrameOutcome one(const pb::GetBuckets& q, const std::vector<std::uint8_t>& f, const pb::BucketsAnchor& a,
                     std::uint64_t frame_bytes = 0) {
    pb::BucketsAssembly as(q, kB0, F, frame_bytes ? frame_bytes : kFrame);
    return as.add_frame(kServerA, f, a);
}

pb::BucketsReply dec(const std::vector<std::uint8_t>& f) {
    pb::BucketsReply r;
    if (pb::decode_buckets(f, kChain, r) != pb::BucketsWireError::None) throw std::runtime_error("decode");
    return r;
}

std::vector<std::uint8_t> enc(const pb::BucketsReply& r) {
    const std::optional<std::vector<std::uint8_t>> b = pb::encode_buckets(r);
    if (!b) throw std::runtime_error("encode");
    return *b;
}

// A keyed bucket: one row per (ref, work), miner = key_ref_identity(ref).
pb::L1Bucket keyed_bin(std::uint64_t bin, const std::vector<std::pair<pb::XmrKeyRef, std::uint64_t>>& rows) {
    std::vector<pb::WinEntry> es;
    for (const auto& [ref, work] : rows) {
        pb::WinEntry e;
        e.miner = pb::key_ref_identity(ref);
        e.work = work;
        es.push_back(e);
    }
    return pb::seal_from_entries(bin, es);
}

// A committed MMR over hand-made leaves (a forged `at` in the KAT): the anchor
// commits its root at leaf_count = the number of leaves.
struct Forged {
    pb::BinMmr mmr;
    std::vector<pb::L1Bucket> bins;
    pb::BucketsAnchor anchor;
};

Forged forge(const std::vector<pb::L1Bucket>& bins) {
    Forged f;
    for (const pb::L1Bucket& b : bins) f.mmr.append(pb::mmr_leaf_of(b));
    f.bins = bins;
    f.anchor.header_held = true;
    f.anchor.tip_record = kB0 + F - 1 + bins.size();
    f.anchor.mmr_root = f.mmr.root();
    return f;
}

pb::BucketEntry entry_of(const Forged& f, std::size_t i) {
    pb::BucketEntry e;
    e.payload = f.bins[i];
    e.payload.rows.clear();
    e.rows = f.bins[i].rows;
    e.rows_total = static_cast<std::uint32_t>(e.rows.size());
    const std::optional<pb::MmrProof> pr = f.mmr.prefix_proof(i, f.mmr.leaf_count());
    for (const auto& st : pr->path) e.path.push_back(st.first);
    return e;
}

pb::BucketsReply reply_of(const Forged& f, const pb::Hash32& at, std::size_t first, std::size_t count,
                          const std::vector<pb::XmrKeyRef>& refs) {
    pb::BucketsReply r;
    r.chain_id = kChain;
    r.at = at;
    r.leaf_count = f.mmr.leaf_count();
    r.peaks = f.mmr.peaks();
    r.s_parent = kS;
    r.refs = refs;
    for (std::size_t i = first; i < first + count; ++i) r.entries.push_back(entry_of(f, i));
    return r;
}

std::vector<pb::XmrKeyRef> sorted_refs(std::vector<pb::XmrKeyRef> refs) {
    std::sort(refs.begin(), refs.end(), [](const pb::XmrKeyRef& a, const pb::XmrKeyRef& b) {
        return pb::key_ref_identity(a) < pb::key_ref_identity(b);
    });
    return refs;
}

template <class Body>
void run_part(const char* name, Body&& body) {
    try {
        body();
    } catch (const std::exception& e) {
        check(false, std::string(name) + ": exception " + e.what());
    }
}

// ---------------------------------------------------------------------------
// The chains
// ---------------------------------------------------------------------------
const pb::XmrKeyRef ka = key_ref(0x10), kb = key_ref(0x30), kc = key_ref(0x50), kd = key_ref(0x70),
                    ke = key_ref(0x90), kf = key_ref(0xB0), ko = key_ref(0xD0), kz = key_ref(0xF0);

// A: the FR-B1 shape with a keyed identity: one receipt in b0 and in b0 + 2,
// none in b0 + 1; the record reaches b0 + 98 at c3 (3 leaves) and b0 + 99 at c4
// (4 leaves: bin b0 + 3 seals at c4 itself); c4's header commits the 3 leaves of
// its tip c3. extend(): c5 at b0 + 100 (5 leaves).
struct ChainA {
    pb::BinStore s{P, 64, cid(0x40, 0), kB0, kChain};
    bool ok = true;
    ChainA() {
        ok = ok && step(s, cid(0x40, 1), cid(0x40, 0), kB0, {rc(1, kB0, 1, ka, 18180)});
        ok = ok && step(s, cid(0x40, 2), cid(0x40, 1), kB0 + 2, {rc(2, kB0 + 2, 2, ka, 18180)});
        ok = ok && step(s, cid(0x40, 3), cid(0x40, 2), kB0 + 98, {});
        ok = ok && step(s, cid(0x40, 4), cid(0x40, 3), kB0 + 99, {});
    }
    void extend() { ok = ok && step(s, cid(0x40, 5), cid(0x40, 4), kB0 + 100, {}); }
};

// R: bin b0 holds five payees (one row each), bin b0 + 1 one payee with an
// owner share; the record reaches b0 + 97 at r3 (2 leaves); r4 on r3 commits
// those 2 leaves.
struct ChainR {
    pb::BinStore s{P, 64, cid(0x50, 0), kB0, kChain};
    bool ok = true;
    explicit ChainR(bool kf_ref = true) {
        ok = ok && step(s, cid(0x50, 1), cid(0x50, 0), kB0,
                        {rc(11, kB0, 1, ka, 30000), rc(12, kB0, 1, kb, 20000), rc(13, kB0, 1, kc, 25000),
                         rc(14, kB0, 1, kd, 18180), rc(15, kB0, 1, ke, 40000)});
        ok = ok && step(s, cid(0x50, 2), cid(0x50, 1), kB0 + 1, {rc(16, kB0 + 1, 2, kf, 50000, ko, 1000, kf_ref)});
        ok = ok && step(s, cid(0x50, 3), cid(0x50, 2), kB0 + 97, {});
        ok = ok && step(s, cid(0x50, 4), cid(0x50, 3), kB0 + 97, {});
    }
};

// D: the carrier of position 1 stands in bin b0 + 1 at difficulty 45,000 and carries five receipts of 18,180: two of bin
// b0, where no share of the chain's own stands, and three of its own bin.
struct ChainD {
    pb::BinStore s{P, 64, cid(0x60, 0), kB0, kChain};
    bool ok = true;
    ChainD() {
        pb::Placement own = rc(21, kB0 + 1, 1, kc, 45000);
        own.id = cid(0x60, 1);
        ok = ok && step(s, cid(0x60, 1), cid(0x60, 0), kB0 + 1,
                        {rc(22, kB0, 1, ka, 18180), rc(23, kB0, 1, kb, 18180), rc(24, kB0 + 1, 1, ka, 18180),
                         rc(25, kB0 + 1, 1, kb, 18180), rc(26, kB0 + 1, 1, kd, 18180), own});
        ok = ok && step(s, cid(0x60, 2), cid(0x60, 1), kB0 + 98, {});
        ok = ok && step(s, cid(0x60, 3), cid(0x60, 2), kB0 + 99, {});
    }
};

// ---------------------------------------------------------------------------
// codec
// ---------------------------------------------------------------------------
void codec_vectors() {
    const pb::GetBuckets q{kChain, seq32(0x20), kB0, kB0 + 2};
    const std::vector<std::uint8_t> qb = *pb::encode_getbuckets(q);
    check(qb.size() == 54 && qb[0] == 0x54 && qb[1] == 1 && qb[2] == 7 && qb[3] == 0 && qb[6] == 0x20 &&
                  qb[38] == static_cast<std::uint8_t>(kB0) && qb[46] == static_cast<std::uint8_t>(kB0 + 2),
          "FC_GETBUCKETS = FH(0x54, 1, chain LE) | at | LE64 bin_lo | LE64 bin_hi (54 B)");
    pb::GetBuckets qd;
    check(pb::decode_getbuckets(qb, kChain, qd) == pb::BucketsWireError::None && qd == q, "FC_GETBUCKETS round trip");
    check(!pb::encode_getbuckets(pb::GetBuckets{kChain, seq32(0x20), kB0 + 2, kB0}).has_value(),
          "FC_GETBUCKETS bin_lo > bin_hi not encoded");
    {
        std::vector<std::uint8_t> sw = qb;
        std::swap_ranges(sw.begin() + 38, sw.begin() + 46, sw.begin() + 46);
        check(pb::decode_getbuckets(sw, kChain, qd) == pb::BucketsWireError::BinRange,
              "FC_GETBUCKETS bin_lo > bin_hi refused");
        std::vector<std::uint8_t> op = qb, ver = qb, tr(qb.begin(), qb.end() - 1), tl = qb;
        op[0] = 0x55;
        ver[1] = 2;
        tl.push_back(0);
        check(pb::decode_getbuckets(op, kChain, qd) == pb::BucketsWireError::Opcode &&
                      pb::decode_getbuckets(ver, kChain, qd) == pb::BucketsWireError::Version &&
                      pb::decode_getbuckets(qb, kChain + 1, qd) == pb::BucketsWireError::ChainId &&
                      pb::decode_getbuckets(tr, kChain, qd) == pb::BucketsWireError::Truncated &&
                      pb::decode_getbuckets(tl, kChain, qd) == pb::BucketsWireError::Trailing,
              "FC_GETBUCKETS: opcode, version, chain_id, 53 B, 55 B refused");
    }

    // FC_BUCKETS from the FR-B1 chain
    ChainA a;
    const pb::GetBuckets req{kChain, cid(0x40, 4), kB0, kB0 + 2};
    const std::vector<std::vector<std::uint8_t>> fr = pb::serve_buckets(a.s, req, kS, kFrame, kNoServeCap);
    check(a.ok && fr.size() == 1, "FR-B1 chain: one FC_BUCKETS frame");
    const std::vector<std::uint8_t>& f = fr.at(0);
    const pb::BucketsReply r = dec(f);
    check(enc(r) == f, "FC_BUCKETS decode -> encode reproduces the bytes");
    check(f[0] == 0x55 && f[1] == 1 && r.leaf_count == 3 && r.peaks.size() == 2 && r.refs.size() == 1 &&
                  r.entries.size() == 3 && r.s_parent == kS,
          "FC_BUCKETS fields: leaf_count 3, 2 peaks, 1 reference, 3 entries, S");
    // offsets: n_peaks at 46; peaks 47..110; S 111..270; n_refs 271; first reference 275
    check(f[46] == 2 && f[271] == 1 && f[275] == pb::kPayeeKindXmrStd && f[276] == 64,
          "FC_BUCKETS offsets: n_peaks 46, n_refs 271, reference kind / len 275 / 276");
    const std::size_t expect = 213 + 2 * 32 + 66 + 3 * 107 + 2 * 160 + (1 + 1 + 0) * 32;
    check(f.size() == expect, "FC_BUCKETS size = 213 + peaks + references + entries (" + std::to_string(f.size()) + ")");
    const std::vector<std::uint8_t> ns = pb::encode_buckets_not_served(kChain, req.at);
    const pb::BucketsReply nsr = dec(ns);
    check(ns.size() == 213 && nsr.leaf_count == 0 && nsr.peaks.empty() && nsr.entries.empty() && nsr.refs.empty() &&
                  nsr.s_parent == pb::RatchetStateBytes{},
          "not served: 213 B, leaf_count 0, no peaks, S zero (160 B), no references, n 0");

    pb::BucketsFrameView v;
    const auto derr = [&](std::vector<std::uint8_t> b, std::uint32_t chain = kChain) {
        return pb::decode_buckets_view(b, chain, v);
    };
    std::vector<std::uint8_t> b;
    b = f, b[0] = 0x54;
    check(derr(b) == pb::BucketsWireError::Opcode, "FC_BUCKETS another opcode refused");
    b = f, b[1] = 2;
    check(derr(b) == pb::BucketsWireError::Version, "FC_BUCKETS frame version 2 refused");
    check(derr(f, kChain + 1) == pb::BucketsWireError::ChainId, "FC_BUCKETS another chain_id refused");
    b = f, b[46] = 3;
    check(derr(b) == pb::BucketsWireError::PeakCount, "FC_BUCKETS n_peaks != popcount(leaf_count) refused");
    b.assign(f.begin(), f.end() - 1);
    check(derr(b) == pb::BucketsWireError::Truncated, "FC_BUCKETS one byte short refused");
    b = f, b.push_back(0);
    check(derr(b) == pb::BucketsWireError::Trailing, "FC_BUCKETS a trailing byte refused");
    b = f, b[275] = 0x11;
    check(derr(b) == pb::BucketsWireError::RefKind, "FC_BUCKETS reference kind other than XMR_STD refused");
    b = f, b[276] = 63;
    check(derr(b) == pb::BucketsWireError::RefLength, "FC_BUCKETS reference len 63 refused");
    // the not-served frame cut after n_refs = 2^32 - 1 (n_refs at 207)
    b.assign(ns.begin(), ns.begin() + 211);
    b[207] = b[208] = b[209] = b[210] = 0xff;
    check(derr(b) == pb::BucketsWireError::Truncated && v.refs.empty(),
          "FC_BUCKETS n_refs 2^32 - 1 with no bytes after it: refused as truncated, nothing allocated");
    // the first entry's n_rows (after the reference table and u16 n)
    const std::size_t e0 = 275 + 66 + 2;
    b = f, b[e0 + 96 + 8] = 0xff, b[e0 + 96 + 9] = 0xff;
    check(derr(b) == pb::BucketsWireError::Truncated, "FC_BUCKETS entry n_rows 65535 refused as truncated");

    // the reference table and the K16 author reference are one type (XmrKeyRef): one identity
    {
        const pb::XmrKeyRef xr = pb::author_ref(pb::LaneNet::Mainnet);
        check(hx(pb::key_ref_identity(xr)) == "0bf5439fbd213a43d5c0cf066577adb9b39bb0ccfe622e789eba2b58e6e590aa",
              "the K16 author reference is an XmrKeyRef with the identity of record (mainnet author 0bf5439f...)");
    }

    // the 160-byte ratchet state
    std::array<std::uint8_t, 160> sb{};
    for (std::size_t i = 0; i < sb.size(); ++i) sb[i] = static_cast<std::uint8_t>(i * 7 + 3);
    check(pb::encode_ratchet_state(pb::decode_ratchet_state(sb)) == sb && pb::decode_ratchet_state(kS) == s_at(),
          "S (160 B): decode inverts encode");

    // policy defaults
    check(pb::transport_ceiling(16, pb::zone(16)) == std::optional<std::uint64_t>(600093) &&
                  pb::transport_ceiling(17, pb::zone(17)) == std::optional<std::uint64_t>(1250126),
          "P-14 = FB_CTX header + blob_cap_ctx: 600,093 (hf 16) / 1,250,126 (hf 17)");
    check(*pb::bucket_wire_policy_default(16, pb::zone(16)) == pb::BucketWirePolicy{600093, 1, 6000930},
          "P-39 = P-14, P-41 = 1, P-42 = 10 x P-39");
    check(pb::kBucketFrameFlag == "--pathb-bucket-frame" && pb::kBucketInflightFlag == "--pathb-bucket-inflight" &&
                  pb::kBucketRateFlag == "--pathb-bucket-rate",
          "policy flags named");
}

// ---------------------------------------------------------------------------
// honest replies
// ---------------------------------------------------------------------------
void honest_vectors() {
    ChainA a;
    const pb::Hash32 at = cid(0x40, 4);
    const pb::GetBuckets req{kChain, at, kB0, kB0 + 2};
    const std::vector<std::uint8_t> f = pb::serve_buckets(a.s, req, kS, kFrame, kNoServeCap).at(0);
    pb::BucketsAssembly as(req, kB0, F, kFrame);
    const pb::FrameOutcome o = as.add_frame(kServerA, f, anchor_of(a.s, at));
    check(o.verdict == pb::BucketsFrameVerdict::Accepted && o.strike == 0 && o.bins_completed == 3 && as.complete(),
          "FR-B1 reply: accepted, 3 bins, no strike");
    pb::BinMmr m;
    bool leaves = as.bins().size() == 3;
    for (std::uint64_t i = 0; leaves && i < 3; ++i) {
        const pb::ServedBin& sb = as.bins().at(kB0 + i);
        leaves = sb.leaf == *a.s.best_mmr().leaf(i) && sb.leaf == pb::mmr_leaf_of(sb.bucket);
        m.append(sb.leaf);
    }
    check(leaves, "FR-B1 reply: the leaves are the store's");
    check(m.root() == anchor_of(a.s, at).mmr_root, "FR-B1 reply: the received leaves rebuild at's header mmr_root");
    check(as.bins().at(kB0 + 1).bucket.rows.empty() &&
                  as.bins().at(kB0 + 1).leaf == pb::mmr_leaf_of(pb::seal_from_entries(kB0 + 1, {})),
          "FR-B1 reply: bin b0 + 1 is the E-8 empty leaf");
    check(as.refs().size() == 1 && as.refs().count(pb::key_ref_identity(ka)) == 1 &&
                  as.bins().at(kB0).refs == std::vector<pb::XmrKeyRef>{ka},
          "FR-B1 reply: the reference of the one identity");
    check(as.s_pending(), "FR-B1 reply: S pending until at's carried ids are held");
    const pb::SResolution sr = as.resolve_s(anchor_of(a.s, at, true));
    check(!sr.pending && !sr.adopted && sr.struck == std::vector<std::uint64_t>{kServerA} && !as.s_pending(),
          "FR-B1 reply: S folds with at's receipts_root and carries a level-2 slot: not adopted, struck once");
    check(as.rows_allocated() == 2, "FR-B1 reply: 2 rows allocated");
    // the same reply over the fixture's tip-form twin (levels within kLevelNext, y2 zero): its S folds and is adopted
    {
        pb::RatchetState tw = s_at();
        tw.levels.back() = pb::kLevelNext;
        pb::BucketsAnchor ta = anchor_of(a.s, at, true);
        ta.receipts_root = pb::carrier_receipts_root_over(kCarried, tw);
        const std::vector<std::uint8_t> tf = pb::serve_buckets(a.s, req, pb::encode_ratchet_state(tw), kFrame, kNoServeCap).at(0);
        pb::BucketsAssembly ts(req, kB0, F, kFrame);
        const pb::FrameOutcome to = ts.add_frame(kServerA, tf, ta);
        const pb::SResolution tr = ts.resolve_s(ta);
        check(to.verdict == pb::BucketsFrameVerdict::Accepted && to.strike == 0 && !tr.pending
                      && tr.adopted == std::optional<pb::RatchetState>(tw) && tr.struck.empty(),
              "the reply over a state with no level above 1 and y2 zero: S folds with at's receipts_root and is adopted");
        check(tr.adopted && tr.adopted->remembered == s_at().remembered && tr.adopted->remembered.front() == pb::kLevelNext
                      && tr.adopted->remembered.back() == pb::kLevelNext,
              "remembered_fold: the adopted S holds the server's remembered levels");
    }
    // the same reply over an S whose newest remembered level alone differs: it does not fold, struck once
    {
        pb::RatchetState other = s_at();
        other.levels.back() = pb::kLevelNext;
        pb::BucketsAnchor ta = anchor_of(a.s, at, true);
        ta.receipts_root = pb::carrier_receipts_root_over(kCarried, other);
        other.remembered.back() = pb::kLevelNone;
        const std::vector<std::uint8_t> tf = pb::serve_buckets(a.s, req, pb::encode_ratchet_state(other), kFrame, kNoServeCap).at(0);
        pb::BucketsAssembly ts(req, kB0, F, kFrame);
        const pb::FrameOutcome to = ts.add_frame(kServerA, tf, anchor_of(a.s, at));
        const pb::SResolution tr = ts.resolve_s(ta);
        check(to.verdict == pb::BucketsFrameVerdict::Accepted && to.strike == 0 && !tr.pending && !tr.adopted
                      && tr.struck == std::vector<std::uint64_t>{kServerA},
              "remembered_fold: S with one remembered level changed does not fold with at's receipts_root: struck once, "
              "not adopted");
    }
    // a folding S that is no state rs_step makes at that position, by one line of ratchet_state_takeable alone: answered
    // as one that does not fold, with at's carried ids held or once they are
    for (const char* what : {"a level above 1", "a remembered level above 1", "y2 != 0", "y1 above all",
                             "more work than the window's positions hold", "a tally at a window's last position",
                             "an epoch above the ballot's 15 bits"}) {
        const std::string w = what;
        pb::RatchetState t = s_at();
        t.levels.back() = pb::kLevelNext;
        pb::BucketsAnchor ta = anchor_of(a.s, at, true);
        if (w == "a level above 1")
            t.levels.front() = pb::kLevelNextButOne;
        else if (w == "a remembered level above 1")
            t.remembered.front() = pb::kLevelNextButOne;
        else if (w == "y2 != 0")
            t.y2 = t.all;
        else if (w == "y1 above all")
            t.y1 = t.all + pb::RsWork(1);
        else if (w == "more work than the window's positions hold")
            t.all = pb::most_tallied(ta.s_at) + pb::RsWork(1);
        else if (w == "a tally at a window's last position")
            ta.s_at.x = pb::kRuledRatchetParams.window - 1;
        else
            t.epoch_cur = static_cast<std::uint16_t>(pb::kBallotEpochMask + 1);
        ta.receipts_root = pb::carrier_receipts_root_over(kCarried, t);
        const std::vector<std::uint8_t> tf = pb::serve_buckets(a.s, req, pb::encode_ratchet_state(t), kFrame, kNoServeCap).at(0);
        pb::BucketsAssembly ts(req, kB0, F, kFrame), later(req, kB0, F, kFrame);
        const pb::FrameOutcome to = ts.add_frame(kServerA, tf, ta);
        const pb::SResolution tr = ts.resolve_s(ta);
        pb::BucketsAnchor no_ids = ta;
        no_ids.carried_ids.reset();
        const pb::FrameOutcome lo = later.add_frame(kServerA, tf, no_ids);
        const pb::SResolution lr = later.resolve_s(ta);
        check(refused(to, pb::BucketsFault::SParent) && !tr.adopted && tr.struck.empty()
                      && lo.verdict == pb::BucketsFrameVerdict::Accepted && lo.strike == 0 && !lr.pending && !lr.adopted
                      && lr.struck == std::vector<std::uint64_t>{kServerA} && !later.s_pending(),
              "a folding S with " + w + ": refused as one that does not fold: SParent, or struck once when the ids come later");
    }

    // Bin b0 + 3 seals at `at` (c4) itself: leaf_count(at) = 4 = leaf_count(tip(at)) + 1. The reply is bound to
    // at's own header (ruling 38): 3 leaves, at's header mmr_root.
    {
        const pb::LaneView v4 = a.s.view_at(at);
        const pb::BucketsAnchor a4 = anchor_of(a.s, at);
        check(v4.leaf_count() == 4 && v4.leaf_count_at(v4.pos() - 1) == 3 && dec(f).leaf_count == 3 &&
                      a4.mmr_root == *a.s.best_mmr().prefix_root(3) && a4.mmr_root != v4.mmr_root(),
              "a bin sealing at at itself: leaf_count(at) 4, leaf_count(tip(at)) 3, served leaf_count 3, at's header "
              "root = the root of 3 leaves");
        pb::BucketsReply y = dec(f);
        y.leaf_count = 4;
        y.peaks = *a.s.best_mmr().prefix_peaks(4);
        for (std::size_t i = 0; i < y.entries.size(); ++i) {
            const std::optional<pb::MmrProof> p4 = a.s.best_mmr().prefix_proof(i, 4);
            y.entries.at(i).path.clear();
            for (const auto& st : p4->path) y.entries.at(i).path.push_back(st.first);
        }
        check(refused(one(req, enc(y), a4), pb::BucketsFault::LeafCount),
              "a reply at leaf_count(at) = 4 (peaks and proofs of 4 leaves) -> LeafCount");
        const pb::GetBuckets own{kChain, at, kB0 + 3, kB0 + 3};
        check(pb::serve_buckets(a.s, own, kS, kFrame, kNoServeCap).at(0) == pb::encode_buckets_not_served(kChain, at),
              "the bin sealed at at itself is not served at at (n = 0)");
        const pb::GetBuckets next{kChain, cid(0x40, 0), kB0, kB0};
        check(pb::serve_buckets(a.s, next, kS, kFrame, kNoServeCap).at(0) == pb::encode_buckets_not_served(kChain, next.at),
              "the genesis carrier commits no leaf: n = 0");
    }

    // The FR-B1 golden payloads (miner 0xAA..AA): every proof verifies against
    // dc6ff5da... at leaf_count 3; the empty bin alone is served and accepted;
    // 0xAA..AA has no 66-byte reference, so a reply with its rows is refused.
    const pb::L1Bucket g0 = pb::seal_from_entries(kB0, {pb::WinEntry{rep(0xAA), {}, 18180}});
    const pb::L1Bucket g1 = pb::seal_from_entries(kB0 + 1, {});
    const pb::L1Bucket g2 = pb::seal_from_entries(kB0 + 2, {pb::WinEntry{rep(0xAA), {}, 18180}});
    const Forged g = forge({g0, g1, g2});
    check(hx(g.anchor.mmr_root) == "dc6ff5da350b6e8e7b21fd6e75332e3d5acb872e3637378a5c476486ed9dd49c" &&
                  hx(pb::mmr_leaf_of(g1)) == "dcd7becdd422d3ff25c6477a1f9f26de4c109baf2930b1361bc7d09d46dc8417",
          "FR-B1 golden: root dc6ff5da..., empty leaf dcd7becd...");
    bool proofs = true;
    for (std::uint64_t i = 0; i < 3; ++i) {
        const pb::BucketEntry e = entry_of(g, i);
        proofs = proofs && pb::mmr_verify(g.anchor.mmr_root, pb::mmr_leaf_of(e.payload),
                                          pb::wire_proof(i, 3, e.path, g.mmr.peaks()));
    }
    check(proofs, "FR-B1 golden: the wire proofs (leaf_index = bin_lo - b0) verify against dc6ff5da...");
    const pb::GetBuckets g_one{kChain, seq32(0x66), kB0 + 1, kB0 + 1};
    pb::BucketsAssembly ga(g_one, kB0, F, kFrame);
    const pb::FrameOutcome go = ga.add_frame(kServerA, enc(reply_of(g, g_one.at, 1, 1, {})), g.anchor);
    check(go.verdict == pb::BucketsFrameVerdict::Accepted && ga.complete() &&
                  hx(ga.bins().at(kB0 + 1).leaf) == "dcd7becdd422d3ff25c6477a1f9f26de4c109baf2930b1361bc7d09d46dc8417",
          "FR-B1 golden: bin b0 + 1 served alone is accepted with leaf dcd7becd...");
    const pb::GetBuckets g_all{kChain, seq32(0x66), kB0, kB0 + 2};
    check(refused(one(g_all, enc(reply_of(g, g_all.at, 0, 3, {})), g.anchor), pb::BucketsFault::RefMissing),
          "FR-B1 golden: the identity 0xAA..AA without a reference -> refused (RefMissing)");
}

// ---------------------------------------------------------------------------
// lying servers
// ---------------------------------------------------------------------------
void lying_vectors() {
    ChainA a;
    const pb::Hash32 at = cid(0x40, 4);
    const pb::GetBuckets req{kChain, at, kB0, kB0 + 2};
    const std::vector<std::uint8_t> f = pb::serve_buckets(a.s, req, kS, kFrame, kNoServeCap).at(0);
    const pb::BucketsAnchor an = anchor_of(a.s, at);
    const pb::BucketsReply r = dec(f);

    // wrong leaf_count
    {
        pb::BucketsReply x = r;
        x.leaf_count = 4;
        x.peaks = {seq32(0x01)};
        check(refused(one(req, enc(x), an), pb::BucketsFault::LeafCount),
              "leaf_count 4 at H(tip(at)) = b0 + 98 -> LeafCount");
    }
    // a bucket subset: a bin skipped; a row withheld
    {
        pb::BucketsReply x = r;
        x.entries.erase(x.entries.begin() + 1);
        check(refused(one(req, enc(x), an), pb::BucketsFault::LeafIndex), "a bin skipped (b0, b0 + 2) -> LeafIndex");
        ChainR c;
        const pb::GetBuckets rq{kChain, cid(0x50, 4), kB0, kB0};
        pb::BucketsReply y = dec(pb::serve_buckets(c.s, rq, kS, kFrame, kNoServeCap).at(0));
        y.entries.at(0).rows.pop_back();
        y.entries.at(0).rows_total = 4;
        y.refs.erase(std::remove_if(y.refs.begin(), y.refs.end(),
                                    [&](const pb::XmrKeyRef& k) {
                                        const pb::Hash32 id = pb::key_ref_identity(k);
                                        for (const pb::BucketRow& row : y.entries.at(0).rows)
                                            if (row.miner == id) return false;
                                        return true;
                                    }),
                     y.refs.end());
        const pb::FrameOutcome o = one(rq, enc(y), anchor_of(c.s, rq.at));
        check(c.ok && refused(o, pb::BucketsFault::Bucket) && o.bucket == pb::BucketFault::CompRoot,
              "a row withheld (4 of 5 rows) -> the completed bucket fails (CompRoot)");
    }
    // a forged sum in a row
    {
        pb::BucketsReply x = r;
        x.entries.at(0).rows.at(0).w_miner += pb::Work(1);
        const pb::FrameOutcome o = one(req, enc(x), an);
        check(refused(o, pb::BucketsFault::Bucket) && o.bucket == pb::BucketFault::CompRoot,
              "w_miner + 1 in a row -> refused (CompRoot), server strike 1");
        x.entries.at(0).payload.raw_sum += pb::Work(1);
        x.entries.at(0).payload.comp_root_v = pb::comp_root(x.entries.at(0).rows);
        check(refused(one(req, enc(x), an), pb::BucketsFault::Proof),
              "w_miner + 1 with raw_sum and comp_root recomputed -> the MMR proof fails");
    }
    // a wrong key reference
    {
        pb::BucketsReply x = r;
        x.refs = {kz};
        check(refused(one(req, enc(x), an), pb::BucketsFault::RefMissing),
              "the reference of another key -> the row identity has none (RefMissing)");
        x.refs = sorted_refs({ka, kz});
        check(refused(one(req, enc(x), an), pb::BucketsFault::RefStray),
              "an extra reference whose identity is in no row -> RefStray");
        x.refs.clear();
        check(refused(one(req, enc(x), an), pb::BucketsFault::RefMissing), "no reference -> RefMissing");
        ChainR c;
        const pb::GetBuckets rq{kChain, cid(0x50, 4), kB0, kB0};
        pb::BucketsReply y = dec(pb::serve_buckets(c.s, rq, kS, kFrame, kNoServeCap).at(0));
        check(y.refs.size() == 5, "chain R bin b0: 5 references");
        std::swap(y.refs.at(0), y.refs.at(1));
        check(refused(one(rq, enc(y), anchor_of(c.s, rq.at)), pb::BucketsFault::RefOrder),
              "references out of identity order -> RefOrder");
        // a reference whose spend key does not decompress, bound to its row
        pb::XmrKeyRef bad = ka;
        bad.spend = non_point();
        const Forged fb = forge({keyed_bin(kB0, {{bad, 18180}})});
        const pb::GetBuckets bq{kChain, seq32(0x67), kB0, kB0};
        check(refused(one(bq, enc(reply_of(fb, bq.at, 0, 1, {bad})), fb.anchor), pb::BucketsFault::RefPoint),
              "a reference that does not decompress -> RefPoint");
    }
    // proofs against the wrong prefix root
    {
        ChainA ax;
        ax.extend();
        check(ax.ok && ax.s.head().leaf_count == 5, "chain A extended to 5 leaves (tip b0 + 100)");
        const pb::BucketsAnchor anx = anchor_of(ax.s, at);
        pb::BucketsReply x = dec(pb::serve_buckets(ax.s, req, kS, kFrame, kNoServeCap).at(0));
        check(one(req, enc(x), anx).verdict == pb::BucketsFrameVerdict::Accepted && x.leaf_count == 3,
              "an ancestor of the tip is served at its own leaf_count (3)");
        pb::BucketsReply y = x;
        y.peaks = ax.s.best_mmr().peaks();  // the peaks of 5 leaves (popcount 2, like 3)
        check(refused(one(req, enc(y), anx), pb::BucketsFault::Peaks), "the peaks of leaf_count 5 sent for 3 -> Peaks");
        pb::BucketsReply z = x;
        z.entries.at(2).path.clear();
        const std::optional<pb::MmrProof> p5 = ax.s.best_mmr().prefix_proof(2, 5);
        for (const auto& st : p5->path) z.entries.at(2).path.push_back(st.first);
        check(refused(one(req, enc(z), anx), pb::BucketsFault::Proof),
              "the path of leaf b0 + 2 against the root of 5 leaves -> Proof");
    }
    // the shifted index: leaf j holds bin b0 + j + 1 in a committed MMR
    {
        const Forged s = forge({keyed_bin(kB0 + 1, {{ka, 18180}}), keyed_bin(kB0 + 2, {{ka, 18180}}),
                                keyed_bin(kB0 + 3, {{ka, 18180}})});
        const pb::GetBuckets sq{kChain, seq32(0x68), kB0, kB0 + 2};
        check(refused(one(sq, enc(reply_of(s, sq.at, 0, 3, {ka})), s.anchor), pb::BucketsFault::LeafIndex),
              "shifted index (leaf 0 holds bin b0 + 1, valid proof) -> LeafIndex");
    }
    // a two-bin leaf
    {
        pb::L1Bucket two = keyed_bin(kB0, {{ka, 18180}});
        two.bin_hi = kB0 + 1;
        const Forged t = forge({two});
        const pb::GetBuckets tq{kChain, seq32(0x69), kB0, kB0};
        const pb::FrameOutcome to = one(tq, enc(reply_of(t, tq.at, 0, 1, {ka})), t.anchor);
        check(refused(to, pb::BucketsFault::Bucket) && to.bucket == pb::BucketFault::BinRange,
              "a leaf with bin_hi != bin_lo -> the completed bucket fails (BinRange)");
    }
    // two rows of 2^255 + 18,180 under a committed raw_sum of 36,360, the low 256 bits of their sum
    {
        pb::L1Bucket over = keyed_bin(kB0, {{ka, 18180}, {kb, 18180}});
        pb::Work half;  // 2^255
        half.v[3] = std::uint64_t{1} << 63;
        for (pb::BucketRow& row : over.rows) row.w_miner += half;
        over.comp_root_v = pb::comp_root(over.rows);
        const Forged o = forge({over});
        const pb::GetBuckets oq{kChain, seq32(0x6A), kB0, kB0};
        const pb::FrameOutcome oo = one(oq, enc(reply_of(o, oq.at, 0, 1, sorted_refs({ka, kb}))), o.anchor);
        check(refused(oo, pb::BucketsFault::Bucket) && oo.bucket == pb::BucketFault::RawSum,
              "rows of 2^256 + 36,360 in sum under raw_sum 36,360 -> the completed bucket fails (RawSum)");
        // the largest sum that fits, 2^256 - 1
        pb::L1Bucket full = over;
        full.rows.at(0).w_miner = half;
        full.rows.at(1).w_miner.v = {~std::uint64_t{0}, ~std::uint64_t{0}, ~std::uint64_t{0}, ~std::uint64_t{0} >> 1};
        full.raw_sum.v.fill(~std::uint64_t{0});
        full.comp_root_v = pb::comp_root(full.rows);
        const Forged g = forge({full});
        const pb::GetBuckets gq{kChain, seq32(0x6B), kB0, kB0};
        const pb::FrameOutcome go = one(gq, enc(reply_of(g, gq.at, 0, 1, sorted_refs({ka, kb}))), g.anchor);
        check(go.verdict == pb::BucketsFrameVerdict::Accepted && go.bins_completed == 1,
              "rows of 2^256 - 1 in sum under that raw_sum: the bucket is taken");
    }
    // rows_total against raw_sum / K02 (the least work of a receipt), before any row is allocated
    {
        pb::BucketsReply x = r;
        x.entries.at(0).rows_total = 1000;
        pb::BucketsAssembly as(req, kB0, F, kFrame);
        check(refused(as.add_frame(kServerA, enc(x), an), pb::BucketsFault::RowsTotal) && as.rows_allocated() == 0,
              "rows_total 1000 > raw_sum / K02 = 1 -> refused before any row is allocated");
        pb::L1Bucket leaf;  // 50,000 of raw work: at most two rows of 18,180 or more
        leaf.raw_sum = pb::Work(50000);
        for (const std::uint64_t d : {std::uint64_t{0}, std::uint64_t{18180}, std::uint64_t{45000}, std::uint64_t{50000}}) {
            leaf.d_min = d;
            check(pb::rows_total_ok(leaf, 1) && pb::rows_total_ok(leaf, 2) && !pb::rows_total_ok(leaf, 3)
                          && !pb::rows_total_ok(leaf, 0),
                  "rows_total 1 and 2 of 50,000, never 0 or 3, whatever d_min says (" + std::to_string(d) + ")");
        }
        leaf.d_min = 50001;
        check(!pb::rows_total_ok(leaf, 1), "d_min above raw_sum -> RowsTotal");
        // an honest server's bins whose own bound says nothing of their rows
        ChainD d;
        const pb::GetBuckets dq{kChain, cid(0x60, 3), kB0, kB0 + 1};
        const pb::BucketsAnchor da = anchor_of(d.s, dq.at);
        const std::vector<std::uint8_t> df = pb::serve_buckets(d.s, dq, kS, kFrame, kNoServeCap).at(0);
        const pb::BucketsReply y = dec(df);
        check(d.ok && y.entries.size() == 2 && y.entries.at(0).payload.d_min == 0 && y.entries.at(0).rows_total == 2
                      && y.entries.at(1).payload.d_min == 45000 && y.entries.at(1).rows_total == 4
                      && y.entries.at(1).payload.raw_sum == pb::Work(99540),
              "chain D serves two rows with d_min 0 and four rows of 99,540 with d_min 45,000");
        pb::BucketsAssembly das(dq, kB0, F, kFrame);
        const pb::FrameOutcome dout = das.add_frame(kServerA, df, da);
        check(dout.verdict == pb::BucketsFrameVerdict::Accepted && dout.strike == 0 && dout.bins_completed == 2 && das.complete(),
              "chain D: a bin without an own share and one with receipts under its d_min are taken, no strike");
        for (const auto& [k, n] : std::vector<std::pair<std::size_t, std::uint32_t>>{{0, 3}, {1, 6}}) {
            pb::BucketsReply z = y;
            z.entries.at(k).rows_total = n;
            pb::BucketsAssembly zas(dq, kB0, F, kFrame);
            check(refused(zas.add_frame(kServerA, enc(z), da), pb::BucketsFault::RowsTotal) && zas.rows_allocated() == 0,
                  "chain D: rows_total " + std::to_string(n) + " of bin b0 + " + std::to_string(k)
                          + ", one more than raw_sum / K02 -> refused before any row is allocated");
        }
        x = r;
        x.entries.at(0).rows_total = 0;
        check(refused(one(req, enc(x), an), pb::BucketsFault::RowsTotal), "rows_total 0 for a non-empty leaf -> RowsTotal");
        x = r;
        x.entries.at(1).rows_total = 1;
        check(refused(one(req, enc(x), an), pb::BucketsFault::RowsTotal), "rows_total 1 for the empty leaf -> RowsTotal");
    }
    // S_parent with one byte changed
    {
        pb::BucketsReply x = r;
        x.s_parent[3] ^= 1;
        pb::BucketsAssembly as(req, kB0, F, kFrame);
        check(as.add_frame(kServerA, enc(x), an).verdict == pb::BucketsFrameVerdict::Accepted && as.s_pending(),
              "S one byte changed: pending while at's body is not held");
        const pb::SResolution sr = as.resolve_s(anchor_of(a.s, at, true));
        check(!sr.pending && !sr.adopted && sr.struck == std::vector<std::uint64_t>{kServerA},
              "S one byte changed: struck once at's carried ids are held");
        check(refused(one(req, enc(x), anchor_of(a.s, at, true)), pb::BucketsFault::SParent),
              "S one byte changed with at's body held -> SParent");
    }
}

// ---------------------------------------------------------------------------
// receiver order, paging
// ---------------------------------------------------------------------------
void receiver_vectors() {
    ChainA a;
    const pb::Hash32 at = cid(0x40, 4);
    const pb::GetBuckets req{kChain, at, kB0, kB0 + 2};
    const std::vector<std::uint8_t> f = pb::serve_buckets(a.s, req, kS, kFrame, kNoServeCap).at(0);
    const pb::BucketsAnchor an = anchor_of(a.s, at);

    {
        pb::BucketsAssembly as(req, kB0, F, f.size() - 1);
        const pb::FrameOutcome o = as.add_frame(kServerA, f, an);
        check(o.verdict == pb::BucketsFrameVerdict::Drop && o.fault == pb::BucketsFault::OverBuffer && o.strike == 0,
              "a frame above the buffer -> DROP, 0 tokens");
        const pb::FrameOutcome o2 = as.add_frame(kServerA, pb::encode_buckets_not_served(kChain, at), an);
        check(o2.verdict == pb::BucketsFrameVerdict::Drop && o2.fault == pb::BucketsFault::Unsolicited,
              "after an oversize frame the server's later frames for the request are dropped");
    }
    {
        const pb::GetBuckets other{kChain, cid(0x40, 2), kB0, kB0 + 2};
        const pb::FrameOutcome o = one(other, f, an);
        check(o.verdict == pb::BucketsFrameVerdict::Drop && o.fault == pb::BucketsFault::Unsolicited && o.strike == 0,
              "a reply for another at -> DROP");
        const pb::FrameOutcome n = one(req, pb::encode_buckets_not_served(kChain, at), an);
        check(n.verdict == pb::BucketsFrameVerdict::NotServed && n.strike == 0, "n = 0 -> ask another peer, no verdict");
        pb::BucketsAnchor no_hdr;
        const pb::FrameOutcome d1 = one(req, f, no_hdr);
        check(d1.verdict == pb::BucketsFrameVerdict::Defer && d1.fault == pb::BucketsFault::AtUnknown && d1.strike == 0,
              "at not held as a header -> DEFER");
        std::vector<std::uint8_t> bad = f;
        bad[1] = 2;
        const pb::FrameOutcome w = one(req, bad, an);
        check(refused(w, pb::BucketsFault::Wire) && w.wire == pb::BucketsWireError::Version,
              "a frame that does not decode -> refused, server strike 1");
        pb::BucketsAssembly as(req, kB0, F, kFrame);
        const pb::FrameOutcome w1 = as.add_frame(kServerA, bad, an);
        const pb::FrameOutcome w2 = as.add_frame(kServerA, f, an);
        const pb::FrameOutcome w3 = as.add_frame(kServerB, f, an);
        check(w1.strike == 1 && w2.verdict == pb::BucketsFrameVerdict::Drop && w2.fault == pb::BucketsFault::Unsolicited &&
                      w2.strike == 0 && w3.verdict == pb::BucketsFrameVerdict::Accepted && as.complete(),
              "after a refusal the server's later frames are dropped; another server completes the request");
    }
    {
        const pb::GetBuckets nq{kChain, at, kB0, kB0};
        check(refused(one(nq, f, an), pb::BucketsFault::BinRange), "an entry beyond bin_hi -> BinRange");
        const pb::GetBuckets lq{kChain, at, kB0 + 2, kB0 + 3};
        pb::BucketsReply x = dec(f);
        x.entries.erase(x.entries.begin(), x.entries.begin() + 2);
        x.entries.push_back(x.entries.at(0));
        x.entries.at(1).payload.bin_lo = x.entries.at(1).payload.bin_hi = kB0 + 3;
        check(refused(one(lq, enc(x), an), pb::BucketsFault::LeafIndex),
              "an entry for bin b0 + 3 at leaf_count 3 -> LeafIndex");
    }

    // paging: chain R, bins b0 (5 rows) and b0 + 1 (1 row with an owner) at 900 B per frame
    ChainR c;
    const pb::Hash32 rat = cid(0x50, 4);
    const pb::GetBuckets rq{kChain, rat, kB0, kB0 + 1};
    const pb::BucketsAnchor ran = anchor_of(c.s, rat);
    const std::vector<std::vector<std::uint8_t>> pages = pb::serve_buckets(c.s, rq, kS, 900, kNoServeCap);
    bool within = true;
    for (const auto& p : pages) within = within && p.size() <= 900;
    std::vector<pb::BucketsReply> pr;
    for (const auto& p : pages) pr.push_back(dec(p));
    check(c.ok && pages.size() == 4 && within && pr.at(0).entries.size() == 1 && pr.at(0).entries.at(0).rows.size() == 2 &&
                  pr.at(1).entries.at(0).row_first == 2 && pr.at(2).entries.at(0).row_first == 4 &&
                  pr.at(2).entries.at(0).rows.size() == 1 && pr.at(3).entries.at(0).payload.bin_lo == kB0 + 1 &&
                  pr.at(3).refs.size() == 2,
          "paging at 900 B: bin b0 over 3 pages (2, 2, 1 rows), bin b0 + 1 with its owner reference");
    {
        pb::BucketsAssembly as(rq, kB0, F, 900);
        std::vector<pb::FrameOutcome> os;
        for (const auto& p : pages) os.push_back(as.add_frame(kServerA, p, ran));
        bool acc = true;
        for (const auto& o : os) acc = acc && o.verdict == pb::BucketsFrameVerdict::Accepted && o.strike == 0;
        check(acc && os[0].bins_completed == 0 && os[1].bins_completed == 0 && os[2].bins_completed == 1 &&
                      os[3].bins_completed == 1 && as.complete(),
              "a 3-page bucket reassembled: complete on its third page");
        const pb::LaneView v = c.s.view_at(rat);
        check(pb::encode_bleaf(pb::SealedBin{as.bins().at(kB0).bucket, as.bins().at(kB0).leaf, 0,
                                             as.bins().at(kB0).refs}) == pb::encode_bleaf(*v.bucket(kB0)) &&
                      pb::encode_bleaf(pb::SealedBin{as.bins().at(kB0 + 1).bucket, as.bins().at(kB0 + 1).leaf, 0,
                                                     as.bins().at(kB0 + 1).refs}) == pb::encode_bleaf(*v.bucket(kB0 + 1)),
              "the reassembled buckets and references equal the server's");
    }
    {
        pb::BucketsAssembly as(rq, kB0, F, 900);
        const pb::FrameOutcome o1 = as.add_frame(kServerA, pages.at(0), ran);
        as.abandon(kServerA);  // page 2 not received in time
        const pb::FrameOutcome o3 = as.add_frame(kServerA, pages.at(2), ran);
        std::uint32_t strikes = o1.strike + o3.strike;
        for (const auto& p : pages) strikes += as.add_frame(kServerB, p, ran).strike;
        check(o1.verdict == pb::BucketsFrameVerdict::Accepted && o3.verdict == pb::BucketsFrameVerdict::Drop && as.complete() &&
                      strikes == 0,
              "a missing page: asked from a second server, accepted, no strike");
    }
    {
        pb::BucketsAssembly as(rq, kB0, F, 900);
        as.add_frame(kServerA, pages.at(0), ran);
        check(refused(as.add_frame(kServerA, pages.at(2), ran), pb::BucketsFault::Order),
              "page 3 after page 1 from one server -> Order");
        pb::BucketsAssembly bs(rq, kB0, F, 900);
        bs.add_frame(kServerA, pages.at(0), ran);
        pb::BucketsReply x = pr.at(1);
        x.entries.at(0).rows_total = 6;
        check(refused(bs.add_frame(kServerA, enc(x), ran), pb::BucketsFault::PageConflict),
              "rows_total 6 on page 2 after 5 on page 1 -> PageConflict");
        pb::BucketsAssembly cs(rq, kB0, F, 900);
        cs.add_frame(kServerA, pages.at(0), ran);
        x = pr.at(1);
        x.s_parent[0] ^= 1;
        check(refused(cs.add_frame(kServerA, enc(x), ran), pb::BucketsFault::SChanged),
              "S differs between two frames of one server -> SChanged");
    }
    {
        const pb::GetBuckets one_bin{kChain, rat, kB0, kB0};
        pb::BucketsReply x = dec(pb::serve_buckets(c.s, one_bin, kS, kFrame, kNoServeCap).at(0));
        pb::BucketsReply y = x;
        y.entries.at(0).rows_total = 4;
        check(refused(one(one_bin, enc(y), ran), pb::BucketsFault::PageRange), "5 rows sent with rows_total 4 -> PageRange");
        y = x;
        y.entries.at(0).rows.clear();
        y.refs.clear();
        check(refused(one(one_bin, enc(y), ran), pb::BucketsFault::PageRange),
              "an empty page of a 5-row bin -> PageRange");
    }
    // every frame within the buffer; the reply complete for every buffer from the smallest that holds one row
    {
        bool all = true;
        const std::uint64_t smallest = 213 + 32 + 107 + 32 + 160 + 2 * 66;
        for (std::uint64_t lim : {smallest, smallest + 1, std::uint64_t{700}, std::uint64_t{1000},
                                  std::uint64_t{1500}, std::uint64_t{2500}, kFrame}) {
            const std::vector<std::vector<std::uint8_t>> ps = pb::serve_buckets(c.s, rq, kS, lim, kNoServeCap);
            pb::BucketsAssembly as(rq, kB0, F, lim);
            for (const auto& p : ps) {
                all = all && p.size() <= lim;
                all = all && as.add_frame(kServerA, p, ran).verdict == pb::BucketsFrameVerdict::Accepted;
            }
            all = all && as.complete();
        }
        const std::vector<std::vector<std::uint8_t>> tiny = pb::serve_buckets(c.s, rq, kS, smallest - 1, kNoServeCap);
        check(all && tiny.size() == 1 && tiny[0].size() == 213, "every frame within the buffer at 7 buffers; below "
                                                                 "the smallest the server answers n = 0");
    }
}

// ---------------------------------------------------------------------------
// serving rule, budget
// ---------------------------------------------------------------------------
void serving_vectors() {
    ChainA a;
    // a side carrier at the same height as c4 (not the best chain)
    check(step(a.s, cid(0x41, 4), cid(0x40, 3), kB0 + 99, {}, false), "a side carrier beside c4");
    const pb::GetBuckets side{kChain, cid(0x41, 4), kB0, kB0 + 2};
    const std::vector<std::vector<std::uint8_t>> sf = pb::serve_buckets(a.s, side, kS, kFrame, kNoServeCap);
    check(sf.size() == 1 && sf[0] == pb::encode_buckets_not_served(kChain, side.at),
          "at off the server's best chain -> n = 0, leaf_count 0");
    const pb::FrameOutcome so = one(side, sf[0], anchor_of(a.s, side.at));
    check(so.verdict == pb::BucketsFrameVerdict::NotServed && so.strike == 0, "the n = 0 reply: no strike");
    const pb::GetBuckets unknown{kChain, seq32(0x77), kB0, kB0 + 2};
    check(pb::serve_buckets(a.s, unknown, kS, kFrame, kNoServeCap).at(0) == pb::encode_buckets_not_served(kChain, unknown.at),
          "at unknown to the server -> n = 0");
    const pb::GetBuckets best{kChain, cid(0x40, 4), kB0, kB0 + 2};
    check(pb::serve_buckets(a.s, best, std::nullopt, kFrame, kNoServeCap).at(0) == pb::encode_buckets_not_served(kChain, best.at),
          "S at at's parent not held -> n = 0");
    const pb::GetBuckets below{kChain, cid(0x40, 4), kB0 - 2, kB0};
    check(pb::serve_buckets(a.s, below, kS, kFrame, kNoServeCap).at(0) == pb::encode_buckets_not_served(kChain, below.at),
          "a range starting below b0 -> n = 0");
    const pb::GetBuckets beyond{kChain, cid(0x40, 4), kB0 + 3, kB0 + 9};
    check(pb::serve_buckets(a.s, beyond, kS, kFrame, kNoServeCap).at(0) == pb::encode_buckets_not_served(kChain, beyond.at),
          "a range above leaf_count(tip(at)) -> n = 0");

    // a bin whose identity has no reference ends the served prefix
    ChainR q(false);
    const pb::Hash32 qat = cid(0x50, 4);
    const pb::GetBuckets qq{kChain, qat, kB0, kB0 + 1};
    const std::vector<std::vector<std::uint8_t>> qf = pb::serve_buckets(q.s, qq, kS, kFrame, kNoServeCap);
    pb::BucketsAssembly qa(qq, kB0, F, kFrame);
    const pb::FrameOutcome qo = qa.add_frame(kServerA, qf.at(0), anchor_of(q.s, qat));
    check(q.ok && qf.size() == 1 && qo.verdict == pb::BucketsFrameVerdict::Accepted && qa.complete_through() == kB0 + 1,
          "a bin without a reference for an identity is not served: the prefix ends before it");
    const pb::GetBuckets qq1{kChain, qat, kB0 + 1, kB0 + 1};
    check(pb::serve_buckets(q.s, qq1, kS, kFrame, kNoServeCap).at(0) == pb::encode_buckets_not_served(kChain, qat),
          "... and alone it is not served");

    // a joiner's prefix MMR (from the peaks of 3 leaves) serves the leaves appended after it, and an older one whose body
    // has its siblings up to the peak it was under among the 3 (leaf 2 is such a peak itself);
    // at = c5, whose header commits leaf_count(tip(c5)) = 4 leaves
    ChainA ax;
    ax.extend();
    const pb::BinMmr& full = ax.s.best_mmr();
    pb::BinMmr pre = *pb::BinMmr::from_peaks(3, *full.prefix_peaks(3));
    pre.append(*full.leaf(3));
    const pb::LaneView tip = ax.s.view_at(ax.s.best_tip());
    pb::BucketServeSource src;
    src.b0 = kB0;
    src.leaf_count = 4;
    src.mmr = &pre;
    src.bucket = [&tip](std::uint64_t bin) { return tip.bucket(bin); };
    src.s_parent = kS;
    const std::vector<std::vector<std::uint8_t>> none{pb::encode_buckets_not_served(kChain, ax.s.best_tip())};
    const auto served = [&](const pb::BucketServeSource& from, std::uint64_t lo) {
        return pb::serve_buckets_from(from, pb::GetBuckets{kChain, ax.s.best_tip(), kB0 + lo, kB0 + 3}, kFrame, kNoServeCap);
    };
    pb::BucketServeSource whole_mmr = src;
    whole_mmr.mmr = &full;
    check(served(src, 0) == none && served(src, 1) == none && served(whole_mmr, 0) != none,
          "a prefix MMR of 3 leaves does not serve leaf 0 or 1 whose siblings were not kept");
    check(served(src, 2) == served(whole_mmr, 2), "... and serves leaf 2, a peak among the 3, as the whole MMR does");
    const auto path_of = [](const pb::BinMmr& m, std::uint64_t i, std::uint64_t n) {
        const pb::MmrProof pr = *m.prefix_proof(i, n);
        std::vector<pb::Hash32> p;
        for (const auto& step : pr.path) p.push_back(step.first);
        return p;
    };
    std::map<std::uint64_t, pb::SealedBin> kept;
    for (std::uint64_t i = 0; i < 4; ++i) {
        pb::SealedBin sb = *tip.bucket(kB0 + i);
        sb.path = i < 3 ? path_of(full, i, 3) : std::vector<pb::Hash32>{};
        kept.emplace(kB0 + i, std::move(sb));
    }
    pb::BucketServeSource older = src;
    older.bucket = [&kept](std::uint64_t bin) -> const pb::SealedBin* {
        const auto it = kept.find(bin);
        return it == kept.end() ? nullptr : &it->second;
    };
    check(served(older, 0) == served(whole_mmr, 0), "... and with their siblings all of them, byte for byte as the whole MMR does");
    kept.at(kB0).path.at(0)[0] ^= 1;
    check(served(older, 0) == none, "... but not a body whose siblings do not give the peak");
    {  // every leaf older than a prefix MMR's first, at every later leaf count: its path is the whole MMR's
        pb::BinMmr all;
        std::vector<pb::SealedBin> sbs(40);
        for (std::uint64_t i = 0; i < sbs.size(); ++i) {
            sbs[i].bucket = keyed_bin(kB0 + i, {{ka, 18180 + i}});
            sbs[i].leaf = pb::mmr_leaf_of(sbs[i].bucket);
            all.append(sbs[i].leaf);
        }
        std::uint64_t cases = 0, same = 0;
        for (std::uint64_t n0 = 1; n0 <= 24; ++n0) {
            pb::BinMmr from = *pb::BinMmr::from_peaks(n0, *all.prefix_peaks(n0));
            for (std::uint64_t i = n0; i < sbs.size(); ++i) from.append(sbs[i].leaf);
            for (std::uint64_t i = 0; i < n0; ++i) {
                pb::SealedBin sb = sbs[i];
                sb.path = path_of(all, i, n0);
                for (std::uint64_t n = n0; n <= sbs.size(); ++n, ++cases)
                    if (pb::bw_detail::older_path(from, sb, i, n) == std::optional(path_of(all, i, n))) ++same;
            }
        }
        check(cases == 7400 && same == cases, "the path of a leaf older than the prefix, from its kept siblings and the "
                                              "prefix MMR's nodes, is the whole MMR's (" + std::to_string(same) + " of " +
                                                      std::to_string(cases) + ")");
    }
    const pb::GetBuckets j2{kChain, ax.s.best_tip(), kB0 + 3, kB0 + 3};
    pb::BucketsAssembly ja(j2, kB0, F, kFrame);
    const pb::FrameOutcome jo = ja.add_frame(kServerA, pb::serve_buckets_from(src, j2, kFrame, kNoServeCap).at(0),
                                             anchor_of(ax.s, ax.s.best_tip()));
    check(jo.verdict == pb::BucketsFrameVerdict::Accepted && ja.complete(), "... and serves leaf 3");

    // a body that is not the leaf's (a stale record) ends the served prefix
    {
        std::map<std::uint64_t, pb::SealedBin> held;
        pb::BinMmr m;
        for (std::uint64_t i = 0; i < 4; ++i) {
            pb::SealedBin sb;
            sb.bucket = keyed_bin(kB0 + i, {{ka, 18180 + i}});
            sb.leaf = pb::mmr_leaf_of(sb.bucket);
            sb.refs = {ka};
            m.append(sb.leaf);
            held.emplace(kB0 + i, sb);
        }
        held[kB0 + 2].bucket = keyed_bin(kB0 + 2, {{ka, 30000}});
        held[kB0 + 2].leaf = pb::mmr_leaf_of(held[kB0 + 2].bucket);
        pb::BucketServeSource st;
        st.b0 = kB0;
        st.leaf_count = 4;
        st.mmr = &m;
        st.bucket = [&held](std::uint64_t bin) -> const pb::SealedBin* {
            const auto it = held.find(bin);
            return it == held.end() ? nullptr : &it->second;
        };
        st.s_parent = kS;
        const pb::GetBuckets sq{kChain, seq32(0x6a), kB0, kB0 + 3};
        pb::BucketsAnchor sa;
        sa.header_held = true;
        sa.tip_record = kB0 + F - 1 + 4;
        sa.mmr_root = m.root();
        pb::BucketsAssembly ss(sq, kB0, F, kFrame);
        const pb::FrameOutcome so2 = ss.add_frame(kServerA, pb::serve_buckets_from(st, sq, kFrame, kNoServeCap).at(0), sa);
        check(so2.verdict == pb::BucketsFrameVerdict::Accepted && ss.complete_through() == kB0 + 2,
              "a held body whose leaf is not the MMR's is not served: the prefix ends before it");
        held[kB0 + 2].bucket = keyed_bin(kB0 + 2, {{ka, 18182}});
        held[kB0 + 2].leaf = pb::mmr_leaf_of(held[kB0 + 2].bucket);
        held.erase(kB0 + 1);  // a pruned body (P-38): the leaf stays provable
        pb::BucketsAssembly ps(sq, kB0, F, kFrame);
        const pb::FrameOutcome po = ps.add_frame(kServerA, pb::serve_buckets_from(st, sq, kFrame, kNoServeCap).at(0), sa);
        check(po.verdict == pb::BucketsFrameVerdict::Accepted && ps.complete_through() == kB0 + 1,
              "a bin whose rows are not held is not served: the prefix ends before it");
    }

    // the per-peer budget
    pb::BucketServeBudget bud(*pb::bucket_wire_policy_default(16, pb::zone(16)));
    const bool a1 = bud.admit(1, 1000);
    const bool a2 = bud.admit(1, 1000);
    bud.done(1);
    const bool a3 = bud.admit(1, 1001);
    check(a1 && !a2 && a3, "P-41: a second request in flight from one peer is DROPPED");
    bud.done(1);
    bud.sent(1, 6000930, 1001);
    const bool a4 = bud.admit(1, 1059);
    const bool a5 = bud.admit(2, 1059);
    const bool a6 = bud.admit(1, 1060);
    check(!a4 && a5 && a6 && bud.inflight(1) == 1, "P-42: 10 x P-39 bytes in a minute -> DROPPED until the minute rolls");
    bud.sent(1, 1000, 1061);
    bud.sent(2, 500, 1061);
    const std::uint64_t whole = bud.remaining(3, 1061);
    bud.forget(1);
    check(bud.inflight(1) == 0 && bud.remaining(1, 1061) == whole && bud.inflight(2) == 1
                  && bud.remaining(2, 1061) == whole - 500,
          "P-41 / P-42: forget() leaves nothing counted for that peer, and the other one's count as it is");
}


// ---------------------------------------------------------------------------
// refuse() resets the server's pending S
// ---------------------------------------------------------------------------
void refuse_vectors() {
    ChainA a;
    const pb::Hash32 at = cid(0x40, 4);
    const pb::GetBuckets req{kChain, at, kB0, kB0 + 2};
    const std::vector<std::uint8_t> f = pb::serve_buckets(a.s, req, kS, kFrame, kNoServeCap).at(0);
    const pb::BucketsAnchor an = anchor_of(a.s, at);
    const pb::BucketsReply r = dec(f);
    // a wrong S pending, then a refusal for another fault
    {
        pb::BucketsReply x = r;
        x.entries.pop_back();  // bins b0, b0 + 1 only: the request stays open at b0 + 2
        x.s_parent[5] ^= 1;
        pb::BucketsAssembly as(req, kB0, F, kFrame);
        const pb::FrameOutcome o1 = as.add_frame(kServerA, enc(x), an);
        check(o1.verdict == pb::BucketsFrameVerdict::Accepted && o1.strike == 0 && as.s_pending(),
              "refuse: A's frame with a wrong S accepted, S pending (at's carried ids not held)");
        std::vector<std::uint8_t> bad = f;
        bad[1] = 2;
        const pb::FrameOutcome o2 = as.add_frame(kServerA, bad, an);
        check(refused(o2, pb::BucketsFault::Wire) && !as.s_pending(),
              "refuse: A then refused for another fault (one token); its pending S is reset");
        const pb::SResolution sr = as.resolve_s(anchor_of(a.s, at, true));
        check(!sr.pending && sr.struck.empty() && !sr.adopted,
              "refuse: at's carried ids held: resolve_s strikes nobody (A holds its one token) and adopts nothing from A");
    }
    // an honest S pending, then a refusal: nothing adopted from the refused server. The S is the fixture's tip-form
    // twin (levels within kLevelNext, y2 zero) and at's receipts_root folds over it: resolve_s would adopt it from a
    // server whose S the refusal did not reset
    {
        pb::RatchetState tw = s_at();
        tw.levels.back() = pb::kLevelNext;
        pb::BucketsAnchor ta = anchor_of(a.s, at);
        ta.receipts_root = pb::carrier_receipts_root_over(kCarried, tw);
        pb::BucketsAnchor ti = anchor_of(a.s, at, true);
        ti.receipts_root = ta.receipts_root;
        const std::vector<std::uint8_t> tf = pb::serve_buckets(a.s, req, pb::encode_ratchet_state(tw), kFrame, kNoServeCap).at(0);
        pb::BucketsReply x = dec(tf);
        x.entries.pop_back();
        pb::BucketsAssembly as(req, kB0, F, kFrame);
        const pb::FrameOutcome o1 = as.add_frame(kServerA, enc(x), ta);
        std::vector<std::uint8_t> bad = tf;
        bad[0] = 0x54;
        const pb::FrameOutcome o2 = as.add_frame(kServerA, bad, ta);
        const pb::SResolution sr = as.resolve_s(ti);
        check(o1.verdict == pb::BucketsFrameVerdict::Accepted && refused(o2, pb::BucketsFault::Wire) && !sr.pending &&
                      sr.struck.empty() && !sr.adopted,
              "refuse: a server refused after an accepted frame: its S is neither adopted nor struck again");
    }
}

// ---------------------------------------------------------------------------
// P-48: the serve cap per request
// ---------------------------------------------------------------------------
// A hand-made server holding `n` sealed bins from b0 (rows_of(i) rows each).
struct BigSource {
    std::map<std::uint64_t, pb::SealedBin> held;
    pb::BinMmr mmr;
    pb::BucketsAnchor anchor;

    pb::BucketServeSource src() const {
        pb::BucketServeSource s;
        s.b0 = kB0;
        s.leaf_count = mmr.leaf_count();
        s.mmr = &mmr;
        s.bucket = [this](std::uint64_t bin) -> const pb::SealedBin* {
            const auto it = held.find(bin);
            return it == held.end() ? nullptr : &it->second;
        };
        s.s_parent = kS;
        return s;
    }
};

template <class RowsOf>
BigSource big_source(std::uint64_t n, RowsOf&& rows_of) {
    const std::vector<pb::XmrKeyRef> keys{ka, kb, kc, kd, ke, kf, ko, kz};
    BigSource out;
    for (std::uint64_t i = 0; i < n; ++i) {
        const std::uint64_t k = rows_of(i);
        std::vector<std::pair<pb::XmrKeyRef, std::uint64_t>> rows;
        std::vector<pb::XmrKeyRef> refs;
        for (std::uint64_t j = 0; j < k; ++j) {
            const pb::XmrKeyRef& ref = keys[(i + j) % keys.size()];
            rows.emplace_back(ref, 18180 + 7 * i + j);
            refs.push_back(ref);
        }
        pb::SealedBin sb;
        sb.bucket = keyed_bin(kB0 + i, rows);
        sb.leaf = pb::mmr_leaf_of(sb.bucket);
        sb.refs = sorted_refs(refs);
        out.mmr.append(sb.leaf);
        out.held.emplace(kB0 + i, std::move(sb));
    }
    out.anchor.header_held = true;
    out.anchor.tip_record = kB0 + F - 1 + n;
    out.anchor.mmr_root = out.mmr.root();
    return out;
}

// The bins of a reply in order, each with the rows it carries; false when a
// frame does not decode.
struct ReplyBins {
    bool ok = true;
    std::uint64_t bytes = 0;
    std::vector<std::uint64_t> bins;                  // in order of first appearance
    std::map<std::uint64_t, std::uint64_t> rows;      // rows carried per bin
    std::map<std::uint64_t, std::uint64_t> total;     // rows_total per bin
    bool served() const { return !bins.empty(); }
    // every bin of the reply carries all its rows (no bin cut inside)
    bool whole() const {
        for (std::uint64_t b : bins)
            if (rows.at(b) != total.at(b)) return false;
        return true;
    }
};

ReplyBins reply_bins(const std::vector<std::vector<std::uint8_t>>& frames) {
    ReplyBins out;
    for (const std::vector<std::uint8_t>& f : frames) {
        out.bytes += f.size();
        pb::BucketsReply r;
        if (pb::decode_buckets(f, kChain, r) != pb::BucketsWireError::None) {
            out.ok = false;
            return out;
        }
        for (const pb::BucketEntry& e : r.entries) {
            const std::uint64_t b = e.payload.bin_lo;
            if (out.rows.count(b) == 0) out.bins.push_back(b);
            out.rows[b] += e.rows.size();
            out.total[b] = e.rows_total;
        }
    }
    return out;
}

bool contiguous_from(const ReplyBins& r, std::uint64_t lo) {
    for (std::size_t i = 0; i < r.bins.size(); ++i)
        if (r.bins[i] != lo + i) return false;
    return true;
}

void p48_vectors() {
    // 2,000 bins of 1-3 rows, frame_bytes = P-39, max_bytes = one frame
    const std::uint64_t n = 2000;
    const BigSource bs = big_source(n, [](std::uint64_t i) { return 1 + i % 3; });
    const pb::BucketServeSource src = bs.src();
    const pb::GetBuckets all{kChain, seq32(0x6b), kB0, kB0 + n - 1};
    const std::vector<std::vector<std::uint8_t>> full = pb::serve_buckets_from(src, all, kFrame, kNoServeCap);
    const ReplyBins fr = reply_bins(full);
    check(fr.ok && fr.bins.size() == n && fr.whole() && full.size() > 1 && fr.bytes > kFrame,
          "P-48: the uncapped reply over 2,000 bins spans " + std::to_string(full.size()) + " frames");
    pb::BucketsAssembly ua(all, kB0, F, kFrame);
    bool uacc = true;
    for (const auto& f : full) uacc = uacc && ua.add_frame(kServerA, f, bs.anchor).verdict == pb::BucketsFrameVerdict::Accepted;
    check(uacc && ua.complete(), "P-48: the uncapped run assembles every bin");

    const std::vector<std::vector<std::uint8_t>> capped = pb::serve_buckets_from(src, all, kFrame, kFrame);
    const ReplyBins cr = reply_bins(capped);
    check(cr.ok && cr.served() && cr.bytes <= kFrame && cr.whole() && contiguous_from(cr, kB0) && cr.bins.size() < n,
          "P-48: max_bytes = one frame -> a prefix of " + std::to_string(cr.bins.size()) +
                  " whole bins from bin_lo, " + std::to_string(cr.bytes) + " B <= max_bytes");
    {
        // the prefix is the longest: one more bin passes max_bytes
        const pb::GetBuckets more{kChain, all.at, kB0, kB0 + cr.bins.size()};
        const ReplyBins mr = reply_bins(pb::serve_buckets_from(src, more, kFrame, kNoServeCap));
        check(mr.ok && mr.bins.size() == cr.bins.size() + 1 && mr.bytes > kFrame,
              "P-48: the bins through the next one pass max_bytes (the prefix stops before that bin)");
    }
    // the work stops with the bytes: bin_hi = 2^64 - 1 at max_bytes = one frame proves and reads the bins served + 1
    {
        std::uint64_t reads = 0;
        pb::BucketServeSource counted = src;
        counted.bucket = [&](std::uint64_t bin) -> const pb::SealedBin* {
            ++reads;
            return src.bucket(bin);
        };
        const pb::GetBuckets open_end{kChain, all.at, kB0, UINT64_MAX};
        const ReplyBins orr = reply_bins(pb::serve_buckets_from(counted, open_end, kFrame, kFrame));
        check(orr.ok && orr.bins == cr.bins && reads == cr.bins.size() + 1,
              "P-48: bin_hi = 2^64 - 1 at max_bytes = one frame: the same prefix of " + std::to_string(orr.bins.size()) +
                      " bins; bins proved and read " + std::to_string(reads) + " = the bins served + 1");
        reads = 0;
        const ReplyBins ur = reply_bins(pb::serve_buckets_from(counted, open_end, kFrame, kNoServeCap));
        check(ur.ok && ur.bins.size() == n && reads == n, "P-48: uncapped, the same request reads every held bin once (" +
                                                               std::to_string(reads) + ")");
    }
    // the receiver asks on from the next bin at another server; the bins equal the uncapped run's
    {
        std::map<std::uint64_t, pb::ServedBin> got;
        std::uint64_t lo = kB0;
        std::uint64_t server = kServerA;
        std::uint32_t strikes = 0;
        std::size_t requests = 0;
        bool acc = true;
        while (lo <= all.bin_hi && requests < 50) {
            ++requests;
            const pb::GetBuckets q{kChain, all.at, lo, all.bin_hi};
            pb::BucketsAssembly as(q, kB0, F, kFrame);
            for (const auto& f : pb::serve_buckets_from(src, q, kFrame, kFrame)) {
                const pb::FrameOutcome o = as.add_frame(server, f, bs.anchor);
                strikes += o.strike;
                acc = acc && o.verdict == pb::BucketsFrameVerdict::Accepted;
            }
            for (const auto& [b, sb] : as.bins()) got.emplace(b, sb);
            const std::uint64_t next = as.complete_through();
            if (next == lo) break;
            lo = next;
            server = server == kServerA ? kServerB : kServerA;
        }
        bool same = got.size() == ua.bins().size();
        for (const auto& [b, sb] : ua.bins()) {
            const auto it = got.find(b);
            same = same && it != got.end() && it->second.leaf == sb.leaf && it->second.refs == sb.refs &&
                   it->second.bucket.rows.size() == sb.bucket.rows.size();
        }
        check(acc && strikes == 0 && same && requests > 1,
              "P-48: asked on from the next bin at another server (" + std::to_string(requests) +
                      " requests): the assembled bins equal the uncapped run's, no strike");
    }

    // bins that span frames: 5 rows each at 900 B per frame
    {
        const BigSource b5 = big_source(4, [](std::uint64_t) { return 5; });
        const pb::BucketServeSource s5 = b5.src();
        const pb::GetBuckets q{kChain, seq32(0x6c), kB0, kB0 + 3};
        const std::vector<std::vector<std::uint8_t>> pages = pb::serve_buckets_from(s5, q, 900, kNoServeCap);
        const ReplyBins pr = reply_bins(pages);
        check(pr.ok && pr.bins.size() == 4 && pr.whole() && pages.size() >= 8,
              "P-48: 4 bins of 5 rows at 900 B: " + std::to_string(pages.size()) + " frames uncapped");
        const std::vector<std::vector<std::uint8_t>> one_frame = pb::serve_buckets_from(s5, q, 900, 900);
        check(one_frame.size() == 1 && one_frame[0] == pb::encode_buckets_not_served(kChain, q.at),
              "P-48: the first bin alone passes max_bytes (3 frames of 900 B) -> the not-served frame");
        bool every = true;
        std::size_t fewer = 0;
        for (std::uint64_t cap = 900; cap <= pr.bytes + 900; cap += 150) {
            const std::vector<std::vector<std::uint8_t>> c = pb::serve_buckets_from(s5, q, 900, cap);
            const ReplyBins rb = reply_bins(c);
            if (!rb.served()) {
                every = every && c.size() == 1 && c[0] == pb::encode_buckets_not_served(kChain, q.at);
                continue;
            }
            every = every && rb.ok && rb.bytes <= cap && rb.whole() && contiguous_from(rb, kB0);
            if (rb.bins.size() < 4) ++fewer;
            pb::BucketsAssembly as(q, kB0, F, 900);
            for (const auto& f : c) every = every && as.add_frame(kServerA, f, b5.anchor).verdict == pb::BucketsFrameVerdict::Accepted;
            every = every && as.complete_through() == kB0 + rb.bins.size();
        }
        check(every && fewer > 0,
              "P-48: at every cap from 900 B: whole bins only (no bin split at the cap), within the cap, accepted");
    }

    // P-48's default: the peer's P-42 bytes left in the minute
    {
        const pb::BucketWirePolicy pol = *pb::bucket_wire_policy_default(16, pb::zone(16));
        pb::BucketServeBudget bud(pol);
        const std::uint64_t r0 = bud.remaining(1, 2000);
        bud.sent(1, 1000000, 2000);
        const std::uint64_t r1 = bud.remaining(1, 2010);
        bud.sent(1, pol.bytes_per_minute, 2020);
        const std::uint64_t r2 = bud.remaining(1, 2059);
        const std::uint64_t r3 = bud.remaining(1, 2060);
        const std::uint64_t r4 = bud.remaining(2, 2060);
        check(r0 == 6000930 && r1 == 6000930 - 1000000 && r2 == 0 && r3 == 6000930 && r4 == 6000930,
              "P-48 default: remaining = P-42 - the minute's bytes (6,000,930 -> 5,000,930 -> 0; the minute rolls)");
        check(pb::kBucketServeCapFlag == "--pathb-bucket-serve-cap", "P-48 flag named");
    }
}

// ---------------------------------------------------------------------------
// The serve rule through the extension point
// ---------------------------------------------------------------------------
struct ServeDouble final : pb::ClaimView {
    std::set<std::uint64_t> claimed_bins;  // leaves adopted from a served bucket (not servable)
    bool any_at = true;                    // false: no at bound (a joiner before its first computed #9)
    mutable std::uint64_t at_asks = 0;
    mutable std::uint64_t leaf_asks = 0;
    pb::Basis basis(pb::RowClass, const pb::Hash32&, std::uint64_t) const override { return pb::Basis::Computed; }
    pb::Basis header_binding(const pb::Hash32&, const pb::Hash32&) const override { return pb::Basis::Computed; }
    bool judge_copy(std::uint64_t, const pb::Hash32&) const override { return true; }
    bool leaf_servable(std::uint64_t bin) const override {
        ++leaf_asks;
        return claimed_bins.count(bin) == 0;
    }
    bool at_servable(const pb::Hash32&, const pb::Hash32&) const override {
        ++at_asks;
        return any_at;
    }
    bool rests_on_claims() const override { return !claimed_bins.empty() || !any_at; }
};

void serve_rule_vectors() {
    ChainR c;
    const pb::Hash32 at = cid(0x50, 4);
    const pb::GetBuckets rq{kChain, at, kB0, kB0 + 1};
    const pb::BucketsAnchor an = anchor_of(c.s, at);
    const std::vector<std::vector<std::uint8_t>> base = pb::serve_buckets(c.s, rq, kS, kFrame, kNoServeCap);
    {
        ServeDouble full_node;  // answers as the null view
        const std::vector<std::vector<std::uint8_t>> d = pb::serve_buckets(c.s, rq, kS, kFrame, kNoServeCap, &full_node, at);
        check(c.ok && d == base && full_node.at_asks == 1 && full_node.leaf_asks >= 2,
              "serve rule: a double answering as a full node serves the bytes of claims == nullptr");
    }
    {
        ServeDouble joined;
        joined.claimed_bins = {kB0 + 1};
        const std::vector<std::vector<std::uint8_t>> d = pb::serve_buckets(c.s, rq, kS, kFrame, kNoServeCap, &joined, at);
        const ReplyBins rb = reply_bins(d);
        pb::BucketsAssembly as(rq, kB0, F, kFrame);
        std::uint32_t strikes = 0;
        bool acc = true;
        for (const auto& f : d) {
            const pb::FrameOutcome o = as.add_frame(kServerA, f, an);
            strikes += o.strike;
            acc = acc && o.verdict == pb::BucketsFrameVerdict::Accepted;
        }
        check(rb.ok && rb.bins == std::vector<std::uint64_t>{kB0} && acc && strikes == 0 &&
                      as.complete_through() == kB0 + 1,
              "serve rule: leaf_servable false for bin b0 + 1 -> the prefix stops before it; the full node strikes nobody");
        ServeDouble first;
        first.claimed_bins = {kB0};
        const std::vector<std::vector<std::uint8_t>> d0 = pb::serve_buckets(c.s, rq, kS, kFrame, kNoServeCap, &first, at);
        const pb::FrameOutcome o0 = one(rq, d0.at(0), an);
        check(d0.size() == 1 && d0[0] == pb::encode_buckets_not_served(kChain, at) &&
                      o0.verdict == pb::BucketsFrameVerdict::NotServed && o0.strike == 0,
              "serve rule: the claimed leaf first -> the not-served frame, no strike");
    }
    {
        ServeDouble before;
        before.any_at = false;
        const std::vector<std::vector<std::uint8_t>> d = pb::serve_buckets(c.s, rq, kS, kFrame, kNoServeCap, &before, at);
        const pb::FrameOutcome o = one(rq, d.at(0), an);
        check(d.size() == 1 && d[0] == pb::encode_buckets_not_served(kChain, at) && o.verdict == pb::BucketsFrameVerdict::NotServed &&
                      o.strike == 0 && before.leaf_asks == 0,
              "serve rule: at_servable false (no at bound) -> the not-served frame before the store is read; no strike");
    }
    {
        // an `at` held only as an unbound HeaderIndex variant
        pb::HeaderIndex hi;
        pb::CarrierHeader h;
        h.own = make_body(0, false, 0x3c);
        h.own.side.tip = at;
        const pb::Hash32 vid = pb::receipt_id(h.own);
        check(hi.add(kServerB, h, kB0 + 98) == pb::IndexAdd::Added && hi.variants(vid).size() == 1 &&
                      !hi.bound_digest(vid),
              "serve rule: the node holds a header variant of `at` unbound");
        const pb::GetBuckets vq{kChain, vid, kB0, kB0 + 1};
        const std::vector<std::vector<std::uint8_t>> d = pb::serve_buckets(c.s, vq, kS, kFrame, kNoServeCap);
        check(d.size() == 1 && d[0] == pb::encode_buckets_not_served(kChain, vid),
              "serve rule: buckets asked at an at held only as an unbound variant -> the not-served frame");
    }
}

// ---------------------------------------------------------------------------
// A forged MMR answered against a real anchor
// ---------------------------------------------------------------------------
void forged_mmr_vector() {
    ChainA a;
    const pb::Hash32 at = cid(0x40, 4);
    const pb::GetBuckets req{kChain, at, kB0, kB0 + 2};
    const pb::BucketsAnchor an = anchor_of(a.s, at);
    const Forged g = forge({keyed_bin(kB0, {{ka, 18180}}), keyed_bin(kB0 + 1, {{ka, 18181}}),
                            keyed_bin(kB0 + 2, {{ka, 18182}})});
    const pb::BucketsReply x = reply_of(g, at, 0, 3, {ka});
    check(a.ok && x.leaf_count == 3 && g.mmr.root() != an.mmr_root,
          "forged MMR: a self-consistent 3-leaf MMR (leaf_count 3) other than chain A's");
    pb::BucketsAssembly as(req, kB0, F, kFrame);
    check(refused(as.add_frame(kServerA, enc(x), an), pb::BucketsFault::Peaks) && as.bins().empty(),
          "forged MMR: answered against chain A's anchor -> Peaks, nothing adopted");
}

}  // namespace

int main() {
    run_part("codec", codec_vectors);
    run_part("honest", honest_vectors);
    run_part("lying", lying_vectors);
    run_part("receiver", receiver_vectors);
    run_part("serving", serving_vectors);
    run_part("refuse resets S", refuse_vectors);
    run_part("P-48", p48_vectors);
    run_part("serve rule", serve_rule_vectors);
    run_part("forged MMR", forged_mmr_vector);
    return finish("v37_xmr_pathb_bucket_wire_kat");
}
