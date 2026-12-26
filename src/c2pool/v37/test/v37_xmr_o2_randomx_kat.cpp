// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ===========================================================================
// src/c2pool/v37/test/v37_xmr_o2_randomx_kat.cpp   (X9 O-2, wire 2)
//
// The runtime RandomX IPowVerifier (xmr/xmr_o2_randomx_verify.hpp:
// O2RandomXVerifier over the production LightVerifier + librandomx) against the
// X8 KAT vector — Monero mainnet block 3,000,000 (seed = block id at 2,998,272,
// difficulty 308739704685, PoW 309e84a7…) — in two suites:
//   (A) the verifier alone: fail-closed disabled/compiled-out modes, JIT ->
//       interpreter init, the STRICT no-Argon2d-on-submit invariant (I2), the
//       main-thread -> listener seed mailbox, randomx_hash == the KAT PoW, the
//       u64 seam rule, the EXACT 128-bit network gate (Accept / BelowTarget at
//       8x / BelowTarget at 2^64 / Malformed) with the byte-identical hash memo,
//       and the opt-in lazy policy;
//   (B) the verifier plugged into the MERGED X5 XmrStratumServer through
//       handle_login / handle_submit with fake template/sink/transport seams:
//       "Couldn't check PoW" before the template hook, the O-2 flow (hook ->
//       prefetch -> login -> winning submit -> submit_network_block -> exact
//       gate Accept, 1 hash total), a wrong nonce = lane share only, and the
//       disabled verifier never reaching the sink.
// Suite C: NodeRxVerifier; suite D (seedstarve, alone: the argument
// `seedstarve`): its turns (the keying install, a residency read, a pin
// update) against back-to-back hashes. The argument `base` runs suites A to C;
// ctest runs the two sections as two entries, no argument runs all four suites.
// HEAVY: 2 x 256 MiB light caches per verifier instance (light mode only,
// never the 2 GiB dataset). Built only under XMR_BUILD_RANDOMX (the
// non-sanitizer CI leg). Nonzero exit on any failure.
// ===========================================================================
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "c2pool/v37/xmr/xmr_o2_randomx_verify.hpp"
#include "c2pool/v37/xmr/xmr_node_rx_verify.hpp"

using namespace c2pool::v37n::xmr::o2;

namespace {

bool hex_to_bytes(const char* hex, std::vector<uint8_t>& out) {
    out.clear();
    const size_t n = std::strlen(hex);
    if (n % 2) return false;
    for (size_t i = 0; i < n; i += 2) {
        uint8_t b;
        if (!strat::StratumDialect::from_hex_byte(hex[i], hex[i + 1], b)) return false;
        out.push_back(b);
    }
    return true;
}

int fails = 0;
void check(bool ok, const char* what) {
    std::printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++fails;
}

// The X8 KAT suite-C vector (Monero mainnet block 3,000,000).
const char* kSeedHex = "3c512c1a6e8210e985b47e855eaf93af952abb61b9bd032872a376910ba7d448";
const char* kBlobHex =
    "1010dea6caa906cc64d29f62794dbb5309732f74447d88389198cfbf86a499bd"
    "5b4b5347bc43ae2b8000313cc88694451e92299e5283b2c51985e5c0d31b8d91"
    "0f53d9a8b167a24e7bdf0626";
const char* kPowHex = "309e84a7d1175490a14cf722f8f3862b3adda4fff904a5d72175ec0100000000";
const uint64_t kDifficulty = 308739704685ULL;
const uint64_t kHeight = 3000000;

struct Vector {
    std::vector<uint8_t> blob;
    Seed32 seed{};
    Hash32 want{};
};

bool load_vector(Vector& v) {
    std::vector<uint8_t> seedv, powv;
    if (!hex_to_bytes(kSeedHex, seedv) || !hex_to_bytes(kBlobHex, v.blob) || !hex_to_bytes(kPowHex, powv))
        return false;
    if (seedv.size() != 32 || powv.size() != 32) return false;
    std::memcpy(v.seed.data(), seedv.data(), 32);
    std::memcpy(v.want.data(), powv.data(), 32);
    return true;
}

// ---------------------------------------------------------------------------
// Suite A — the verifier alone.
// ---------------------------------------------------------------------------
void suite_a(const Vector& kat) {
    const std::vector<uint8_t>& blob = kat.blob;
    const Seed32& seed = kat.seed;
    const Hash32& want = kat.want;
    const uint64_t difficulty = kDifficulty;
    const uint64_t height = kHeight;

    std::printf("== (A) O2RandomXVerifier ==\n");

    // (0) disabled policy: fail-closed everywhere
    {
        O2RandomXVerifier v;
        RandomXPolicy p; p.enabled = false;
        const bool r = v.init(p);
        Hash32 h{};
        check(!r && !v.ready() && !v.network_blocks_allowed(), "disabled: init false, not ready, network blocks refused");
        check(!v.randomx_hash(blob.data(), blob.size(), height, seed, h), "disabled: randomx_hash -> false (CouldNotCheck)");
        const auto nv = v.verify_network_block(blob.data(), blob.size(), seed, NetworkDifficulty{difficulty, 0}, h);
#if defined(V37_XMR_O2_WITH_RANDOMX)
        check(nv == NetworkVerdict::VerifyUnavailable, "disabled: verify_network_block -> VerifyUnavailable");
        check(v.mode() == O2RandomXVerifier::Mode::Disabled, "disabled: mode == Disabled");
#else
        check(nv == NetworkVerdict::VerifyUnavailable, "compiled-out: verify_network_block -> VerifyUnavailable");
        check(v.mode() == O2RandomXVerifier::Mode::CompiledOut, "compiled-out: mode == CompiledOut");
        check(!O2RandomXVerifier::meets_network_difficulty(want, NetworkDifficulty{1, 0}), "compiled-out: meets_network_difficulty fail-closed");
#endif
        std::printf("  %s\n", v.describe().c_str());
    }

#if defined(V37_XMR_O2_WITH_RANDOMX)
    // (1) enabled: init (JIT, interpreter fallback)
    O2RandomXVerifier v;
    RandomXPolicy p; p.enabled = true;
    check(v.init(p), "enabled: init ok");
    std::printf("  %s\n", v.describe().c_str());
    check(v.ready() && v.network_blocks_allowed(), "enabled: ready + network blocks allowed");

    // (2) strict I2: seed not resident -> refuse, no cache init
    Hash32 h{};
    check(!v.randomx_hash(blob.data(), blob.size(), height, seed, h), "I2 strict: non-resident seed -> false");
    check(v.stats().seed_misses == 1 && v.stats().prefetches == 0, "I2 strict: seed_misses=1, prefetches=0");
    check(v.verify_network_block(blob.data(), blob.size(), seed, NetworkDifficulty{difficulty, 0}, h) == NetworkVerdict::SeedNotResident,
          "I2 strict: verify_network_block -> SeedNotResident");

    // (3) main-thread post_seeds -> listener drain_pending (prefetch)
    v.post_seeds(seed, std::nullopt);
    check(v.drain_pending(), "mailbox: drain_pending applied a pair");
    check(!v.drain_pending(), "mailbox: second drain is a no-op");
    check(v.seed_resident(seed), "prefetch: seed resident");
    check(v.stats().prefetches == 1, "prefetch: counted once");
    check(v.ensure_seeds(seed, std::nullopt) && v.stats().prefetches == 1, "ensure_seeds: resident pair is a no-op (no re-key)");

    // (4) IPowVerifier::randomx_hash reproduces the mainnet PoW
    check(v.randomx_hash(blob.data(), blob.size(), height, seed, h), "randomx_hash: ok");
    check(h == want, "randomx_hash: == block 3,000,000 PoW (X8 KAT vector)");
    const uint64_t target = 0xFFFFFFFFFFFFFFFFULL / difficulty;
    check(v.meets_target(h, target), "meets_target: block clears its own network target (u64 rule)");
    check(!v.meets_target(h, target / 4), "meets_target: fails a 4x harder target");

    // (5) exact network gate: memo reuse + meets_difficulty_128
    Hash32 h2{};
    auto nv = v.verify_network_block(blob.data(), blob.size(), seed, NetworkDifficulty{difficulty, 0}, h2);
    check(nv == NetworkVerdict::Accept, "verify_network_block: Accept at the block's difficulty");
    check(h2 == want, "verify_network_block: returns the PoW hash");
    check(v.stats().memo_hits == 1 && v.stats().hashes == 1, "verify_network_block: reused the submit's hash (memo hit, no re-hash)");
    nv = v.verify_network_block(blob.data(), blob.size(), seed, NetworkDifficulty{difficulty * 8, 0}, h2);
    check(nv == NetworkVerdict::BelowTarget, "verify_network_block: BelowTarget at 8x difficulty");
    nv = v.verify_network_block(blob.data(), blob.size(), seed, NetworkDifficulty{0, 1}, h2);
    check(nv == NetworkVerdict::BelowTarget, "verify_network_block: BelowTarget at difficulty 2^64 (128-bit path)");
    std::vector<uint8_t> blob2 = blob; blob2[39] ^= 0x01;
    const auto before = v.stats();
    nv = v.verify_network_block(blob2.data(), blob2.size(), seed, NetworkDifficulty{1, 0}, h2);
    check(nv == NetworkVerdict::Accept, "verify_network_block: nonce+1 at difficulty 1 -> Accept (any hash meets diff 1)");
    check(v.stats().hashes == before.hashes + 1 && v.stats().memo_hits == before.memo_hits, "verify_network_block: changed bytes re-hashed (no memo hit)");
    check(h2 != want, "verify_network_block: changed bytes -> different PoW");
    check(v.verify_network_block(blob.data(), blob.size(), seed, NetworkDifficulty{0, 0}, h2) == NetworkVerdict::Malformed, "verify_network_block: zero difficulty -> Malformed");
    check(v.verify_network_block(nullptr, 0, seed, NetworkDifficulty{1, 0}, h2) == NetworkVerdict::Malformed, "verify_network_block: empty blob -> Malformed");
    check(O2RandomXVerifier::meets_network_difficulty(want, NetworkDifficulty{difficulty, 0}), "meets_network_difficulty: exact rule on the KAT hash");

    // (6) lazy policy: miss -> prefetch inside the submit
    {
        O2RandomXVerifier lz;
        RandomXPolicy lp; lp.enabled = true; lp.lazy_prefetch_on_miss = true;
        check(lz.init(lp), "lazy: init ok");
        Hash32 lh{};
        check(lz.randomx_hash(blob.data(), blob.size(), height, seed, lh) && lh == want, "lazy: non-resident seed prefetched inside randomx_hash, PoW matches");
        check(lz.stats().prefetches == 1 && lz.stats().seed_misses == 0, "lazy: prefetches=1, seed_misses=0");
    }
    std::printf("  %s\n", v.describe().c_str());
#endif
}

// ---------------------------------------------------------------------------
// Suite B — the verifier through the MERGED XmrStratumServer.
// ---------------------------------------------------------------------------
struct FakeTemplates final : strat::ITemplateSource {
    std::vector<uint8_t> blob;   // hashing blob with nonce ZEROED (served to miners)
    Seed32 seed{};
    uint64_t difficulty = 0;
    bool get_job(uint32_t, strat::TemplateJob& out) override { return rebuild_blob(7, 0, out); }
    bool rebuild_blob(uint32_t template_id, uint32_t, strat::TemplateJob& out) override {
        if (template_id != 7) return false;
        out.blob = blob; out.nonce_offset = 39; out.template_id = 7; out.height = kHeight;
        out.mainchain_target = 0xFFFFFFFFFFFFFFFFULL / difficulty;
        out.lane_target = 0xFFFFFFFFFFFFFFFFULL;           // lane diff 1
        out.seed_hash = seed; out.next_seed_hash = std::nullopt; out.monero_major_version = 16;
        return true;
    }
    uint32_t max_extra_nonces() const override { return 1; }
};

struct FakeSink final : strat::IShareSink {
    O2RandomXVerifier& v; FakeTemplates& t;
    int submits = 0, accepted = 0; bool last_net_flag = false;
    NetworkVerdict verdict = NetworkVerdict::Malformed; Hash32 pow{};
    FakeSink(O2RandomXVerifier& v_, FakeTemplates& t_) : v(v_), t(t_) {}
    void on_accepted_share(const strat::AcceptedShare& s) override { ++accepted; last_net_flag = s.is_network_block; }
    // The O-2 share-sink pattern: rebuild + patch nonce + EXACT gate.
    void submit_network_block(uint32_t template_id, uint32_t nonce, uint32_t extra_nonce) override {
        ++submits;
        strat::TemplateJob tj;
        if (!t.rebuild_blob(template_id, extra_nonce, tj)) { verdict = NetworkVerdict::Malformed; return; }
        for (size_t i = 0; i < 4; ++i) tj.blob[tj.nonce_offset + i] = static_cast<uint8_t>(nonce >> (8 * i));
        if (!v.network_blocks_allowed()) { verdict = NetworkVerdict::VerifyUnavailable; return; }
        verdict = v.verify_network_block(tj.blob.data(), tj.blob.size(), tj.seed_hash,
                                         NetworkDifficulty{t.difficulty, 0}, pow);
        // only NetworkVerdict::Accept would patch the FULL blob and submit_block here
    }
};

struct FakeTransport final : strat::ITransport {
    std::vector<std::string> lines; int closed = 0;
    bool send_line(uint64_t, std::string_view l) override { lines.emplace_back(l); return true; }
    void close(uint64_t) override { ++closed; }
};

void suite_b(const Vector& kat) {
    std::printf("== (B) O2RandomXVerifier x XmrStratumServer ==\n");
#if defined(V37_XMR_O2_WITH_RANDOMX)
    const std::vector<uint8_t>& blob = kat.blob;
    const Seed32& seed = kat.seed;
    const Hash32& want = kat.want;
    const std::string nonce_hex = strat::StratumDialect::to_hex(blob.data() + 39, 4);   // winning nonce, LE bytes verbatim

    FakeTemplates t; t.blob = blob; t.seed = seed; t.difficulty = kDifficulty;
    for (size_t i = 0; i < 4; ++i) t.blob[39 + i] = 0;    // served job carries a zero nonce

    // strict I2 before any template hook: submit -> Couldn't check PoW
    {
        O2RandomXVerifier v; RandomXPolicy p; p.enabled = true; check(v.init(p), "init");
        FakeSink sink(v, t); FakeTransport tr;
        strat::XmrStratumServer srv(t, v, sink, tr);
        strat::XmrStratumSession s(1);
        check(srv.handle_login(s, 1, "4xxx.rig"), "login ok (no prefetch yet)");
        strat::SubmitFields f{"", "1", nonce_hex, kPowHex};
        check(srv.handle_submit(s, 2, f), "submit handled (connection kept)");
        check(tr.lines.back().find("Couldn't check PoW") != std::string::npos, "no seed resident -> \"Couldn't check PoW\" (fail-closed, no cache init on submit)");
        check(sink.submits == 0 && sink.accepted == 0, "no submit_network_block, no accepted share");
        std::printf("  %s\n", v.describe().c_str());
    }

    // the O-2 flow: template hook -> prefetch -> login -> submit
    {
        O2RandomXVerifier v; RandomXPolicy p; p.enabled = true; check(v.init(p), "init");
        FakeSink sink(v, t); FakeTransport tr;
        strat::XmrStratumServer srv(t, v, sink, tr);

        strat::TemplateJob tj; t.get_job(0, tj);
        v.post_seeds(tj.seed_hash, tj.next_seed_hash);
        check(v.drain_pending() && v.seed_resident(seed), "template hook: seeds prefetched on the listener side");

        strat::XmrStratumSession s(2);
        check(srv.handle_login(s, 1, "4xxx+1.rig"), "login ok");
        check(tr.lines.back().find("\"algo\":\"rx/0\"") != std::string::npos, "login reply carries algo rx/0");

        strat::SubmitFields f{"", "1", nonce_hex, kPowHex};
        check(srv.handle_submit(s, 2, f), "submit handled");
        check(tr.lines.back().find("\"status\":\"OK\"") != std::string::npos, "submit reply OK");
        check(sink.submits == 1, "server called submit_network_block once");
        check(sink.verdict == NetworkVerdict::Accept, "sink exact gate: Accept (hash*difficulty < 2^256)");
        check(sink.pow == want, "sink saw the block 3,000,000 PoW");
        check(sink.accepted == 1 && sink.last_net_flag, "accepted share flagged is_network_block");
        check(v.stats().memo_hits == 1 && v.stats().hashes == 1, "exact gate reused the submit hash (1 hash total)");

        // wrong nonce -> not a network block; lane diff 1 -> still an accepted share
        std::string bad = nonce_hex; bad[0] = (bad[0] == '0') ? '1' : '0';
        strat::SubmitFields g{"", "1", bad, kPowHex};
        check(srv.handle_submit(s, 3, g), "submit(wrong nonce) handled");
        check(sink.submits == 1, "wrong nonce: no network submit");
        check(sink.accepted == 2 && !sink.last_net_flag, "wrong nonce: accepted as lane share (diff 1), not network");
        check(tr.lines.back().find("\"status\":\"OK\"") != std::string::npos, "wrong nonce: reply OK (lane share)");
        std::printf("  %s\n", v.describe().c_str());
    }

    // disabled verifier: every submit is CouldNotCheck, sink refuses
    {
        O2RandomXVerifier v; RandomXPolicy p; p.enabled = false; v.init(p);
        FakeSink sink(v, t); FakeTransport tr;
        strat::XmrStratumServer srv(t, v, sink, tr);
        strat::XmrStratumSession s(3);
        srv.handle_login(s, 1, "4xxx");
        strat::SubmitFields f{"", "1", nonce_hex, kPowHex};
        srv.handle_submit(s, 2, f);
        check(tr.lines.back().find("Couldn't check PoW") != std::string::npos, "disabled: submit -> Couldn't check PoW");
        check(sink.submits == 0, "disabled: never reaches submit_network_block");
    }
#else
    (void)kat;
    std::printf("  (skipped: RandomX compiled out)\n");
#endif
}

// ---------------------------------------------------------------------------
// Suite C — NodeRxVerifier (the Path B node's verifier) under node_rx_policy:
//   a hash never builds a cache: a seed not keyed answers NotKeyed, prefetches stay 0, while a resident seed hashes
//   (the KAT PoW); key() builds and installs: two pinned seeds and one other resident at once; a new other seed
//   replaces the other one, never a pin; set_pins: a pinned seed in the third slot is promoted in place, the departed
//   pin keeps its seed; a pin whose seed height names another id is released; a new pin takes the released slot.
// ---------------------------------------------------------------------------
struct NodeRxCfg {
    bool randomx_enabled = true;
    bool randomx_large_pages = false;
};

void suite_c(const Vector& kat) {
    std::printf("== (C) NodeRxVerifier ==\n");
    const std::vector<uint8_t>& blob = kat.blob;
    {
        NodeRxVerifier v;
        RandomXPolicy p;
        p.enabled = false;
        check(!v.init(p) && !v.ready(), "node: disabled -> not ready");
        Hash32 h{};
        check(v.hash(blob, kat.seed, h) == NodeRxVerifier::Hashed::NotReady, "node: disabled -> NotReady");
    }
#if defined(V37_XMR_O2_WITH_RANDOMX)
    NodeRxVerifier v;
    check(v.init(node_rx_policy(NodeRxCfg{})) && v.ready() && !v.policy().lazy_prefetch_on_miss,
          "node: init under node_rx_policy (lazy 0)");
    Seed32 other = kat.seed;
    other[0] ^= 0x5a;
    Hash32 h{};
    // a frame on a resident seed while another frame's seed waits for its keying: no build inside a hash
    check(v.key(kat.seed), "node: key(KAT seed)");
    check(v.hash(blob, other, h) == NodeRxVerifier::Hashed::NotKeyed && v.stats().prefetches == 0,
          "node: a seed not keyed -> NotKeyed, prefetches 0");
    check(v.hash(blob, kat.seed, h) == NodeRxVerifier::Hashed::Ok && h == kat.want, "node: the resident seed -> the KAT PoW");
    check(v.key(other) && v.hash(blob, other, h) == NodeRxVerifier::Hashed::Ok && v.stats().prefetches == 0
                  && v.stats().adopted == 2,
          "node: keyed off the hash -> hashes; prefetches 0, adopted 2");
    std::printf("  %s\n", v.describe().c_str());

    // three slots: two pins and one other
    const auto seed_of = [&](uint8_t k) {
        Seed32 s = kat.seed;
        s[1] ^= k;
        return s;
    };
    const Seed32 A = seed_of(1), B = seed_of(2), C = seed_of(3), D = seed_of(4), E = seed_of(5);
    // the reference hash of each seed: an instance keyed with that seed alone
    NodeRxVerifier ref;
    check(ref.init(node_rx_policy(NodeRxCfg{})), "node: reference instance init");
    const auto ref_hash = [&](const Seed32& s) {
        Hash32 o{};
        return ref.key(s) && ref.hash(blob, s, o) == NodeRxVerifier::Hashed::Ok ? o : Hash32{};
    };
    const Hash32 hA = ref_hash(A), hB = ref_hash(B), hC = ref_hash(C), hD = ref_hash(D), hE = ref_hash(E);
    check(hA != Hash32{} && hA != hB && hB != hC && hC != hD && hD != hE && hA != hE, "node: five reference hashes, distinct");
    NodeRxVerifier w;
    check(w.init(node_rx_policy(NodeRxCfg{})), "node: second instance init");
    const auto same = [&](std::initializer_list<std::pair<Seed32, Hash32>> ps) {
        for (int round = 0; round < 2; ++round)
            for (const auto& [s, want] : ps) {
                Hash32 o{};
                if (w.hash(blob, s, o) != NodeRxVerifier::Hashed::Ok || o != want) return false;
            }
        return true;
    };
    w.set_pins({{2048, A}, {4096, B}});
    const bool keyed = w.key(A) && w.key(B) && w.key(C);
    const auto all = [&](std::initializer_list<Seed32> ss) {
        for (const Seed32& s : ss)
            if (!w.resident(s)) return false;
        return true;
    };
    check(keyed && all({A, B, C}) && same({{A, hA}, {B, hB}, {C, hC}}) && w.stats().prefetches == 0,
          "node: pins A, B and C resident; each hash its reference, no build");
    check(w.key(D) && all({A, B, D}) && !w.resident(C) && same({{D, hD}, {A, hA}, {B, hB}}),
          "node: D replaces C in the third slot; the pins stay; each hash its reference");
    // D pinned (the set moved to {B, D}): promoted in place; A keeps its slot (the third now)
    const std::uint64_t adopted = w.stats().adopted;
    w.set_pins({{4096, B}, {6144, D}});
    check(all({A, B, D}) && w.stats().promoted == 1 && w.stats().adopted == adopted && same({{B, hB}, {D, hD}, {A, hA}}),
          "node: D promoted in place, A kept; each hash its reference");
    // the id at 6144 changed (E): D released; E keyed into its slot; A and B stay
    w.set_pins({{4096, B}, {6144, E}});
    check(!w.resident(D) && w.stats().released == 1 && all({A, B}), "node: the id at 6144 changed -> D released");
    check(w.key(E) && all({A, B, E}) && same({{E, hE}, {A, hA}, {B, hB}}),
          "node: E keyed into the released slot; A, B stay; each hash its reference");
    int pins = 0;
    for (const auto& [pin, s] : w.slots()) pins += pin ? 1 : 0;
    check(w.slots().size() == 3 && pins == 2, "node: three slots, two pins");
    std::printf("  %s\n", w.describe().c_str());
#endif
}

// ---------------------------------------------------------------------------
// Suite D (seedstarve) — the verifier's turns against back-to-back hashes:
//   three threads hash the pinned KAT seed back to back (no gap) on one NodeRxVerifier while another thread takes
//   the verifier by a turn, three tries each:
//   (1) resident(A) (the hold's residency read) and
//   (2) set_pins({A}) (the main loop's re-pin, the pins unchanged; no build): at most one verifier hash
//       (stats().hashes) completes during the call, and the call returns before the 30 s liveness cap; the wall time
//       is printed beside 2 H / S + 2 H (S = the same set_pins call alone), underived lines, no pass test;
//   (3) key() of a new seed into the third slot (two holds of the verifier: the check and the install) is blocked for
//       at most L = max(2 H, F + E) + 2 D and returns before the 30 s liveness cap. Blocked = the wall time of the
//       call less the calling thread's CPU time and its run-queue delay (schedstat), so a busy host does not count. F
//       and E are the two hashes the call may wait for: F from the call's start to the first hash completed after it,
//       E the last hash completed before its return. D, for each of the two holds, is the way from the end of the
//       awaited hash to the verifier: the verifier's lock wakes the threads that sleep on it one after the other, and
//       a sleeping thread needs time to run again, which is no run-queue delay. D is measured, not set: the longest
//       such way of the calls of (1) and (2), one hold each, less the call's CPU time and its run-queue delay.
//       1.5 R + 2 H is printed beside the wall time, no pass test; R = a bare build of another seed (alloc, Argon2d,
//       free) on the keying thread just before, under the same hashing.
//   H = the longest of 8 hashes alone. The count rule relies on NodeRxVerifier::hash() counting a hash under m_mu
//   and on stats() taking no lock (xmr_node_rx_verify.hpp).
// What (3) does not see: a wait by spinning, and extra CPU work such as a second build. Both are CPU time, not blocked
// time; a large one shows in the printed 1.5 R + 2 H line only.
// F, E and D come from a clock stamp each hasher takes after hash() returns. A late stamp can shorten F or E by up to
// one hash and D to nothing, never lengthen D; L is never below 2 H. D counts from the last hash completed before the
// return, however many the call waited for, so a verifier that lets more hashes by does not raise it. The count that
// picks E is read after the call returns: if a hash completed between the install and that read, E is that hash and
// not the awaited one, still one hash.
// Without schedstat the run-queue delay is taken as 0, so the limit is harder to hold on a busy host; each try says so.
// The hashers stop at the 30 s cap in (3), and in (1) / (2) at two hashes counted while the call runs or at that cap;
// a call the hashers held then gets the verifier and the try ends (a call that never returns still waits at the join).
// A key call not returned at the cap FAILS.
// In (1) / (2) a stop is a signal only: the verdict is the calling thread's own count and the cap (a try that
// reaches the cap FAILS), and a try that passed after a stop restarts the hashers. Every hash stays the KAT PoW.
// ---------------------------------------------------------------------------
#if defined(V37_XMR_O2_WITH_RANDOMX)
using KatClock = std::chrono::steady_clock;
constexpr double kCapMs = 30000.0;  // the liveness cap (policy)
double ms_since(KatClock::time_point t) {
    return std::chrono::duration<double, std::milli>(KatClock::now() - t).count();
}
void sleep_ms(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }
std::string ms_str(double ms) {
    char b[32];
    std::snprintf(b, sizeof b, "%.1f", ms);
    return b;
}
// The calling thread's CPU time.
double thread_cpu_ms() {
    std::timespec t{};
    (void)clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return static_cast<double>(t.tv_sec) * 1e3 + static_cast<double>(t.tv_nsec) / 1e6;
}
// The calling thread's time spent runnable and waiting for a CPU. nullopt: no such file, or the kernel does not count
// (the line then reads 0 0 0).
std::optional<double> thread_run_delay_ms() {
    std::FILE* f = std::fopen("/proc/thread-self/schedstat", "r");
    if (!f) return std::nullopt;
    unsigned long long ran = 0, delay = 0;
    const int n = std::fscanf(f, "%llu %llu", &ran, &delay);
    std::fclose(f);
    if (n != 2 || ran == 0) return std::nullopt;
    return static_cast<double>(delay) / 1e6;
}
#endif

void suite_d(const Vector& kat) {
    std::printf("== (D) seedstarve: the verifier's turns against back-to-back hashes ==\n");
#if defined(V37_XMR_O2_WITH_RANDOMX)
    constexpr int kHashers = 3, kTries = 3;
    const RandomXPolicy pol = node_rx_policy(NodeRxCfg{});
    NodeRxVerifier v;
    const Seed32 A = kat.seed;
    const std::vector<NodeRxVerifier::Pin> pinsA{{2998272, A}};
    const bool up = v.init(pol);
    if (up) v.set_pins(pinsA);
    if (!up || !v.key(A)) {
        check(false, "starve: init, A pinned and keyed");
        return;
    }
    double H = 0, S = 0;
    bool alone_ok = true;
    for (int i = 0; i < 8; ++i) {
        Hash32 h{};
        auto t = KatClock::now();
        alone_ok = alone_ok && v.hash(kat.blob, A, h) == NodeRxVerifier::Hashed::Ok && h == kat.want;
        H = std::max(H, ms_since(t));
        t = KatClock::now();
        v.set_pins(pinsA);
        S = std::max(S, ms_since(t));
    }
    check(alone_ok, "starve: A pinned and keyed; a hash alone -> the KAT PoW");
    if (!alone_ok) return;
    ::c2pool::xmr::VerifierOptions opts;
    opts.use_jit = v.mode() == NodeRxVerifier::Mode::Jit;
    opts.large_pages = pol.large_pages;
    opts.secure_jit = pol.secure_jit;
    const randomx_flags cf = ::c2pool::xmr::cache_flags(opts);

    std::atomic<bool> stop{false};
    std::atomic<std::uint64_t> hashed{0}, wrong{0};
    std::vector<std::thread> hs;
    // The hashers' completion stamps. Only the hashers hash from here on, so the n-th stamp is hash number base + n of
    // stats().hashes.
    const std::uint64_t base = v.stats().hashes;
    std::mutex stamps_mu;
    std::vector<KatClock::time_point> stamps;
    // the hashers started; true once they hashed 4 times each (within 30 s)
    const auto start_hashers = [&] {
        stop.store(false);
        const std::uint64_t n0 = hashed.load();
        for (int k = 0; k < kHashers; ++k)
            hs.emplace_back([&] {
                Hash32 h{};
                while (!stop.load()) {
                    const bool done = v.hash(kat.blob, A, h) == NodeRxVerifier::Hashed::Ok;
                    const auto at = KatClock::now();
                    if (done) {
                        std::lock_guard<std::mutex> lk(stamps_mu);
                        stamps.push_back(at);
                    }
                    if (done && h == kat.want) hashed.fetch_add(1);
                    else wrong.fetch_add(1);
                }
            });
        const auto w0 = KatClock::now();
        while (hashed.load() < n0 + 4u * kHashers && ms_since(w0) < kCapMs) sleep_ms(1);
        return hashed.load() >= n0 + 4u * kHashers;
    };
    const auto stop_hashers = [&] {
        stop.store(true);
        for (std::thread& h : hs) h.join();
        hs.clear();
    };
    // For a call that began at t0 with the count h0 and returned at t1 with the count h1, in ms: F, E, and the way from
    // the last hash completed to the return (0: no such hash).
    struct Awaited {
        double F = 0, E = 0, after = 0;
    };
    const auto awaited = [&](KatClock::time_point t0, KatClock::time_point t1, std::uint64_t h0, std::uint64_t h1) {
        Awaited a;
        if (h1 <= h0 || h0 <= base) return a;
        std::vector<KatClock::time_point> at;
        const auto w0 = KatClock::now();
        for (;;) {  // a hash counted is stamped as soon as its hasher runs
            {
                std::lock_guard<std::mutex> lk(stamps_mu);
                if (stamps.size() >= h1 - base) at = stamps;
            }
            if (!at.empty() || ms_since(w0) >= kCapMs) break;
            sleep_ms(1);
        }
        if (at.empty()) return a;
        std::sort(at.begin(), at.end());
        const auto stamp = [&](std::uint64_t n) { return at[static_cast<std::size_t>(n - base - 1)]; };
        const auto gap = [](KatClock::time_point x, KatClock::time_point y) {
            return std::max(0.0, std::chrono::duration<double, std::milli>(y - x).count());
        };
        a.F = gap(t0, stamp(h0 + 1));
        a.E = gap(stamp(h1 - 1), stamp(h1));
        a.after = gap(stamp(h1), t1);
        return a;
    };
    double D = 0;  // the longest way from an awaited hash's end to the call's return, of the tries with one hold
    // One try beside the hashers, on its own thread: `pre` (untimed; returns the bound in ms, printed under the name
    // `line`), then `call` timed from t0, the verifier's hash count read before the call and after its return (counted:
    // the hashes completed during the call). by_count (a residency read, a pin update): the main thread stops the
    // hashers at two hashes counted while the call runs or at kCapMs, and the verdict is the caller's count (at most 1)
    // and the cap; a try that passed after a stop restarts the hashers; the way from the last hash to the return counts
    // for D. Otherwise (a key try): the hashers stop at kCapMs, and the verdict is the caller's blocked time (at most
    // L) and the cap. The bound is printed only.
    const auto beside = [&](const std::string& what, const char* line, bool by_count, auto pre, auto call) {
        std::atomic<int> phase{0};
        double bound = 0, took = 0, wall = 0, cpu = 0, call_cpu = 0;
        std::optional<double> delay;
        std::uint64_t counted = 0, from = 0;
        bool ok = false;
        std::string note;
        KatClock::time_point t0{}, t1{};
        std::thread ct([&] {
            bound = pre(note);
            const auto w0 = KatClock::now();
            const double c0 = thread_cpu_ms();
            const std::optional<double> d0 = thread_run_delay_ms();
            t0 = KatClock::now();
            const double k0 = thread_cpu_ms();
            const std::uint64_t h0 = v.stats().hashes;
            phase.store(1);
            ok = call();
            t1 = KatClock::now();
            call_cpu = thread_cpu_ms() - k0;
            const std::uint64_t h1 = v.stats().hashes;
            took = ms_since(t0);
            const std::optional<double> d1 = thread_run_delay_ms();
            cpu = thread_cpu_ms() - c0;
            wall = ms_since(w0);
            if (d0 && d1) delay = *d1 - *d0;
            from = h0;
            counted = h1 - h0;
            phase.store(2);
        });
        while (phase.load() < 1) sleep_ms(1);
        const std::uint64_t n0 = hashed.load();
        const std::uint64_t m0 = v.stats().hashes;
        bool capped = false;  // the wait ended at kCapMs, the call not returned
        // by_count: a stop signal only, the main thread's count never sets the verdict
        while (phase.load() < 2 && (!by_count || v.stats().hashes - m0 < 2)) {
            if (ms_since(t0) >= kCapMs) {
                capped = true;
                break;
            }
            sleep_ms(1);
        }
        const bool in = phase.load() == 2;
        const std::uint64_t during = hashed.load() - n0;
        if (!in) stop.store(true);  // the hashers stop: the call then takes the verifier and the try ends
        ct.join();
        const Awaited w = awaited(t0, t1, from, from + counted);
        // blocked leaves out the call's CPU time and its run-queue delay, so D does too
        const double way = std::max(0.0, w.after - call_cpu - delay.value_or(0.0));
        if (by_count) D = std::max(D, way);
        const double limit = std::max(2.0 * H, w.F + w.E) + 2.0 * D;
        const double blocked = wall - cpu - delay.value_or(0.0);
        const bool pass = ok && !capped && (by_count ? counted <= 1 : blocked <= limit);
        const bool restart = by_count && !in && pass;
        if (by_count) {
            std::printf("  %s: %sH %.1f ms; took %.1f ms (%.2f H); verifier hashes during the call %llu"
                        " (pass: at most 1); returned %.3f ms after the last one, %.3f ms of it blocked;"
                        " hashes meanwhile %llu;"
                        " %s = %.1f ms (underived; printed, not a pass test): %s%s\n",
                        what.c_str(), note.c_str(), H, took, took / H, static_cast<unsigned long long>(counted),
                        w.after, way, static_cast<unsigned long long>(during), line, bound,
                        took <= bound ? "within" : "over",
                        restart ? "; the hashers were stopped and restarted" : "");
            check(ok && counted <= 1,
                  ("starve: " + what + ": at most one verifier hash completed during the call").c_str());
            check(!capped, ("starve: " + what + ": returned before the 30 s liveness cap").c_str());
        } else {
            const std::string waited = delay ? "run-queue delay " + ms_str(*delay) + " ms"
                                             : "run-queue delay NOT READ (schedstat), taken as 0";
            std::printf("  %s: %sH %.3f ms; wall %.1f ms, CPU %.1f ms, %s; blocked %.3f ms (%.3f H);"
                        " F %.3f ms, E %.3f ms, returned %.3f ms after it, D %.3f ms,"
                        " L = max(2 H, F + E) + 2 D = %.3f ms: %s%s; hashes meanwhile %llu;"
                        " %s = %.1f ms (printed, not a pass test): %s\n",
                        what.c_str(), note.c_str(), H, wall, cpu, waited.c_str(), blocked, blocked / H, w.F, w.E,
                        w.after, D, limit, blocked <= limit ? "within L" : "OVER L",
                        capped ? ", NOT returned at the 30 s cap" : "", static_cast<unsigned long long>(during), line,
                        bound, took <= bound ? "within" : "over");
            check(pass, ("starve: " + what + ": blocked within L, returned before the 30 s liveness cap").c_str());
        }
        if (restart) {
            stop_hashers();
            check(start_hashers(), "starve: the hashers again after a stop");
        }
        return pass;
    };

    // (1) resident(A): the hold's residency read
    int read_in = 0;
    check(start_hashers(), "starve: three threads hash A back to back");
    for (int t = 0; t < kTries && read_in == t; ++t)
        if (beside("resident try " + std::to_string(t), "2 H", true, [&](std::string&) { return 2.0 * H; },
                   [&] { return v.resident(A); }))
            ++read_in;
    stop_hashers();
    check(read_in == kTries, "starve: every residency read: at most one verifier hash completed during the call");

    // (2) set_pins({A}): the main loop's re-pin
    int pin_in = 0;
    check(start_hashers(), "starve: the hashers again (pin updates)");
    for (int t = 0; t < kTries && pin_in == t; ++t)
        if (beside(
                    "set_pins try " + std::to_string(t), "S + 2 H", true,
                    [&](std::string& note) {
                        note = "S " + ms_str(S) + " ms, ";
                        return S + 2.0 * H;
                    },
                    [&] {
                        v.set_pins(pinsA);
                        return true;
                    }))
            ++pin_in;
    stop_hashers();
    check(pin_in == kTries, "starve: every pin update: at most one verifier hash completed during the call");

    // (3) key() of a new seed into the third slot
    int landed = 0, installed = 0;
    Seed32 last{};
    check(start_hashers(), "starve: the hashers again (key tries)");
    for (int t = 0; t < kTries && landed == t; ++t) {
        Seed32 B = kat.seed, C = kat.seed;
        B[2] ^= static_cast<uint8_t>(0x30 + t);  // keyed into the third slot
        C[3] ^= static_cast<uint8_t>(0x40 + t);  // the bare build's seed
        bool keyed = false;
        const bool in = beside(
                "key try " + std::to_string(t), "1.5 R + 2 H", false,
                [&](std::string& note) {
                    const auto r0 = KatClock::now();
                    {
                        ::c2pool::xmr::CacheSlot s(cf);
                        (void)s.rekey(C);
                    }
                    const double R = ms_since(r0);
                    note = "R " + ms_str(R) + " ms, ";
                    return 1.5 * R + 2.0 * H;
                },
                [&] {
                    keyed = v.key(B);
                    return keyed;
                });
        if (keyed) {
            ++installed;
            last = B;
        }
        if (in) ++landed;
    }
    stop_hashers();  // the residency reads below run after the hashers end
    check(landed == kTries, "starve: every install landed, blocked within L");

    check(wrong.load() == 0 && hashed.load() > 0, "starve: every hash beside the turns -> the KAT PoW");
    const NodeRxStats st = v.stats();
    check(v.resident(A) && (installed == 0 || v.resident(last)) && v.pins() == pinsA && st.prefetches == 0
                  && st.key_failed == 0 && st.promoted == 0 && st.released == 0
                  && st.adopted == static_cast<std::uint64_t>(1 + installed),
          "starve: A stays pinned; the last new seed resident; prefetches 0, no failed keying, no pin change");
    std::printf("  hashes %llu; %s\n", static_cast<unsigned long long>(hashed.load()), v.describe().c_str());
#else
    (void)kat;
    std::printf("  (skipped: RandomX compiled out)\n");
#endif
}

} // namespace

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    Vector kat;
    if (!load_vector(kat)) {
        std::printf("bad KAT vector hex\n");
        return 2;
    }
    std::printf("== v37_xmr_o2_randomx_kat (X8 vector: mainnet block %llu) ==\n",
                static_cast<unsigned long long>(kHeight));
    const std::string only = argc > 1 ? argv[1] : "";
    if (!only.empty() && only != "base" && only != "seedstarve") {
        std::printf("unknown section %s (none: all; base: suites A to C; seedstarve: suite D alone)\n", only.c_str());
        return 2;
    }
    if (only != "seedstarve") {
        suite_a(kat);
        suite_b(kat);
        suite_c(kat);
    }
    if (only != "base") suite_d(kat);
    std::printf("== %s (%d failures) ==\n", fails ? "FAIL" : "OK", fails);
    return fails ? 1 : 0;
}
