// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// dgb::coin::make_on_block_found won-block dispatch wiring test (#82
// broadcaster-gate, dispatch half).
//
// Drives the handler the run-loop installs as ShareTracker::m_on_block_found
// END-TO-END: invoke the closure with a winning share hash and assert it (a)
// calls the injected reconstructor for that hash, (b) on a reconstructed block
// fires broadcast_won_block down BOTH paths (P2P primary + RPC fallback), and
// (c) on an unknown/unassemblable share broadcasts NOTHING. This is the seam
// that, once the live NodeP2P relay + faithful as_block reconstructor are
// bound, makes a won block reach the network -- so it locks the dispatch
// contract now while those pieces are still being ported.
//
// Uses a fake ICoinNode (the external-digibyted submitblock fallback is the
// live leg today) + a stub reconstructor, so no embedded daemon / network is
// needed. p2pool-merged-v36 surface: NONE.
//
// MUST appear in BOTH test/CMakeLists.txt AND the build.yml --target allowlist
// or it becomes a #143-style NOT_BUILT sentinel that reds master.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "../coin/won_block_dispatch.hpp"

namespace {

// Same controllable seam shape as block_broadcast_test: records the submitblock
// call so the "always-fire fallback" rule is observable through the handler.
class FakeSeam : public core::coin::ICoinNode {
public:
    bool        rpc_present  = true;
    bool        submit_ack   = true;
    int         submit_calls = 0;
    std::string last_hex;

    core::coin::WorkView get_work_view() override { return {}; }
    bool submit_block_hex(const std::string& hex, bool) override {
        ++submit_calls; last_hex = hex; return submit_ack;
    }
    bool is_embedded() const override { return false; }
    bool has_rpc()     const override { return rpc_present; }
};

const std::vector<unsigned char> kBytes(160, 0x37);
const std::string                kHex = "deadbeef";

// Reconstructor that returns a canned block for a single "known" share and
// nullopt for anything else -- and records every hash it was asked about.
struct StubReconstructor {
    uint256                   known;
    std::vector<uint256>      seen;
    std::optional<std::pair<std::vector<unsigned char>, std::string>>
    operator()(const uint256& h) {
        seen.push_back(h);
        if (h == known)
            return std::make_pair(kBytes, kHex);
        return std::nullopt;
    }
};

uint256 hash_a() { return uint256S("00000000000000000000000000000000000000000000000000000000000000aa"); }
uint256 hash_b() { return uint256S("00000000000000000000000000000000000000000000000000000000000000bb"); }

} // namespace

// 1) Known won share: reconstructor consulted for THAT hash, then both paths
//    fire (P2P primary relays the bytes, RPC fallback always fires the hex).
TEST(DgbWonBlockDispatch, KnownShareFiresBothPaths) {
    std::vector<unsigned char> relayed;
    bool did_relay = false;
    auto relay = [&](const std::vector<unsigned char>& b) { did_relay = true; relayed = b; };

    auto recon = std::make_shared<StubReconstructor>();
    recon->known = hash_a();
    FakeSeam seam; seam.rpc_present = true; seam.submit_ack = true;

    auto handler = dgb::coin::make_on_block_found(
        [recon](const uint256& h) { return (*recon)(h); }, relay, &seam);

    handler(hash_a());

    ASSERT_EQ(recon->seen.size(), 1u);
    EXPECT_EQ(recon->seen[0], hash_a());
    EXPECT_TRUE(did_relay);
    EXPECT_EQ(relayed, kBytes);          // P2P primary carried the reconstructed bytes
    EXPECT_EQ(seam.submit_calls, 1);     // RPC fallback ALWAYS fired
    EXPECT_EQ(seam.last_hex, kHex);      // ...with the reconstructed block hex
}

// 2) Unknown share: reconstructor returns nullopt -> NOTHING is broadcast on
//    either path (no fabricated / partial block ever reaches the network).
TEST(DgbWonBlockDispatch, UnknownShareBroadcastsNothing) {
    bool did_relay = false;
    auto relay = [&](const std::vector<unsigned char>&) { did_relay = true; };

    auto recon = std::make_shared<StubReconstructor>();
    recon->known = hash_a();
    FakeSeam seam; seam.rpc_present = true; seam.submit_ack = true;

    auto handler = dgb::coin::make_on_block_found(
        [recon](const uint256& h) { return (*recon)(h); }, relay, &seam);

    handler(hash_b());                   // not the known share

    ASSERT_EQ(recon->seen.size(), 1u);
    EXPECT_EQ(recon->seen[0], hash_b());
    EXPECT_FALSE(did_relay);             // P2P primary not touched
    EXPECT_EQ(seam.submit_calls, 0);     // RPC fallback not touched
}

// 3) RPC-only deployment (no embedded P2P sink yet): the handler still carries
//    a known won block to the network via the submitblock fallback alone.
TEST(DgbWonBlockDispatch, RpcOnlyStillReachesNetwork) {
    auto recon = std::make_shared<StubReconstructor>();
    recon->known = hash_a();
    FakeSeam seam; seam.rpc_present = true; seam.submit_ack = true;

    auto handler = dgb::coin::make_on_block_found(
        [recon](const uint256& h) { return (*recon)(h); },
        /*p2p_relay=*/{}, &seam);

    handler(hash_a());

    EXPECT_EQ(seam.submit_calls, 1);     // block reached the network via RPC fallback
    EXPECT_EQ(seam.last_hex, kHex);
}

// 4) No reconstructor wired at all: handler is a safe no-op, never throws,
//    never dereferences the (here null) seam.
TEST(DgbWonBlockDispatch, MissingReconstructorIsSafeNoOp) {
    auto handler = dgb::coin::make_on_block_found(
        /*reconstruct=*/{}, /*p2p_relay=*/{}, /*seam=*/nullptr);
    EXPECT_NO_THROW(handler(hash_a()));
}
// 5) RPC executor: the handler hands it the submitblock job, then calls the
//    found-block report. Made by make_found_block_report on the same
//    executor, the report takes its values in the handler and its record is
//    the second job, after the submit, with those values. The relay runs
//    before the handler returns.
TEST(DgbWonBlockDispatch, RpcExecutorTakesTheSubmit) {
    auto recon = std::make_shared<StubReconstructor>();
    recon->known = hash_a();
    FakeSeam seam; seam.rpc_present = true; seam.submit_ack = true;
    bool did_relay = false;
    bool captured = false;
    int height = 7;
    std::optional<int> recorded;
    std::vector<std::function<void()>> jobs;
    auto post = [&jobs](std::function<void()> job) { jobs.push_back(std::move(job)); return true; };

    auto handler = dgb::coin::make_on_block_found(
        [recon](const uint256& h) { return (*recon)(h); },
        /*p2p_relay=*/[&](const std::vector<unsigned char>&) { did_relay = true; },
        &seam,
        /*on_found=*/dgb::coin::make_found_block_report<int>(
            [&](const uint256& h, const std::vector<unsigned char>& bytes,
                const std::string& hex) -> std::optional<int> {
                captured = true;
                EXPECT_EQ(h, hash_a());
                EXPECT_EQ(bytes, kBytes);
                EXPECT_EQ(hex, kHex);
                return height;
            },
            [&](const int& at) { recorded = at; },
            post),
        /*post_rpc=*/post);

    handler(hash_a());

    EXPECT_TRUE(did_relay);
    EXPECT_TRUE(captured) << "the report took nothing in the handler";
    EXPECT_FALSE(recorded.has_value()) << "the record ran in the handler";
    ASSERT_EQ(jobs.size(), 2u) << "the submit and the record were not handed to the executor";
    EXPECT_EQ(seam.submit_calls, 0) << "submitblock ran in the handler";
    height = 8;   // the chain moves on before the jobs run
    jobs[0]();
    EXPECT_EQ(seam.submit_calls, 1);
    EXPECT_EQ(seam.last_hex, kHex);
    EXPECT_FALSE(recorded.has_value()) << "the record was queued before the submit";
    jobs[1]();
    ASSERT_TRUE(recorded.has_value());
    EXPECT_EQ(*recorded, 7) << "the record took the height when it ran, not when the block was found";
}

// 6) make_found_block_report: the capture runs at once; nullopt records
//    nothing; an executor that does not take the job (false, a throw) or none
//    leaves the record to run at once; a throw in the capture or the record
//    stays inside. The handler keeps a throw of its report.
TEST(DgbWonBlockDispatch, FoundBlockReportCapturesAtOnceAndRecordsInTheJob) {
    const uint256 h = hash_a();
    std::vector<int> recorded;
    auto record = [&recorded](const int& at) { recorded.push_back(at); };
    auto capture = [](int v) {
        return [v](const uint256&, const std::vector<unsigned char>&, const std::string&) -> std::optional<int> {
            return v;
        };
    };

    int posted = 0;
    auto none = [&posted](std::function<void()>) { ++posted; return true; };   // takes, never runs
    dgb::coin::make_found_block_report<int>(
        [](const uint256&, const std::vector<unsigned char>&, const std::string&) -> std::optional<int> {
            return std::nullopt;
        },
        record, none)(h, kBytes, kHex);
    EXPECT_EQ(posted, 0) << "a record was handed over with nothing captured";
    EXPECT_TRUE(recorded.empty());

    dgb::coin::make_found_block_report<int>(capture(1), record, none)(h, kBytes, kHex);
    EXPECT_EQ(posted, 1);
    EXPECT_TRUE(recorded.empty()) << "a record handed to the executor ran here";

    auto declines = [](std::function<void()>) { return false; };
    dgb::coin::make_found_block_report<int>(capture(2), record, declines)(h, kBytes, kHex);
    auto throws = [](std::function<void()>) -> bool { throw std::runtime_error("executor"); };
    EXPECT_NO_THROW(dgb::coin::make_found_block_report<int>(capture(3), record, throws)(h, kBytes, kHex));
    dgb::coin::make_found_block_report<int>(capture(4), record)(h, kBytes, kHex);
    EXPECT_EQ(recorded, (std::vector<int>{2, 3, 4})) << "a record not taken by the executor did not run here";

    bool recorded_after_throw = false;
    EXPECT_NO_THROW(dgb::coin::make_found_block_report<int>(
        [](const uint256&, const std::vector<unsigned char>&, const std::string&) -> std::optional<int> {
            throw std::runtime_error("capture");
        },
        [&](const int&) { recorded_after_throw = true; })(h, kBytes, kHex));
    EXPECT_FALSE(recorded_after_throw);
    EXPECT_NO_THROW(dgb::coin::make_found_block_report<int>(
        capture(5), [](const int&) { throw 5; })(h, kBytes, kHex));

    // The handler: a report that throws (std or not) stays in it.
    auto recon = std::make_shared<StubReconstructor>();
    recon->known = hash_a();
    FakeSeam seam;
    for (int k = 0; k < 2; ++k) {
        auto handler = dgb::coin::make_on_block_found(
            [recon](const uint256& x) { return (*recon)(x); }, /*p2p_relay=*/{}, &seam,
            [k](const uint256&, const std::vector<unsigned char>&, const std::string&) {
                if (k == 0)
                    throw std::runtime_error("report");
                throw 0;
            });
        EXPECT_NO_THROW(handler(hash_a()));
    }
    EXPECT_EQ(seam.submit_calls, 2) << "a throwing report changed the submit";
}
