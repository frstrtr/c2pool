// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// dgb::coin::broadcast_won_block dual-path dispatcher test (#82 broadcaster-
// gate, dispatcher half).
//
// Offline contract slice mirroring src/impl/bch/test/embedded_block_broadcast_test.cpp
// (@90a35536). Locks the dual-path rule the DGB run-loop depends on when it
// wires tracker().m_on_block_found to this dispatcher: BOTH the embedded P2P
// relay (PRIMARY) and the external digibyted submitblock (FALLBACK, fired
// ALWAYS) are attempted, each leg is guarded, landed_first records the race
// winner, and with NEITHER sink live the call is a safe no-op (any()=false,
// no throw). Uses a fake ICoinNode so the dispatch contract is verified without
// the real NodeRPC transport (deferred). p2pool-merged-v36 surface: NONE.
//
// MUST appear in BOTH test/CMakeLists.txt AND the build.yml --target allowlist
// or it becomes a #143-style NOT_BUILT sentinel that reds master.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <functional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "../coin/block_broadcast.hpp"

namespace {

// Controllable external-RPC seam: lets each case set has_rpc() and the
// submit_block_hex() ack independently, and records the call so the "always
// fired" rule is observable.
class FakeSeam : public core::coin::ICoinNode {
public:
    bool rpc_present = true;
    bool submit_ack  = true;
    bool throw_on_submit = false;
    int  submit_calls = 0;
    bool last_ignore_failure = false;

    core::coin::WorkView get_work_view() override { return {}; }

    bool submit_block_hex(const std::string&, bool ignore_failure) override {
        ++submit_calls;
        last_ignore_failure = ignore_failure;
        if (throw_on_submit) throw std::runtime_error("submitblock RPC boom");
        return submit_ack;
    }

    bool is_embedded() const override { return false; }
    bool has_rpc()     const override { return rpc_present; }
};

const std::vector<unsigned char> kBytes(120, 0x42);
const std::string                kHex = "00112233";

} // namespace

// 1) NEITHER sink live -> safe no-op: any()=false, landed_first="none", no throw,
//    and a null seam is never dereferenced.
TEST(DgbBlockBroadcast, NoSinkLiveIsSafeNoOp) {
    auto r = dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, /*seam=*/nullptr,
                                            kBytes, kHex);
    EXPECT_FALSE(r.p2p_sent);
    EXPECT_FALSE(r.rpc_ok);
    EXPECT_FALSE(r.any());
    EXPECT_STREQ(r.landed_first, "none");
}

// 2) P2P-only: relay sink present, no RPC -> p2p wins, fallback skipped cleanly.
TEST(DgbBlockBroadcast, P2pOnly) {
    bool relayed = false;
    std::vector<unsigned char> seen;
    auto relay = [&](const std::vector<unsigned char>& b) { relayed = true; seen = b; };

    FakeSeam seam; seam.rpc_present = false;
    auto r = dgb::coin::broadcast_won_block(relay, &seam, kBytes, kHex);

    EXPECT_TRUE(relayed);
    EXPECT_EQ(seen, kBytes);
    EXPECT_TRUE(r.p2p_sent);
    EXPECT_FALSE(r.rpc_ok);
    EXPECT_TRUE(r.any());
    EXPECT_STREQ(r.landed_first, "p2p");
    EXPECT_EQ(seam.submit_calls, 0);  // no RPC sink -> fallback not attempted
}

// 3) RPC-only: no embedded P2P sink, RPC acks -> fallback wins the race.
TEST(DgbBlockBroadcast, RpcOnly) {
    FakeSeam seam; seam.rpc_present = true; seam.submit_ack = true;
    auto r = dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, &seam, kBytes, kHex);

    EXPECT_FALSE(r.p2p_sent);
    EXPECT_TRUE(r.rpc_ok);
    EXPECT_TRUE(r.any());
    EXPECT_STREQ(r.landed_first, "rpc");
    EXPECT_EQ(seam.submit_calls, 1);
    EXPECT_TRUE(seam.last_ignore_failure);  // duplicate must not mask a P2P win
}

// 4) DUAL-PATH: both sinks live -> p2p wins landed_first, but the RPC fallback
//    STILL fires (the always-fire rule), and a duplicate ack there is success.
TEST(DgbBlockBroadcast, DualPathAlwaysFiresFallback) {
    bool relayed = false;
    auto relay = [&](const std::vector<unsigned char>&) { relayed = true; };

    FakeSeam seam; seam.rpc_present = true; seam.submit_ack = true;
    auto r = dgb::coin::broadcast_won_block(relay, &seam, kBytes, kHex);

    EXPECT_TRUE(relayed);
    EXPECT_TRUE(r.p2p_sent);
    EXPECT_TRUE(r.rpc_ok);               // fallback fired even though P2P won
    EXPECT_EQ(seam.submit_calls, 1);     // ALWAYS-fired, not P2P-only catch
    EXPECT_STREQ(r.landed_first, "p2p"); // primary won the race
}

// 5) Both sinks present but RPC no-acks (rejected): p2p still carried the block,
//    rpc_ok=false, any()=true (P2P leg succeeded).
TEST(DgbBlockBroadcast, FallbackNoAckDoesNotMaskP2p) {
    auto relay = [&](const std::vector<unsigned char>&) {};
    FakeSeam seam; seam.rpc_present = true; seam.submit_ack = false;
    auto r = dgb::coin::broadcast_won_block(relay, &seam, kBytes, kHex);

    EXPECT_TRUE(r.p2p_sent);
    EXPECT_FALSE(r.rpc_ok);
    EXPECT_TRUE(r.any());
    EXPECT_STREQ(r.landed_first, "p2p");
    EXPECT_EQ(seam.submit_calls, 1);
}


// 6) GUARD (NMC #468 mirror -- throw->fallback-fires): the PRIMARY P2P relay
//    sink THROWS. The dispatcher must NOT propagate; it falls through to the
//    always-fire submitblock RPC fallback so a P2P-leg fault never silently
//    drops a won block (lost subsidy) nor removes the external-daemon fallback.
TEST(DgbBlockBroadcast, P2pThrowFallsThroughToRpcFallback) {
    auto relay = [&](const std::vector<unsigned char>&) {
        throw std::runtime_error("p2p relay boom");
    };
    FakeSeam seam; seam.rpc_present = true; seam.submit_ack = true;

    dgb::coin::BlockBroadcast r;
    ASSERT_NO_THROW({ r = dgb::coin::broadcast_won_block(relay, &seam, kBytes, kHex); });

    EXPECT_FALSE(r.p2p_sent);            // a throwing relay did not actually send
    EXPECT_TRUE(r.rpc_ok);              // fallback STILL fired despite the P2P fault
    EXPECT_TRUE(r.any());
    EXPECT_EQ(seam.submit_calls, 1);    // always-fire fallback preserved, not skipped
    EXPECT_STREQ(r.landed_first, "rpc");
}

// 7) GUARD (NMC #468 mirror -- throw->p2p-win-preserved): the FALLBACK RPC leg
//    THROWS. The dispatcher must NOT propagate and must never mask the P2P win:
//    p2p_sent stays true, rpc_ok=false (a throw is a no-ack).
TEST(DgbBlockBroadcast, RpcThrowDoesNotMaskP2pWin) {
    bool relayed = false;
    auto relay = [&](const std::vector<unsigned char>&) { relayed = true; };
    FakeSeam seam; seam.rpc_present = true; seam.throw_on_submit = true;

    dgb::coin::BlockBroadcast r;
    ASSERT_NO_THROW({ r = dgb::coin::broadcast_won_block(relay, &seam, kBytes, kHex); });

    EXPECT_TRUE(relayed);
    EXPECT_TRUE(r.p2p_sent);            // P2P win preserved through the RPC fault
    EXPECT_FALSE(r.rpc_ok);            // a throwing RPC leg = no-ack, not a mask
    EXPECT_TRUE(r.any());
    EXPECT_STREQ(r.landed_first, "p2p");
    EXPECT_EQ(seam.submit_calls, 1);   // it was attempted (then threw)
}
// 8) RPC executor: submitblock runs in the job handed to it, not on the
//    caller's thread; rpc_dispatched says so and rpc_ok stays a returned ok.
//    The job submits with ignore_failure (a duplicate after a P2P accept is
//    no failure) and keeps a throw inside it.
TEST(DgbBlockBroadcast, RpcExecutorRunsTheSubmitInItsJob) {
    bool relayed = false;
    auto relay = [&](const std::vector<unsigned char>&) { relayed = true; };
    FakeSeam seam; seam.rpc_present = true; seam.submit_ack = true;
    std::vector<std::function<void()>> jobs;
    auto post_rpc = [&](std::function<void()> job) { jobs.push_back(std::move(job)); return true; };

    auto r = dgb::coin::broadcast_won_block(relay, &seam, kBytes, kHex, post_rpc);

    EXPECT_TRUE(relayed);
    EXPECT_TRUE(r.p2p_sent);
    EXPECT_TRUE(r.rpc_dispatched);
    EXPECT_FALSE(r.rpc_ok);              // not returned yet
    EXPECT_TRUE(r.any());
    EXPECT_STREQ(r.landed_first, "p2p");
    ASSERT_EQ(jobs.size(), 1u);
    EXPECT_EQ(seam.submit_calls, 0) << "submitblock ran on the caller's thread";
    jobs[0]();
    EXPECT_EQ(seam.submit_calls, 1);
    EXPECT_TRUE(seam.last_ignore_failure);

    // RPC only, the submit throws: the job keeps it.
    FakeSeam throwing; throwing.rpc_present = true; throwing.throw_on_submit = true;
    jobs.clear();
    r = dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, &throwing, kBytes, kHex, post_rpc);
    EXPECT_FALSE(r.p2p_sent);
    EXPECT_TRUE(r.rpc_dispatched);
    EXPECT_FALSE(r.any());               // nothing has reached a sink yet
    ASSERT_EQ(jobs.size(), 1u);
    EXPECT_NO_THROW(jobs[0]());
    EXPECT_EQ(throwing.submit_calls, 1);
}

// 9) An executor that does not take the job (false, or a throw): submitblock
//    runs on the caller's thread, as without one (always-fire rule).
TEST(DgbBlockBroadcast, RpcExecutorThatDoesNotTakeTheJobLeavesTheSubmitHere) {
    FakeSeam seam; seam.rpc_present = true; seam.submit_ack = true;
    auto declines = [](std::function<void()>) { return false; };
    auto r = dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, &seam, kBytes, kHex, declines);
    EXPECT_FALSE(r.rpc_dispatched);
    EXPECT_TRUE(r.rpc_ok);
    EXPECT_STREQ(r.landed_first, "rpc");
    EXPECT_EQ(seam.submit_calls, 1);

    FakeSeam seam2; seam2.rpc_present = true; seam2.submit_ack = true;
    auto throws = [](std::function<void()>) -> bool { throw std::runtime_error("executor boom"); };
    dgb::coin::BlockBroadcast r2;
    ASSERT_NO_THROW({ r2 = dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, &seam2, kBytes, kHex, throws); });
    EXPECT_FALSE(r2.rpc_dispatched);
    EXPECT_TRUE(r2.rpc_ok);
    EXPECT_EQ(seam2.submit_calls, 1);
}

// 10) No RPC sink: the executor is not used.
TEST(DgbBlockBroadcast, RpcExecutorUnusedWithoutAnRpcSink) {
    FakeSeam seam; seam.rpc_present = false;
    int posted = 0;
    auto post_rpc = [&](std::function<void()>) { ++posted; return true; };
    auto r = dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, &seam, kBytes, kHex, post_rpc);
    EXPECT_EQ(posted, 0);
    EXPECT_FALSE(r.rpc_dispatched);
    EXPECT_FALSE(r.any());
    EXPECT_EQ(seam.submit_calls, 0);
    r = dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, /*seam=*/nullptr, kBytes, kHex, post_rpc);
    EXPECT_EQ(posted, 0);
    EXPECT_FALSE(r.rpc_dispatched);
}

// 11) A won block that reached neither sink is counted once, where its alarm
//     logs: at once when nothing was dispatched, in the submitblock job when
//     one was; a block that reached either sink is not counted.
TEST(DgbBlockBroadcast, AWonBlockThatReachedNeitherSinkIsCounted) {
    auto& lost = dgb::coin::won_block_lost_count();
    auto relay = [](const std::vector<unsigned char>&) {};
    std::vector<std::function<void()>> jobs;
    auto post_rpc = [&jobs](std::function<void()> job) { jobs.push_back(std::move(job)); return true; };
    auto declines = [](std::function<void()>) { return false; };

    // On the caller's thread.
    uint64_t before = lost.load();
    dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, /*seam=*/nullptr, kBytes, kHex);
    EXPECT_EQ(lost.load() - before, 1u) << "no sink at all";
    FakeSeam refuses; refuses.rpc_present = true; refuses.submit_ack = false;
    before = lost.load();
    dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, &refuses, kBytes, kHex);
    EXPECT_EQ(lost.load() - before, 1u) << "submitblock refused, no relay";
    before = lost.load();
    dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, &refuses, kBytes, kHex, declines);
    EXPECT_EQ(lost.load() - before, 1u) << "submitblock refused here after the executor declined";
    before = lost.load();
    dgb::coin::broadcast_won_block(relay, &refuses, kBytes, kHex);
    dgb::coin::broadcast_won_block(relay, /*seam=*/nullptr, kBytes, kHex);
    FakeSeam accepts; accepts.rpc_present = true; accepts.submit_ack = true;
    dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, &accepts, kBytes, kHex);
    EXPECT_EQ(lost.load(), before) << "a block that reached a sink was counted";

    // In the submitblock job.
    before = lost.load();
    dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, &refuses, kBytes, kHex, post_rpc);
    ASSERT_EQ(jobs.size(), 1u);
    EXPECT_EQ(lost.load(), before) << "counted before submitblock answered";
    jobs[0]();
    EXPECT_EQ(lost.load() - before, 1u) << "submitblock refused in the job, no relay";
    jobs.clear();
    before = lost.load();
    dgb::coin::broadcast_won_block(relay, &refuses, kBytes, kHex, post_rpc);
    dgb::coin::broadcast_won_block(/*p2p_relay=*/{}, &accepts, kBytes, kHex, post_rpc);
    ASSERT_EQ(jobs.size(), 2u);
    jobs[0]();
    jobs[1]();
    EXPECT_EQ(lost.load(), before) << "a block that reached a sink was counted in the job";
}
