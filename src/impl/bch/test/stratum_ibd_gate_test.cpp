// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: the BCH stratum work source holds jobs during header IBD.
//
// With set_hold_during_header_ibd(true) (pool mode, not regtest) a job is
// produced only when coin::headers_caught_up(chain, now) holds:
//   * no template while the header chain is not synced (tip time old);
//   * once synced, no template while a PLAUSIBLE peer height is more than
//     coin::MAX_HEADERS_BEHIND above the tip; an implausible one (beyond
//     tip + 12 + 2 per elapsed 600 s) is ignored, and no peer height never
//     holds;
//   * jobs resume, on the tip, as soon as the rule holds;
//   * off (the default for harness / tests) serves templates as before;
//   * the pool entrypoint turns it on for every network except regtest.
// Headers are synthetic and mined on test-only params (test/synthetic_chain.hpp);
// no chain data is read.
//
// Rides the allowlisted bch_g2_block_assembly_roundtrip_test executable (its
// main() calls run_stratum_ibd_gate_checks()): a new add_executable is not in
// build.yml's --target list, so CI would never build it.

#include <cstdint>
#include <ctime>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include <core/uint256.hpp>

#include "../coin/bchn_anchor_record.hpp"
#include "../coin/header_chain.hpp"
#include "../coin/header_ibd.hpp"
#include "../coin/mempool.hpp"
#include "../stratum/work_source.hpp"
#include "synthetic_chain.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ stratum_ibd_gate_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

using Rec = bch::coin::BchnAnchorRecord;

// A header chain on minable test params, `n` mined headers, the last
// `last_age_s` seconds old.
struct Chain {
    bch::coin::HeaderChain chain{bch::test::minable_params(
        Rec::height, uint256S(std::string(Rec::hash)), Rec::time, Rec::mediantime)};
    bch::coin::Mempool     mempool;
    uint256                tip;
    Chain(uint32_t n, uint32_t last_age_s) {
        CHECK(chain.init());
        const uint32_t first = static_cast<uint32_t>(std::time(nullptr)) - last_age_s - (n - 1) * 600;
        const auto blocks = bch::test::synth_chain(chain.params(), Rec::height,
                                                   uint256S(std::string(Rec::hash)), Rec::time,
                                                   n, 600, /*salt=*/9, first);
        chain.add_headers(bch::test::headers_of(blocks));
        CHECK(chain.height() == Rec::height + n);
        tip = blocks.back().hash;
    }
};

bch::stratum::BCHWorkSource make_ws(Chain& c) {
    return bch::stratum::BCHWorkSource(
        c.chain, c.mempool, /*is_testnet=*/false,
        [](const std::vector<unsigned char>&, uint32_t) -> bool { return false; });
}

bool serves_job_on(const bch::stratum::BCHWorkSource& ws, const uint256& tip) {
    const auto t = ws.get_current_work_template();
    return !t.empty() && t.value("previousblockhash", std::string()) == tip.GetHex();
}

void held_until_caught_up() {
    Chain c(20, /*last_age_s=*/60);                    // synced, tip a minute old
    const uint32_t tip_h = c.chain.height();
    auto ws = make_ws(c);
    ws.set_hold_during_header_ibd(true);

    c.chain.set_peer_tip_height(0);                    // no peer height: served
    CHECK(ws.work_ready());
    CHECK(serves_job_on(ws, c.tip));

    c.chain.set_peer_tip_height(tip_h + bch::coin::MAX_HEADERS_BEHIND + 1);   // plausible, 7 ahead
    CHECK(!ws.work_ready());
    CHECK(ws.get_current_work_template().empty());
    CHECK(ws.get_stratum_merkle_branches().empty());

    c.chain.set_peer_tip_height(tip_h + bch::coin::MAX_HEADERS_BEHIND);       // 6 ahead: served
    CHECK(ws.work_ready());
    CHECK(serves_job_on(ws, c.tip));

    c.chain.set_peer_tip_height(tip_h + 100000);       // implausible: ignored, served
    CHECK(ws.work_ready());
    CHECK(serves_job_on(ws, c.tip));
}

void held_while_not_synced() {
    Chain c(20, /*last_age_s=*/3 * 24 * 3600);         // tip three days old
    auto ws = make_ws(c);
    ws.set_hold_during_header_ibd(true);
    c.chain.set_peer_tip_height(0);
    CHECK(!c.chain.is_synced());
    CHECK(!ws.work_ready());
    CHECK(ws.get_current_work_template().empty());
}

void off_by_default_serves_as_before() {
    Chain c(20, /*last_age_s=*/3 * 24 * 3600);
    auto ws = make_ws(c);
    c.chain.set_peer_tip_height(c.chain.height() + 1000);
    CHECK(ws.work_ready());
    CHECK(serves_job_on(ws, c.tip));
}

std::string slurp(const char* path) {
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

void pool_mode_turns_it_on_except_regtest() {
    const std::string ep = slurp(BCH_POOL_ENTRYPOINT_SRC);
    CHECK(!ep.empty());
    CHECK(ep.find("work_source->set_hold_during_header_ibd(!is_regtest);") != std::string::npos);
}

} // namespace

int run_stratum_ibd_gate_checks() {
    failures = 0;
    held_until_caught_up();
    held_while_not_synced();
    off_by_default_serves_as_before();
    pool_mode_turns_it_on_except_regtest();
    if (failures == 0)
        std::cout << "stratum_ibd_gate_test: ALL PASS\n";
    else
        std::cerr << "stratum_ibd_gate_test: " << failures << " FAILURE(S)\n";
    return failures;
}
