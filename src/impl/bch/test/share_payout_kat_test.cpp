// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// share_payout_kat_test.cpp -- the stratum share arm pays the job's payout.
//
//   NoJobWithoutAPayout: the work source requires the atomic job snapshot;
//     a per-connection coinbase for an empty payout (a session before
//     mining.authorize) is none (no job), one for a payout carries the
//     header of the template it was built over.
//   ShareCarriesTheJobsPayout: a share for a job that committed to payout A
//     is minted for A even when the submitting session's username is now B.
//   EmptyJobPayoutMintsNoShare: a job that committed to no payout mints no
//     share, whatever the username.
//   SessionsKeepTheirOwnPayouts: two sessions (usernames U1, U2; jobs paying
//     P1, P2), submits interleaved: each share pays its own job's script.
// Data is synthetic; no chain data is read.
//
// Rides the allowlisted bch_g2_block_assembly_roundtrip_test executable (its
// main() calls run_share_payout_checks()).
// ---------------------------------------------------------------------------

#include <cstdint>
#include <ctime>
#include <iostream>
#include <string>
#include <vector>

#include <core/uint256.hpp>

#include "../coin/bchn_anchor_record.hpp"
#include "../coin/header_chain.hpp"
#include "../coin/mempool.hpp"
#include "../stratum/work_source.hpp"
#include "synthetic_chain.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ share_payout_kat_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

using Rec = bch::coin::BchnAnchorRecord;

// Mainnet legacy P2PKH addresses (BCH's own version byte 0x00).
constexpr const char* kAddrA = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
constexpr const char* kAddrB = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";

std::vector<unsigned char> p2pkh(uint8_t tag)
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    for (int i = 0; i < 20; ++i)
        s.push_back(static_cast<unsigned char>(tag + i));
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

struct Rig {
    bch::coin::HeaderChain chain{bch::test::minable_params(
        Rec::height, uint256S(std::string(Rec::hash)), Rec::time, Rec::mediantime)};
    bch::coin::Mempool mempool;
    std::unique_ptr<bch::stratum::BCHWorkSource> ws;
    std::vector<std::vector<unsigned char>> minted;   // the payout of each share
    Rig()
    {
        CHECK(chain.init());
        const uint32_t first = static_cast<uint32_t>(std::time(nullptr)) - 60 - 9 * 600;
        const auto blocks = bch::test::synth_chain(chain.params(), Rec::height,
                                                   uint256S(std::string(Rec::hash)), Rec::time,
                                                   10, 600, /*salt=*/21, first);
        chain.add_headers(bch::test::headers_of(blocks));
        ws = std::make_unique<bch::stratum::BCHWorkSource>(
            chain, mempool, /*is_testnet=*/false,
            [](const std::vector<unsigned char>&, uint32_t) { return true; });
        ws->set_create_share_fn([this](const std::vector<unsigned char>&, const std::vector<uint8_t>&,
                                       const core::stratum::JobSnapshot&,
                                       const std::vector<unsigned char>& payout) -> uint256 {
            minted.push_back(payout);
            return uint256(uint64_t(minted.size()));
        });
    }
};

// A job whose share target every digest clears and whose block target none
// does: each submit is a share.
core::stratum::JobSnapshot share_job(bool has_payout, std::vector<unsigned char> payout)
{
    core::stratum::JobSnapshot j;
    j.coinb1       = "01000000";
    j.coinb2       = "00000000";
    j.gbt_prevhash = std::string(64, '0');
    j.nbits        = "1e0fffff";
    j.version      = 0x20000000u;
    j.share_bits   = 0x2100ffffu;
    j.block_nbits  = "03000001";
    j.subsidy      = 312500000ULL;
    j.has_payout   = has_payout;
    j.payout_script = std::move(payout);
    return j;
}

bool submit(Rig& r, const char* username, const char* job_id, const core::stratum::JobSnapshot& job,
            const char* nonce = "00000000")
{
    const auto res = r.ws->mining_submit(username, job_id, "00000000", "00000000",
                                         "60000000", nonce, "rid", {}, &job);
    return res.is_boolean() && res.get<bool>();
}

void NoJobWithoutAPayout()
{
    Rig r;
    CHECK(r.ws->get_stratum_config().require_job_snapshot);
    const auto none = r.ws->build_connection_coinbase(uint256(), "deadbeef", {}, {});
    CHECK(none.coinb1.empty() && !none.snapshot.has_header);   // no job before authorize
    const auto cbr = r.ws->build_connection_coinbase(uint256(), "deadbeef", p2pkh(0x10), {});
    CHECK(!cbr.coinb1.empty() && cbr.snapshot.has_header);
    const auto tmpl = r.ws->get_current_work_template();
    CHECK(cbr.snapshot.gbt_prevhash == tmpl.value("previousblockhash", std::string()));
    CHECK(cbr.snapshot.block_nbits_hex == tmpl.value("bits", std::string()));
    CHECK(cbr.snapshot.header_version == static_cast<uint32_t>(tmpl.value("version", 0)));
    CHECK(cbr.snapshot.height == static_cast<uint32_t>(tmpl.value("height", 0)));
    CHECK(cbr.snapshot.height == r.chain.height() + 1);
}

void ShareCarriesTheJobsPayout()
{
    Rig r;
    const auto a = p2pkh(0x20);
    // The job committed to A; the session has re-authorized as kAddrB.
    CHECK(submit(r, kAddrB, "job-a", share_job(true, a)));
    CHECK(r.minted.size() == 1 && r.minted[0] == a);
}

void EmptyJobPayoutMintsNoShare()
{
    Rig r;
    CHECK(submit(r, kAddrA, "job-empty", share_job(true, {})));
    CHECK(r.minted.empty());
}

void SessionsKeepTheirOwnPayouts()
{
    Rig r;
    const auto p1 = p2pkh(0x31), p2 = p2pkh(0x52);
    const auto j1 = share_job(true, p1), j2 = share_job(true, p2);
    CHECK(submit(r, kAddrA, "s1-j1", j1, "00000001"));
    CHECK(submit(r, kAddrB, "s2-j2", j2, "00000002"));
    CHECK(submit(r, kAddrA, "s1-j1b", j1, "00000003"));
    CHECK(submit(r, kAddrB, "s2-j2b", j2, "00000004"));
    CHECK(r.minted.size() == 4);
    if (r.minted.size() == 4) {
        CHECK(r.minted[0] == p1 && r.minted[2] == p1);
        CHECK(r.minted[1] == p2 && r.minted[3] == p2);
    }
}

} // namespace

int run_share_payout_checks()
{
    failures = 0;
    NoJobWithoutAPayout();
    ShareCarriesTheJobsPayout();
    EmptyJobPayoutMintsNoShare();
    SessionsKeepTheirOwnPayouts();
    if (failures == 0)
        std::cout << "share_payout_kat_test: ALL PASS\n";
    else
        std::cerr << "share_payout_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
