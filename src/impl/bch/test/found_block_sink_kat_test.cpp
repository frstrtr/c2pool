// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: a share's block reaches the broadcaster only when the network can
// accept it after its parent (HeaderChain::found_block_refusal,
// coin/found_block_sink.hpp). Pure, network-free.
//
// On the mainnet anchored root: the real headers 955701 and 955702 pass, the
// same 955701 header on a root whose time gives other ASERT bits is refused,
// and a header whose hash does not meet its bits is refused. On minable
// params: a parent more than 6 heights below the tip, an unknown parent and a
// time not after the parent's median time past are refused. The sink passes
// everything while the chain is not synced.
//
// Rides the allowlisted bch_asert_kat_test (its main() calls
// run_found_block_sink_checks()).

#include <cstdint>
#include <ctime>
#include <iostream>
#include <string>
#include <vector>

#include "../coin/anchored_params.hpp"
#include "../coin/bchn_anchor_record.hpp"
#include "../coin/found_block_sink.hpp"
#include "../coin/header_chain.hpp"
#include "synthetic_chain.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ found_block_sink_kat_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

using bch::coin::BCHChainParams;
using bch::coin::HeaderChain;
using Rec = bch::coin::BchnAnchorRecord;

const uint256 kRoot = uint256S(std::string(Rec::hash));

bch::coin::BlockHeaderType real_header(const std::string& prev, const char* merkle, uint32_t version, uint32_t time,
                                       uint32_t bits, uint32_t nonce)
{
    bch::coin::BlockHeaderType h;
    h.m_version = version;
    h.m_previous_block = uint256S(prev);
    h.m_merkle_root.SetHex(merkle);
    h.m_timestamp = time;
    h.m_bits = bits;
    h.m_nonce = nonce;
    return h;
}
bch::coin::BlockHeaderType header_955701()
{
    return real_header(std::string(Rec::hash), "5e03c832dcac5fe1a762b7d2b6585c5af6a15f25f4a34156df7a8c7d60870867",
                       0x20400000, 1781699382u, 0x18025820u, 2711633929u);
}
bch::coin::BlockHeaderType header_955702()
{
    return real_header("00000000000000000024baea7c79c7b84f9fc71e5aeb046c4b4aeb5d72e64a54",
                       "ef5648eda00177cf9b01b692daa04be057ad17f3851b36c07f5f48ecbff6d2ee",
                       0x30000000, 1781700646u, 0x18025850u, 818718503u);
}

std::vector<unsigned char> block_bytes(const bch::coin::BlockHeaderType& h)
{
    auto packed = pack(h);
    const auto sp = packed.get_span();
    const auto* b = reinterpret_cast<const unsigned char*>(sp.data());
    std::vector<unsigned char> out(b, b + sp.size());
    out.push_back(0);   // the transaction count: a block's bytes start with its header
    return out;
}

void real_headers_and_asert_bits()
{
    HeaderChain chain(bch::coin::anchored_mainnet_params());
    CHECK(chain.init());
    CHECK(chain.found_block_refusal(header_955701()).empty());
    CHECK(chain.add_headers({header_955701()}) == 1);
    CHECK(chain.found_block_refusal(header_955702()).empty());

    auto bad = header_955702();
    bad.m_nonce += 1;
    CHECK(chain.found_block_refusal(bad) == "its hash does not meet its bits");

    auto p = bch::coin::anchored_mainnet_params();
    p.fast_start_checkpoint->time = Rec::time + 3600;   // ASERT expects other bits
    HeaderChain other(p);
    CHECK(other.init());
    CHECK(other.found_block_refusal(header_955701()) == "its bits are not the network's after its parent");
}

void parent_and_time()
{
    const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
    const uint32_t root_time = now - 12 * 600;
    HeaderChain chain(bch::test::minable_params(Rec::height, kRoot, root_time, root_time - 3600));
    CHECK(chain.init());
    const auto run = bch::test::synth_chain(chain.params(), Rec::height, kRoot, root_time, 8, 600, /*salt=*/3);
    CHECK(chain.add_headers(bch::test::headers_of(run)) == 8);
    CHECK(chain.is_synced());

    const auto block_on = [&](std::size_t i, uint32_t time) {
        return bch::test::synth_chain(chain.params(), run[i].height, run[i].hash, run[i].block.m_timestamp, 1, 600,
                                      /*salt=*/4, time)[0].block;
    };
    const auto tip = run.size() - 1;
    CHECK(chain.found_block_refusal(block_on(tip, 0)).empty());
    CHECK(chain.found_block_refusal(block_on(tip - 6, 0)).empty());
    CHECK(chain.found_block_refusal(block_on(tip - 7, 0)) == "its parent is not one of the newest headers here");
    const auto mtp = static_cast<uint32_t>(chain.median_time_past(run[tip].hash));
    CHECK(chain.found_block_refusal(block_on(tip, mtp)) == "its time is not after its parent's median time past");
    CHECK(chain.found_block_refusal(block_on(tip, mtp + 1)).empty());
    auto orphan = block_on(tip, 0);
    orphan.m_previous_block = uint256S("01");
    CHECK(chain.found_block_refusal(orphan) == "its parent is not one of the newest headers here");

    // The sink: a network block is broadcast, another is not.
    int sent = 0;
    auto sink = bch::coin::make_found_block_sink(
        chain, [&](const std::vector<unsigned char>&, const std::string&) { ++sent; });
    sink(block_bytes(block_on(tip, 0)), "");
    CHECK(sent == 1);
    sink(block_bytes(block_on(tip, mtp)), "");
    sink(block_bytes(orphan), "");
    sink({}, "");
    CHECK(sent == 1);

    // A chain that is not synced refuses nothing.
    HeaderChain stale(bch::test::minable_params(Rec::height, kRoot, Rec::time, Rec::mediantime));
    CHECK(stale.init());
    CHECK(!stale.is_synced());
    auto stale_sink = bch::coin::make_found_block_sink(
        stale, [&](const std::vector<unsigned char>&, const std::string&) { ++sent; });
    stale_sink(block_bytes(orphan), "");
    CHECK(sent == 2);
}

} // namespace

int run_found_block_sink_checks()
{
    real_headers_and_asert_bits();
    parent_and_time();
    std::cout << "found_block_sink_kat: " << (failures == 0 ? "PASS" : "FAIL") << "\n";
    return failures;
}
