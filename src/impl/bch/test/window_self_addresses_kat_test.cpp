// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The sharechain window's "this node" addresses (explorer_self_addresses.hpp).
// Rides bch_cashaddr_kat_test; its main() calls
// run_window_self_addresses_checks() after it registers the BCH CashAddr
// encoder and decoder, as standup_pool_run does.
//
// Address strings were computed apart from c2pool (Base58Check and CashAddr
// encoders written from their specs, checked against the BCHN vectors in
// cashaddr_kat_test.cpp) for the hash160s 0x11.., 0x22.. (P2SH), 0x33..,
// 0x44.., so a wrong normalization cannot agree with them by construction.
// ---------------------------------------------------------------------------

#include "../explorer_self_addresses.hpp"

#include <core/address_utils.hpp>
#include <core/sharechain_dashboard_views.hpp>
#include <core/uint256.hpp>

#include <nlohmann/json.hpp>

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#ifndef BCH_POOL_ENTRYPOINT_SRC
#error "BCH_POOL_ENTRYPOINT_SRC must point at src/impl/bch/pool_entrypoint.hpp"
#endif

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " << __FILE__ << ":" << __LINE__ << ": " #cond "\n"; ++failures; } } while (0)

// hash160 0x11 x20, P2PKH
const std::string kLegacy1   = "12ZEw5Hcv1hTb6YUQJ69y1V7uhcoDz92PH";
const std::string kCash1     = "bitcoincash:qqg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zye3kwllue";
const std::string kCash1Up   = "BITCOINCASH:QQG3ZYG3ZYG3ZYG3ZYG3ZYG3ZYG3ZYG3ZYE3KWLLUE";
const std::string kShown1    = "qqg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zye3kwllue";
// hash160 0x22 x20, P2SH
const std::string kLegacy2   = "34oVnh4gNviJGMnNvgquMeLAxvXJuaRVMZ";
const std::string kShown2    = "pq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg5dgzvwe5";
// hash160 0x33 x20, P2PKH
const std::string kLegacy3   = "15fioDrrk36NmHdRCtGTu2TMj6rPXzG3sn";
const std::string kCash3     = "bitcoincash:qqenxvenxvenxvenxvenxvenxvenxvenxvn254yg3p";
const std::string kShown3    = "qqenxvenxvenxvenxvenxvenxvenxvenxvn254yg3p";
// hash160 0x44 x20, P2PKH
const std::string kLegacy4   = "17DxjJ9Uf3nqMPAtcBMcs2wUdoUBnJit1V";
const std::string kShown4    = "qpzyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs7fn3s6pt";

std::vector<std::string> list(const nlohmann::json& window)
{
    std::vector<std::string> out;
    for (const auto& a : window.at("my_addresses"))
        out.push_back(a.get<std::string>());
    return out;
}

std::string my_address(const nlohmann::json& window)
{
    return window.at("my_address").get<std::string>();
}

std::string squeeze(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    std::string out;
    for (char c : ss.str())
        if (c != ' ' && c != '\n' && c != '\t' && c != '\r')
            out += c;
    return out;
}

using bch::explorer::write_self_addresses;

// No payout address, rigs mining to their own address.
void workers_without_a_payout_address()
{
    nlohmann::json w;
    write_self_addresses(w, "", {kCash1}, false);
    CHECK(my_address(w).empty());
    CHECK(list(w) == std::vector<std::string>({kShown1}));
}

void payout_first_then_workers()
{
    nlohmann::json w;
    write_self_addresses(w, kLegacy4, {kShown1, kCash3}, false);
    CHECK(my_address(w) == kShown4);
    CHECK(list(w) == std::vector<std::string>({kShown4, kShown1, kShown3}));
}

// A share's miner is written from its script; a login spelled another way for
// the same script comes out as that same string.
void each_login_written_as_the_window_writes_its_shares()
{
    nlohmann::json w;
    write_self_addresses(w, "", {kLegacy2, kCash1Up, kLegacy3}, false);
    CHECK(list(w) == std::vector<std::string>({kShown2, kShown1, kShown3}));

    // The window itself: a share paying the 0x11 script shows the miner the
    // list holds for its legacy login.
    core::sharechain_views::ChainSnapshot snap;
    core::sharechain_views::ShareRow row;
    row.hash = uint256S("01");
    row.script = core::address_to_script(kLegacy1);
    snap.rows.push_back(row);
    auto window = core::sharechain_views::window_json(snap, 10, "", "", {}, false);
    write_self_addresses(window, "", {kLegacy1}, false);
    CHECK(window.at("shares").size() == 1);
    CHECK(window.at("shares")[0].at("m").get<std::string>() == kShown1);
    CHECK(list(window) == std::vector<std::string>({kShown1}));
}

// The same address in four spellings, the payout address again, an
// unreadable login, an empty one.
void no_address_twice_and_none_empty()
{
    nlohmann::json w;
    write_self_addresses(w, kLegacy1,
        {kShown1, kCash1, kCash1Up, kLegacy1, kShown3, kLegacy3, "not-an-address", ""}, false);
    CHECK(my_address(w) == kShown1);
    CHECK(list(w) == std::vector<std::string>({kShown1, kShown3}));
}

void no_payout_and_no_workers()
{
    nlohmann::json w;
    write_self_addresses(w, "", {}, false);
    CHECK(my_address(w).empty());
    CHECK(w.at("my_addresses").is_array() && w.at("my_addresses").empty());
}

// standup_pool_run: the window reads the stratum workers before the tracker
// lock, then writes my_address and my_addresses from the payout address and
// those workers.
void wiring()
{
    const std::string ep = squeeze(BCH_POOL_ENTRYPOINT_SRC);
    const auto fn = ep.find("mi->set_sharechain_window_fn(");
    const auto workers = ep.find(
        "for(constauto&[session,worker]:mi->get_stratum_workers())worker_addresses.push_back(worker.username);", fn);
    const auto guard = ep.find("autoguard=node.read_tracker();", fn);
    const auto window = ep.find("explorer::window_address(payout,is_testnet)", fn);
    const auto write = ep.find("explorer::write_self_addresses(result,payout,worker_addresses,is_testnet);", fn);
    const auto next = ep.find("mi->set_", fn + 1);
    CHECK(fn != std::string::npos && workers != std::string::npos && guard != std::string::npos
          && window != std::string::npos && write != std::string::npos);
    CHECK(fn < workers && workers < guard && guard < window && window < write && write < next);
}

} // namespace

int run_window_self_addresses_checks()
{
    const int before = failures;
    workers_without_a_payout_address();
    payout_first_then_workers();
    each_login_written_as_the_window_writes_its_shares();
    no_address_twice_and_none_empty();
    no_payout_and_no_workers();
    wiring();
    std::cout << "window_self_addresses_kat: " << (failures == before ? "PASS" : "FAIL") << "\n";
    return failures - before;
}
