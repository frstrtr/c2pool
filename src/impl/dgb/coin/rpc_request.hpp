// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// dgb::coin -- M3 RPC request-shape SSOT (pure, dependency-light).
//
// Single source of truth for the two oracle-pinned external-RPC contract
// values that NodeRPC::check()/getwork() depend on, factored out of rpc.cpp
// so a standalone test TU can guard them WITHOUT linking the boost::beast /
// jsonrpccxx transport (i.e. without entering the dgb OBJECT lib):
//
//   1. DGB_MIN_DAEMON_VERSION -- the getnetworkinfo["version"] accept floor,
//      conformed to oracle frstrtr/p2pool-dgb-scrypt networks/digibyte.py
//      VERSION_CHECK (82202 == DigiByte Core 7.17.2, oracle HEAD 22761e7).
//   2. make_gbt_params() -- DigiByte getblocktemplate params: the template
//      request {"rules":[...]} (the "segwit" rule) and the mining algo as the
//      SECOND positional param, "scrypt" (DigiByte Core rpc/mining.cpp reads
//      the algo from params[1]; python's p2pool-dgb sends it positionally).
//      An "algo" key inside the request object is not read: a digibyted run
//      with another -algo served that algo's bits. "scrypt" is the mining
//      algorithm, NOT a BIP9 rule.
//
// Header-only + nlohmann-only: includes nothing from the transport stack, so
// it builds on master today and the guard test is a clean standalone link.
// ---------------------------------------------------------------------------

#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace dgb
{

namespace coin
{

// Minimum acceptable digibyted getnetworkinfo["version"] int (oracle-equivalent
// to p2pool-dgb-scrypt VERSION_CHECK: floor 82202 == DigiByte Core 7.17.2).
inline constexpr int DGB_MIN_DAEMON_VERSION = 82202;

// True iff a daemon advertising getnetworkinfo["version"]==v clears the floor.
inline bool daemon_version_acceptable(int version)
{
    return DGB_MIN_DAEMON_VERSION <= version;
}

// The mining algo c2pool-dgb asks getblocktemplate for (params[1]).
inline constexpr const char* DGB_GBT_ALGO = "scrypt";

// The getblocktemplate template request (params[0]): the caller's rules.
inline nlohmann::json make_gbt_request(const std::vector<std::string>& rules)
{
    return nlohmann::json::object({{"rules", rules}});
}

// The getblocktemplate params: [template request, "scrypt"].
inline nlohmann::json make_gbt_params(const std::vector<std::string>& rules)
{
    return nlohmann::json::array({make_gbt_request(rules), DGB_GBT_ALGO});
}

// DGB chain-identity genesis hashes (DigiByte Core kernel/chainparams.cpp).
// NodeRPC::check() probes getblockheader(genesis) to confirm it is talking to
// a real digibyted (a wrong-coin daemon does not answer). These are a bucket-1
// ISOLATION PRIMITIVE -- KEEP per-coin in v36 AND v37, never standardize; they
// are pinned in this SSOT only so a standalone TU can guard against accidental
// drift WITHOUT linking the boost::beast transport.
inline constexpr const char* DGB_GENESIS_MAIN =
    "7497ea1b465eb39f1c8f507bc877078fe016d6fcb6dfad3a64c98dcc6e1e8496";
inline constexpr const char* DGB_GENESIS_TEST =
    "308ea0711d5763be2995670dd9ca9872753561285a84da1d58be58acaa822252";

// The genesis hash NodeRPC::check() probes for the selected network.
inline const char* dgb_genesis_hash(bool testnet)
{
    return testnet ? DGB_GENESIS_TEST : DGB_GENESIS_MAIN;
}

} // namespace coin

} // namespace dgb