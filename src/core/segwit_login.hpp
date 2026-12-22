// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The segwit rule at the stratum door (mining.authorize and
// mining.set_merged_addresses), on every lane:
//   - the checksum constant is the witness version's (BIP350): bech32 for
//     version 0, bech32m for versions 1 to 16;
//   - the witness version is 0, or 1 with a 32-byte program.
// A login address that breaks it is refused, and the miner is told why.
//
// Only the door reads a login this way. Stored, configured and share address
// strings keep bech32::decode_segwit (either checksum constant, any version),
// so a string this node stored or was configured with reads as it always has.

#include <btclibs/bech32.h>

#include <cstdint>
#include <string>
#include <vector>

namespace core {

/// The reason `address` is refused at the door; "" when it is not refused.
/// A string that is not a segwit address under its own hrp (everything
/// before the last '1') is not refused here: the rest of the door decides it.
inline std::string segwit_login_refusal(const std::string& address)
{
    const size_t sep = address.rfind('1');
    if (sep == std::string::npos || sep == 0)
        return {};
    std::string hrp = address.substr(0, sep);
    for (char& c : hrp)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');

    int witver = -1;
    std::vector<uint8_t> prog;
    if (!bech32::decode_segwit(hrp, address, witver, prog))
        return {};
    if (!bech32::decode_segwit_bip350(hrp, address, witver, prog))
        return "payout address " + address + " has the wrong checksum for witness version " +
               std::to_string(witver) +
               " (BIP350: bech32 for version 0, bech32m for versions 1 to 16)";
    if (witver >= 2 || (witver == 1 && prog.size() != 32))
        return "payout address " + address + " is witness version " + std::to_string(witver) + " with a " +
               std::to_string(prog.size()) +
               "-byte program; a payout address is witness version 0, or version 1 with 32 bytes";
    return {};
}

} // namespace core
