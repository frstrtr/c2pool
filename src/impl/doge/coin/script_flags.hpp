#pragma once

// Dogecoin consensus script-verification flags by block height: a port of the
// flag computation in dogecoind's ConnectBlock (src/validation.cpp, Dogecoin
// Core v1.14.9 @e0a1c157791544e818c901bd9341896965afbf9d):
//
//   P2SH                always ("Dogecoin: BIP16 has been enabled since inception")
//   DERSIG              if height >= GetConsensus(0).BIP66Height
//   CHECKLOCKTIMEVERIFY if height >= GetConsensus(0).BIP65Height
//   CHECKSEQUENCEVERIFY if VersionBitsState(DEPLOYMENT_CSV) == THRESHOLD_ACTIVE
//   WITNESS | NULLDUMMY never: IsWitnessEnabled() is `return false;`
//                       ("Dogecoin: Disable SegWit"), and DEPLOYMENT_SEGWIT has
//                       nTimeout = 0
//   TAPROOT             does not exist on Dogecoin
//
// with the heights of src/chainparams.cpp. Header-only data; nothing is wired
// to it yet.

#include <core/coin/script_verify.hpp>

#include <cstdint>

namespace doge::coin {

struct DogeScriptFlagHeights {
    uint32_t bip66; ///< DERSIG
    uint32_t bip65; ///< CHECKLOCKTIMEVERIFY
    /// CSV is a BIP9 deployment (bit 0). On mainnet its window was
    /// 2016-05-01 .. 2017-05-01 and AuxPoW block versions (0x0062xxxx) never
    /// carry the BIP9 top bits, so it is expected to have FAILED -- but that is
    /// not yet pinned by a dogecoind getblockchaininfo fixture. Until it is,
    /// the flag is enforced: an extra consensus flag can only reject a tx
    /// (lost fee), a missing one can lose a block.
    bool csv_assumed_active;
};

inline constexpr DogeScriptFlagHeights kDogeMainnetScriptFlagHeights{1034383, 3464751, true};
inline constexpr DogeScriptFlagHeights kDogeTestnetScriptFlagHeights{708658, 1854705, true};
/// Regtest: CSV starts at time 0 with a far timeout, so a regtest chain that
/// signals activates it; enforced from genesis for the same reason as above.
inline constexpr DogeScriptFlagHeights kDogeRegtestScriptFlagHeights{1251, 1351, true};

/// Consensus flags for the block at `height` (a template's height is tip+1).
constexpr uint32_t doge_script_flags(uint32_t height,
                                     const DogeScriptFlagHeights& h = kDogeMainnetScriptFlagHeights)
{
    namespace f = core::coin::script_flags;
    uint32_t flags = f::P2SH;
    if (height >= h.bip66) flags |= f::DERSIG;
    if (height >= h.bip65) flags |= f::CLTV;
    if (h.csv_assumed_active) flags |= f::CSV;
    return flags;
}

} // namespace doge::coin
