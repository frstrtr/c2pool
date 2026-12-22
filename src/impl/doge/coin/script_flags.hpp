#pragma once

// Dogecoin consensus script-verification flags by block height: a port of the
// flag computation in dogecoind's ConnectBlock (src/validation.cpp, Dogecoin
// Core v1.14.9 @e0a1c157791544e818c901bd9341896965afbf9d):
//
//   P2SH                always ("Dogecoin: BIP16 has been enabled since inception")
//   DERSIG              if height >= GetConsensus(0).BIP66Height
//   CHECKLOCKTIMEVERIFY if height >= GetConsensus(0).BIP65Height
//   CHECKSEQUENCEVERIFY if VersionBitsState(DEPLOYMENT_CSV) == THRESHOLD_ACTIVE,
//                       never on mainnet or regtest (below); set anyway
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

// CHECKSEQUENCEVERIFY can never activate on mainnet or regtest. Line numbers
// are Dogecoin Core v1.14.9's:
//   - BIP9 counts a block as signalling only if
//     (nVersion & 0xE0000000) == 0x20000000 (versionbits.h:14,16;
//     versionbits.cpp:155).
//   - With fStrictChainId (chainparams.cpp:121 mainnet, :418 regtest) every
//     non-legacy block must carry chain ID 0x0062 (chainparams.cpp:120, :417)
//     as nVersion >> 16 (dogecoin.cpp:95; primitives/pureheader.h:110-113), so
//     its top three version bits are 000.
//   - A legacy block is nVersion 1, or 2 with chain ID 0
//     (primitives/pureheader.h:150-155), also 000; legacy blocks are refused
//     from height 371337 on mainnet and 20 on regtest (chainparams.cpp:135-136,
//     :431-432; validation.cpp:3072-3077).
//   So no block can signal bit 0, DEPLOYMENT_CSV (chainparams.cpp:104-106,
//   2016-05-01 .. 2017-05-01 on mainnet) never locks in, and ConnectBlock never
//   sets SCRIPT_VERIFY_CHECKSEQUENCEVERIFY (validation.cpp:1906-1910). This is
//   the rule LtcMempoolBip68.DogeDoesNotEnforceBip68 applies to BIP68.
//   Testnet sets fStrictChainId = false (chainparams.cpp:277); there the code
//   alone does not decide it.
//
// The tables still set CSV. With it, a tx is refused only if it uses
// OP_CHECKSEQUENCEVERIFY (OP_NOP3) against BIP112, which dogecoind's relay
// policy refuses too (STANDARD_SCRIPT_VERIFY_FLAGS, policy/policy.h:88,98).
struct DogeScriptFlagHeights {
    uint32_t bip66; ///< DERSIG
    uint32_t bip65; ///< CHECKLOCKTIMEVERIFY
    /// Set CHECKSEQUENCEVERIFY at every height although it never activates
    /// (see above).
    bool csv_assumed_active;
};

inline constexpr DogeScriptFlagHeights kDogeMainnetScriptFlagHeights{1034383, 3464751, true};
inline constexpr DogeScriptFlagHeights kDogeTestnetScriptFlagHeights{708658, 1854705, true};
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
