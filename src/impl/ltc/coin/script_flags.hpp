#pragma once

// Litecoin consensus script-verification flags by block height: a port of
// litecoind's GetBlockScriptFlags (src/validation.cpp, Litecoin Core master
// @ec1b6489a900d09cf5991e220dce089c77a232a2):
//
//   P2SH                if height >= BIP16Height
//   DERSIG              if height >= BIP66Height
//   CHECKLOCKTIMEVERIFY if height >= BIP65Height
//   CHECKSEQUENCEVERIFY if height >= CSVHeight
//   TAPROOT             if VersionBitsState(DEPLOYMENT_TAPROOT) == ACTIVE
//   WITNESS | NULLDUMMY if height >= SegwitHeight      (IsWitnessEnabled)
//
// with the heights of src/chainparams.cpp. Header-only data; nothing is wired
// to it yet (the mempool will ask for the flags of tip+1).

#include <core/coin/script_verify.hpp>

#include <cstdint>

namespace ltc::coin {

struct LtcScriptFlagHeights {
    uint32_t bip16;   ///< P2SH
    uint32_t bip66;   ///< DERSIG
    uint32_t bip65;   ///< CHECKLOCKTIMEVERIFY
    uint32_t csv;     ///< CHECKSEQUENCEVERIFY
    uint32_t segwit;  ///< WITNESS + NULLDUMMY
    uint32_t taproot; ///< TAPROOT
};

/// Mainnet. BIP16/65/66, CSV and Segwit heights are chainparams constants.
/// Taproot is a height-based BIP9 deployment (bit 2, nStartHeight 2161152,
/// nTimeoutHeight 2370816, window 8064): it locked in during the window that
/// began at 2257920, together with MWEB (bit 4, nStartHeight 2217600), so both
/// are ACTIVE from 2265984 -- the first block whose last tx is a HogEx
/// (make_ltc_chain_params_mainnet().mweb_activation_height).
inline constexpr LtcScriptFlagHeights kLtcMainnetScriptFlagHeights{
    218579, 811879, 918684, 1201536, 1201536, 2265984};

/// Testnet4. Taproot (nStartHeight 2225664, window 2016) activated on a height
/// not recorded in chainparams; 2229696 = nStartHeight + 2 windows is the
/// EARLIEST height it can have become ACTIVE, so using it can only add the flag
/// early (stricter), never leave it off where testnet enforces it.
inline constexpr LtcScriptFlagHeights kLtcTestnetScriptFlagHeights{
    0, 76, 76, 6048, 6048, 2225664 + 2 * 2016};

/// Regtest: SegwitHeight 0 and Taproot ALWAYS_ACTIVE; BIP66/65 and CSV at the
/// functional-test heights 1251 / 1351 / 432.
inline constexpr LtcScriptFlagHeights kLtcRegtestScriptFlagHeights{
    0, 1251, 1351, 432, 0, 0};

/// Consensus flags for the block at `height` (a template's height is tip+1).
constexpr uint32_t ltc_script_flags(uint32_t height,
                                    const LtcScriptFlagHeights& h = kLtcMainnetScriptFlagHeights)
{
    namespace f = core::coin::script_flags;
    uint32_t flags = f::NONE;
    if (height >= h.bip16) flags |= f::P2SH;
    if (height >= h.bip66) flags |= f::DERSIG;
    if (height >= h.bip65) flags |= f::CLTV;
    if (height >= h.csv) flags |= f::CSV;
    if (height >= h.taproot) flags |= f::TAPROOT;
    if (height >= h.segwit) flags |= f::WITNESS | f::NULLDUMMY;
    return flags;
}

} // namespace ltc::coin
