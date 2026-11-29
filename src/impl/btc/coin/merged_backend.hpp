// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// btc::build_aux_backends / btc::merged_addr_entries — NMC PE host-wire slice 4.
//
// Slice 3 turned each --merged SPEC into a typed AuxChainConfig (merged_configs).
// This slice consumes them at two seams:
//
//   (1) build_aux_backends — construct one IAuxChainBackend per config. The
//       backend built here is the AuxChainRPC external-daemon path, which is the
//       fallback route that MUST always exist (never removed). The embedded-NMC
//       SPV backend (nmc::coin::AuxChainEmbedded) lands in PA/PB and is
//       registered as primary alongside this RPC fallback, mirroring the
//       DOGE/NMC blocks in main_ltc (~L5350+). Construction is inert — no
//       connect() here, so an unreachable aux daemon never blocks BTC startup.
//
//   (2) merged_addr_entries — the per-chain MergedAddressEntry committed in
//       the local share at the create_local_share seam and in the ref the
//       job's OP_RETURN commits to: only an aux address the login named.
//
// Absent --merged both return empty and the BTC host path stays v35
// byte-for-byte. Pure/stateless (build_aux_backends only needs an io_context),
// so both KAT without a daemon.
// ---------------------------------------------------------------------------
#include <impl/btc/share_types.hpp>          // btc::MergedAddressEntry, BaseScript
#include <core/version_gate.hpp>             // is_v36_active (pre_v36_parent_key_rule)
#include <c2pool/merged/merged_mining.hpp>   // AuxChainConfig, IAuxChainBackend, AuxChainRPC

#include <boost/asio/io_context.hpp>

#include <memory>
#include <utility>
#include <vector>

namespace btc {

// One RPC-backed IAuxChainBackend per parsed aux config. Construction only —
// the manager dials lazily, so an offline aux daemon does not stall the parent.
inline std::vector<std::unique_ptr<c2pool::merged::IAuxChainBackend>>
build_aux_backends(boost::asio::io_context& ioc,
                   const std::vector<c2pool::merged::AuxChainConfig>& configs)
{
    std::vector<std::unique_ptr<c2pool::merged::IAuxChainBackend>> backends;
    backends.reserve(configs.size());
    for (const auto& cfg : configs)
        backends.push_back(
            std::make_unique<c2pool::merged::AuxChainRPC>(ioc, cfg));
    return backends;
}

// The share's merged_addresses (V36): for each configured aux chain, the
// address the login NAMED for it (comma form, "/CHAIN_ID:ADDR",
// mining.set_merged_addresses), as the script the stratum session resolved.
// An entry that is only the parent key's own auto-derivation (the same
// hash160 as P2PKH, or as P2SH for a P2SH key) is not a named address and is
// not committed: the NMC payout then follows the parent key (P2PKH as is,
// P2WPKH as P2PKH, P2SH split owner/donation; operator, 2026-11-29), never a
// P2SH passed through. No configured chain, or nothing named: empty.
inline bool is_parent_key_derivation(const std::vector<unsigned char>& merged,
                                     const std::vector<unsigned char>& parent)
{
    std::vector<unsigned char> h;
    bool p2sh = false;
    if (parent.size() == 25 && parent[0] == 0x76 && parent[1] == 0xa9 && parent[2] == 0x14)
        h.assign(parent.begin() + 3, parent.begin() + 23);
    else if (parent.size() == 22 && parent[0] == 0x00 && parent[1] == 0x14)
        h.assign(parent.begin() + 2, parent.end());
    else if (parent.size() == 23 && parent[0] == 0xa9 && parent[1] == 0x14 && parent[22] == 0x87) {
        h.assign(parent.begin() + 2, parent.begin() + 22);
        p2sh = true;
    } else
        return false;
    std::vector<unsigned char> derived;
    if (p2sh) {
        derived = {0xa9, 0x14};
        derived.insert(derived.end(), h.begin(), h.end());
        derived.push_back(0x87);
    } else {
        derived = {0x76, 0xa9, 0x14};
        derived.insert(derived.end(), h.begin(), h.end());
        derived.push_back(0x88);
        derived.push_back(0xac);
    }
    return merged == derived;
}

inline std::vector<MergedAddressEntry>
merged_addr_entries(const std::vector<c2pool::merged::AuxChainConfig>& configs,
                    const std::vector<unsigned char>& parent_script,
                    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_scripts)
{
    std::vector<MergedAddressEntry> entries;
    for (const auto& cfg : configs) {
        for (const auto& [chain_id, script] : merged_scripts) {
            if (chain_id != cfg.chain_id || script.empty() || is_parent_key_derivation(script, parent_script))
                continue;
            MergedAddressEntry e;
            e.m_chain_id = cfg.chain_id;
            e.m_script.m_data = script;
            entries.push_back(std::move(e));
            break;
        }
    }
    return entries;
}

// The pre-V36 parent-key NMC rule (operator, 2026-11-29) applies while the
// shares this node mints are V35, as its version policy (AutoRatchet) sets
// them: a V35 share carries no merged_coinbase_info, so no peer re-derives the
// NMC coinbase. From V36 on the NMC split is the canonical one V36 peers check
// (vote-36 weights only), so the rule is off.
inline bool pre_v36_parent_key_rule(int64_t share_version)
{
    return !core::version_gate::is_v36_active(share_version);
}

} // namespace btc
