// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// LTC / DOGE coin-daemon network identity: P2P magic + default P2P port.
//
// Pure policy, standard library only. main_ltc.cpp delegates LTC and DOGE to
// these helpers; the other coins stay in its lambdas.
//
// Why regtest is here: the embedded LTC/DOGE P2P sink has to handshake with a
// regtest litecoind/dogecoind for the G3a node-in-the-loop block test. Before
// this, the table knew only main/testnet(/t4a). Regtest magic is fabfb5da for
// BOTH coins (Litecoin Core and Dogecoin Core CRegTestParams pchMessageStart);
// default ports are 19444 (litecoind) and 18444 (dogecoind).
//
// Precedence: regtest > doge_testnet4alpha > testnet > mainnet.
#include <string>
#include <cstdint>
#include <utility>
#include <optional>

namespace c2pool::ltc_doge {

inline bool is_ltc(const std::string& s)  { return s == "LTC"  || s == "ltc"; }
inline bool is_doge(const std::string& s) { return s == "DOGE" || s == "doge"; }

// Hex of the 4-byte pchMessageStart, or "" if the symbol is not LTC/DOGE.
inline std::string p2p_magic_hex(const std::string& symbol, bool testnet,
                                 bool doge_testnet4alpha, bool regtest)
{
    if (is_ltc(symbol)) {
        if (regtest) return "fabfb5da";
        return testnet ? "fdd2c8f1" : "fbc0b6db";
    }
    if (is_doge(symbol)) {
        if (regtest) return "fabfb5da";
        if (!testnet) return "c0c0c0c0";
        return doge_testnet4alpha ? "d4a1f4a1" : "fcc1b7dc";
    }
    return "";
}

// Default daemon P2P port, or 0 if the symbol is not LTC/DOGE.
inline int p2p_port(const std::string& symbol, bool testnet,
                    bool doge_testnet4alpha, bool regtest)
{
    if (is_ltc(symbol)) {
        if (regtest) return 19444;
        return testnet ? 19335 : 9333;
    }
    if (is_doge(symbol)) {
        if (regtest) return 18444;
        // t4a uses mainnet-style 22556
        return (testnet && !doge_testnet4alpha) ? 44556 : 22556;
    }
    return 0;
}

/// The local daemon the coin P2P broadcaster dials as its protected peer, or
/// nullopt. Only an explicit configuration makes one: a coind P2P address, or
/// a coind P2P port above 0 (`configured_port` as configured: -1 unset, 0
/// disabled). With none the broadcaster is seed-only; it never dials a
/// default 127.0.0.1 port, where another service may listen. The host is the
/// address, else `rpc_host`; the port the configured one, else `default_port`.
inline std::optional<std::pair<std::string, uint16_t>> local_daemon_target(
    const std::string& address, int configured_port, const std::string& rpc_host, uint16_t default_port)
{
    if (address.empty() && configured_port <= 0)
        return std::nullopt;
    const std::string host = address.empty() ? rpc_host : address;
    const uint16_t port = configured_port > 0 ? static_cast<uint16_t>(configured_port) : default_port;
    return std::make_pair(host, port);
}

/// A merged chain's local daemon, by local_daemon_target from its explicit
/// settings only: --merged-coind-p2p-address and the --merged spec's P2P
/// port field (`spec_port`, -1 when the spec has none; --merged-coind-p2p-port
/// fills it), for DOGE --doge-p2p-address and --doge-p2p-port first. None
/// of them set: no local daemon (never the RPC host at the chain's default
/// port).
inline std::optional<std::pair<std::string, uint16_t>> merged_daemon_target(
    const std::string& symbol, const std::string& doge_address, int doge_port,
    const std::string& merged_address, int spec_port, const std::string& rpc_host, uint16_t default_port)
{
    std::string address = merged_address;
    int port = spec_port;
    if (is_doge(symbol)) {
        if (!doge_address.empty())
            address = doge_address;
        if (doge_port > 0)
            port = doge_port;
    }
    return local_daemon_target(address, port, rpc_host, default_port);
}

} // namespace c2pool::ltc_doge
