// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// dgb::coin::rpc_conf -- digibyte.conf credential resolution for the #82
// external-daemon submitblock arm (the RPC leg of the dual-path broadcaster).
//
// Credential rule (operator self-provision posture, 2026-06-19): the
// rpcpassword NEVER reaches the process table. --coin-rpc carries only
// HOST:PORT; --coin-rpc-auth carries a FILE PATH to the conf (default
// ~/.digibyte/digibyte.conf); rpcuser/rpcpassword are read from that file and
// are never echoed. Mirrors main_bch.cpp load_rpc_conf, lifted into
// src/impl/dgb/ as the fenced conf-parse helper (integrator approval
// 2026-06-20, msgid 1660 follow-up 3): "digibyte.conf as primary creds source
// with optional --coin-rpc / --coin-rpc-auth overrides keeping rpcpassword off
// the process table ... Fence (main_dgb.cpp + conf-parse helper in
// src/impl/dgb/, zero shared/core touch)".
//
// Header-only and dependency-light by design (no config_coin.hpp pull): the
// net-default RPC port is supplied by the caller, so dgb_rpc_conf_test can
// exercise the parser without dragging the coin config in.
// ---------------------------------------------------------------------------

#include <core/host_port.hpp>
#include <core/host_port_diag.hpp>
#include <cstdint>
#include <fstream>
#include <optional>
#include <string>

namespace dgb
{
namespace coin
{

// Resolved external-daemon RPC endpoint + credentials. `armed()` is the single
// gate main_dgb consults before constructing a NodeRPC: no creds (or no port)
// => the submit arm stays UNARMED and submit_block_hex returns false LOUDLY
// (the #163 CoinNode seam guard), identical to the daemon-less default build.
struct RpcConf
{
    std::string host = "127.0.0.1";
    uint16_t    port = 0;   // 0 => caller fills the per-net default
    std::string user;
    std::string pass;

    bool armed() const { return !user.empty() && !pass.empty() && port != 0; }
    std::string userpass() const { return user + ":" + pass; }
};

namespace conf_detail
{
inline std::string trim(const std::string& s)
{
    const char* ws = " \t\r\n";
    const auto b = s.find_first_not_of(ws);
    if (b == std::string::npos) return {};
    const auto e = s.find_last_not_of(ws);
    return s.substr(b, e - b + 1);
}

// Parse a TCP port from a conf value WITHOUT ever throwing. A raw std::stoi on
// junk (e.g. rpcport=abc) throws std::invalid_argument / std::out_of_range which,
// uncaught, ABORTS the node at startup -- and the default conf is read with no
// flags, so a malformed digibyte.conf would crash operators who never opted in
// (#744/#787 B2, first found in the BTC twin). On any non-numeric / out-of-range
// / zero value, leave `out` untouched and return false so the caller degrades to
// UNARMED, never crashes.
inline bool parse_port(const std::string& val, uint16_t& out)
{
    if (val.empty()) return false;
    for (char c : val) if (c < '0' || c > '9') return false;   // digits only
    unsigned long n = 0;
    try { n = std::stoul(val); }
    catch (...) { return false; }
    if (n == 0 || n > 65535) return false;
    out = static_cast<uint16_t>(n);
    return true;
}
} // namespace conf_detail

// Parse rpcuser/rpcpassword/rpcport/rpcconnect from a digibyte.conf-style file
// (also accepts the c2pool dgb_rpc_user/dgb_rpc_password aliases). '#' begins a
// comment. Returns true ONLY when BOTH user and password were found; the
// password stays in-file and is never logged.
inline bool load_rpc_conf(const std::string& path, RpcConf& out)
{
    std::ifstream f(path);
    if (!f) return false;
    std::string line;
    while (std::getline(f, line)) {
        const auto h = line.find('#');
        if (h != std::string::npos) line = line.substr(0, h);
        const auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = conf_detail::trim(line.substr(0, eq));
        const std::string val = conf_detail::trim(line.substr(eq + 1));
        if (val.empty()) continue;
        if      (key == "rpcuser"     || key == "dgb_rpc_user")     out.user = val;
        else if (key == "rpcpassword" || key == "dgb_rpc_password") out.pass = val;
        else if (key == "rpcport")    conf_detail::parse_port(val, out.port);  // junk => leave 0 (caller fills default), never throw
        else if (key == "rpcconnect") out.host = val;
    }
    return !out.user.empty() && !out.pass.empty();
}

// Apply a "--coin-rpc HOST[:PORT]" endpoint override. Endpoint only -- carries
// no secret, so it is safe on the process table. Split by core::parse_host_port:
// "HOST:PORT", "[V6]:PORT", "[V6]", a bare "HOST" and a bare "V6" (two or more
// colons, no brackets) are accepted; a form without a port leaves the port at
// whatever the conf/default supplied; an empty argument is a no-op. Returns
// core::host_port_warning(hostport): the part of the value that was ignored
// (a rejected port, an unclosed '[', text after ']'), for the caller to log.
inline std::optional<std::string> apply_endpoint_override(const std::string& hostport, RpcConf& out)
{
    if (hostport.empty()) return std::nullopt;
    const auto hp = core::parse_host_port(hostport);
    out.host = hp.host;
    // Junk port (e.g. --coin-rpc host:notaport) is IGNORED, never a throw/abort:
    // the port stays unchanged so the conf/default value stands.
    if (hp.port) out.port = *hp.port;
    return core::host_port_warning(hostport);
}

} // namespace coin
} // namespace dgb