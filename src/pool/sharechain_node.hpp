// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// pool::SharechainNode
// ────────────────────
// Intermediate layer between pool::BaseNode and each coin's NodeImpl that owns
// the coin-agnostic, non-consensus P2P *policy* machinery shared verbatim by
// every coin. This first slice hoists the peer ban-list + whitelist subsystem,
// which was byte-identical across ltc/btc/bch/dgb node.cpp (only the coin
// namespace differed). The bodies are relocated unchanged — behaviour is
// identical, this is pure de-duplication.
//
// Only the self-contained ban/whitelist surface lives here: every method below
// touches ONLY members declared in this class, so no dependent-base (BaseNode)
// qualification is needed and no consensus/sharechain state is involved. The
// peer/outbound-connection admin endpoints (admin_list_peers/drop/dial,
// admin_whitelist_add) stay in NodeImpl for now because they reach into
// BaseNode's connection maps and the outbound-dial members; they can be hoisted
// in a follow-up once those members move here too.

#include <pool/node.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <string>

namespace pool
{

template <typename ConfigType, typename ShareChainType, typename PeerData>
class SharechainNode : public BaseNode<ConfigType, ShareChainType, PeerData>
{
public:
    using base_t = BaseNode<ConfigType, ShareChainType, PeerData>;

    SharechainNode() : base_t() {}
    SharechainNode(boost::asio::io_context* context, typename base_t::config_t* config)
        : base_t(context, config) {}

    // ── Ban policy ────────────────────────────────────────────────────────
    /// Set P2P ban duration (seconds).
    void set_ban_duration(int seconds) { m_ban_duration = std::chrono::seconds(seconds); }

    /// Check whether a peer address is currently banned.
    bool is_banned(const NetService& addr) const
    {
        // Whitelist bypass: permanent dial targets are immune to bans.
        if (is_whitelisted(addr)) return false;

        auto now = std::chrono::steady_clock::now();
        auto it = m_ban_list.find(addr);
        if (it != m_ban_list.end() && it->second > now) return true;

        auto ip_it = m_ip_ban_list.find(addr.address());
        if (ip_it != m_ip_ban_list.end() && ip_it->second > now) return true;

        return false;
    }

    /// Our dial for HOST:PORT `name` landed on `endpoint`: the name takes the
    /// endpoint's ban (its own entry or its IP's, whichever ends later), and
    /// runs at least `at_least` from now. The dial loop checks the name, so a
    /// name whose host is banned would otherwise be dialed on every pass.
    /// Python resolves a name once, so its host ban covers the name.
    void ban_name_with(const NetService& name, const NetService& endpoint,
                       std::chrono::seconds at_least = std::chrono::seconds(0))
    {
        if (name == endpoint)
            return;
        const auto now = std::chrono::steady_clock::now();
        auto until = now + at_least;
        if (auto it = m_ban_list.find(endpoint); it != m_ban_list.end())
            until = std::max(until, it->second);
        if (auto it = m_ip_ban_list.find(endpoint.address()); it != m_ip_ban_list.end())
            until = std::max(until, it->second);
        if (until <= now)
            return;
        auto& ban = m_ban_list[name];
        ban = std::max(ban, until);
        m_name_ban_ip[name] = endpoint.address();
    }

    // ── Whitelist ─────────────────────────────────────────────────────────
    /// True if addr's IP matches a whitelist entry (IP or host:port).
    bool is_whitelisted(const NetService& addr) const
    {
        const std::string ip = addr.address();
        if (m_whitelist_ips.contains(ip)) return true;
        if (m_whitelist_hosts.contains(addr)) return true;
        return false;
    }

    /// Path to persisted whitelist file (~/.c2pool/pool_whitelist.json).
    /// Set by c2pool_refactored.cpp before start(); empty = no persistence.
    void set_whitelist_path(const std::string& path)
    {
        m_whitelist_path = path;
        // Containment base = the directory the caller placed the file in
        // (the node's config dir). load/save refuse a path that escapes it.
        m_whitelist_dir = std::filesystem::path(path).parent_path();
        if (!path.empty()) load_whitelist_from_disk();
    }

    // ── Runtime admin API (ban/whitelist subset) ───────────────────────────
    /// All methods assumed to run on the io_context thread — callers
    /// (web_server HTTP handlers) dispatch via thread_safe_wrap().
    ///
    /// Returned JSON uses the shape:
    ///   {"ok": true|false, "error"?: "...", "bans": [...], "whitelist": [...]}
    nlohmann::json admin_list_bans() const
    {
        return {{"ok", true}, {"bans", build_bans_json(m_ban_list, m_ip_ban_list)}};
    }

    nlohmann::json admin_ban_ip(const std::string& ip, int duration_sec)
    {
        if (ip.empty())
            return {{"ok", false}, {"error", "ip required"}};
        int dur = duration_sec > 0 ? duration_sec : static_cast<int>(m_ban_duration.count());
        auto expiry = std::chrono::steady_clock::now() + std::chrono::seconds(dur);
        m_ip_ban_list[ip] = expiry;
        LOG_INFO << "[Pool] Admin ban: " << ip << " for " << dur << "s";
        return {{"ok", true}, {"action", "ban"}, {"target", ip},
                {"duration_sec", dur},
                {"bans", build_bans_json(m_ban_list, m_ip_ban_list)}};
    }

    nlohmann::json admin_unban_ip(const std::string& ip)
    {
        if (ip.empty())
            return {{"ok", false}, {"error", "ip required"}};
        size_t removed = m_ip_ban_list.erase(ip);
        for (auto it = m_ban_list.begin(); it != m_ban_list.end(); ) {
            if (it->first.address() == ip) { it = m_ban_list.erase(it); ++removed; }
            else ++it;
        }
        // The HOST:PORT names that took this IP's ban (ban_name_with) go with it.
        for (auto it = m_name_ban_ip.begin(); it != m_name_ban_ip.end(); ) {
            if (it->second == ip) {
                removed += m_ban_list.erase(it->first);
                it = m_name_ban_ip.erase(it);
            } else
                ++it;
        }
        LOG_INFO << "[Pool] Admin unban: " << ip << " (" << removed << " entries removed)";
        return {{"ok", true}, {"action", "unban"}, {"target", ip},
                {"removed", removed},
                {"bans", build_bans_json(m_ban_list, m_ip_ban_list)}};
    }

    nlohmann::json admin_list_whitelist() const
    {
        return {{"ok", true}, {"whitelist", build_whitelist_json(m_whitelist_hosts)}};
    }

    nlohmann::json admin_whitelist_remove(const std::string& host, uint16_t port)
    {
        if (host.empty() || port == 0)
            return {{"ok", false}, {"error", "host and port required"}};
        NetService addr(host, port);
        size_t removed_h = m_whitelist_hosts.erase(addr);
        // Only remove the IP from whitelist if no other host:port remains for it.
        bool other_on_same_ip = std::any_of(
            m_whitelist_hosts.begin(), m_whitelist_hosts.end(),
            [&](const NetService& n) { return n.address() == host; });
        if (!other_on_same_ip) m_whitelist_ips.erase(host);
        if (removed_h) save_whitelist_to_disk();
        LOG_INFO << "[Pool] De-whitelisted " << addr.to_string();
        return {{"ok", true}, {"action", "whitelist_remove"},
                {"target", addr.to_string()}, {"removed", removed_h},
                {"whitelist", build_whitelist_json(m_whitelist_hosts)}};
    }

protected:
    // Defense-in-depth containment guard for the persisted whitelist path.
    // The path is derived from the node's config directory joined with a
    // fixed filename (see main_ltc.cpp), so it is not attacker-controlled
    // today; this guard hardens against any future caller by rejecting a
    // resolved path that escapes its configured base directory — e.g. via
    // ".." traversal or an absolute override. Returns true when the path is
    // safe to open. An empty base disables the check (no persistence).
    static bool path_within_base(const std::string& path,
                                 const std::filesystem::path& base)
    {
        if (base.empty()) return true;
        std::error_code ec;
        auto canon = std::filesystem::weakly_canonical(path, ec);
        if (ec) return false;
        auto canon_base = std::filesystem::weakly_canonical(base, ec);
        if (ec) return false;
        auto rel = std::filesystem::relative(canon, canon_base, ec);
        if (ec) return false;
        // Contained iff the relative path stays inside the base: it must not
        // be absolute and must not begin a ".." ascent out of the base.
        const std::string s = rel.generic_string();
        if (s.empty() || rel.is_absolute()) return false;
        return s != ".." && s.rfind("../", 0) != 0;
    }

    void load_whitelist_from_disk()
    {
        if (m_whitelist_path.empty()) return;
        if (!path_within_base(m_whitelist_path, m_whitelist_dir)) {
            LOG_WARNING << "[Pool] Refusing to load whitelist outside config dir: "
                        << m_whitelist_path;
            return;
        }
        std::ifstream f(m_whitelist_path);
        if (!f) return;
        try {
            nlohmann::json j;
            f >> j;
            if (!j.contains("entries") || !j["entries"].is_array()) return;
            for (const auto& e : j["entries"]) {
                if (!e.contains("host") || !e.contains("port")) continue;
                std::string host = e["host"].get<std::string>();
                uint16_t port = e["port"].get<uint16_t>();
                m_whitelist_ips.insert(host);
                m_whitelist_hosts.insert(NetService(host, port));
            }
            LOG_INFO << "[Pool] Loaded " << m_whitelist_hosts.size()
                     << " whitelist entries from " << m_whitelist_path;
        } catch (const std::exception& e) {
            LOG_WARNING << "[Pool] Failed to parse whitelist " << m_whitelist_path
                        << ": " << e.what();
        }
    }

    void save_whitelist_to_disk() const
    {
        if (m_whitelist_path.empty()) return;
        // Same containment guard as the load path: refuse to write a whitelist
        // that resolves outside its configured base directory. Covers both
        // sinks below — the ".new" temporary is a sibling of m_whitelist_path
        // (same parent), so containing m_whitelist_path contains the rename
        // target and the temporary it is renamed from.
        if (!path_within_base(m_whitelist_path, m_whitelist_dir)) {
            LOG_WARNING << "[Pool] Refusing to save whitelist outside config dir: "
                        << m_whitelist_path;
            return;
        }
        try {
            nlohmann::json j;
            j["version"] = 1;
            auto arr = nlohmann::json::array();
            auto now_unix = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            for (const auto& host : m_whitelist_hosts) {
                arr.push_back({
                    {"host", host.address()},
                    {"port", host.port()},
                    {"added_unix", now_unix}
                });
            }
            j["entries"] = arr;
            std::string tmp = m_whitelist_path + ".new";
            {
                std::ofstream f(tmp);
                f << j.dump(2);
            }
            std::filesystem::rename(tmp, m_whitelist_path);
        } catch (const std::exception& e) {
            LOG_WARNING << "[Pool] Failed to persist whitelist: " << e.what();
        }
    }

    static nlohmann::json build_bans_json(
        const std::map<NetService, std::chrono::steady_clock::time_point>& peer_bans,
        const std::map<std::string, std::chrono::steady_clock::time_point>& ip_bans)
    {
        auto now = std::chrono::steady_clock::now();
        auto arr = nlohmann::json::array();
        for (const auto& [addr, expiry] : peer_bans) {
            if (expiry <= now) continue;
            auto secs = std::chrono::duration_cast<std::chrono::seconds>(expiry - now).count();
            arr.push_back({{"host", addr.address()}, {"port", addr.port()},
                           {"expires_in_sec", secs}, {"source", "auto"}});
        }
        for (const auto& [ip, expiry] : ip_bans) {
            if (expiry <= now) continue;
            auto secs = std::chrono::duration_cast<std::chrono::seconds>(expiry - now).count();
            arr.push_back({{"host", ip}, {"port", 0},
                           {"expires_in_sec", secs}, {"source", "admin"}});
        }
        return arr;
    }

    static nlohmann::json build_whitelist_json(const std::set<NetService>& hosts)
    {
        auto arr = nlohmann::json::array();
        for (const auto& h : hosts)
            arr.push_back({{"host", h.address()}, {"port", h.port()}});
        return arr;
    }

    // Peer banning: maps address → ban expiry time
    std::map<NetService, std::chrono::steady_clock::time_point> m_ban_list;
    // HOST:PORT name -> the IP whose ban it took (ban_name_with), for admin_unban_ip.
    std::map<NetService, std::string> m_name_ban_ip;
    std::chrono::seconds m_ban_duration{300}; // 5 minutes (configurable)

    // IP-only manual bans (admin endpoint). Keyed by IP string so the
    // operator can ban/unban without knowing the peer's source port.
    std::map<std::string, std::chrono::steady_clock::time_point> m_ip_ban_list;

    // Whitelist: IPs that bypass is_banned() and host:port entries kept as
    // permanent dial targets. Persists across restart via m_whitelist_path.
    std::set<std::string> m_whitelist_ips;
    std::set<NetService> m_whitelist_hosts;
    std::string m_whitelist_path;
    // Allowed base directory for m_whitelist_path (the caller's config dir).
    // Used by path_within_base() to keep whitelist I/O contained.
    std::filesystem::path m_whitelist_dir;
};

} // namespace pool
