// SPDX-License-Identifier: AGPL-3.0-or-later
#include <core/http_get_bounded.hpp>
#include <c2pool/merged/aux_commitment_rule.hpp>
#include <core/host_port.hpp>
#include <core/log_text.hpp>
#include <core/author_fee.hpp>  // kSplitShareDonation (--redistribute split)
#include "web_server.hpp"
#include "stratum_server.hpp"
#include "analytics_tag.hpp"   // set_analytics_id: only a measurement ID is served
#include "log_text.hpp"        // miner-supplied strings stay on one log line
#include <system_error>
#include <cctype>     // rewrite_payout_scheme_label: identifier-character test
#include <algorithm>   // std::max — authorship only ever climbs, never downgrades
#include <cctype>      // std::tolower — /found_block/<hash> case-folding
#include <memory>
#include "address_utils.hpp"
#include "coin_registry.hpp"
#include "ip_mask.hpp"
#include "netaddress.hpp"   // ::is_routable (/api/coin_peers seed rule)
#include "socket.hpp"

// Real coin daemon access (optional - only active when set_coin_node() is called)
#include <impl/ltc/coin/rpc.hpp>
#include <impl/ltc/coin/node_interface.hpp>
#include <core/coin/node_iface.hpp>
#include <core/coin/mweb_shape.hpp>
#include <core/coin/template_txs_check.hpp>
#include <core/coin/sigop_cost.hpp>
// Phase 4: embedded coin node interface
#include <impl/ltc/coin/template_builder.hpp>
#include <impl/ltc/share_messages.hpp>

#include <core/hash.hpp>   // Hash(a,b) double-SHA256 for merkle computation
#include <core/block_body_summary.hpp> // #946 coinbase_txid + tx_count of a submitted block
#include <core/random.hpp> // core::random::random_double for probabilistic fee
#include <core/target_utils.hpp> // chain::bits_to_target
#include <btclibs/util/strencodings.h>  // ParseHex, HexStr
#include <crypto/scrypt.h>  // scrypt_1024_1_1_256 for Litecoin PoW
#include <crypto/sha256.h>      // CSHA256 for P2PK→P2PKH conversion
#include <crypto/ripemd160.h>   // CRIPEMD160 for Hash160
#include <c2pool/merged/merged_mining.hpp>  // Integrated merged mining
#include <c2pool/merged/aux_chain_params.hpp>  // merged-chain address versions (/web/currency_info)
#include <core/donation.hpp>                    // COMBINED_DONATION_SCRIPT (parent donation address)
#include <c2pool/merged/merged_donation.hpp>   // merged_donation_script (aux coinbase donation)
#include <impl/ltc/config_pool.hpp>          // PoolConfig::is_testnet for donation addr

#include <iomanip>
#include <sstream>
#include <set>
#include <cstdio>   // std::rename (best-share sidecar atomic replace)
#include <ctime>
#include <chrono>
#include <limits>
#include <cmath>
#include <fstream>
#ifndef _WIN32
#include <unistd.h>
#endif
#include <boost/algorithm/string.hpp>
#include "btclibs/base58.h"
#include "btclibs/bech32.h"
#include "filesystem.hpp"

namespace core {

static std::string to_hex(const std::vector<unsigned char>& data)
{
    return HexStr(std::span<const unsigned char>(data.data(), data.size()));
}

// Every scrypt this file computes over a block header goes through here and
// is counted (MiningInterface::header_scrypt_count, the submit-path KAT seam).
static std::atomic<uint64_t> s_header_scrypt_count{0};

static void scrypt_header(const unsigned char* header80, char out[32])
{
    s_header_scrypt_count.fetch_add(1, std::memory_order_relaxed);
    scrypt_1024_1_1_256(reinterpret_cast<const char*>(header80), out);
}

/*static*/
uint64_t MiningInterface::header_scrypt_count()
{
    return s_header_scrypt_count.load(std::memory_order_relaxed);
}

// The scrypt digest of an 80-byte header, with the header: `known`'s digest
// when `known` is for these exact 80 bytes (the vardiff gate already hashed
// them), else computed now. Not valid for a header that is not 80 bytes.
static core::stratum::SharePow submission_pow(const std::vector<unsigned char>& header,
                                              const core::stratum::SharePow* known)
{
    core::stratum::SharePow p;
    if (header.size() != p.header.size())
        return p;
    std::copy(header.begin(), header.end(), p.header.begin());
    const unsigned char* d = known ? known->digest_for(header.data(), header.size()) : nullptr;
    if (d)
        std::copy(d, d + p.digest.size(), p.digest.begin());
    else
        scrypt_header(header.data(), reinterpret_cast<char*>(p.digest.data()));
    p.valid = true;
    return p;
}

/// MiningInterface Implementation
MiningInterface::MiningInterface(bool testnet, std::shared_ptr<IMiningNode> node, Blockchain blockchain)
    : m_work_id_counter(1)
    , m_testnet(testnet)
    , m_blockchain(blockchain)
    , m_node(node)
    , m_address_validator(blockchain, testnet ? Network::TESTNET : Network::MAINNET)
    , m_payout_manager(std::make_unique<c2pool::payout::PayoutManager>(1.0, 86400)) // 1% fee, 24h window
    , m_solo_mode(false)
    , m_solo_address("")
{
    setup_methods();
}

MiningInterface::~MiningInterface()
{
    // The UTXO scan thread first: its fn reads coin state the target owns.
    stop_utxo_scan();
    stop_background();
}

bool MiningInterface::drain_block_relays(std::chrono::milliseconds limit)
{
    if (m_block_relays.drain(limit))
        return true;
    LOG_ERROR << "[EMB-LTC] a block relay to the coin peers is still running after "
              << limit.count() << " ms at shutdown";
    return false;
}

void MiningInterface::stop_background()
{
    // The block relays first: their P2P part calls the owner's relay callback.
    drain_block_relays();
    {
        // The public-IP probe's thread writes and logs nothing from here on.
        std::lock_guard<std::mutex> lk(m_ip_probe->m);
        m_ip_probe->closed = true;
    }
    // The background graph-view seed thread (if it is still replaying the
    // flat log) and the PPLNS pre-computation. Neither blocks the shutdown
    // for long: each checks its flag between entries / every 100 ms, and a
    // running m_pplns_fn call is one share's walk. The pre-computation was
    // detached: it woke every second and read m_pplns_fn on a freed
    // MiningInterface after ~WebServer (ASan heap-use-after-free, a SIGTERM
    // during the LTC sync, r16 live harness).
    m_views_seed_stop.store(true, std::memory_order_relaxed);
    m_pplns_precompute_stop.store(true, std::memory_order_relaxed);
    if (m_views_seed_thread.joinable())
        m_views_seed_thread.join();
    if (m_pplns_precompute_thread.joinable())
        m_pplns_precompute_thread.join();
}

void MiningInterface::setup_methods()
{
    // Core mining methods - explicitly cast to MethodHandle
    // The methods that hand out or take work answer direct local clients only
    // (HttpSession::pow_refusal); getblockcandidate and setmessageblob answer what
    // passes HttpSession::admin_ok.
    const auto refuse_not_local = [](const char* method, const char* hint) {
        const std::string rule(local_refusal_reason(t_direct_local_refusal));
        throw jsonrpccxx::JsonRpcException(-1, std::string(method) + " answers direct local clients only"
                                                   + (rule.empty() ? hint : ": " + rule));
    };
    const auto require_direct_local = [refuse_not_local](const char* method) {
        t_local_only_method = true;
        if (!t_direct_local_request)
            refuse_not_local(method, "; remote miners use stratum");
    };
    const auto require_local_admin = [refuse_not_local](const char* method, const char* hint = "") {
        t_local_only_method = true;
        if (t_direct_local_request && !t_local_admin_request)
            throw jsonrpccxx::JsonRpcException(-1, std::string(method) + " needs the token in "
                                                   "<data-dir>/web-admin.token (HTTP Basic, any user name)");
        if (!t_local_admin_request)
            refuse_not_local(method, hint);
    };
    Add("getwork", jsonrpccxx::MethodHandle([this, require_direct_local](const nlohmann::json& params) -> nlohmann::json {
        require_direct_local("getwork");
        return getwork();
    }));
    
    Add("submitwork", jsonrpccxx::MethodHandle([this, require_direct_local](const nlohmann::json& params) -> nlohmann::json {
        require_direct_local("submitwork");
        if (params.size() < 3) {
            throw jsonrpccxx::JsonRpcException(-1, "submitwork requires 3 parameters");
        }
        return submitwork(params[0], params[1], params[2]);
    }));
    
    Add("getblocktemplate", jsonrpccxx::MethodHandle([this, require_direct_local](const nlohmann::json& params) -> nlohmann::json {
        require_direct_local("getblocktemplate");
        return getblocktemplate(params.empty() ? nlohmann::json::array() : params);
    }));
    
    Add("submitblock", jsonrpccxx::MethodHandle([this, require_direct_local](const nlohmann::json& params) -> nlohmann::json {
        require_direct_local("submitblock");
        if (params.empty()) {
            throw jsonrpccxx::JsonRpcException(-1, "submitblock requires hex data parameter");
        }
        return submitblock(params[0]);
    }));
    
    // Pool info methods
    Add("getinfo", jsonrpccxx::MethodHandle([this](const nlohmann::json& params) -> nlohmann::json {
        return getinfo();
    }));
    
    Add("getstats", jsonrpccxx::MethodHandle([this](const nlohmann::json& params) -> nlohmann::json {
        return getstats();
    }));
    
    Add("getpeerinfo", jsonrpccxx::MethodHandle([this](const nlohmann::json& params) -> nlohmann::json {
        return getpeerinfo();
    }));
    
    // Stratum methods
    Add("mining.subscribe", jsonrpccxx::MethodHandle([this](const nlohmann::json& params) -> nlohmann::json {
        std::string user_agent = params.empty() ? "" : params[0];
        return mining_subscribe(user_agent);
    }));
    
    Add("mining.authorize", jsonrpccxx::MethodHandle([this](const nlohmann::json& params) -> nlohmann::json {
        if (params.size() < 2) {
            throw jsonrpccxx::JsonRpcException(-1, "mining.authorize requires username and password");
        }
        return mining_authorize(params[0], params[1]);
    }));
    
    Add("mining.submit", jsonrpccxx::MethodHandle([this, require_direct_local](const nlohmann::json& params) -> nlohmann::json {
        require_direct_local("mining.submit");
        if (params.size() < 5) {
            throw jsonrpccxx::JsonRpcException(-1, "mining.submit requires 5 parameters");
        }
        return mining_submit(params[0], params[1], "", params[2], params[3], params[4]);
    }));
    
    // Enhanced payout and coinbase methods
    Add("validate_address", jsonrpccxx::MethodHandle([this](const nlohmann::json& params) -> nlohmann::json {
        if (params.empty()) {
            throw jsonrpccxx::JsonRpcException(-1, "validate_address requires address parameter");
        }
        return validate_address(params[0]);
    }));
    
    Add("build_coinbase", jsonrpccxx::MethodHandle([this](const nlohmann::json& params) -> nlohmann::json {
        if (params.empty()) {
            throw jsonrpccxx::JsonRpcException(-1, "build_coinbase requires parameters object");
        }
        return build_coinbase(params);
    }));
    
    Add("validate_coinbase", jsonrpccxx::MethodHandle([this](const nlohmann::json& params) -> nlohmann::json {
        if (params.empty()) {
            throw jsonrpccxx::JsonRpcException(-1, "validate_coinbase requires coinbase hex parameter");
        }
        return validate_coinbase(params[0]);
    }));
    
    Add("getblockcandidate", jsonrpccxx::MethodHandle([this, require_local_admin](const nlohmann::json& params) -> nlohmann::json {
        require_local_admin("getblockcandidate", "; remote miners use stratum");
        return getblockcandidate(params);
    }));
    
    Add("getpayoutinfo", jsonrpccxx::MethodHandle([this](const nlohmann::json& params) -> nlohmann::json {
        return getpayoutinfo();
    }));
    
    Add("getminerstats", jsonrpccxx::MethodHandle([this](const nlohmann::json& params) -> nlohmann::json {
        return getminerstats();
    }));

    Add("setmessageblob", jsonrpccxx::MethodHandle([this, require_local_admin](const nlohmann::json& params) -> nlohmann::json {
        require_local_admin("setmessageblob");
        if (params.empty()) {
            throw jsonrpccxx::JsonRpcException(-1, "setmessageblob requires hex blob parameter");
        }
        return setmessageblob(params[0]);
    }));

    Add("getmessageblob", jsonrpccxx::MethodHandle([this](const nlohmann::json& params) -> nlohmann::json {
        return getmessageblob();
    }));

    // Explorer JSON-RPC adapter — allows Python explorer to talk to c2pool
    // as if it were a standard Bitcoin/Litecoin daemon.
    // Daemonless coin-chain queries take precedence over the explorer
    // callbacks when a coin backend installed one (DASH answers these three
    // from its own PoW-validated header chain). The hook returns a refusal
    // object naming the blocking condition when it cannot answer; forward it
    // verbatim rather than flattening it to a zero or an empty string.
    // The explorer callbacks answer here only as on /api/explorer: the
    // explorer is on and the request passes HttpSession::admin_ok. Otherwise
    // each method gives its not-enabled answer.
    const auto explorer_rpc_ok = [this]() {
        t_local_only_method = true;
        return is_explorer_enabled() && t_local_admin_request;
    };
    Add("getblockchaininfo", jsonrpccxx::MethodHandle([this, explorer_rpc_ok](const nlohmann::json& params) -> nlohmann::json {
        if (has_coin_chain_query_fn())
            return call_coin_chain_query("getblockchaininfo", params, primary_chain_key());
        if (explorer_rpc_ok() && has_explorer_chaininfo_fn())
            return call_explorer_chaininfo(primary_chain_key());
        return nlohmann::json{{"error", "explorer not enabled"}};
    }));

    Add("getbestblockhash", jsonrpccxx::MethodHandle([this](const nlohmann::json& params) -> nlohmann::json {
        if (has_coin_chain_query_fn())
            return call_coin_chain_query("getbestblockhash", params, primary_chain_key());
        return nlohmann::json{
            {"error", "getbestblockhash unavailable: no coin chain-query backend "
                      "is installed for this node (threshold: a coin backend must "
                      "call set_coin_chain_query_fn)"}};
    }));

    Add("getblockhash", jsonrpccxx::MethodHandle([this, explorer_rpc_ok](const nlohmann::json& params) -> nlohmann::json {
        if (has_coin_chain_query_fn())
            return call_coin_chain_query("getblockhash", params, primary_chain_key());
        if (!explorer_rpc_ok() || !has_explorer_blockhash_fn() || params.empty())
            return nullptr;
        uint32_t h = params[0].get<uint32_t>();
        return call_explorer_blockhash(h, primary_chain_key());
    }));

    Add("getblock", jsonrpccxx::MethodHandle([this, explorer_rpc_ok](const nlohmann::json& params) -> nlohmann::json {
        if (!explorer_rpc_ok() || !has_explorer_getblock_fn() || params.empty())
            return nullptr;
        std::string hash = params[0].get<std::string>();
        return call_explorer_getblock(hash, primary_chain_key());
    }));

    Add("getmempoolinfo", jsonrpccxx::MethodHandle([this, explorer_rpc_ok](const nlohmann::json& params) -> nlohmann::json {
        if (explorer_rpc_ok() && has_explorer_mempoolinfo_fn())
            return call_explorer_mempoolinfo(primary_chain_key());
        return nlohmann::json::object();
    }));

    Add("getrawmempool", jsonrpccxx::MethodHandle([this, explorer_rpc_ok](const nlohmann::json& params) -> nlohmann::json {
        if (explorer_rpc_ok() && has_explorer_rawmempool_fn()) {
            bool verbose = (!params.empty() && params[0].get<bool>());
            return call_explorer_rawmempool(primary_chain_key(), verbose, 500);
        }
        return nlohmann::json::array();
    }));
}

void MiningInterface::load_transition_blobs(const std::string& dir_path)
{
    namespace fs = std::filesystem;
    if (!fs::is_directory(dir_path)) return;

    int loaded = 0;
    for (const auto& entry : fs::directory_iterator(dir_path)) {
        if (!entry.is_regular_file()) continue;
        auto ext = entry.path().extension().string();
        if (ext != ".hex") continue;

        // Read hex file
        std::ifstream f(entry.path());
        if (!f) continue;
        std::string hex_str;
        std::getline(f, hex_str);
        // Trim whitespace
        while (!hex_str.empty() && (hex_str.back() == '\n' || hex_str.back() == '\r' || hex_str.back() == ' '))
            hex_str.pop_back();
        if (hex_str.empty()) continue;

        auto blob = ParseHex(hex_str);
        if (blob.empty()) continue;

        // Featured-node banner: ECDSA-verified ingestion (freshest-wins).
        scan_blob_for_featured_node(blob);

        auto unpacked = ltc::unpack_share_messages(blob.data(), blob.size());
        if (!unpacked.decrypted) continue;

        auto now = static_cast<uint32_t>(std::time(nullptr));
        for (const auto& msg : unpacked.messages) {
            // Decode payload as UTF-8 text, try JSON
            std::string payload_text(msg.payload.begin(), msg.payload.end());
            nlohmann::json payload_json;
            try { payload_json = nlohmann::json::parse(payload_text); } catch (...) {}

            if (msg.msg_type == ltc::MSG_TRANSITION_SIGNAL && m_cached_transition_message.is_null()) {
                nlohmann::json tmsg = nlohmann::json::object();
                if (payload_json.is_object()) {
                    tmsg["msg"] = payload_json.value("msg", "");
                    tmsg["url"] = payload_json.value("url", "");
                    tmsg["urgency"] = payload_json.value("urg", "info");
                    tmsg["from_ver"] = payload_json.value("from", "");
                    tmsg["to_ver"] = payload_json.value("to", "");
                } else {
                    tmsg["msg"] = payload_text;
                    tmsg["urgency"] = "info";
                }
                tmsg["timestamp"] = msg.timestamp;
                tmsg["verified"] = true;
                tmsg["authority"] = (msg.wire_flags & ltc::FLAG_PROTOCOL_AUTHORITY) != 0;
                m_cached_transition_message = tmsg;
                ++loaded;
            } else if (msg.msg_type == ltc::MSG_POOL_ANNOUNCE || msg.msg_type == ltc::MSG_EMERGENCY) {
                nlohmann::json ann = nlohmann::json::object();
                ann["type"] = (msg.msg_type == ltc::MSG_EMERGENCY) ? "EMERGENCY" : "POOL_ANNOUNCE";
                ann["type_id"] = msg.msg_type;
                ann["timestamp"] = msg.timestamp;
                ann["age"] = (now > msg.timestamp) ? static_cast<int>(now - msg.timestamp) : 0;
                ann["verified"] = true;
                ann["authority"] = (msg.wire_flags & ltc::FLAG_PROTOCOL_AUTHORITY) != 0;
                if (payload_json.is_object()) {
                    ann["text"] = payload_json.value("msg", payload_json.value("text", ""));
                    ann["urgency"] = payload_json.value("urg", payload_json.value("urgency", "info"));
                    ann["url"] = payload_json.value("url", "");
                } else {
                    ann["text"] = payload_text;
                    ann["urgency"] = (msg.msg_type == ltc::MSG_EMERGENCY) ? "alert" : "info";
                }
                m_cached_authority_announcements.push_back(ann);
                ++loaded;
            }
        }
    }
    if (loaded > 0)
        LOG_INFO << "Messaging: loaded " << loaded << " transition message(s) from " << dir_path;
}

void MiningInterface::set_operator_message_blob(const std::vector<unsigned char>& blob)
{
    std::lock_guard<std::mutex> lock(m_message_blob_mutex);
    m_operator_message_blob = blob;
}

std::vector<unsigned char> MiningInterface::get_operator_message_blob() const
{
    std::lock_guard<std::mutex> lock(m_message_blob_mutex);
    return m_operator_message_blob;
}

// ── Featured developer-node banner: authority-verified ingestion ────────────
// The freshest-wins comparator, persistence and render logic live in the
// consensus-neutral core::FeaturedNodeStore (featured_node.hpp). This is the
// RENDER GATE: only blobs that pass FULL authority verification — MAC decrypt
// + per-message ECDSA + pinned COMBINED_DONATION_SCRIPT pubkey — are ingested.
// validate_message_data() returns empty ONLY on that success; a forged,
// unsigned, wrong-key or tampered blob is rejected before any seq comparison,
// so an attacker can neither render a banner nor burn the monotonic counter.
void MiningInterface::scan_blob_for_featured_node(const std::vector<unsigned char>& blob)
{
    if (blob.empty()) return;
    if (!ltc::validate_message_data(blob).empty()) return;  // not authority-signed → ignore
    auto unpacked = ltc::unpack_share_messages(blob.data(), blob.size());
    if (!unpacked.decrypted || unpacked.authority_pubkey == nullptr) return;
    std::string signer_hex = to_hex(std::vector<unsigned char>(
        unpacked.authority_pubkey->begin(), unpacked.authority_pubkey->end()));
    for (const auto& msg : unpacked.messages) {
        if (msg.msg_type != ltc::MSG_FEATURED_NODE) continue;  // unknown subtypes ignored gracefully
        std::string payload_text(msg.payload.begin(), msg.payload.end());
        nlohmann::json pj;
        try { pj = nlohmann::json::parse(payload_text); } catch (...) { continue; }
        if (!pj.is_object()) continue;
        uint64_t seq = pj.value("seq", uint64_t(0));
        apply_featured_node_message(seq, msg.timestamp, payload_text, signer_hex);
    }
}

// ─── Live coin-daemon integration ────────────────────────────────────────────

void MiningInterface::set_coin_node(core::coin::ICoinNode* node)
{
    m_coin_node = node;
    LOG_INFO << "MiningInterface: coin node " << (node ? "attached" : "detached");
}

void MiningInterface::set_on_block_submitted(std::function<void(const std::string&, int)> fn)
{
    m_on_block_submitted = std::move(fn);
}

void MiningInterface::set_on_block_relay(std::function<void(const std::string&)> fn)
{
    m_on_block_relay = std::move(fn);
}

void MiningInterface::set_rpc_submit_fallback(std::function<std::string(const std::string&)> fn)
{
    m_rpc_submit_fallback = std::move(fn);
}

bool MiningInterface::has_merged_chain(uint32_t chain_id) const
{
    if (!m_mm_manager) return false;
    return m_mm_manager->get_chain_rpc(chain_id) != nullptr;
}

std::string MiningInterface::get_node_fee_hash160() const
{
    // Extract hash160 from scriptPubKey (P2PKH, P2SH, or P2WPKH)
    int h160_off = -1;
    auto sz = m_node_fee_script.size();
    if (sz == 25 && m_node_fee_script[0] == 0x76 &&
        m_node_fee_script[1] == 0xa9 && m_node_fee_script[2] == 0x14)
        h160_off = 3;   // P2PKH
    else if (sz == 23 && m_node_fee_script[0] == 0xa9 &&
             m_node_fee_script[1] == 0x14)
        h160_off = 2;   // P2SH
    else if (sz == 22 && m_node_fee_script[0] == 0x00 &&
             m_node_fee_script[1] == 0x14)
        h160_off = 2;   // P2WPKH
    if (h160_off < 0) return {};
    static const char* HEX = "0123456789abcdef";
    std::string h160;
    h160.reserve(40);
    for (int i = h160_off; i < h160_off + 20; ++i) {
        h160 += HEX[m_node_fee_script[i] >> 4];
        h160 += HEX[m_node_fee_script[i] & 0x0f];
    }
    return h160;
}

namespace {
// The hash160 (hex) of a P2PKH / P2SH / P2WPKH script and its V36 pubkey type
// (0 P2PKH, 1 P2WPKH, 2 P2SH); empty for any other script.
std::string script_hash160_hex(const std::vector<unsigned char>& s, uint8_t& type)
{
    int off = -1;
    if (s.size() == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac) {
        off = 3;
        type = 0;
    } else if (s.size() == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87) {
        off = 2;
        type = 2;
    } else if (s.size() == 22 && s[0] == 0x00 && s[1] == 0x14) {
        off = 2;
        type = 1;
    }
    if (off < 0)
        return {};
    static const char* HEX = "0123456789abcdef";
    std::string h;
    h.reserve(40);
    for (int i = off; i < off + 20; ++i) {
        h += HEX[s[i] >> 4];
        h += HEX[s[i] & 0x0f];
    }
    return h;
}

std::vector<unsigned char> hash160_hex_script(const std::string& h160, uint8_t type)
{
    if (h160.size() != 40)
        return {};
    std::vector<unsigned char> hash;
    for (size_t i = 0; i < 40; i += 2)
        hash.push_back(static_cast<unsigned char>(std::stoul(h160.substr(i, 2), nullptr, 16)));
    std::vector<unsigned char> s;
    if (type == 1) {
        s = {0x00, 0x14};
        s.insert(s.end(), hash.begin(), hash.end());
    } else if (type == 2) {
        s = {0xa9, 0x14};
        s.insert(s.end(), hash.begin(), hash.end());
        s.push_back(0x87);
    } else {
        s = {0x76, 0xa9, 0x14};
        s.insert(s.end(), hash.begin(), hash.end());
        s.push_back(0x88);
        s.push_back(0xac);
    }
    return s;
}
} // namespace

// The payout a share commits to, decided when its job is built (p2pool
// get_user_details, at get_work time):
//   - the node fee (-f): with probability fee%, the job is the operator's:
//     its payout is the operator's script and its merged addresses the
//     operator's (p2pool replaces them on a fee draw);
//   - a payout a V36 share cannot carry (an empty login, a P2WSH/P2TR
//     primary, the job built before the login): work the node cannot
//     attribute. With --redistribute split (set_split_owner) the job pays
//     the node owner with core::kSplitShareDonation as its shares' donation:
//     PPLNS gives the owner and the donation half of each such share's
//     weight each, on the parent and every merged chain (the returned
//     donation; the job's ref_hash commits to it). Otherwise redistributed
//     by --redistribute (pplns, fee, boost, donate). Never from a merged
//     chain's script (the old submit-time "Case 4" took the LTC payout from
//     the DOGE entry);
//   - a share paying the operator's key with no merged address gets the
//     operator's merged addresses (p2pool: the operator's merged payout on
//     its own key).
// Deciding this at job time is what makes the share's pubkey, donation and
// merged addresses those its coinbase's ref_hash committed to.
bool MiningInterface::set_split_owner(const std::vector<unsigned char>& script,
                                      std::map<uint32_t, std::vector<unsigned char>> merged_scripts,
                                      std::vector<unsigned char> merged_donation_script)
{
    uint8_t type = 0;
    const std::string h160 = script_hash160_hex(script, type);
    // A merged chain the job names no address for: the owner's key converted
    // (P2PKH and P2WPKH as P2PKH); a P2SH key is not converted (a same-hash
    // P2SH on a chain without segwit is anyone-can-spend once a
    // segwit-wrapped redeem script is public): the donation.
    std::vector<unsigned char> floor;
    if (h160.size() == 40)
        floor = type == 2 ? std::move(merged_donation_script) : core::hash160_to_merged_script(h160, "p2pkh");
    const bool usable = h160.size() == 40 && h160 != std::string(40, '0') && !floor.empty();
    std::lock_guard<std::mutex> l(m_redistribute_mu);
    if (!usable) {
        m_split_owner_script.clear();
        m_split_owner_merged_scripts.clear();
        m_split_owner_merged_floor.clear();
        return false;
    }
    m_split_owner_script = script;
    m_split_owner_merged_scripts = std::move(merged_scripts);
    m_split_owner_merged_floor = std::move(floor);
    return true;
}

std::optional<uint16_t> MiningInterface::decide_job_payout(
    std::vector<unsigned char>& payout_script,
    std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged) const
{
    uint8_t op_type = 0;
    const std::string op_h160 = script_hash160_hex(m_node_fee_script, op_type);
    if (m_node_fee_percent > 0.0 && !op_h160.empty()) {
        // p2pool: random.uniform(0, 100) < node_fee. A continuous draw on
        // [0, 100), compared as double: fee 100 always takes, a fractional
        // fee is honoured exactly in expectation.
        const double roll = core::random::random_double(0.0, 100.0);
        if (roll < m_node_fee_percent) {
            payout_script = m_node_fee_script;
            if (!m_operator_merged_scripts.empty())
                merged.assign(m_operator_merged_scripts.begin(), m_operator_merged_scripts.end());
            return std::nullopt;
        }
    }
    uint8_t type = 0;
    std::string h160 = script_hash160_hex(payout_script, type);
    bool redistributed = false;
    if (h160.empty()) {
        // Case 3 (p2pool work.py): no payout a share can carry.
        std::function<std::pair<std::string, uint8_t>()> redistribute;
        address_fallback_fn_t fallback;
        std::vector<unsigned char> split_owner;
        std::map<uint32_t, std::vector<unsigned char>> split_merged;
        std::vector<unsigned char> split_floor;
        {
            std::lock_guard<std::mutex> l(m_redistribute_mu);
            redistribute = m_redistribute_fn;
            fallback = m_address_fallback_fn;
            split_owner = m_split_owner_script;
            split_merged = m_split_owner_merged_scripts;
            split_floor = m_split_owner_merged_floor;
        }
        // --redistribute split: the node owner, half of the share's weight
        // to the donation. The merged chains the job names an address for
        // keep it; every other configured chain gets the owner's script
        // there (its merged address, else its key converted, P2PKH; a P2SH
        // key is not converted: the donation; set_split_owner), written into
        // the share (Tier 1).
        uint8_t owner_type = 0;
        const std::string owner_h160 = script_hash160_hex(split_owner, owner_type);
        if (owner_h160.size() == 40) {
            payout_script = split_owner;
            if (m_mm_manager) {
                const auto& floor = split_floor;
                for (const auto& ci : m_mm_manager->get_chain_infos()) {
                    const bool has = std::any_of(merged.begin(), merged.end(),
                                                 [&](const auto& e) { return e.first == ci.chain_id; });
                    if (has)
                        continue;
                    const auto it = split_merged.find(ci.chain_id);
                    merged.emplace_back(ci.chain_id, it != split_merged.end() ? it->second : floor);
                }
                std::sort(merged.begin(), merged.end());
            }
            return core::kSplitShareDonation;
        }
        if (redistribute) {
            auto [h, t] = redistribute();
            h160 = h;
            type = t;
        } else if (fallback) {
            auto [h, t] = fallback(std::string());
            h160 = h;
            type = t;
        }
        // The recipient with its own script type (a hash under another type
        // pays another address, or nobody). No recipient, the zero key or a
        // type a share cannot carry: no payout (no share is created from it).
        if (h160.size() == 40 && type <= 2 && h160 != std::string(40, '0')) {
            payout_script = hash160_hex_script(h160, type);
            redistributed = true;
        } else {
            h160.clear();
        }
    }
    // p2pool's never-empty merged leg on its own landings: a share paying the
    // operator's key with no merged address gets the operator's merged
    // addresses; a redistributed share, for each merged chain it has no
    // address for, its recipient's key converted (P2SH stays P2SH, else
    // P2PKH) — written into the share (Tier 1), so every node derives the same
    // payout from it.
    if (!op_h160.empty() && h160 == op_h160 && merged.empty() && !m_operator_merged_scripts.empty()) {
        merged.assign(m_operator_merged_scripts.begin(), m_operator_merged_scripts.end());
    } else if (redistributed && m_mm_manager) {
        const auto floor = core::hash160_to_merged_script(h160, type == 2 ? "p2sh" : "p2pkh");
        for (const auto& ci : m_mm_manager->get_chain_infos()) {
            const bool has = std::any_of(merged.begin(), merged.end(),
                                         [&](const auto& e) { return e.first == ci.chain_id; });
            if (has)
                continue;
            const auto op = m_operator_merged_scripts.find(ci.chain_id);
            merged.emplace_back(ci.chain_id, (!op_h160.empty() && h160 == op_h160 && op != m_operator_merged_scripts.end())
                                                 ? op->second : floor);
        }
        std::sort(merged.begin(), merged.end());
    }
    return std::nullopt;
}

bool MiningInterface::check_merged_mining(const std::string& header_hex,
                                          const std::string& extranonce1,
                                          const std::string& extranonce2,
                                          const JobSnapshot* job,
                                          const std::string& miner,
                                          const uint256& share_hash,
                                          const std::vector<unsigned char>& miner_script,
                                          const core::stratum::SharePow* parent_pow)
{
    // Counted before the manager check so the call path itself is observable.
    m_aux_checks.fetch_add(1, std::memory_order_relaxed);
    if (!m_mm_manager) return false;

    // Extract 80-byte parent header (first 160 hex chars)
    if (header_hex.size() < 160) return false;
    std::string parent_header_hex = header_hex.substr(0, 160);

    // Compute parent block hash (scrypt for LTC); the caller's digest when it
    // is of these header bytes (mining_submit hashed them once already).
    auto hdr_bytes = ParseHex(parent_header_hex);
    uint256 parent_hash;
    if (const unsigned char* d = parent_pow ? parent_pow->digest_for(hdr_bytes.data(), hdr_bytes.size()) : nullptr)
        std::memcpy(parent_hash.data(), d, 32);
    else
        scrypt_header(hdr_bytes.data(), reinterpret_cast<char*>(parent_hash.data()));

    // Build stripped coinbase tx (no witness) — use per-job parts when available
    std::string coinbase_hex;
    std::vector<std::string> merkle_branches_copy;
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        const std::string& cb1 = job ? job->coinb1 : m_cached_coinb1;
        const std::string& cb2 = job ? job->coinb2 : m_cached_coinb2;
        coinbase_hex = cb1 + extranonce1 + extranonce2 + cb2;
        merkle_branches_copy = job ? job->merkle_branches : m_cached_merkle_branches;
    }

    // #946: the explorer's parent_hash is the LTC block id (SHA256d), not
    // the scrypt PoW hash the aux-target check needs.
    MergedSubmitContext ctx;
    ctx.parent_hash = Hash(hdr_bytes).GetHex();
    if (job) ctx.parent_prev_hash = job->gbt_prevhash;
    ctx.miner = miner;
    ctx.miner_script = miner_script;
    if (!share_hash.IsNull()) ctx.share_hash = share_hash.GetHex();
    MergedSubmitScope submit_scope(std::move(ctx));

    auto before = m_mm_manager->get_discovered_blocks().size();
    m_mm_manager->try_submit_merged_blocks(
        parent_header_hex,
        coinbase_hex,
        merkle_branches_copy,
        0,  // coinbase is always at index 0
        parent_hash);
    auto after = m_mm_manager->get_discovered_blocks().size();
    return after > before; // true if a merged block was found
}

// ─── Witness merkle root computation ──────────────────────────────────────────
// Compute the merkle root of a list of hashes (standard Bitcoin merkle tree).
static uint256 compute_witness_merkle_root(std::vector<uint256> hashes) {
    if (hashes.empty()) return uint256();
    while (hashes.size() > 1) {
        if (hashes.size() % 2 == 1)
            hashes.push_back(hashes.back());
        std::vector<uint256> next;
        next.reserve(hashes.size() / 2);
        for (size_t i = 0; i + 1 < hashes.size(); i += 2)
            next.push_back(Hash(hashes[i], hashes[i + 1]));
        hashes = std::move(next);
    }
    return hashes[0];
}

// P2Pool witness nonce: '[Pool]' repeated 4 times = 32 bytes
static const unsigned char P2POOL_WITNESS_NONCE_BYTES[32] = {
    0x5b, 0x50, 0x32, 0x50, 0x6f, 0x6f, 0x6c, 0x5d,
    0x5b, 0x50, 0x32, 0x50, 0x6f, 0x6f, 0x6c, 0x5d,
    0x5b, 0x50, 0x32, 0x50, 0x6f, 0x6f, 0x6c, 0x5d,
    0x5b, 0x50, 0x32, 0x50, 0x6f, 0x6f, 0x6c, 0x5d,
};

// Compute the P2Pool witness commitment hex from a raw witness merkle root.
// Returns the full script hex: "6a24aa21a9ed" + SHA256d(root || '[Pool]'*4)
static std::string compute_p2pool_witness_commitment_hex(const uint256& witness_root) {
    uint256 nonce;
    std::memcpy(nonce.data(), P2POOL_WITNESS_NONCE_BYTES, 32);
    uint256 commitment = Hash(witness_root, nonce);
    return "6a24aa21a9ed" + HexStr(std::span<const unsigned char>(
        reinterpret_cast<const unsigned char*>(commitment.data()), 32));
}

// ─── Merkle branch computation ────────────────────────────────────────────────
// Given the list of transaction hashes EXCLUDING the coinbase
// (i.e. from getblocktemplate tx list), compute the Stratum merkle_branches
// array that enables the miner to reconstruct the merkle root as:
//   hash = coinbase_hash
//   for b in branches: hash = Hash(hash, b)
/*static*/ std::vector<std::string>
MiningInterface::compute_merkle_branches(std::vector<std::string> tx_hashes_hex)
{
    if (tx_hashes_hex.empty()) return {};

    // Convert hex strings to uint256
    std::vector<uint256> current;
    current.reserve(tx_hashes_hex.size());
    for (const auto& h : tx_hashes_hex) {
        uint256 u;
        u.SetHex(h);
        current.push_back(u);
    }

    std::vector<std::string> branches;

    // At each tree level: the first element of `current` is the sibling of our
    // path node. Consume it as a branch, then build the next level from the rest.
    while (!current.empty()) {
        // Store in internal byte order (Stratum format: raw SHA256d output hex)
        branches.push_back(HexStr(std::span<const unsigned char>(current[0].data(), 32)));
        current.erase(current.begin());      // remove the sibling we just used
        if (current.empty()) break;

        // If the remaining list is odd, duplicate the last entry
        if (current.size() % 2 == 1)
            current.push_back(current.back());

        // Pair and hash for the next level
        std::vector<uint256> next;
        next.reserve(current.size() / 2);
        for (size_t i = 0; i + 1 < current.size(); i += 2)
            next.push_back(Hash(current[i], current[i + 1]));
        current = std::move(next);
    }

    return branches;
}

// ─── Merkle root reconstruction ──────────────────────────────────────────────
// Given a fully-assembled coinbase transaction in hex and the Stratum merkle
// branches, reconstruct the block's merkle root.
//   coinbase_hash = dSHA256(coinbase_bytes)
//   for each branch: coinbase_hash = dSHA256(coinbase_hash || branch)
/*static*/ uint256
MiningInterface::reconstruct_merkle_root(const std::string& coinbase_hex,
                                         const std::vector<std::string>& merkle_branches)
{
    auto coinbase_bytes = ParseHex(coinbase_hex);
    uint256 hash = Hash(coinbase_bytes);

    for (const auto& branch_hex : merkle_branches) {
        // Branches are in internal byte order (Stratum format)
        uint256 branch;
        auto branch_bytes = ParseHex(branch_hex);
        if (branch_bytes.size() == 32)
            memcpy(branch.begin(), branch_bytes.data(), 32);
        hash = Hash(hash, branch);
    }
    return hash;
}

// ─── 80-byte block header ────────────────────────────────────────────────────
// version LE | prev_hash (internal order) | merkle_root | ntime LE | nbits LE |
// nonce LE. Stratum/GBT send ntime, nbits and nonce as big-endian hex, so each
// is reversed into the header.
/*static*/ std::vector<unsigned char>
MiningInterface::build_header_bytes(uint32_t version,
                                    const std::string& prevhash_hex,
                                    const uint256& merkle_root,
                                    const std::string& ntime,
                                    const std::string& nbits,
                                    const std::string& nonce)
{
    // GBT prevhash is BE display hex; SetHex converts to internal byte order,
    // which is what the header carries.
    uint256 prev_hash;
    prev_hash.SetHex(prevhash_hex);

    std::vector<unsigned char> header;
    header.reserve(80);

    header.push_back(static_cast<unsigned char>((version      ) & 0xff));
    header.push_back(static_cast<unsigned char>((version >>  8) & 0xff));
    header.push_back(static_cast<unsigned char>((version >> 16) & 0xff));
    header.push_back(static_cast<unsigned char>((version >> 24) & 0xff));

    header.insert(header.end(), prev_hash.data(), prev_hash.data() + 32);
    header.insert(header.end(), merkle_root.data(), merkle_root.data() + 32);

    for (const std::string* be_hex : {&ntime, &nbits, &nonce}) {
        auto bytes = ParseHex(*be_hex);
        if (bytes.size() != 4)
            return {};
        std::reverse(bytes.begin(), bytes.end());
        header.insert(header.end(), bytes.begin(), bytes.end());
    }
    return header;
}

// Caller holds m_work_mutex.
std::string
MiningInterface::block_header_hex_locked(const std::string& extranonce1,
                                         const std::string& extranonce2,
                                         const std::string& ntime,
                                         const std::string& nonce,
                                         const JobSnapshot* job) const
{
    // When a JobSnapshot is provided, use its frozen template data.
    // Otherwise fall back to the live m_cached_template (legacy/solo path).
    const std::string& coinb1 = job ? job->coinb1 : m_cached_coinb1;
    const std::string& coinb2 = job ? job->coinb2 : m_cached_coinb2;

    if (coinb1.empty())
        return {};

    // Reconstruct coinbase: coinb1 + extranonce1 + extranonce2 + coinb2
    std::string coinbase_hex = coinb1 + extranonce1 + extranonce2 + coinb2;

    // Reconstruct merkle root using the job's branches (or the live cache)
    const auto& branches = job ? job->merkle_branches : m_cached_merkle_branches;
    uint256 merkle_root = reconstruct_merkle_root(coinbase_hex, branches);

    // Block header fields — from the job snapshot or the live template
    uint32_t version;
    std::string prev_hex;
    std::string bits_hex;
    if (job) {
        version = job->version ? job->version : 536870912U;
        prev_hex = job->gbt_prevhash.empty() ? std::string(64, '0') : job->gbt_prevhash;
        bits_hex = job->nbits.empty() ? "1d00ffff" : job->nbits;
    } else {
        if (!m_work_valid || m_cached_template.is_null())
            return {};
        version = m_cached_template.value("version", 536870912U);
        prev_hex = m_cached_template.value("previousblockhash", std::string(64, '0'));
        bits_hex = m_cached_template.value("bits", std::string("1d00ffff"));
    }

    auto header = build_header_bytes(version, prev_hex, merkle_root, ntime, bits_hex, nonce);
    if (header.empty())
        return {};
    return HexStr(std::span<const unsigned char>(header.data(), header.size()));
}

std::string
MiningInterface::derive_block_header_hex(const std::string& extranonce1,
                                         const std::string& extranonce2,
                                         const std::string& ntime,
                                         const std::string& nonce,
                                         const JobSnapshot* job) const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);
    return block_header_hex_locked(extranonce1, extranonce2, ntime, nonce, job);
}

std::string
MiningInterface::assemble_block_for_header(const std::string& header_hex,
                                           const std::string& extranonce1,
                                           const std::string& extranonce2,
                                           const std::string& ntime,
                                           const std::string& nonce,
                                           const JobSnapshot* job) const
{
    std::string block_hex = build_block_from_stratum(extranonce1, extranonce2, ntime, nonce, job);
    if (block_hex.empty() || block_hex.compare(0, header_hex.size(), header_hex) == 0)
        return block_hex;

    // A job snapshot is frozen, so its header cannot change. A job-less share
    // reads the live cache, which refresh_work() may have replaced since the
    // PoW check, so the block was assembled under a different header. Judge
    // that block by its own header, as the submit path did before the header
    // and the body were split.
    auto hdr = ParseHex(block_hex.substr(0, 160));
    char pow_hash_bytes[32];
    scrypt_header(hdr.data(), pow_hash_bytes);
    uint256 pow_hash;
    memcpy(pow_hash.begin(), pow_hash_bytes, 32);
    const uint32_t bits = hdr[72] | (hdr[73] << 8) | (hdr[74] << 16) | (hdr[75] << 24);
    const uint256 target = chain::bits_to_target(bits);
    if (target.IsNull() || pow_hash > target) {
        LOG_WARNING << "[BLOCK] Template changed between the PoW check and body assembly"
                    << " (job-less share); the rebuilt block misses its target — not submitted";
        return {};
    }
    return block_hex;
}

// ─── Build full block from Stratum parameters ────────────────────────────────
// Assembles the block header + full transaction list from the cached template
// and the miner's Stratum submit data.
std::string
MiningInterface::build_block_from_stratum(const std::string& extranonce1,
                                          const std::string& extranonce2,
                                          const std::string& ntime,
                                          const std::string& nonce,
                                          const JobSnapshot* job) const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);

    // Header: the same derivation the submit path checks PoW against.
    const std::string header_hex =
        block_header_hex_locked(extranonce1, extranonce2, ntime, nonce, job);
    if (header_hex.empty())
        return {};

    // When a JobSnapshot is provided, use its frozen template data.
    // Otherwise fall back to the live m_cached_template (legacy/solo path).
    const std::string& coinb1 = job ? job->coinb1 : m_cached_coinb1;
    const std::string& coinb2 = job ? job->coinb2 : m_cached_coinb2;

    // Reconstruct coinbase: coinb1 + extranonce1 + extranonce2 + coinb2
    std::string coinbase_hex = coinb1 + extranonce1 + extranonce2 + coinb2;

    const bool segwit = job ? job->segwit_active : m_segwit_active;

    // Transaction count (varint) + coinbase + rest of transactions
    const std::vector<std::string> tx_list = (job && job->tx_data) ? *job->tx_data : std::vector<std::string>{};
    // If no job snapshot, collect tx data from the live template
    std::vector<std::string> live_tx_data;
    if (!job && m_cached_template.contains("transactions")) {
        for (const auto& tx : m_cached_template["transactions"])
            if (tx.contains("data"))
                live_tx_data.push_back(tx["data"].get<std::string>());
    }
    const auto& txs_hex = job ? tx_list : live_tx_data;

    // MWEB shape (Litecoin): mweb data and a trailing HogEx come together, and
    // an MWEB-active template needs both. Anything else is a block litecoind
    // rejects with "mweb-missing" — refuse it here instead of submitting it.
    const std::string& mweb_data = job ? job->mweb : m_cached_mweb;
    const bool mweb_active = job ? job->mweb_active : m_cached_mweb_active;
    if (auto why = core::coin::check_block_shape(txs_hex, mweb_data, mweb_active)) {
        m_mweb_block_refusals.fetch_add(1, std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lk(m_template_tx_mutex);
            ++m_mweb_refusals_by_code["mweb-shape"];
        }
        LOG_ERROR << "[MWEB] Block assembly REFUSED: " << *why
                  << " (txs=" << txs_hex.size() << " mweb=" << mweb_data.size() / 2 << "B"
                  << " mweb_active=" << mweb_active << ") — block not submitted";
        return {};
    }
    // A degraded job was built on a template that ingress refused (a fresh
    // start with no valid template yet): shares and merged blocks only. The
    // shape check above catches a template without MWEB state; this catches
    // every other refusal code.
    if (job ? job->degraded : m_work_degraded.load(std::memory_order_relaxed)) {
        m_mweb_block_refusals.fetch_add(1, std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lk(m_template_tx_mutex);
            ++m_mweb_refusals_by_code["degraded-job"];
        }
        LOG_ERROR << "[MWEB] Block assembly REFUSED: the job was built on a degraded template"
                  << " (refused at ingress) — block not submitted";
        return {};
    }
    // Litecoin: every tx of the frozen job decodes as exactly one tx with
    // inputs and outputs and no MWEB data, and only the last one carries the
    // HogEx flag (template-tx check rules 1-5). In warn mode the block is
    // still submitted: refusing a block on a false positive would lose it.
    if (m_blockchain == Blockchain::LITECOIN) {
        std::vector<std::string_view> views(txs_hex.begin(), txs_hex.end());
        std::vector<core::coin::TxShape> shapes;
        if (auto r = core::coin::check_tx_list(views, mweb_active, &shapes)) {
            const bool strict = m_template_tx_check_strict.load(std::memory_order_relaxed);
            {
                std::lock_guard<std::mutex> lk(m_template_tx_mutex);
                ++m_mweb_refusals_by_code[r->code];
            }
            if (strict) {
                m_mweb_block_refusals.fetch_add(1, std::memory_order_relaxed);
                LOG_ERROR << "[MWEB] Block assembly REFUSED: " << r->code << " at tx " << r->index
                          << (r->txid.empty() ? "" : " " + r->txid) << " (" << r->detail
                          << ") — block not submitted";
                return {};
            }
            LOG_WARNING << "[MWEB] Block assembly: template-tx check " << r->code << " at tx "
                        << r->index << " (" << r->detail << ") — submitted anyway (warn mode)";
        } else {
            // litecoind refuses a block above 4,000,000 weight (bad-blk-weight,
            // validation.cpp:3756): a full template plus a large PPLNS coinbase
            // can get there. Such a block can never be accepted, so it is
            // refused here and counted instead of submitted.
            const size_t cb_bytes = coinbase_hex.size() / 2;
            const uint64_t weight = core::coin::ltc_block_weight(cb_bytes, segwit, shapes);
            if (weight > core::coin::kLtcMaxBlockWeight) {
                m_mweb_block_refusals.fetch_add(1, std::memory_order_relaxed);
                {
                    std::lock_guard<std::mutex> lk(m_template_tx_mutex);
                    ++m_mweb_refusals_by_code["oversize"];
                }
                LOG_ERROR << "[BLOCK] Block assembly REFUSED: weight " << weight << " > "
                          << core::coin::kLtcMaxBlockWeight << " (coinbase " << cb_bytes << " B, "
                          << txs_hex.size() << " txs) — block not submitted";
                return {};
            }
        }
    }

    std::ostringstream block;
    block << header_hex;

    uint64_t tx_count = 1 + txs_hex.size(); // coinbase + template txs
    // Simple varint encoding
    if (tx_count < 0xfd)
        block << std::hex << std::setfill('0') << std::setw(2) << tx_count;
    else
        block << "fd" << std::hex << std::setfill('0')
              << std::setw(2) << (tx_count & 0xff)
              << std::setw(2) << ((tx_count >> 8) & 0xff);

    // Coinbase transaction: coinb1 + extranonce1 + extranonce2 + coinb2 is the
    // non-witness (stripped) serialization used for txid computation and the
    // Stratum merkle tree.  For segwit blocks the block body must contain the
    // witness serialization which wraps the same data with marker/flag bytes
    // and a coinbase witness stack (BIP141: 1 item of 32 bytes = P2Pool nonce).
    if (segwit) {
        // Non-witness: [version 4B][input_count 1B][inputs…][outputs…][locktime 4B]
        // Witness:     [version 4B][00 01][input_count 1B][inputs…][outputs…]
        //              [witness_stack][locktime 4B]
        block << coinbase_hex.substr(0, 8)    // version (4 bytes = 8 hex)
              << "0001"                        // segwit marker + flag
              << coinbase_hex.substr(8, coinbase_hex.size() - 16) // inputs + outputs
              << "01"                          // 1 stack item for the single coinbase input
              << "20"                          // 32 bytes
              // P2Pool witness nonce: '[Pool]' * 4
              << "5b5032506f6f6c5d5b5032506f6f6c5d5b5032506f6f6c5d5b5032506f6f6c5d"
              << coinbase_hex.substr(coinbase_hex.size() - 8); // locktime
    } else {
        block << coinbase_hex;
    }

    // Remaining transactions from the template
    for (const auto& tx_hex : txs_hex) {
        block << tx_hex;
    }

    // MWEB extension block (Litecoin): append the OptionalPtr presence byte +
    // MWEB data. The shape check above guarantees the HogEx is the last tx.
    if (!mweb_data.empty())
        block << "01" << mweb_data;

    return block.str();
}

// ─── Coinbase weight for the template budget ──────────────────────────────────
// The weight of a coinbase coinb1 | extranonce1 | extranonce2 | coinb2 (the
// extranonces at most kCoinbaseExtranonceBytes); segwit adds the one-item
// 32-byte witness reserved value (marker, flag, count, length, 32 bytes).
uint32_t MiningInterface::coinbase_weight(const std::string& coinb1, const std::string& coinb2,
                                          bool segwit)
{
    const uint64_t stripped = (coinb1.size() + coinb2.size()) / 2 + kCoinbaseExtranonceBytes;
    const uint64_t w = stripped * 4 + (segwit ? 2 + 1 + 1 + 32 : 0);
    return static_cast<uint32_t>(std::min<uint64_t>(w, UINT32_MAX));
}

std::optional<uint32_t> MiningInterface::coinbase_sigops(const std::string& coinb1, const std::string& coinb2)
{
    return core::coin::sigops::tx_hex_legacy_sigops(coinb1 + "0000000000000000" + coinb2);
}

std::optional<uint32_t> MiningInterface::coinbase_sigop_bound(const std::string& coinb1, const std::string& coinb2,
                                                              bool has_state_root)
{
    // Appending the root after the scriptSig's pushes leaves the ops that
    // start before it as they are, the same bound as counting it in place.
    const auto ops = core::coin::sigops::tx_hex_legacy_sigops(coinb1 + "0000000000000000" + coinb2,
                                                              has_state_root ? kCoinbaseRawScriptSigTail : 0);
    if (!ops)
        return std::nullopt;
    const uint32_t root = has_state_root ? 0u
        : static_cast<uint32_t>(kCoinbaseRawScriptSigTail * core::coin::sigops::MAX_PUBKEYS_PER_MULTISIG);
    return *ops + root;
}

void MiningInterface::note_coinbase_built(const std::string& coinb1, const std::string& coinb2,
                                          bool segwit, size_t branch_len, bool fresh_template,
                                          bool has_state_root) const
{
    const uint32_t w = coinbase_weight(coinb1, coinb2, segwit);
    // The bound over any state root; a coinbase that does not parse counts
    // as the worst case its size allows.
    const uint32_t ops = coinbase_sigop_bound(coinb1, coinb2, has_state_root).value_or(
        static_cast<uint32_t>(std::min<uint64_t>((coinb1.size() + coinb2.size()) / 2 * 20, UINT32_MAX)));
    if (fresh_template) {
        // A new template: start from its own coinbase; the per-connection
        // coinbases built on it raise the mark.
        m_coinbase_weight.store(w, std::memory_order_relaxed);
        m_coinbase_sigops.store(ops, std::memory_order_relaxed);
    } else {
        uint32_t cur = m_coinbase_weight.load(std::memory_order_relaxed);
        while (w > cur && !m_coinbase_weight.compare_exchange_weak(cur, w, std::memory_order_relaxed)) {
        }
        uint32_t cur_ops = m_coinbase_sigops.load(std::memory_order_relaxed);
        while (ops > cur_ops && !m_coinbase_sigops.compare_exchange_weak(cur_ops, ops, std::memory_order_relaxed)) {
        }
    }
    m_coinbase_sigops_known.store(true, std::memory_order_relaxed);
    // The merged blocks carry this coinbase (without witness) in their AuxPoW.
    if (m_mm_manager) {
        const uint32_t mark = m_coinbase_weight.load(std::memory_order_relaxed);
        m_mm_manager->set_parent_coinbase_shape((mark + 3) / 4, static_cast<uint32_t>(branch_len));
    }
}

uint32_t MiningInterface::coinbase_sigop_reserve() const
{
    if (m_coinbase_sigops_known.load(std::memory_order_relaxed))
        return m_coinbase_sigops.load(std::memory_order_relaxed) + kCoinbaseSigopMargin;
    // No coinbase built yet (the first template): one sigop per output the
    // cap allows (an address payee has at most one), plus a 64-byte scriptSig
    // whose every byte were CHECKMULTISIG.
    const uint64_t outputs = m_stratum_config.max_coinbase_outputs + 4;
    return static_cast<uint32_t>(std::min<uint64_t>(outputs + 64 * 20 + kCoinbaseSigopMargin, UINT32_MAX));
}

uint32_t MiningInterface::coinbase_weight_reserve() const
{
    const uint32_t last = m_coinbase_weight.load(std::memory_order_relaxed);
    if (last != 0)
        return last + kCoinbaseWeightMargin;
    // No coinbase built yet (the first template): the largest one the output
    // cap allows, each output at most 8 + 1 + 34 bytes, plus the fixed parts.
    const uint64_t outputs = m_stratum_config.max_coinbase_outputs + 4;
    const uint64_t bound = (outputs * 43 + 1000) * 4 + kCoinbaseWeightMargin;
    return static_cast<uint32_t>(std::min<uint64_t>(bound, core::coin::kLtcMaxBlockWeight));
}

// ─── Coinbase parts construction ─────────────────────────────────────────────
// Encode an integer as a minimal CScriptNum (sign-magnitude, little-endian)
// prefixed by a 1-byte push-data length. Used for BIP34 block height.
static std::string encode_height_pushdata(int height)
{
    std::ostringstream os;
    if (height == 0) {
        os << "0100";  // PUSH1 [0x00]
        return os.str();
    }
    std::vector<uint8_t> bytes;
    uint32_t v = static_cast<uint32_t>(height);
    while (v > 0) {
        bytes.push_back(static_cast<uint8_t>(v & 0xFF));
        v >>= 8;
    }
    // If MSB is set, add a 0x00 sign byte (positive)
    if (bytes.back() & 0x80)
        bytes.push_back(0x00);

    // PUSHDATA opcode = len, then the data bytes (already little-endian)
    os << std::hex << std::setfill('0') << std::setw(2) << bytes.size();
    for (uint8_t b : bytes)
        os << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>(b);
    return os.str();
}

// Encode a uint64 amount as 8 little-endian hex bytes
static std::string encode_le64(uint64_t v)
{
    std::ostringstream os;
    for (int i = 0; i < 8; ++i)
        os << std::hex << std::setfill('0') << std::setw(2)
           << static_cast<int>((v >> (i * 8)) & 0xFF);
    return os.str();
}

// Build a P2PKH output script OP_DUP OP_HASH160 <hash160> OP_EQUALVERIFY OP_CHECKSIG
// `hash160_hex` must be 40 hex chars (20 bytes).
// Returns the (length-prefixed) complete output script hex.
static std::string p2pkh_script(const std::string& hash160_hex)
{
    // 1976a914{hash160}88ac
    std::ostringstream s;
    s << "19" << "76a914" << hash160_hex << "88ac";
    return s.str();
}

/*static*/ uint256 MiningInterface::compute_the_state_root(
    const std::vector<std::pair<std::string,uint64_t>>& pplns_outputs,
    uint32_t chain_length, uint32_t block_height, uint32_t bits)
{
    // THE State Root = MerkleRoot(L-1, L0, L+1, epoch_meta)
    // L-1 and L+1 are zero placeholders until THE activates.

    // Layer 0: SHA256d of sorted PPLNS output table
    uint256 layer_0;
    {
        PackStream ps;
        for (const auto& [script, amount] : pplns_outputs)
        {
            ps << static_cast<uint64_t>(amount);
            uint8_t len = static_cast<uint8_t>(std::min(script.size() / 2, size_t(255)));
            ps << len;
        }
        auto span = ps.get_span();
        if (span.size() > 0)
            layer_0 = Hash(std::span<const unsigned char>(
                reinterpret_cast<const unsigned char*>(span.data()), span.size()));
    }

    // Epoch metadata: SHA256d(chain_length || block_height || bits)
    uint256 epoch_meta;
    {
        PackStream ps;
        ps << chain_length;
        ps << block_height;
        ps << bits;
        auto span = ps.get_span();
        epoch_meta = Hash(std::span<const unsigned char>(
            reinterpret_cast<const unsigned char*>(span.data()), span.size()));
    }

    // Layer -1 and +1: zero (placeholders)
    uint256 layer_m1; // zero
    uint256 layer_p1; // zero

    // 4-leaf Merkle tree: hash pairs, then hash the pair of pairs
    // Concatenate each pair into a 64-byte buffer and SHA256d
    auto hash_pair = [](const uint256& a, const uint256& b) -> uint256 {
        unsigned char buf[64];
        std::memcpy(buf, a.data(), 32);
        std::memcpy(buf + 32, b.data(), 32);
        return Hash(std::span<const unsigned char>(buf, 64));
    };
    uint256 left = hash_pair(layer_m1, layer_0);
    uint256 right = hash_pair(layer_p1, epoch_meta);
    return hash_pair(left, right);
}

/*static*/ std::pair<std::string, std::string>
MiningInterface::build_coinbase_parts(
    const nlohmann::json& tmpl,
    uint64_t coinbase_value,
    const std::vector<std::pair<std::string,uint64_t>>& outputs,
    bool raw_scripts,
    const std::vector<uint8_t>& mm_commitment,
    const std::string& witness_commitment_hex,
    const std::string& ref_hash_hex,
    const uint256& the_state_root,
    const std::string& coinbase_text)
{
    // P2Pool-compatible coinbase split: extranonce goes into last_txout_nonce,
    // NOT into the scriptSig.  This way:
    //   - scriptSig is fixed (no miner-variable data) → share.m_coinbase is deterministic
    //   - hash_link prefix (everything before last 44 bytes) matches generate_transaction
    //   - en1+en2 fill the 8-byte last_txout_nonce in OP_RETURN (part of hash_link suffix)
    //
    // coinb1 = everything up to and including ref_hash in the OP_RETURN output
    // coinb2 = locktime only ("00000000")
    // coinbase = coinb1 + extranonce1(4B) + extranonce2(4B) + coinb2
    //
    // The en1+en2 become the P2Pool last_txout_nonce (8 bytes).
    //
    // Output ordering (must match generate_share_transaction()):
    //   1. Segwit witness commitment (if present) — value=0
    //   2. PPLNS payout outputs (sorted by amount asc, script asc) + donation last
    //   3. OP_RETURN commitment (0x6a28 + ref_hash + last_txout_nonce) — value=0

    const int height = tmpl.value("height", 1);
    const std::string height_hex = encode_height_pushdata(height);
    const int height_bytes = static_cast<int>(height_hex.size()) / 2;

    // Dynamic tag: "/c2pool/" (default) or operator --coinbase-text
    // When operator provides text, /c2pool/ tag is replaced — c2pool is
    // always identified by the combined donation address in coinbase outputs.
    const std::string default_tag = "/c2pool/";
    const std::string& tag_text = coinbase_text.empty() ? default_tag : coinbase_text;
    static const char* HEXC = "0123456789abcdef";
    std::string tag_hex;
    tag_hex.reserve(tag_text.size() * 2);
    for (char c : tag_text) {
        uint8_t b = static_cast<uint8_t>(c);
        tag_hex += HEXC[b >> 4];
        tag_hex += HEXC[b & 0x0f];
    }
    const int tag_bytes = static_cast<int>(tag_text.size());

    // AuxPoW merged mining commitment
    std::string mm_hex;
    if (!mm_commitment.empty()) {
        static const char* HEX = "0123456789abcdef";
        mm_hex.reserve(mm_commitment.size() * 2);
        for (uint8_t b : mm_commitment) {
            mm_hex += HEX[b >> 4];
            mm_hex += HEX[b & 0x0f];
        }
    }
    const int mm_bytes = static_cast<int>(mm_commitment.size());

    // THE state root: 32 bytes embedded in scriptSig (V37 prep — zero cost)
    // Layout: [height][mm_commit]["/c2pool/"][the_state_root(32)][optional operator text]
    std::string state_root_hex;
    const int state_root_bytes = the_state_root.IsNull() ? 0 : 32;
    if (state_root_bytes > 0) {
        static const char* HEX = "0123456789abcdef";
        state_root_hex.reserve(64);
        for (int i = 0; i < 32; ++i) {
            unsigned char c = the_state_root.data()[i];
            state_root_hex += HEX[c >> 4];
            state_root_hex += HEX[c & 0x0f];
        }
    }

    // ScriptSig: height + mm_commitment + tag + state_root (NO extranonce!)
    // Each element (mm, tag) gets a 1-byte push opcode prefix (matching create_push_script)
    // state_root is raw (no push opcode, like coinbaseflags in p2pool)
    const int mm_push_overhead = (mm_bytes > 0) ? 1 : 0;
    const int tag_push_overhead = (tag_bytes > 0) ? 1 : 0;
    const int script_total = height_bytes + mm_push_overhead + mm_bytes
                           + tag_push_overhead + tag_bytes + state_root_bytes;

    // Build coinb1: entire coinbase TX up to and including ref_hash in OP_RETURN
    std::ostringstream coinb1;
    coinb1 << "01000000"   // version
           << "01"         // 1 input
           << "0000000000000000000000000000000000000000000000000000000000000000"
           << "ffffffff"   // previous index
           << std::hex << std::setfill('0') << std::setw(2) << script_total
           << height_hex;

    // scriptSig elements with push opcodes (matching p2pool's create_push_script):
    // Each datum gets its own length-prefix push opcode.
    auto emit_push = [&](std::ostringstream& os, const std::string& data_hex) {
        size_t len = data_hex.size() / 2;
        if (len > 0 && len < 76)
            os << std::hex << std::setfill('0') << std::setw(2) << len;
        os << data_hex;
    };
    if (!mm_hex.empty()) emit_push(coinb1, mm_hex);
    if (!tag_hex.empty()) emit_push(coinb1, tag_hex);
    // state_root appended raw (like p2pool's coinbaseflags)
    if (!state_root_hex.empty())
        coinb1 << state_root_hex;
    coinb1 << "ffffffff";  // sequence = 0xFFFFFFFF

    // Count outputs: [segwit?] + PPLNS + OP_RETURN
    size_t num_outputs = outputs.size();
    if (!witness_commitment_hex.empty()) ++num_outputs;
    ++num_outputs;

    // Varint-encode output count
    if (num_outputs < 0xfd)
        coinb1 << std::hex << std::setfill('0') << std::setw(2) << num_outputs;
    else
        coinb1 << "fd" << std::hex << std::setfill('0')
               << std::setw(2) << (num_outputs & 0xff)
               << std::setw(2) << ((num_outputs >> 8) & 0xff);

    // Output 1: Segwit witness commitment (FIRST, matching generate_share_transaction)
    if (!witness_commitment_hex.empty()) {
        coinb1 << encode_le64(0);   // 0 satoshis
        size_t wc_len = witness_commitment_hex.size() / 2;
        coinb1 << std::hex << std::setfill('0') << std::setw(2) << wc_len;
        coinb1 << witness_commitment_hex;
        {
            static int wc_log = 0;
            if (wc_log++ < 5)
                LOG_INFO << "[WC-COINBASE] witness_commitment(" << wc_len << ")=" << witness_commitment_hex.substr(0, 80);
        }
    }

    // Outputs 2..N: PPLNS payouts + donation (already sorted by caller)
    for (const auto& [addr, amount] : outputs) {
        coinb1 << encode_le64(amount);
        if (raw_scripts) {
            size_t script_len = addr.size() / 2;
            coinb1 << std::hex << std::setfill('0') << std::setw(2) << script_len;
            coinb1 << addr;
        } else {
            coinb1 << p2pkh_script(addr);
        }
    }

    // Output N+1: OP_RETURN commitment (LAST, matching generate_share_transaction)
    // Script = 6a(OP_RETURN) + 28(PUSH_40) + ref_hash(32) + nonce(8)
    // Total script = 42 bytes = 0x2a
    // The nonce(8) bytes are filled by en1+en2 (between coinb1 and coinb2)
    // Without a ref_hash the 32 bytes are zero: en1+en2 always need this place.
    coinb1 << encode_le64(0);   // 0 satoshis
    coinb1 << "2a";             // script length = 42
    coinb1 << "6a28";           // OP_RETURN + PUSH_40
    coinb1 << (ref_hash_hex.empty() ? std::string(64, '0') : ref_hash_hex);  // 32 bytes = 64 hex chars
    // nonce (8 bytes) = en1+en2 goes HERE (between coinb1 and coinb2)

    // coinb2 is just locktime
    std::string coinb2 = "00000000";

    return { coinb1.str(), coinb2 };
}

void MiningInterface::note_job_held(const char* why) const
{
    const auto n = m_jobs_held.fetch_add(1, std::memory_order_relaxed) + 1;
    if (n <= 5 || n % 100 == 0)
        LOG_INFO << "[build_connection_cb] job held (" << why << " unavailable: the sharechain is busy); the"
                 << " session keeps its last job and retries (" << n << " so far)";
}

MiningInterface::CoinbaseResult
MiningInterface::build_connection_coinbase(
    const uint256& prev_share_hash,
    const std::string& extranonce1_hex,
    const std::vector<unsigned char>& payout_script,
    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs) const
{
    return build_job_coinbase(prev_share_hash, extranonce1_hex, payout_script, merged_addrs,
                              core::stratum::payout_script_key(payout_script), std::nullopt, std::nullopt);
}

MiningInterface::CoinbaseResult
MiningInterface::build_connection_coinbase_for(
    const core::stratum::PayoutKey& login_key,
    const uint256& prev_share_hash,
    const std::string& extranonce1_hex,
    const std::vector<unsigned char>& payout_script,
    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
    const std::optional<uint16_t>& share_donation,
    const std::optional<double>& desired_share_difficulty) const
{
    // Sized by the login's key, the key its pseudoshares are recorded under
    // (zero for a keyless login): a fee or redistributed job is its miner's.
    // The login's "/N" goes to ref_hash_fn with it.
    return build_job_coinbase(prev_share_hash, extranonce1_hex, payout_script, merged_addrs, login_key,
                              share_donation, desired_share_difficulty);
}

MiningInterface::CoinbaseResult
MiningInterface::build_job_coinbase(
    const uint256& prev_share_hash,
    const std::string& extranonce1_hex,
    const std::vector<unsigned char>& payout_script,
    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
    const core::stratum::PayoutKey& rate_key,
    const std::optional<uint16_t>& share_donation,
    const std::optional<double>& desired_share_difficulty) const
{
    // ── Lock hierarchy: m_work_mutex (1) > sessions_mutex_ (2) > MM::m_mutex (3) ──
    //
    // This function is called from StratumSession::send_notify_work which may be
    // invoked by notify_all() after it releases sessions_mutex_.
    // Internally, ref_hash_fn needs get_local_addr_rates() (sessions_mutex_) and
    // MM needs its own m_mutex.
    //
    // Architecture: snapshot-then-compute (matches p2pool's single-threaded model).
    //   Phase 1: Snapshot all work state under m_work_mutex (brief hold)
    //   Phase 2: Gather external data WITHOUT any lock (addr_rates, MM commitment)
    //   Phase 3: Compute everything from snapshot (ref_hash, coinbase parts) — lock-free
    //   Phase 4: Brief re-lock to write back PPLNS cache + build final result

    // ── Phase 1: Snapshot work state under m_work_mutex ──
    // All reads from m_cached_* fields happen here.  The lock is released before
    // any callback that might acquire other mutexes.

    struct WorkStateSnapshot {
        std::shared_ptr<const nlohmann::json> tmpl;               // shared, one per generation
        std::shared_ptr<const std::vector<std::string>> tx_data;  // shared, one per generation
        std::vector<std::pair<std::string, uint64_t>> pplns_outputs;
        uint256 pplns_best_share;
        bool raw_scripts{false};
        std::string witness_commitment;
        uint256 witness_root;
        std::vector<uint8_t> mm_commitment;
        std::vector<CachedMergedHeaderInfo> merged_header_infos;
        bool segwit_active{false};
        std::string mweb;
        bool mweb_active{false};
        bool degraded{false};
        std::string coinbase_text;
        std::vector<unsigned char> donation_script;
        std::vector<std::string> merkle_branches;
        pplns_fn_t pplns_fn;
        ref_hash_fn_t ref_hash_fn;
        bool needs_pplns_recompute{false};
        int64_t share_version{36};
        // Pair mode (set_pair_hooks): the three hooks, and the cache key the
        // job compares with its pair once the pair is known.
        int pair_hooks{0};
        job_pair_fn_t job_pair_fn;
        pplns_job_fn_t pplns_job_fn;
        ref_hash_job_fn_t ref_hash_job_fn;
        PplnsCacheKey cache_key;
    };

    WorkStateSnapshot ws;
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (!m_work_valid || m_cached_template.is_null() || !m_cached_template_sp)
            return {};

        ws.tmpl = m_cached_template_sp;
        ws.tx_data = m_cached_tx_data;
        ws.pplns_outputs = m_cached_pplns_outputs;
        ws.pplns_best_share = m_cached_pplns_best_share;
        ws.raw_scripts = m_cached_raw_scripts;
        ws.witness_commitment = m_cached_witness_commitment;
        ws.witness_root = m_cached_witness_root;
        ws.mm_commitment = m_cached_mm_commitment;
        ws.merged_header_infos = m_last_merged_header_infos;
        ws.segwit_active = m_segwit_active;
        ws.mweb = m_cached_mweb;
        ws.mweb_active = m_cached_mweb_active;
        ws.degraded = m_work_degraded;
        ws.coinbase_text = m_coinbase_text;
        ws.donation_script = m_donation_script;
        ws.share_version = m_cached_share_version;
        ws.merkle_branches = m_cached_merkle_branches;
        ws.pplns_fn = m_pplns_fn;
        ws.ref_hash_fn = m_ref_hash_fn;
        ws.pair_hooks = pair_hook_count();
        if (ws.pair_hooks == 3) {
            // Pair mode: whether the cached split is reused is decided once
            // the job's pair is known (below), against this copy of its key.
            ws.job_pair_fn = m_job_pair_fn;
            ws.pplns_job_fn = m_pplns_job_fn;
            ws.ref_hash_job_fn = m_ref_hash_job_fn;
            ws.cache_key = pplns_cache_key();
        } else {
            // Recompute unless the cached split is the one for this prev share
            // at this template's coinbase value and bits (and this donation).
            ws.needs_pplns_recompute = !prev_share_hash.IsNull()
                && ws.pplns_fn
                && !cached_pplns_matches(prev_share_hash, ws.tmpl->value("coinbasevalue", uint64_t(0)),
                                         ws.tmpl->value("bits", std::string()), ws.donation_script);
        }
    }
    const nlohmann::json& tmpl = *ws.tmpl;  // shared and immutable: no per-session copy
    // ── m_work_mutex RELEASED ──
    // From here on, NO mutex is held. All callbacks (PPLNS, ref_hash, MM, addr_rates)
    // can freely acquire their own locks without deadlock risk.

    const bool pair_mode = (ws.pair_hooks == 3);
    if (ws.pair_hooks != 0 && !pair_mode) {
        // One or two of the three pair hooks: no job is built from a mix of
        // a pair and the per-hook versions. Held.
        const auto n = m_partial_pair_jobs.fetch_add(1, std::memory_order_relaxed) + 1;
        if (n <= 5 || n % 100 == 0)
            LOG_ERROR << "[build_connection_cb] " << ws.pair_hooks
                      << " of the 3 pair hooks set: every job is held (" << n << " so far)";
        note_job_held("pair-hooks");
        CoinbaseResult held;
        held.held = true;
        return held;
    }
    if (pair_mode ? !ws.ref_hash_job_fn : !ws.ref_hash_fn)
        return {};

    // The template's curtime: an integer above zero, else 0 (none). The
    // ref_hash timestamp, the job's pair and the job header's curtime are
    // this one value.
    const uint32_t tmpl_curtime = [&tmpl]() -> uint32_t {
        const auto it = tmpl.find("curtime");
        if (it == tmpl.end())
            return 0;
        if (it->is_number_unsigned())
            return static_cast<uint32_t>(it->get<uint64_t>());
        if (it->is_number_integer() && it->get<int64_t>() > 0)
            return static_cast<uint32_t>(it->get<int64_t>());
        return 0;
    }();
    const uint32_t timestamp = tmpl_curtime;

    // ── Pair mode: the job's one pair ──
    // Taken once, before anything of the job depends on it. No pair (the
    // sharechain is busy): held, never built with another job's pair.
    std::optional<JobSharePair> job_pair;
    if (pair_mode) {
        job_pair = ws.job_pair_fn(prev_share_hash, timestamp);
        if (!job_pair) {
            note_job_held("pair");
            CoinbaseResult held;
            held.held = true;
            return held;
        }
        ws.share_version = job_pair->share_version;
        ws.donation_script = job_pair->donation_script;
        // Recompute unless the cached split is the one for this prev share,
        // this template's coinbase value and bits, and this pair.
        ws.needs_pplns_recompute = !prev_share_hash.IsNull()
            && !ws.cache_key.matches(prev_share_hash, tmpl.value("coinbasevalue", uint64_t(0)),
                                     tmpl.value("bits", std::string()), ws.donation_script, &*job_pair);
    }

    // ── Phase 2: PPLNS recomputation (lock-free — callbacks may acquire their own locks) ──
    // CRITICAL: If frozen prev_share_hash differs from the share used for cached PPLNS,
    // recompute PPLNS from the frozen share. This ensures the coinbase amounts match
    // what generate_share_transaction will compute during verification.
    // (Matches p2pool's closure pattern: coinbase is frozen at template time.)
    static const char* HX = "0123456789abcdef";
    std::vector<std::pair<std::string, uint64_t>> recomputed_split;

    if (prev_share_hash.IsNull())
    {
        // Genesis: no PPLNS walk possible. p2pool puts 100% of subsidy to donation.
        ws.pplns_outputs.clear();
        uint64_t subsidy = tmpl.value("coinbasevalue", uint64_t(0));
        std::string donation_hex;
        for (unsigned char b : ws.donation_script) { donation_hex += HX[b >> 4]; donation_hex += HX[b & 0x0f]; }
        ws.pplns_outputs.push_back({donation_hex, subsidy});
        ws.raw_scripts = true;
        ws.pplns_best_share = prev_share_hash;
    }
    else if (ws.needs_pplns_recompute)
    {
        uint32_t nbits = 0;
        if (tmpl.contains("bits"))
            nbits = static_cast<uint32_t>(std::stoul(
                tmpl["bits"].get<std::string>(), nullptr, 16));
        uint256 block_target = chain::bits_to_target(nbits);
        uint64_t subsidy = tmpl.value("coinbasevalue", uint64_t(0));

        auto expected = pair_mode
            ? ws.pplns_job_fn(*job_pair, prev_share_hash, block_target, subsidy)
            : ws.pplns_fn(prev_share_hash, block_target, subsidy, ws.donation_script);

        if (expected.empty()) {
            // The PPLNS at this job's prev share could not be read (the tracker
            // is busy). The cached outputs are another share's (or none): a
            // coinbase from them would not match the share's generation
            // transaction, and could pay what is no PPLNS split at all. Held.
            note_job_held("pplns");
            CoinbaseResult held;
            held.held = true;
            return held;
        }
        {
            ws.pplns_outputs.clear();
            std::string donation_hex;
            for (unsigned char b : ws.donation_script) { donation_hex += HX[b >> 4]; donation_hex += HX[b & 0x0f]; }

            std::pair<std::string, uint64_t> donation_entry;
            bool found_donation = false;

            for (const auto& [script_bytes, amount] : expected) {
                uint64_t sat = static_cast<uint64_t>(amount);
                std::string hex;
                for (unsigned char b : script_bytes) { hex += HX[b >> 4]; hex += HX[b & 0x0f]; }
                if (hex == donation_hex) { donation_entry = {hex, sat}; found_donation = true; }
                else if (sat > 0) { ws.pplns_outputs.push_back({std::move(hex), sat}); }
            }
            std::sort(ws.pplns_outputs.begin(), ws.pplns_outputs.end(),
                [](const auto& a, const auto& b) {
                    if (a.second != b.second) return a.second < b.second;
                    return a.first < b.first;
                });
            if (found_donation) ws.pplns_outputs.push_back(donation_entry);
            ws.pplns_best_share = prev_share_hash;
            // Script hex, whatever the cached outputs were (none, at startup:
            // read as hash160s they would be wrapped into P2PKH garbage).
            ws.raw_scripts = true;
            // The split as computed, for the cache: the V35 finder fee below
            // is this connection's own and must not reach other jobs.
            recomputed_split = ws.pplns_outputs;
            LOG_INFO << "[build_connection_cb] PPLNS recomputed for frozen prev_share="
                     << prev_share_hash.ToString().substr(0, 16)
                     << " outputs=" << ws.pplns_outputs.size();
        }
    }

    // ── Phase 2a: V35 finder fee (per-connection adjustment) ──
    // V35 PPLNS returns 99.5% to miners + remainder to donation.
    // The finder (this connection's miner) gets subsidy/200 (0.5%) moved
    // from the donation output to their payout script.
    // Reference: p2pool data.py lines 945-948
    if (ws.share_version < 36 && !ws.pplns_outputs.empty() && !payout_script.empty())
    {
        uint64_t subsidy_for_fee = tmpl.value("coinbasevalue", uint64_t(0));
        uint64_t finder_fee = subsidy_for_fee / 200;

        if (finder_fee > 0) {
            // Build finder's script hex
            std::string finder_hex;
            finder_hex.reserve(payout_script.size() * 2);
            for (unsigned char b : payout_script) {
                finder_hex += HX[b >> 4]; finder_hex += HX[b & 0x0f];
            }

            // Subtract finder fee from donation (last entry)
            auto& donation_out = ws.pplns_outputs.back();
            uint64_t taken = std::min(donation_out.second, finder_fee);
            donation_out.second -= taken;

            // Add to finder's script (may already exist in PPLNS outputs)
            bool found_finder = false;
            for (auto& [hex, amt] : ws.pplns_outputs) {
                if (hex == finder_hex) { amt += taken; found_finder = true; break; }
            }
            if (!found_finder) {
                // Insert before donation (last entry) to maintain sort invariant
                ws.pplns_outputs.insert(ws.pplns_outputs.end() - 1, {finder_hex, taken});
            }

            // Re-sort PPLNS entries (excluding donation at the end)
            if (ws.pplns_outputs.size() > 1) {
                auto donation_save = ws.pplns_outputs.back();
                ws.pplns_outputs.pop_back();
                std::sort(ws.pplns_outputs.begin(), ws.pplns_outputs.end(),
                    [](const auto& a, const auto& b) {
                        if (a.second != b.second) return a.second < b.second;
                        return a.first < b.first;
                    });
                ws.pplns_outputs.push_back(donation_save);
            }
        }
    }

    // ── Phase 2b: MM commitment (cache read — no rebuild, no mutex contention) ──
    // DOGE blocks are pre-built by MergedMiningManager::rebuild_cached_blocks()
    // during the refresh cycle.  We just read the cached result here.
    std::vector<uint8_t> atomic_mm_commitment;
    if (m_mm_manager) {
        auto [header_infos, fresh_commit] =
            m_mm_manager->get_cached_header_infos_and_commitment();
        LOG_TRACE << "[build_cb] MM cache read, commit_size=" << fresh_commit.size()
                  << " infos=" << header_infos.size();
        atomic_mm_commitment = std::move(fresh_commit);
        ws.merged_header_infos.clear();
        ws.merged_header_infos.reserve(header_infos.size());
        // The merged payouts must be the PPLNS split at THIS job's prev share:
        // a V36 peer re-derives the merged coinbase from the share's
        // previous_share_hash and rejects the share when it differs (p2pool
        // data.py verify_merged_coinbase_commitment). A block split at
        // another best share (the best moved after the rebuild) stays out of
        // this job: no mm_data, no merged info.
        bool other_best = false;
        for (const auto& hi : header_infos)
            other_best = other_best || (!hi.payout_basis.IsNull() && hi.payout_basis != prev_share_hash);
        if (other_best) {
            atomic_mm_commitment.clear();
            header_infos.clear();
            m_merged_basis_mismatch_jobs.fetch_add(1, std::memory_order_relaxed);
        }
        for (auto& hi : header_infos) {
            CachedMergedHeaderInfo c;
            c.chain_id = hi.chain_id;
            c.coinbase_value = hi.coinbase_value;
            c.block_height = hi.block_height;
            c.block_header = std::move(hi.block_header);
            c.coinbase_merkle_branches = std::move(hi.coinbase_merkle_branches);
            c.coinbase_script = std::move(hi.coinbase_script);
            c.coinbase_hex = std::move(hi.coinbase_hex);
            c.payout_basis = hi.payout_basis;
            ws.merged_header_infos.push_back(std::move(c));
        }
    }

    // Write merged header infos so ref_hash_fn (which captures MiningInterface*)
    // reads the infos of THIS cache read, not stale ones from an earlier build.
    // m_last_merged_header_infos is mutable and only consumed by ref_hash_fn (single caller).
    // The share's merged_coinbase_info and the coinbase's mm_data come from the
    // same read: an empty read (no buildable merged block: the commitment was
    // dropped) clears the infos too. A V36 share with merged_coinbase_info but
    // no mm_data in its coinbase is invalid to peers (share_check
    // verify_merged_coinbase_commitment, p2pool data.py).
    if (m_mm_manager) {
        auto& self = const_cast<MiningInterface&>(*this);
        self.m_last_merged_header_infos = ws.merged_header_infos;
    }

    // ── Phase 3: Pure computation from snapshot (NO locks held) ──
    LOG_TRACE << "[build_cb] Phase 3: building coinbase from snapshot...";

    const int height = tmpl.value("height", 1);
    std::string height_hex = encode_height_pushdata(height);

    static const char* HEX = "0123456789abcdef";
    const std::string default_tag2 = "/c2pool/";
    const std::string& tag_src = ws.coinbase_text.empty() ? default_tag2 : ws.coinbase_text;
    std::string tag_hex;
    for (char c : tag_src) {
        uint8_t b = static_cast<uint8_t>(c);
        tag_hex += HEX[b >> 4];
        tag_hex += HEX[b & 0x0f];
    }

    // With a merged-mining manager wired, its cache read is the only source:
    // the commitment refresh_work cached may be one the manager has since
    // dropped (and the infos read above would not match it).
    const auto& mm_for_scriptsig = m_mm_manager ? atomic_mm_commitment : ws.mm_commitment;

    std::string mm_hex;
    for (uint8_t b : mm_for_scriptsig) {
        mm_hex += HEX[b >> 4];
        mm_hex += HEX[b & 0x0f];
    }

    // THE state root
    std::string state_root_hex;
    {
        uint32_t tmpl_height = tmpl.value("height", uint32_t(0));
        uint32_t tmpl_bits = 0;
        if (tmpl.contains("bits"))
            tmpl_bits = static_cast<uint32_t>(std::stoul(
                tmpl["bits"].get<std::string>(), nullptr, 16));
        uint256 the_root = compute_the_state_root(
            ws.pplns_outputs,
            static_cast<uint32_t>(ws.pplns_outputs.size()),
            tmpl_height, tmpl_bits);
        if (!the_root.IsNull()) {
            state_root_hex.reserve(64);
            for (int i = 0; i < 32; ++i) {
                unsigned char c = the_root.data()[i];
                state_root_hex += HEX[c >> 4];
                state_root_hex += HEX[c & 0x0f];
            }
        }
    }

    // ScriptSig
    auto push_prefix = [&](const std::string& data_hex) -> std::string {
        size_t len = data_hex.size() / 2;
        if (len == 0) return "";
        char buf[3];
        snprintf(buf, sizeof(buf), "%02x", static_cast<unsigned>(len));
        return std::string(buf) + data_hex;
    };
    std::string scriptsig_hex = height_hex;
    if (!mm_hex.empty()) scriptsig_hex += push_prefix(mm_hex);
    if (!tag_hex.empty()) scriptsig_hex += push_prefix(tag_hex);
    scriptsig_hex += state_root_hex;

    std::vector<unsigned char> scriptsig_bytes;
    scriptsig_bytes.reserve(scriptsig_hex.size() / 2);
    for (size_t i = 0; i + 1 < scriptsig_hex.size(); i += 2)
        scriptsig_bytes.push_back(static_cast<unsigned char>(
            std::stoul(scriptsig_hex.substr(i, 2), nullptr, 16)));

    LOG_TRACE << "[build_cb] scriptsig built, len=" << scriptsig_hex.size()/2;

    uint64_t subsidy = tmpl.value("coinbasevalue", uint64_t(0));
    uint32_t bits = 0;
    if (tmpl.contains("bits"))
        bits = static_cast<uint32_t>(std::stoul(
            tmpl["bits"].get<std::string>(), nullptr, 16));
    std::vector<uint256> branches_u256;
    branches_u256.reserve(ws.merkle_branches.size());
    for (const auto& hex : ws.merkle_branches) {
        uint256 h;
        auto bytes = ParseHex(hex);
        if (bytes.size() == 32)
            memcpy(h.begin(), bytes.data(), 32);
        branches_u256.push_back(h);
    }

    LOG_TRACE << "[build_cb] calling ref_hash_fn (lock-free)...";
    // The witness_root for a block with only a coinbase tx is 0x00..00 (the
    // coinbase wtxid).  This is a VALID root — p2pool uses it to compute the
    // witness commitment.  Never recompute just because IsNull() — the zero
    // hash is correct when template has no non-coinbase transactions.
    // Only recompute when witness_commitment indicates segwit is needed but
    // witness_root was genuinely never set (witness_commitment also empty).
    uint256 effective_witness_root = ws.witness_root;
    bool witness_root_set = !ws.witness_commitment.empty();  // commitment computed → root is valid
    if (!witness_root_set && ws.segwit_active && tmpl.contains("transactions")) {
        std::vector<uint256> wtxids;
        wtxids.push_back(uint256());  // coinbase wtxid = 0
        for (auto& tx : tmpl["transactions"]) {
            uint256 wtxid;
            if (tx.is_object() && tx.contains("hash"))
                wtxid.SetHex(tx["hash"].get<std::string>());
            else if (tx.is_object() && tx.contains("txid"))
                wtxid.SetHex(tx["txid"].get<std::string>());
            wtxids.push_back(wtxid);
        }
        effective_witness_root = compute_witness_merkle_root(std::move(wtxids));
        witness_root_set = true;
        LOG_INFO << "[build_cb] witness_root computed from "
                 << tmpl["transactions"].size() << " txs: "
                 << effective_witness_root.GetHex();
    }
    auto rhr = pair_mode
        ? ws.ref_hash_job_fn(
            *job_pair, prev_share_hash,
            scriptsig_bytes, payout_script, rate_key, subsidy, bits, timestamp,
            ws.segwit_active, ws.witness_commitment, effective_witness_root,
            merged_addrs, branches_u256, share_donation, desired_share_difficulty)
        : ws.ref_hash_fn(
            prev_share_hash,
            scriptsig_bytes, payout_script, rate_key, subsidy, bits, timestamp,
            ws.segwit_active, ws.witness_commitment, effective_witness_root,
            merged_addrs, branches_u256, share_donation, desired_share_difficulty);
    LOG_TRACE << "[build_cb] ref_hash_fn returned, bits=" << std::hex << rhr.bits << std::dec;
    if (rhr.ref_hash.IsNull()) {
        // No ref_hash (the tracker is busy): every share of a coinbase
        // committing to a null ref_hash is invalid. Held.
        note_job_held("ref_hash");
        CoinbaseResult held;
        held.held = true;
        return held;
    }

    // Build ref_hash hex
    std::string ref_hash_hex;
    {
        auto ref_chars = rhr.ref_hash.GetChars();
        for (unsigned char b : ref_chars) {
            ref_hash_hex += HEX[b >> 4];
            ref_hash_hex += HEX[b & 0x0f];
        }
    }

    // THE state root for coinbase parts
    uint32_t tmpl_height = tmpl.value("height", uint32_t(0));
    uint32_t tmpl_bits = 0;
    {
        auto bits_str = tmpl.value("bits", std::string(""));
        if (bits_str.size() == 8)
            tmpl_bits = static_cast<uint32_t>(std::stoul(bits_str, nullptr, 16));
    }
    uint256 the_root = compute_the_state_root(
        ws.pplns_outputs,
        static_cast<uint32_t>(ws.pplns_outputs.size()),
        tmpl_height, tmpl_bits);

    const auto& mm_commitment_fresh = mm_for_scriptsig;

    LOG_INFO << "[build_connection_cb] PPLNS for frozen prev_share="
             << prev_share_hash.GetHex().substr(0, 16) << " outputs=" << ws.pplns_outputs.size();
    {
        uint64_t pplns_total = 0;
        for (auto& [script_hex, amt] : ws.pplns_outputs) {
            pplns_total += amt;
            LOG_DEBUG_DIAG << "[PPLNS-OUT] script=" << script_hex.substr(0, 40) << " amount=" << amt;
        }
        LOG_INFO << "[build_connection_cb] subsidy=" << subsidy
                 << " pplns_total=" << pplns_total
                 << " diff=" << (int64_t(subsidy) - int64_t(pplns_total));
    }

    LOG_TRACE << "[build_cb] calling build_coinbase_parts...";
    auto [cb1, cb2] = build_coinbase_parts(
        tmpl,
        subsidy,
        ws.pplns_outputs,
        ws.raw_scripts,
        mm_commitment_fresh,
        ws.witness_commitment,
        ref_hash_hex,
        the_root,
        ws.coinbase_text);
    LOG_TRACE << "[build_cb] coinbase_parts built, cb1_len=" << cb1.size();
    note_coinbase_built(cb1, cb2, ws.segwit_active, ws.merkle_branches.size(), /*fresh_template=*/false,
                        /*has_state_root=*/!the_root.IsNull());

    // ── Phase 4: Write back updated PPLNS cache ──
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        auto& self = const_cast<MiningInterface&>(*this);
        // Only a split recomputed for this job's prev share is cached (a valid
        // one: an empty recompute was held above), keyed by what it was
        // computed for: the prev share, this template's coinbase value and
        // bits, the donation script, and in pair mode the job's pair.
        const uint64_t value = tmpl.value("coinbasevalue", uint64_t(0));
        const std::string bits_str = tmpl.value("bits", std::string());
        const JobSharePair* key_pair = job_pair ? &*job_pair : nullptr;
        if (ws.needs_pplns_recompute && ws.pplns_best_share == prev_share_hash && !recomputed_split.empty()
            && !self.cached_pplns_matches(prev_share_hash, value, bits_str, ws.donation_script, key_pair)) {
            self.note_pplns_payees(recomputed_split);
            self.m_cached_pplns_outputs = std::move(recomputed_split);
            self.m_cached_pplns_best_share = ws.pplns_best_share;
            self.m_cached_raw_scripts = ws.raw_scripts;
            self.m_cached_pplns_valid = true;
            self.m_cached_pplns_value = value;
            self.m_cached_pplns_bits = bits_str;
            self.m_cached_pplns_donation = ws.donation_script;
            self.m_cached_pplns_pair = job_pair;
        }
    }

    WorkSnapshot snap;
    snap.segwit_active = ws.segwit_active;
    snap.mweb = ws.mweb;
    snap.mweb_active = ws.mweb_active;
    snap.degraded = ws.degraded;
    snap.subsidy = subsidy;
    snap.witness_commitment_hex = ws.witness_commitment;
    snap.witness_root = effective_witness_root;
    snap.frozen_ref = rhr;
    // Freeze block body data atomically — prevents merkle root mismatch
    // when refresh_work() updates the template between separate reads.
    snap.merkle_branches = ws.merkle_branches;
    // The generation's shared tx hex: every job of every session built on
    // this template points at the same vector.
    snap.tx_data = ws.tx_data;
    // The header this coinbase belongs to, from the same frozen template
    // (tmpl is ws.tmpl, the one the coinbase's height and the ref_hash's bits
    // and timestamp were read from; WorkSnapshot::has_header: the session
    // issues them as one job). Only a template naming a non-zero parent,
    // non-zero bits and a height; else none, and a job under
    // require_job_snapshot is held. A field of another type reads as absent.
    {
        const auto str = [&tmpl](const char* key) {
            const auto it = tmpl.find(key);
            return it != tmpl.end() && it->is_string() ? it->get<std::string>() : std::string();
        };
        const std::string prev_hex = str("previousblockhash");
        const std::string bits_hex = str("bits");
        const auto height_it = tmpl.find("height");
        const auto version_it = tmpl.find("version");
        const bool prev_ok = !prev_hex.empty() && prev_hex.find_first_not_of('0') != std::string::npos;
        const bool bits_ok = !bits_hex.empty() && bits_hex.find_first_not_of('0') != std::string::npos;
        const bool height_ok = height_it != tmpl.end() && height_it->is_number_integer()
                               && height_it->get<int64_t>() > 0;
        if (prev_ok && bits_ok && height_ok) {
            snap.has_header = true;
            snap.gbt_prevhash = prev_hex;
            snap.header_version = version_it != tmpl.end() && version_it->is_number_integer()
                                      ? static_cast<uint32_t>(version_it->get<int64_t>())
                                      : 0x20000000u;
            snap.block_nbits_hex = bits_hex;
            snap.curtime = tmpl_curtime;
            snap.height = static_cast<uint32_t>(height_it->get<int64_t>());
        }
    }
    return {std::move(cb1), std::move(cb2), std::move(snap)};
}

// base58check_to_hash160 moved to address_utils.cpp

void MiningInterface::refresh_work()
{
    if (!m_coin_node) return;

    // Serialize refresh_work calls — two concurrent threads (e.g. embedded LTC
    // header callback + stratum submit) hitting build_coinbase_parts() in parallel
    // causes heap corruption ("corrupted size vs. prev_size in fastbins").
    static std::mutex s_refresh_mutex;
    std::unique_lock<std::mutex> refresh_lock(s_refresh_mutex, std::try_to_lock);
    if (!refresh_lock.owns_lock()) return;  // another refresh in progress, skip

    try {
        // P2 WorkView seam: the concrete coin node makes the embedded-vs-RPC
        // decision internally, retains the full per-coin WorkData coin-side
        // (work.set), and returns only the agnostic slice (m_data/m_hashes/m_latency).
        auto wd = m_coin_node->get_work_view();

        // MWEB ingress guard (Litecoin): a template whose MWEB half is missing
        // or orphaned can only yield blocks litecoind rejects ("mweb-missing").
        // With a valid template cached: HOLD — return and keep it. Never throw
        // from here: the catch below would clear m_work_valid, which zeroes
        // share difficulty for every submit until the next good template.
        // With none (cold/warm start before the first MWEB state, or a cached
        // template that is itself degraded): serve this one DEGRADED, so
        // shares and merged mining work. Block assembly runs the same check
        // on the frozen job and refuses every LTC block from it.
        //
        // The same HOLD answers the template-tx check (Litecoin): a template
        // whose transactions can only yield a block litecoind rejects. A
        // template the coin node marked refused is counted under its code.
        bool degraded = false;
        std::optional<std::string> why = core::coin::check_template_shape(wd.m_data);
        {
            const uint32_t tmpl_height = wd.m_data.is_object() && wd.m_data.contains("height")
                                             && wd.m_data["height"].is_number_integer()
                ? static_cast<uint32_t>(wd.m_data["height"].get<int64_t>()) : 0;
            if (auto code = core::coin::template_refusal_code(wd.m_data))
                note_template_tx_refusal(*code, tmpl_height, 0, "", "refused by the coin node", true);
            // Served, valid, but without the pool's txs (the embedded LTC
            // builder's empty template on the tip, #2136): counted by code.
            if (auto code = core::coin::template_degraded_code(wd.m_data)) {
                std::lock_guard<std::mutex> lk(m_template_tx_mutex);
                ++m_template_degraded_by_code[*code];
            }
            if (!why && m_blockchain == Blockchain::LITECOIN) {
                try {
                    size_t outliers = 0;
                    auto r = core::coin::check_template_txs(wd.m_data, &outliers);
                    if (r) {
                        const bool strict = m_template_tx_check_strict.load(std::memory_order_relaxed);
                        note_template_tx_refusal(r->code, tmpl_height, r->index, r->txid, r->detail, strict);
                        if (strict)
                            why = "template tx " + std::to_string(r->index) + " " + r->code
                                + " (" + r->detail + ")";
                    }
                    if (outliers > 0) {
                        m_template_fee_outliers.fetch_add(1, std::memory_order_relaxed);
                        LOG_WARNING << "[MWEB] template-fee-outlier: " << outliers
                                    << " tx(s) with a fee above " << core::coin::kTemplateFeeOutlierSat
                                    << " sat in the template for height " << tmpl_height;
                    }
                } catch (const std::exception& e) {
                    LOG_WARNING << "[MWEB] template-tx check failed to run: " << e.what();
                }
            }
        }
        if (why) {
            if (m_work_valid && !m_work_degraded) {
                note_mweb_template_refusal(*why);
                // Keep the DOGE blocks' PPLNS current while holding: new jobs
                // on the held template read the merged commitment fresh.
                if (m_mm_manager && m_mm_manager->is_pplns_dirty())
                    m_mm_manager->rebuild_cached_blocks();
                return;
            }
            note_mweb_degraded_template(*why);
            degraded = true;
        } else {
            note_mweb_template_accepted();
        }
        const bool mweb_active = core::coin::template_rules_have_mweb(wd.m_data);

        // Collect tx hashes from WorkData
        std::vector<std::string> tx_hashes_hex;
        for (const auto& h : wd.m_hashes)
            tx_hashes_hex.push_back(h.GetHex());

        // Compute Stratum merkle branches from those hashes
        auto merkle_branches = compute_merkle_branches(tx_hashes_hex);

        // Build coinbase parts with properly split payout outputs
        uint64_t coinbase_value = wd.m_data.value("coinbasevalue", uint64_t(5000000000));
        std::pair<std::string,std::string> cb_parts;
        bool segwit_active = false;

        // Cached PPLNS data for per-connection coinbase generation
        std::vector<std::pair<std::string,uint64_t>> pplns_outputs;
        bool pplns_raw_scripts = false;
        std::string witness_commitment;
        uint256 witness_root;
        std::vector<uint8_t> mm_commitment;
        bool pplns_valid = false;   // a real split (never a burn output)
        uint256 pplns_best;         // the best share it was computed for
        std::vector<unsigned char> pplns_donation;   // and the donation script
        // Pair mode: this refresh's pair (none: the step found the sharechain
        // busy), and the pair the split is for.
        std::optional<JobSharePair> refresh_pair;
        std::optional<JobSharePair> pplns_pair;

        try {
            // V36 PPLNS path: use share-tracker proportional payouts directly
            // IMPORTANT: Use m_best_share_hash_fn() here for the PPLNS computation AND
            // cache it so build_connection_coinbase can verify consistency with frozen_prev_share.
            // If they diverge, build_connection_coinbase will recompute PPLNS from frozen_prev_share.
            // The PPLNS split the global coinbase pays, and the (best share,
            // outputs) pair build_connection_coinbase reuses for jobs on that
            // share. NEVER a burn output: when the split cannot be computed
            // (pplns_fn returns nothing — the tracker try-lock failed), the
            // last valid split for the SAME best share is reused, else nothing
            // is cached as valid (jobs recompute or are held) and the global
            // coinbase is not built.
            const int pair_hooks = pair_hook_count();
            const bool pair_mode = (pair_hooks == 3);
            if (pair_hooks != 0 && !pair_mode) {
                // One or two of the three pair hooks: no split (jobs are held).
                const auto n = m_partial_pair_refreshes.fetch_add(1, std::memory_order_relaxed) + 1;
                if (n <= 5 || n % 100 == 0)
                    LOG_ERROR << "[Pool] refresh_work: " << pair_hooks
                              << " of the 3 pair hooks set: no PPLNS split (" << n << " so far)";
            } else if ((pair_mode || m_pplns_fn) && m_best_share_hash_fn) {
                auto best = m_best_share_hash_fn();
                pplns_best = best;
                uint32_t nbits = std::stoul(
                    wd.m_data.value("bits", "1d00ffff"), nullptr, 16);
                uint256 block_target = chain::bits_to_target(nbits);

                // Called for a null best share too: a solo / custodial split
                // ignores it, and a pool's split of an empty sharechain is the
                // whole subsidy to the donation script (p2pool's genesis rule).
                std::map<std::vector<unsigned char>, double> expected;
                std::vector<unsigned char> donation_script;
                if (pair_mode) {
                    // This refresh's pair, at the best share and the clock.
                    // No pair (the sharechain is busy): no split computed; the
                    // cached one is reused only for the pair it was computed
                    // for, the last pair a refresh took.
                    refresh_pair = m_job_pair_fn(best, static_cast<uint32_t>(std::time(nullptr)));
                    if (refresh_pair) {
                        donation_script = refresh_pair->donation_script;
                        expected = m_pplns_job_fn(*refresh_pair, best, block_target, coinbase_value);
                    } else {
                        std::lock_guard<std::mutex> lock(m_work_mutex);
                        donation_script = m_donation_script;
                    }
                } else {
                    expected = m_pplns_fn(best, block_target, coinbase_value, m_donation_script);
                    // (the LTC hook sets the donation script of the share
                    // version it computed for)
                    donation_script = m_donation_script;
                }
                pplns_donation = donation_script;
                LOG_INFO << "[Pool] refresh_work: PPLNS active, best_share="
                         << (best.IsNull() ? std::string("null") : best.GetHex())
                         << " donation_script_len=" << donation_script.size();

                // Debug: log PPLNS distribution
                {
                    static int pplns_log = 0;
                    if (pplns_log++ % 60 == 0) { // every ~5 min (60 * 5s interval)
                        LOG_INFO << "[PPLNS] " << expected.size() << " addrs, subsidy=" << coinbase_value;
                        for (const auto& [script, amount] : expected) {
                            uint64_t sat = static_cast<uint64_t>(amount);
                            LOG_INFO << "[PPLNS]   script(" << script.size() << ")="
                                     << (script.size() > 4 ? HexStr(std::span<const unsigned char>(
                                         reinterpret_cast<const unsigned char*>(script.data()),
                                         std::min(script.size(), size_t(10)))) : "?")
                                     << "... amount=" << sat;
                        }
                    }
                }

                if (!expected.empty()) {
                    static const char* HEX = "0123456789abcdef";

                    // Convert donation script to hex for identification
                    std::string donation_script_hex;
                    for (unsigned char b : donation_script) {
                        donation_script_hex += HEX[b >> 4];
                        donation_script_hex += HEX[b & 0x0f];
                    }

                    // Separate PPLNS outputs from donation output
                    std::pair<std::string, uint64_t> donation_entry;
                    bool found_donation = false;

                    for (const auto& [script_bytes, amount] : expected) {
                        uint64_t sat = static_cast<uint64_t>(amount);
                        std::string hex;
                        hex.reserve(script_bytes.size() * 2);
                        for (unsigned char b : script_bytes) {
                            hex += HEX[b >> 4];
                            hex += HEX[b & 0x0f];
                        }
                        if (hex == donation_script_hex) {
                            donation_entry = {hex, sat};
                            found_donation = true;
                        } else {
                            if (sat == 0) continue; // Only skip zero-value PPLNS outputs
                            pplns_outputs.push_back({std::move(hex), sat});
                        }
                    }

                    // Sort PPLNS by (amount ascending, script ascending)
                    // matching Python's sorted(dests, key=lambda a: (amounts[a], a))[-4000:]
                    std::sort(pplns_outputs.begin(), pplns_outputs.end(),
                        [](const auto& a, const auto& b) {
                            if (a.second != b.second) return a.second < b.second;
                            return a.first < b.first;
                        });
                    const size_t MAX_PPLNS = m_stratum_config.max_coinbase_outputs;
                    if (pplns_outputs.size() > MAX_PPLNS)
                        pplns_outputs.erase(pplns_outputs.begin(),
                                            pplns_outputs.end() - MAX_PPLNS);

                    // Donation output LAST among value outputs
                    // (matches Python's generate_transaction: payouts + [donation] + OP_RETURN)
                    if (found_donation)
                        pplns_outputs.push_back(donation_entry);

                    pplns_raw_scripts = true;
                    LOG_INFO << "[Pool] refresh_work: V"
                             << (refresh_pair ? refresh_pair->share_version : m_cached_share_version)
                             << " PPLNS coinbase with "
                             << pplns_outputs.size() << " outputs (donation_last="
                             << found_donation << ")";
                }

                if (!pplns_outputs.empty()) {
                    pplns_valid = true;
                    pplns_pair = refresh_pair;
                } else if (best.IsNull()) {
                    // An empty sharechain and no split (the tracker busy at
                    // startup): p2pool's genesis rule, the whole subsidy to
                    // the donation script (as build_connection_coinbase does).
                    static const char* HEX = "0123456789abcdef";
                    std::string donation_hex;
                    for (unsigned char b : donation_script) {
                        donation_hex += HEX[b >> 4];
                        donation_hex += HEX[b & 0x0f];
                    }
                    if (!donation_hex.empty() && (!pair_mode || refresh_pair)) {
                        pplns_outputs.push_back({donation_hex, coinbase_value});
                        pplns_raw_scripts = true;
                        pplns_valid = true;
                        pplns_pair = refresh_pair;
                    }
                } else {
                    // The tracker is busy: reuse the last valid split when it is
                    // for this same best share at this template's coinbase
                    // value and bits; else no valid split now (its amounts
                    // would not add up to this template's value).
                    // In pair mode: for this refresh's pair, or with no pair
                    // the last pair a refresh took (none: no reuse).
                    std::lock_guard<std::mutex> lock(m_work_mutex);
                    const std::optional<JobSharePair> key_pair = refresh_pair ? refresh_pair : m_refresh_pair;
                    if ((!pair_mode || key_pair)
                        && cached_pplns_matches(best, coinbase_value, wd.m_data.value("bits", std::string()),
                                                donation_script, pair_mode ? &*key_pair : nullptr)
                        && !m_cached_pplns_outputs.empty()) {
                        pplns_outputs = m_cached_pplns_outputs;
                        pplns_raw_scripts = m_cached_raw_scripts;
                        pplns_valid = true;
                        pplns_pair = key_pair;
                    }
                }
            }

            if (!pplns_valid) {
                const auto n = m_refresh_without_pplns.fetch_add(1, std::memory_order_relaxed) + 1;
                if (n <= 10 || n % 100 == 0)
                    LOG_WARNING << "[PPLNS-UNAVAILABLE] no PPLNS split for the global coinbase (has_pplns_fn="
                                << static_cast<bool>(m_pplns_fn) << " has_best_fn="
                                << static_cast<bool>(m_best_share_hash_fn) << " best="
                                << (pplns_best.IsNull() ? std::string("null") : pplns_best.GetHex().substr(0, 16))
                                << "): no global coinbase this refresh, stratum jobs recompute or are held (#"
                                << n << ")";
            }

            // Get merged mining commitment if an MM manager is wired.
            // Only rebuild when PPLNS weights changed (new best_share).
            // DOGE template changes are handled by refresh_aux_work() poll.
            // LTC-only tip changes don't affect the DOGE block at all.
            if (m_mm_manager) {
                if (m_mm_manager->is_pplns_dirty())
                    m_mm_manager->rebuild_cached_blocks();
                mm_commitment = m_mm_manager->get_auxpow_commitment();
            }

            // BIP141: compute P2Pool witness commitment from template transactions
            if (wd.m_data.contains("rules")) {
                auto rules = wd.m_data["rules"].get<std::vector<std::string>>();
                segwit_active = std::any_of(rules.begin(), rules.end(),
                    [](const auto& r) { return r == "segwit" || r == "!segwit"; });
            }
            LOG_INFO << "[Pool] segwit_active=" << segwit_active
                     << " rules=" << (wd.m_data.contains("rules") ? wd.m_data["rules"].dump() : "none");
            if (segwit_active && wd.m_data.contains("transactions")) {
                // Compute raw wtxid merkle root from block template transactions
                std::vector<uint256> wtxids;
                uint256 zero;  // coinbase wtxid = 0x00
                wtxids.push_back(zero);
                for (auto& tx : wd.m_data["transactions"]) {
                    uint256 wtxid;
                    if (tx.is_object() && tx.contains("hash"))
                        wtxid.SetHex(tx["hash"].get<std::string>());
                    else if (tx.is_object() && tx.contains("txid"))
                        wtxid.SetHex(tx["txid"].get<std::string>());
                    wtxids.push_back(wtxid);
                }
                witness_root = compute_witness_merkle_root(std::move(wtxids));
                // P2Pool commitment: SHA256d(witness_root || '[Pool]'*4)
                witness_commitment = compute_p2pool_witness_commitment_hex(witness_root);
            }

            // Build fallback coinbase (zero ref_hash, for non-p2pool or initial work)
            // — only from a valid split (never a burn output).
            if (pplns_valid)
                cb_parts = build_coinbase_parts(wd.m_data, coinbase_value, pplns_outputs,
                                                pplns_raw_scripts, mm_commitment, witness_commitment,
                                                {}, uint256(), m_coinbase_text);
        } catch (const std::exception& e) {
            LOG_WARNING << "refresh_work: coinbase build failed: " << e.what();
            // No global coinbase rather than a placeholder that pays no one.
            cb_parts = {};
        }

        // No global coinbase this refresh (no valid split): keep the last
        // real coinbase's weight and sigops as the reserve; an empty one
        // would reset it to nothing while the jobs' coinbases are full size.
        if (!cb_parts.first.empty())
            note_coinbase_built(cb_parts.first, cb_parts.second, segwit_active, merkle_branches.size(),
                                /*fresh_template=*/true, /*has_state_root=*/false);

        // Compute THE state root for sharechain anchoring (both LTC and merged coinbases)
        uint32_t tmpl_h = wd.m_data.value("height", 0);
        uint32_t tmpl_b = 0;
        {
            auto bs = wd.m_data.value("bits", std::string(""));
            if (bs.size() == 8) tmpl_b = static_cast<uint32_t>(std::stoul(bs, nullptr, 16));
        }
        auto the_root = compute_the_state_root(pplns_outputs,
            static_cast<uint32_t>(pplns_outputs.size()), tmpl_h, tmpl_b);

        // The tx hex every job of this generation shares, the template the
        // connections' coinbases read, and what the template commits to.
        auto tx_data = std::make_shared<std::vector<std::string>>();
        if (wd.m_data.contains("transactions") && wd.m_data["transactions"].is_array()) {
            tx_data->reserve(wd.m_data["transactions"].size());
            for (const auto& tx : wd.m_data["transactions"])
                if (tx.is_object() && tx.contains("data") && tx["data"].is_string())
                    tx_data->push_back(tx["data"].get<std::string>());
        }
        auto template_sp = std::make_shared<const nlohmann::json>(wd.m_data);
        uint256 content_key;
        {
            std::string k;
            for (const char* f : {"previousblockhash", "version", "bits", "coinbasevalue", "height", "mweb",
                                  core::coin::kTemplateDegradedKey, core::coin::kTemplateRefusalKey}) {
                k += f;
                k += '=';
                if (wd.m_data.contains(f))
                    k += wd.m_data[f].dump();
                k += ';';
            }
            k += degraded ? "D;" : "-;";
            for (const auto& h : wd.m_hashes)
                k.append(reinterpret_cast<const char*>(h.data()), 32);
            content_key = Hash(std::span<const unsigned char>(
                reinterpret_cast<const unsigned char*>(k.data()), k.size()));
        }

        // Commit to cache under mutex
        std::lock_guard<std::mutex> lock(m_work_mutex);
        m_cached_template         = wd.m_data;
        m_cached_template_sp      = std::move(template_sp);
        m_cached_tx_data          = std::move(tx_data);
        if (content_key != m_template_content_key) {
            m_template_content_key = content_key;
            ++m_template_content_seq;
        }
        m_cached_merkle_branches  = std::move(merkle_branches);
        m_cached_coinb1           = std::move(cb_parts.first);
        m_cached_coinb2           = std::move(cb_parts.second);
        m_segwit_active           = segwit_active;
        if (pplns_valid) {
            m_cached_pplns_outputs    = std::move(pplns_outputs);
            m_cached_raw_scripts      = pplns_raw_scripts;
            m_cached_pplns_best_share = pplns_best;
            m_cached_pplns_valid      = true;
            m_cached_pplns_value      = coinbase_value;
            m_cached_pplns_bits       = wd.m_data.value("bits", std::string());
            m_cached_pplns_donation   = pplns_donation;
            m_cached_pplns_pair       = pplns_pair;
        } else {
            // No valid split for this best share and template: the cached
            // pair is another share's or another template's; jobs must not
            // reuse it (they recompute, or are held).
            m_cached_pplns_valid = false;
        }
        if (refresh_pair) {
            // Pair mode: refresh_work is the one writer of the node's
            // donation script and share version (after start-up), from the
            // pair it took.
            m_donation_script      = refresh_pair->donation_script;
            m_cached_share_version = refresh_pair->share_version;
            m_refresh_pair         = refresh_pair;
        }
        m_cached_witness_commitment = std::move(witness_commitment);
        m_cached_witness_root       = witness_root;
        m_cached_mm_commitment    = std::move(mm_commitment);
        m_cached_the_state_root   = the_root;
        m_cached_sharechain_height = tmpl_h;
        m_cached_miner_count       = static_cast<uint16_t>(m_cached_pplns_outputs.size());
        m_cached_mweb             = wd.m_data.contains("mweb")
                                  ? wd.m_data["mweb"].get<std::string>() : "";
        m_cached_mweb_active      = mweb_active;
        m_work_degraded           = degraded;
        m_work_valid              = true;
        ++m_work_generation;
        m_last_work_update_time   = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();

        m_last_work_latency.store(static_cast<double>(wd.m_latency), std::memory_order_relaxed);
        LOG_INFO << "[LTC] refresh_work: height=" << wd.m_data.value("height", 0)
                 << " txs=" << wd.m_hashes.size()
                 << " latency=" << wd.m_latency << "ms"
                 << " merkle_branches=" << m_cached_merkle_branches.size();

        // Push real network difficulty to external consumers (AdjustmentEngine)
        if (m_on_network_difficulty_fn) {
            try {
                uint32_t nbits_val = std::stoul(
                    wd.m_data.value("bits", "1d00ffff"), nullptr, 16);
                double net_diff = chain::target_to_difficulty(
                    chain::bits_to_target(nbits_val));
                if (net_diff > 0) {
                    m_on_network_difficulty_fn(net_diff);
                    m_network_difficulty.store(net_diff, std::memory_order_relaxed);
                    add_netdiff_sample(net_diff, "block");
                }
            } catch (...) {}
        } else {
            // Even without callback, store network difficulty for API endpoints
            try {
                uint32_t nbits_val = std::stoul(
                    wd.m_data.value("bits", "1d00ffff"), nullptr, 16);
                double net_diff = chain::target_to_difficulty(
                    chain::bits_to_target(nbits_val));
                if (net_diff > 0) {
                    m_network_difficulty.store(net_diff, std::memory_order_relaxed);
                    add_netdiff_sample(net_diff, "block");
                }
            } catch (...) {}
        }
    } catch (const std::exception& e) {
        LOG_WARNING << "refresh_work failed: " << e.what();
        m_work_valid = false;
    }
}

void MiningInterface::note_mweb_template_refusal(const std::string& why)
{
    const uint64_t n = m_mweb_template_refusals.fetch_add(1, std::memory_order_relaxed) + 1;
    const int64_t now_ms = std::max<int64_t>(1,
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    int64_t expected = 0;
    if (m_mweb_hold_since_ms.compare_exchange_strong(expected, now_ms)) {
        // First refusal of this window: the one ERROR line.
        LOG_ERROR << "[MWEB] Template REFUSED at ingress: " << why
                  << " — HOLD: miners keep working on the previous template until a"
                  << " template that passes the ingress checks arrives. Shares,"
                  << " PPLNS and merged mining continue; an LTC block found meanwhile"
                  << " builds on the previous tip.";
    } else {
        LOG_DEBUG_COIND << "[MWEB] Template refused at ingress (HOLD, refusal #" << n << "): " << why;
    }
}

void MiningInterface::note_mweb_degraded_template(const std::string& why)
{
    m_mweb_template_refusals.fetch_add(1, std::memory_order_relaxed);
    // A HOLD whose held template was lost (work invalidated meanwhile) ends
    // here: nothing is held any more, so stop the HOLD banner, the HOLD
    // stale marking and the HOLD clock.
    close_mweb_hold_window("work degraded");
    if (!m_work_degraded) {
        LOG_WARNING << "[MWEB] DEGRADED start: no valid template to hold (" << why << ")."
                    << " Serving this template so shares and merged mining work; block"
                    << " assembly refuses every LTC block from it until MWEB state for"
                    << " the tip arrives.";
    } else {
        LOG_DEBUG_COIND << "[MWEB] Degraded template replaced by a newer degraded one: " << why;
    }
}

void MiningInterface::note_template_tx_refusal(const std::string& code, uint32_t height, size_t index,
                                               const std::string& txid, const std::string& detail,
                                               bool held)
{
    bool log_error = false;
    {
        std::lock_guard<std::mutex> lk(m_template_tx_mutex);
        auto& t = m_template_tx_refusals;
        ++t.by_code[code];
        ++t.total;
        t.last_code = code;
        t.last_height = height;
        t.last_index = index;
        t.last_txid = txid;
        t.last_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        if (t.logged_height != height || t.logged_code != code) {
            t.logged_height = height;
            t.logged_code = code;
            log_error = true;
        }
    }
    if (log_error) {
        LOG_ERROR << "[MWEB] Template-tx check: " << code << " at height " << height
                  << " tx " << index << (txid.empty() ? "" : " " + txid) << " (" << detail << ")"
                  << (held ? " — template refused" : " — counted only (warn mode)");
    } else {
        LOG_DEBUG_COIND << "[MWEB] Template-tx check: " << code << " at height " << height
                        << " (repeat)";
    }
}

nlohmann::json MiningInterface::get_template_tx_refusals_json() const
{
    std::lock_guard<std::mutex> lk(m_template_tx_mutex);
    const auto& t = m_template_tx_refusals;
    nlohmann::json by_code = nlohmann::json::object();
    for (const auto& [code, n] : t.by_code)
        by_code[code] = n;
    nlohmann::json out = {{"total", t.total}, {"by_code", std::move(by_code)}};
    if (t.total > 0) {
        const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        out["last"] = {{"code", t.last_code}, {"height", t.last_height}, {"index", t.last_index},
                       {"txid", t.last_txid}, {"ago_s", (now_ms - t.last_ms) / 1000}};
    }
    return out;
}

void MiningInterface::note_template_refresh(core::RefreshCause cause, uint64_t took_ms,
                                            uint64_t tx_changes, uint64_t tx_interval_ms,
                                            uint64_t tx_unchanged)
{
    m_template_refresh_tx_unchanged.store(tx_unchanged, std::memory_order_relaxed);
    const auto c = static_cast<size_t>(cause);
    if (c < static_cast<size_t>(core::RefreshCause::count))
        m_template_refresh_by_cause[c].fetch_add(1, std::memory_order_relaxed);
    m_template_refresh_ms_last.store(took_ms, std::memory_order_relaxed);
    m_template_refresh_last_cause.store(static_cast<int8_t>(c), std::memory_order_relaxed);
    m_template_refresh_tx_changes.store(tx_changes, std::memory_order_relaxed);
    m_template_refresh_tx_interval_ms.store(tx_interval_ms, std::memory_order_relaxed);
}

nlohmann::json MiningInterface::get_template_refresh_json() const
{
    nlohmann::json by_cause = nlohmann::json::object();
    for (size_t c = 0; c < static_cast<size_t>(core::RefreshCause::count); ++c)
        by_cause[core::refresh_cause_name(static_cast<core::RefreshCause>(c))] =
            m_template_refresh_by_cause[c].load(std::memory_order_relaxed);
    const int8_t last = m_template_refresh_last_cause.load(std::memory_order_relaxed);
    return {
        {"by_cause", std::move(by_cause)},
        {"ms_last", m_template_refresh_ms_last.load(std::memory_order_relaxed)},
        {"last_cause", last < 0 ? nlohmann::json(nullptr)
                                : nlohmann::json(core::refresh_cause_name(static_cast<core::RefreshCause>(last)))},
        {"tx_changes", m_template_refresh_tx_changes.load(std::memory_order_relaxed)},
        {"tx_interval_ms", m_template_refresh_tx_interval_ms.load(std::memory_order_relaxed)},
        {"tx_unchanged", m_template_refresh_tx_unchanged.load(std::memory_order_relaxed)},
    };
}

nlohmann::json MiningInterface::get_mweb_refusals_by_code_json() const
{
    std::lock_guard<std::mutex> lk(m_template_tx_mutex);
    nlohmann::json out = nlohmann::json::object();
    for (const auto& [code, n] : m_mweb_refusals_by_code)
        out[code] = n;
    return out;
}

void MiningInterface::note_mweb_template_accepted()
{
    if (m_work_degraded)
        LOG_INFO << "[MWEB] Degraded start ended — template with MWEB state accepted";
    close_mweb_hold_window("template accepted");
}

void MiningInterface::close_mweb_hold_window(const char* reason)
{
    const int64_t since = m_mweb_hold_since_ms.exchange(0);
    if (since == 0)
        return;
    const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    const int64_t held_ms = std::max<int64_t>(0, now_ms - since);
    m_mweb_hold_total_ms.fetch_add(held_ms, std::memory_order_relaxed);
    LOG_INFO << "[MWEB] HOLD ended after " << held_ms / 1000.0 << "s — " << reason;
}

double MiningInterface::get_mweb_hold_seconds() const
{
    int64_t total_ms = m_mweb_hold_total_ms.load(std::memory_order_relaxed);
    const int64_t since = m_mweb_hold_since_ms.load(std::memory_order_relaxed);
    if (since != 0) {
        const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        total_ms += std::max<int64_t>(0, now_ms - since);
    }
    return total_ms / 1000.0;
}

void MiningInterface::refuse_held_work() const
{
    if (const std::string why = m_work_hold.reason(); !why.empty())
        throw jsonrpccxx::JsonRpcException(-1, why);
}

std::string MiningInterface::authorize_refusal(const std::string& username) const
{
    std::string why = m_work_hold.reason();
    return why.empty() ? core::stratum::IWorkSource::authorize_refusal(username) : why;
}

nlohmann::json MiningInterface::get_current_work_template() const
{
    return m_work_hold.held() ? nlohmann::json::object() : cached_work_template();
}

nlohmann::json MiningInterface::cached_work_template() const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);
    return m_work_valid ? m_cached_template : nlohmann::json{};
}

std::vector<std::string> MiningInterface::get_stratum_merkle_branches() const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);
    return m_cached_merkle_branches;
}

std::pair<std::string, std::string> MiningInterface::get_coinbase_parts() const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);
    return { m_cached_coinb1, m_cached_coinb2 };
}

bool MiningInterface::get_segwit_active() const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);
    return m_segwit_active;
}

std::string MiningInterface::get_cached_mweb() const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);
    return m_cached_mweb;
}

bool MiningInterface::get_cached_mweb_active() const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);
    return m_cached_mweb_active;
}

std::string MiningInterface::get_cached_witness_commitment() const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);
    return m_cached_witness_commitment;
}

uint256 MiningInterface::get_cached_witness_root() const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);
    return m_cached_witness_root;
}

std::string MiningInterface::get_current_gbt_prevhash() const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);
    if (!m_cached_template.is_null() && m_cached_template.contains("previousblockhash"))
        return m_cached_template["previousblockhash"].get<std::string>();
    return {};
}

MiningInterface::WorkSnapshot MiningInterface::get_work_snapshot() const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);
    WorkSnapshot s;
    s.segwit_active = m_segwit_active;
    s.mweb = m_cached_mweb;
    s.mweb_active = m_cached_mweb_active;
    s.degraded = m_work_degraded;
    s.subsidy = m_cached_template.is_null() ? 0
                : m_cached_template.value("coinbasevalue", uint64_t(0));
    s.witness_commitment_hex = m_cached_witness_commitment;
    s.witness_root = m_cached_witness_root;
    return s;
}

// ─────────────────────────────────────────────────────────────────────────────

nlohmann::json MiningInterface::getwork(const std::string& request_id)
{
    LOG_INFO << "getwork request received";
    refuse_held_work();
    
    // Get current difficulty from the c2pool node
    double current_difficulty = 1.0; // Default fallback
    std::string target_hex = "00000000ffff0000000000000000000000000000000000000000000000000000";
    
    if (m_node) {
        // Get current session difficulty and global pool difficulty
        auto difficulty_stats = m_node->get_difficulty_stats();
        if (difficulty_stats.contains("global_pool_difficulty")) {
            current_difficulty = difficulty_stats["global_pool_difficulty"];
        }
        
        // Calculate target from difficulty
        // Target = max_target / difficulty
        // max_target = 0x00000000FFFF0000000000000000000000000000000000000000000000000000
        uint256 max_target;
        max_target.SetHex("00000000FFFF0000000000000000000000000000000000000000000000000000");
        
        uint256 work_target = max_target / static_cast<uint64_t>(current_difficulty * 1000000); // Scale for precision
        target_hex = work_target.GetHex();
        
        LOG_INFO << "Using pool difficulty: " << current_difficulty << ", target: " << target_hex;
    } else {
        LOG_WARNING << "No c2pool node connected, using default difficulty: " << current_difficulty;
    }
    
    // Build work data from the cached block template if available
    std::string work_data;
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (m_work_valid && !m_cached_template.is_null()) {
            // Build an 80-byte header stub (version + prevhash + merkle_placeholder + time + bits + nonce_placeholder)
            uint32_t version = m_cached_template.value("version", 536870912U);
            std::string prevhash = m_cached_template.value("previousblockhash", std::string(64, '0'));
            std::string bits = m_cached_template.value("bits", std::string("1d00ffff"));
            uint32_t curtime = static_cast<uint32_t>(m_cached_template.value("curtime", uint64_t(std::time(nullptr))));

            std::ostringstream hdr;
            hdr << std::hex << std::setfill('0')
                << std::setw(2) << ((version      ) & 0xff)
                << std::setw(2) << ((version >>  8) & 0xff)
                << std::setw(2) << ((version >> 16) & 0xff)
                << std::setw(2) << ((version >> 24) & 0xff)
                << prevhash
                << std::string(64, '0') // merkle root placeholder — miners fill this in
                << std::setw(2) << ((curtime      ) & 0xff)
                << std::setw(2) << ((curtime >>  8) & 0xff)
                << std::setw(2) << ((curtime >> 16) & 0xff)
                << std::setw(2) << ((curtime >> 24) & 0xff)
                << bits
                << "00000000"; // nonce placeholder
            work_data = hdr.str();

            // Derive target from bits
            uint32_t nbits = static_cast<uint32_t>(std::stoul(bits, nullptr, 16));
            uint256 tmpl_target = chain::bits_to_target(nbits);
            target_hex = tmpl_target.GetHex();
        }
    }

    if (work_data.empty()) {
        // Fallback: static placeholder
        work_data = "00000001" + std::string(64, '0') + std::string(64, '0')
                    + "00000000" + "1d00ffff" + "00000000";
        LOG_WARNING << "getwork: no live template, returning placeholder work";
    }
    
    nlohmann::json work = {
        {"data", work_data},
        {"target", target_hex},
        {"difficulty", current_difficulty}
    };
    
    const std::string work_id = std::to_string(m_work_id_counter++);
    
    LOG_INFO << "Provided work to miner, work_id=" << work_id << ", difficulty=" << current_difficulty;
    return work;
}

nlohmann::json MiningInterface::submitwork(const std::string& nonce, const std::string& header, const std::string& mix, const std::string& request_id)
{
    LOG_INFO << "Work submission received - nonce: " << core::log_text(nonce)
             << ", header: " << core::log_text(header);
    
    // Validate the submitted work by computing scrypt PoW hash
    bool work_valid = false;
    if (header.size() >= 160) { // 80 bytes = 160 hex chars
        auto header_bytes = ParseHex(header.substr(0, 160));
        if (header_bytes.size() == 80) {
            char pow_hash_bytes[32];
            scrypt_header(header_bytes.data(), pow_hash_bytes);
            uint256 pow_hash;
            memcpy(pow_hash.begin(), pow_hash_bytes, 32);

            // Check against the template target
            uint256 target;
            {
                std::lock_guard<std::mutex> lock(m_work_mutex);
                if (m_work_valid && m_cached_template.contains("bits")) {
                    std::string bits_hex = m_cached_template["bits"].get<std::string>();
                    uint32_t bits = static_cast<uint32_t>(std::stoul(bits_hex, nullptr, 16));
                    target = chain::bits_to_target(bits);
                } else {
                    target.SetHex("00000000ffff0000000000000000000000000000000000000000000000000000");
                }
            }
            work_valid = (pow_hash <= target);
            LOG_INFO << "PoW check: hash=" << pow_hash.GetHex().substr(0, 16)
                     << "... target=" << target.GetHex().substr(0, 16)
                     << "... valid=" << work_valid;
        }
    }
    
    if (work_valid && m_node) {
        // Track the mining_share submission for difficulty adjustment
        std::string session_id = "miner_" + std::to_string(m_work_id_counter);
        m_node->track_mining_share_submission(session_id, 1.0);
        
        // Create a new mining_share and add to the sharechain
        uint256 share_hash;
        share_hash.SetHex(header); // Simplified - would need proper hash calculation
        
        uint256 prev_hash = m_best_share_hash_fn ? m_best_share_hash_fn() : uint256::ZERO;
        uint256 target;
        {
            std::lock_guard<std::mutex> lock(m_work_mutex);
            if (m_work_valid && m_cached_template.contains("bits")) {
                std::string bits_hex = m_cached_template["bits"].get<std::string>();
                uint32_t bits = static_cast<uint32_t>(std::stoul(bits_hex, nullptr, 16));
                target = chain::bits_to_target(bits);
            } else {
                target.SetHex("00000000ffff0000000000000000000000000000000000000000000000000000");
            }
        }
        
        m_node->add_local_mining_share(share_hash, prev_hash, target);
        
        LOG_INFO << "Mining share submitted and added to sharechain: " << share_hash.ToString();
        LOG_INFO << "Work submission accepted";
        return true;
    } else if (work_valid) {
        LOG_INFO << "Work submission accepted (no node connected for tracking)";
        return true;
    } else {
        LOG_WARNING << "Work submission rejected - invalid work";
        return false;
    }
}

std::optional<std::string> MiningInterface::aux_template_chain(const nlohmann::json& params) const
{
    const nlohmann::json* req = nullptr;
    if (params.is_array() && !params.empty() && params[0].is_object())
        req = &params[0];
    else if (params.is_object())
        req = &params;
    if (!req || !req->contains("chain") || !(*req)["chain"].is_string())
        return std::nullopt;
    std::string chain = (*req)["chain"].get<std::string>();
    std::string own = node_symbol();
    auto upper = [](std::string v) {
        for (auto& ch : v)
            if (ch >= 'a' && ch <= 'z')
                ch = static_cast<char>(ch - 32);
        return v;
    };
    // The node's own chain, also in its testnet spelling (tLTC).
    const bool own_chain = upper(chain) == upper(own)
        || (chain.size() > 1 && (chain[0] == 't' || chain[0] == 'T')
            && upper(chain.substr(1)) == upper(own));
    if (chain.empty() || own_chain)
        return std::nullopt;
    return chain;
}

nlohmann::json MiningInterface::getblocktemplate(const nlohmann::json& params, const std::string& request_id)
{
    LOG_INFO << "getblocktemplate request received";

    // A merged chain's template (read-only, local cross-checks).
    if (auto chain = aux_template_chain(params)) {
        nlohmann::json j = m_mm_manager ? m_mm_manager->aux_template_json(*chain) : nlohmann::json();
        if (j.is_null())
            throw jsonrpccxx::JsonRpcException(-1, "no merged chain " + *chain + " on this node");
        return j;
    }
    refuse_held_work();

    // Return live template if available. A degraded template (MWEB-active,
    // no MWEB state yet) is never handed out: an external GBT miner would
    // build LTC blocks from it that no daemon accepts.
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (m_work_valid && !m_work_degraded && !m_cached_template.empty())
            return m_cached_template;
    }

    // Fallback: static placeholder so callers always get a valid JSON object
    LOG_WARNING << "getblocktemplate: no live template yet, returning placeholder";
    return {
        {"version", 536870912},
        {"previousblockhash", "0000000000000000000000000000000000000000000000000000000000000000"},
        {"transactions", nlohmann::json::array()},
        {"coinbaseaux", nlohmann::json::object()},
        {"coinbasevalue", 5000000000LL},
        {"target", "00000000ffff0000000000000000000000000000000000000000000000000000"},
        {"mintime", 1234567890},
        {"mutable", nlohmann::json::array({"time", "transactions", "prevblock"})},
        {"noncerange", "00000000ffffffff"},
        {"sigoplimit", 20000},
        {"sizelimit", 1000000},
        {"curtime", static_cast<uint64_t>(std::time(nullptr))},
        {"bits", "1d00ffff"},
        {"height", 1},
        {"rules", nlohmann::json::array({"segwit"})}
    };
}

// #886 recent-won-block dedup helpers. Keyed on the BLOCK HASH, recorded only
// on a SUCCESSFUL submit. Linear scan over a bounded FIFO (<=256) — the won-block
// path is rare, so this is trivially cheap and avoids a std::hash<uint256>.
bool MiningInterface::already_submitted_block(const uint256& block_hash) const
{
    std::lock_guard<std::mutex> lk(m_recent_submit_mutex);
    for (const auto& h : m_recent_submitted_blocks)
        if (h == block_hash) return true;
    return false;
}

void MiningInterface::mark_block_submitted(const uint256& block_hash)
{
    std::lock_guard<std::mutex> lk(m_recent_submit_mutex);
    for (const auto& h : m_recent_submitted_blocks)
        if (h == block_hash) return;              // already recorded
    m_recent_submitted_blocks.push_back(block_hash);
    while (m_recent_submitted_blocks.size() > kRecentSubmitCap)
        m_recent_submitted_blocks.pop_front();
}

bool MiningInterface::block_work_ok(const std::vector<unsigned char>& header80) const
{
    if (header80.size() != 80)
        return false;
    uint256 target, parent, template_parent;
    std::memcpy(parent.data(), header80.data() + 4, 32);
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (!m_cached_template.is_object() || !m_cached_template.contains("bits")
            || !m_cached_template["bits"].is_string())
            return false;
        target = chain::bits_to_target(static_cast<uint32_t>(
            std::stoul(m_cached_template["bits"].get<std::string>(), nullptr, 16)));
        template_parent.SetHex(m_cached_template.value("previousblockhash", std::string()));
    }
    if (target.IsNull())
        return false;
    char digest[32];
    scrypt_header(header80.data(), digest);
    uint256 pow;
    std::memcpy(pow.begin(), digest, 32);
    if (parent != template_parent)
        pow >>= 2;   // a quarter of the hash against the target: four times the target
    return pow <= target;
}

nlohmann::json MiningInterface::submitblock(const std::string& hex_data, const std::string& request_id,
                                            const std::string& solved_header_hex)
{
    // Every found-block callback goes through here. The callback records the
    // row from the header alone; the explorer body fields (#946 coinbase_txid,
    // tx_count) need the full block, which only this function holds, so they
    // are filled right after the row exists. Body parse failure leaves them null.
    auto fire_block_submitted = [&](int stale_info) {
        m_on_block_submitted(hex_data.substr(0, 160), stale_info);
        if (auto body = core::summarize_block_body(ParseHex(hex_data)))
            set_found_block_body(Hash(ParseHex(hex_data.substr(0, 160))).GetHex(),
                                 body->coinbase_txid, body->tx_count);
    };

    LOG_TRACE << "[LTC] submitblock: received " << hex_data.length() / 2 << " bytes";

    // Block header is 80 bytes = 160 hex chars minimum
    if (hex_data.size() < 160) {
        LOG_ERROR << "[LTC] submitblock: hex data too short for a valid block header";
        return {{"error", "block data too short"}};
    }

    // Parse the 80-byte block header:
    //   bytes  0- 3: version  (uint32 LE)
    //   bytes  4-35: prev_block_hash (32 bytes, internal byte order)
    //   bytes 36-67: merkle_root     (32 bytes, internal byte order)
    //   bytes 68-71: timestamp (uint32 LE)
    //   bytes 72-75: nbits     (uint32 LE)
    //   bytes 76-79: nonce     (uint32 LE)
    auto header_bytes = ParseHex(hex_data.substr(0, 160));
    if (header_bytes.size() != 80) {
        LOG_ERROR << "[LTC] submitblock: the block header is not hex";
        return {{"error", "block header is not hex"}};
    }

    // Extract prev_block_hash (bytes 4..35), reversed for display/comparison
    uint256 submitted_prev_hash;
    std::memcpy(submitted_prev_hash.data(), header_bytes.data() + 4, 32);

    // Extract merkle_root (bytes 36..67)
    uint256 submitted_merkle_root;
    std::memcpy(submitted_merkle_root.data(), header_bytes.data() + 36, 32);

    // Compare prev_block_hash against our cached template. A MISMATCH is a RACE,
    // NOT a guaranteed loss: a chain-extended block is a valid same-height
    // competitor, a 1-block reorg block leads by one, and only a block buried 2+
    // deep is unwinnable — and forwarding even that is free (the daemon stores a
    // dead orphan). GUIDING INVARIANT: never REFUSE a block the daemon might
    // accept — a false refusal is a guaranteed irreversible loss, whereas a
    // truly-dead block is rejected by the daemon for free. So "stale" is ADVISORY
    // telemetry only: we log it, mark it in metrics, then FALL THROUGH to the
    // normal submit path and let the daemon be the authority on validity at the
    // block's real height. (Previously this path early-returned a synthetic
    // "stale" error and DROPPED the block, forfeiting winnable race blocks —
    // this is LTC's + NMC's primary won-block submit path.)
    bool is_stale = false;
    {
        {
            std::lock_guard<std::mutex> lock(m_work_mutex);
            if (m_work_valid && !m_cached_template.is_null()
                && m_cached_template.contains("previousblockhash"))
            {
                uint256 expected_prev;
                expected_prev.SetHex(m_cached_template["previousblockhash"].get<std::string>());
                if (submitted_prev_hash != expected_prev) {
                    LOG_WARNING << "[LTC] submitblock: stale/race block — prev_hash mismatch"
                                << " submitted=" << submitted_prev_hash.GetHex()
                                << " expected=" << expected_prev.GetHex()
                                << " — forwarding to daemon anyway (daemon is authority)";
                    is_stale = true;
                }
            }

            // MWEB HOLD: the cached template is the held one, built on the
            // previous tip, so the prev check above matches it. A block found
            // now is a race on the previous tip: telemetry only, still forwarded.
            if (!is_stale && m_mweb_hold_since_ms.load(std::memory_order_relaxed) != 0) {
                LOG_WARNING << "[LTC] submitblock: block built on the template held during"
                            << " an MWEB HOLD (previous tip) — forwarding to daemon anyway";
                is_stale = true;
            }

            // Reconstruct expected merkle_root from coinbase + merkle branches
            if (!is_stale && !m_cached_coinb1.empty() && !m_cached_coinb2.empty()) {
                LOG_TRACE << "[LTC] submitblock: merkle_root=" << submitted_merkle_root.GetHex();
            }
        }
        // The race/stale telemetry is NOT fired eagerly here. When the daemon is
        // RPC-armed, a stale/race block can still be ACCEPTED (we win the race),
        // and must then be credited as a WON block (stale_info 0) so the consumer
        // runs broadcast_bestblock + schedule_block_verification and the found
        // block is NOT left pending/ORPHAN. So we fire EXACTLY ONE callback per
        // block: AFTER the daemon verdict (RPC arm below), or synchronously in the
        // embedded / no-verdict arms.
    }

    if (m_coin_node && m_coin_node->has_rpc()) {
        try {
            bool accepted = m_coin_node->submit_block_hex(hex_data, false);
            LOG_INFO << "Block forwarded to coin daemon"
                     << (is_stale ? " (stale/race — daemon is authority on validity)" : "");
            if (accepted) {
                // WON. Fire the single found-block callback with stale_info 0 EVEN
                // for a stale/race block: an accepted race is a real, paid win and
                // must be credited (broadcast_bestblock + schedule_block_verification).
                // record_found_block dedups by block hash, so firing at verdict time
                // is double-record-safe.
                if (m_on_block_submitted && hex_data.size() >= 160) {
                    fire_block_submitted(0);
                }
                // Relay full block via P2P for fast propagation
                if (m_on_block_relay) {
                    m_on_block_relay(hex_data);
                }
            } else {
                // Daemon REJECTED (or already had) the block: return its verdict to
                // the caller instead of a synthetic "stale" error. Fire the single
                // callback ONLY for a stale/race block, recording it as ORPHAN (253)
                // so the race stays visible. For a NON-stale block fire nothing —
                // matching the prior telemetry (which only recorded on the exception
                // path) — and because a "false" return can also mean daemon-duplicate
                // (block already accepted via P2P), which must not be mis-counted.
                LOG_WARNING << "submitblock: coin daemon rejected the block (or already had it)";
                if (is_stale && m_on_block_submitted && hex_data.size() >= 160) {
                    fire_block_submitted(253);
                }
                return {{"error", "block rejected by coin daemon"}};
            }
        } catch (const std::exception& e) {
            LOG_ERROR << "submitblock failed: " << e.what();
            // DOA (RPC transport failure — no verdict). Fire the single callback:
            // 253 for a stale/race block, else 254.
            if (m_on_block_submitted && hex_data.size() >= 160) {
                fire_block_submitted(is_stale ? 253 : 254);
            }
            return {{"error", std::string(e.what())}};
        }
    } else if (m_coin_node && m_coin_node->is_embedded()) {
        // No daemon judges the block here, so its header must carry the
        // network's proof of work before anything is recorded, announced,
        // written or relayed.
        if (ParseHex(solved_header_hex) != header_bytes && !block_work_ok(header_bytes)) {
            LOG_WARNING << "[EMB-LTC] submitblock: the header does not meet the network's"
                        << " proof-of-work target; not recorded, not relayed";
            return {{"error", "high-hash"}};
        }
        // Phase 4 embedded mode: no daemon — relay the block directly via P2P.
        // on_block_relay is wired to CoinBroadcaster::submit_block_raw().
        size_t block_size = hex_data.size() / 2;
        LOG_INFO << "[EMB-LTC] submitblock: embedded relay " << block_size << " bytes";

        // Parse and log header fields for debugging
        if (hex_data.size() >= 160) {
            auto hdr = ParseHex(hex_data.substr(0, 160));
            uint32_t ver = hdr[0] | (hdr[1]<<8) | (hdr[2]<<16) | (hdr[3]<<24);
            LOG_INFO << "[EMB-LTC] submitblock header:"
                     << " version=0x" << std::hex << ver << std::dec
                     << " prev=" << HexStr(std::span<const unsigned char>(hdr.data()+4, 32))
                     << " merkle=" << HexStr(std::span<const unsigned char>(hdr.data()+36, 32))
                     << " bits=" << HexStr(std::span<const unsigned char>(hdr.data()+72, 4))
                     << " nonce=" << HexStr(std::span<const unsigned char>(hdr.data()+76, 4));
            // Log tx count varint
            if (hex_data.size() > 162) {
                auto txcnt_byte = ParseHex(hex_data.substr(160, 2));
                LOG_INFO << "[EMB-LTC] submitblock tx_count_byte=0x"
                         << std::hex << (int)txcnt_byte[0] << std::dec
                         << " total_hex_len=" << hex_data.size();
            }
        }

        // Thread the slow parts (P2P relay + RPC) so stratum isn't blocked.
        // P2P relay runs FIRST — fast propagation is critical for block acceptance.
        // RPC runs SECOND — provides accept/reject feedback but is not time-critical.
        auto rpc_fn   = m_rpc_submit_fallback;
        auto relay_fn = m_on_block_relay;
        // Shared, so starting the thread copies no block.
        const auto hex_copy = std::make_shared<const std::string>(hex_data);
        // 1) P2P relay to all connected peers — time-critical for acceptance
        const auto relay_p2p = [relay_fn, hex_copy]() {
            if (relay_fn) {
                try {
                    relay_fn(*hex_copy);
                    LOG_INFO << "[EMB-LTC] P2P block relay dispatched";
                } catch (const std::exception& e) {
                    LOG_ERROR << "[EMB-LTC] P2P relay exception: " << e.what();
                }
            } else {
                LOG_WARNING << "[EMB-LTC] No P2P relay callback — block not broadcast!";
            }
        };
        // 2) RPC submitblock (if configured) — accept/reject feedback. Its line
        //    is not logged once the relays are drained (shutdown).
        const auto rpc_part = [rpc_fn, hex_copy](const BlockRelays::Live& live) {
            if (!rpc_fn)
                return;
            std::string rpc_err;
            try {
                rpc_err = rpc_fn(*hex_copy);
            } catch (const std::exception& e) {
                rpc_err = std::string("exception: ") + e.what();
            }
            live.run([&rpc_err] {
                if (rpc_err.empty()) {
                    LOG_INFO << "[EMB-LTC] submitblock via RPC: ACCEPTED";
                } else {
                    LOG_WARNING << "[EMB-LTC] submitblock via RPC: REJECTED — " << rpc_err;
                }
            });
        };
        bool relaying = false;
        try {
            relaying = m_block_relays.start(relay_p2p, rpc_part);
        } catch (const std::exception& e) {
            // The RPC part is skipped: it can wait on the daemon.
            LOG_ERROR << "[EMB-LTC] no thread for the block relay (" << e.what()
                      << "): P2P relay on this thread";
            relaying = m_block_relays.run_here(relay_p2p);
        }
        if (!relaying) {
            // The block relays are drained: the node is shutting down.
            LOG_WARNING << "[EMB-LTC] submitblock: the node is shutting down; block not relayed";
            return {{"error", "shutting down"}};
        }

        // Save block hex to file for manual submitblock testing. Kept at a
        // fixed /tmp path (NOT re-rooted under --data-dir): it is a transient
        // manual-test artifact, and routing an env/CLI-derived path into a
        // file sink trips CodeQL cpp/path-injection with no isolation benefit
        // (per-instance state that matters — LevelDB, addrs, logs — is already
        // isolated via config_path()). See #722.
        {
            std::string path = "/tmp/c2pool_block_" + std::to_string(std::time(nullptr)) + ".hex";
            std::ofstream f(path);
            if (f) {
                f << hex_data;
                LOG_INFO << "[EMB-LTC] Block hex saved to " << path
                         << " (" << block_size << " bytes)"
                         << " — test with: litecoin-cli -testnet submitblock $(cat " << path << ")";
            }
        }

        // Fire the single found-block callback synchronously (embedded has no
        // synchronous daemon verdict — it relays via P2P and does async RPC
        // feedback below). A stale/race block is recorded as ORPHAN (253); a fresh
        // block as WON (0). The relay has started by here, and a record that
        // throws is logged: the block counts as submitted either way.
        if (m_on_block_submitted && hex_data.size() >= 160) {
            try {
                fire_block_submitted(is_stale ? 253 : 0);
            } catch (const std::exception& e) {
                LOG_ERROR << "[EMB-LTC] recording the submitted block failed: " << e.what();
            }
        }
    } else {
        LOG_WARNING << "[LTC] submitblock: no coin RPC or embedded node connected, block discarded";
        // No verdict and no forward path: a stale/race block is genuinely lost
        // here, so record it as ORPHAN (253) to keep the race visible in metrics.
        if (is_stale && m_on_block_submitted && hex_data.size() >= 160)
            fire_block_submitted(253);
    }

    return nullptr; // null = accepted in getblocktemplate spec
}

nlohmann::json MiningInterface::getinfo(const std::string& request_id)
{
    double current_difficulty = 1.0;
    double pool_hashrate = 0.0;
    uint64_t total_shares = 0;
    uint64_t connections = 0;
    
    // Get stats from c2pool node if available
    if (m_node) {
        auto difficulty_stats = m_node->get_difficulty_stats();
        if (difficulty_stats.contains("global_pool_difficulty")) {
            current_difficulty = difficulty_stats["global_pool_difficulty"];
        }
        
        auto hashrate_stats = m_node->get_hashrate_stats();
        if (hashrate_stats.contains("global_hashrate")) {
            pool_hashrate = hashrate_stats["global_hashrate"];
        }
        
        total_shares = m_node->get_total_mining_shares();
        connections = m_node->get_connected_peers_count();
    }
    
    // Prefer the live MiningInterface hooks over the m_node accessors.
    // In the embedded prod build m_node is the unpopulated enhanced_node stub
    // whose peer/hashrate accessors return 0 -- the source of the false
    // "no peers / 0 hashrate" dashboard alarms. m_peer_info_fn (real c2pool
    // share peers) and m_pool_hashrate_fn (real attempts/s) are wired live.
    if (m_peer_info_fn) {
        auto pi = m_peer_info_fn();
        if (pi.is_array()) connections = pi.size();
    }
    if (double real_hs = get_pool_hashrate(); real_hs > 0.0)
        pool_hashrate = real_hs;

    // poolshares + difficulty previously came ONLY from the empty m_node stub
    // (get_total_mining_shares()/get_difficulty_stats() return 0 on the
    // embedded prod build) -- the same false-zero source as the founding
    // connections/poolhashps bug. Source them from the live sharechain stats
    // hook (the truthful source #462 used for stale/DOA): total_shares =
    // current sharechain length, average_difficulty = PPLNS-window share diff.
    if (m_sharechain_stats_fn) {
        auto ss = m_sharechain_stats_fn();
        if (ss.contains("total_shares") && ss["total_shares"].is_number())
            total_shares = ss["total_shares"].get<uint64_t>();
        if (ss.contains("average_difficulty") && ss["average_difficulty"].is_number()
            && ss["average_difficulty"].get<double>() > 0.0)
            current_difficulty = ss["average_difficulty"].get<double>();
    }

    // Read block height from cached template
    uint64_t block_height = 0;
    double network_hashps = 0.0;
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (!m_cached_template.is_null() && m_cached_template.contains("height"))
            block_height = m_cached_template["height"].get<uint64_t>();
    }
    // #891 coin-side: coin targets that drive their own work pipeline (DASH)
    // never fill m_cached_template, so "blocks" stayed 0 on a node synced to
    // the mainnet tip while networkhashps was already live. Fall back to the
    // same coin-work summary /local_stats reads for block_value_height. Called
    // after the block above so m_work_mutex is not held across the hook.
    if (block_height == 0 && m_coin_work_fn) {
        auto cw = m_coin_work_fn();
        if (cw.valid)
            block_height = cw.height;
    }
    // Real network hashrate -- same source as /global_rate (net_difficulty
    // * 2^32 / block_period, template fallback). Previously left at 0.0,
    // which made the dashboard graphs/stats tabs report networkhashps:0
    // while the chain was live. rest_global_rate() locks m_work_mutex
    // itself, so it MUST be called after the block above releases it.
    if (auto gr = rest_global_rate(); gr.is_number())
        network_hashps = gr.get<double>();
    
    nlohmann::json protocol_messages = nlohmann::json::array();
    if (m_protocol_messages_fn) {
        try {
            protocol_messages = m_protocol_messages_fn();
        } catch (const std::exception& e) {
            LOG_WARNING << "protocol_messages hook failed: " << e.what();
        }
    }

    auto operator_blob = get_operator_message_blob();

    return {
        {"version", m_pool_version},
        {"protocolversion", 70015},
        {"blocks", block_height},
        {"connections", connections},
        {"difficulty", current_difficulty},
        {"networkhashps", network_hashps},
        {"poolhashps", pool_hashrate},
        {"poolshares", total_shares},
        {"generate", true},
        {"genproclimit", -1},
        {"testnet", m_testnet},
        {"paytxfee", 0.0},
        {"errors", ""},
        {"operator_message_blob_hex", to_hex(operator_blob)},
        {"protocol_messages", protocol_messages}
    };
}

nlohmann::json MiningInterface::getstats(const std::string& request_id)
{
    uint64_t total_mining_shares = 0;
    uint64_t connected_peers = 0;
    double pool_hashrate = 0.0;
    double difficulty = 1.0;
    uint64_t active_miners = 0;

    if (m_node) {
        total_mining_shares = m_node->get_total_mining_shares();
        connected_peers = m_node->get_connected_peers_count();
        auto hs = m_node->get_hashrate_stats();
        if (hs.contains("global_hashrate"))
            pool_hashrate = hs["global_hashrate"];
        auto ds = m_node->get_difficulty_stats();
        if (ds.contains("global_pool_difficulty"))
            difficulty = ds["global_pool_difficulty"];
    }

    // Prefer live hooks over the empty m_node stub (see getinfo above).
    if (m_peer_info_fn) {
        auto pi = m_peer_info_fn();
        if (pi.is_array()) connected_peers = pi.size();
    }
    if (double real_hs = get_pool_hashrate(); real_hs > 0.0)
        pool_hashrate = real_hs;

    auto* pm = m_payout_manager_ptr ? m_payout_manager_ptr : m_payout_manager.get();
    if (pm)
        active_miners = pm->get_active_miners_count();

    uint64_t block_height = 0;
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (!m_cached_template.is_null() && m_cached_template.contains("height"))
            block_height = m_cached_template["height"].get<uint64_t>();
    }

    // Prefer the live sharechain-stats hook over the empty m_node stub: m_node
    // returns zeros on prod, so getstats lied about orphan/DOA/stale shares while
    // /stale_rates (same hook) reported the truth. Charter: dashboards must not lie.
    nlohmann::json stale = {{"orphan_count", 0}, {"doa_count", 0}, {"stale_count", 0}, {"stale_prop", 0.0}};
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        uint64_t total  = sc.value("total_shares", uint64_t(0));
        uint64_t orphan = sc.value("orphan_shares", uint64_t(0));
        uint64_t dead   = sc.value("dead_shares", uint64_t(0));
        stale["orphan_count"] = orphan;
        stale["doa_count"]    = dead;
        stale["stale_count"]  = orphan + dead;
        stale["stale_prop"]   = total > 0
            ? static_cast<double>(orphan + dead) / static_cast<double>(total)
            : 0.0;
    } else if (m_node) {
        stale = m_node->get_stale_stats();
    }

    nlohmann::json protocol_messages = nlohmann::json::array();
    if (m_protocol_messages_fn) {
        try {
            protocol_messages = m_protocol_messages_fn();
        } catch (const std::exception& e) {
            LOG_WARNING << "protocol_messages hook failed: " << e.what();
        }
    }

    auto operator_blob = get_operator_message_blob();

    return {
        {"pool_statistics", {
            {"mining_shares", total_mining_shares},
            {"pool_hashrate", pool_hashrate},
            {"difficulty", difficulty},
            {"block_height", block_height},
            {"connected_peers", connected_peers},
            {"active_miners", active_miners},
            {"orphan_shares", stale["orphan_count"]},
            {"doa_shares", stale["doa_count"]},
            {"stale_shares", stale["stale_count"]},
            {"stale_prop", stale["stale_prop"]}
        }},
        {"operator_message_blob_hex", to_hex(operator_blob)},
        {"protocol_messages", protocol_messages}
    };
}

nlohmann::json MiningInterface::setmessageblob(const std::string& message_blob_hex,
                                               const std::string& request_id)
{
    if (message_blob_hex.empty()) {
        set_operator_message_blob({});
        return {
            {"ok", true},
            {"enabled", false},
            {"size", 0},
            {"message", "operator message blob cleared"}
        };
    }

    if (message_blob_hex.size() % 2 != 0) {
        throw jsonrpccxx::JsonRpcException(-1, "message blob hex length must be even");
    }

    std::vector<unsigned char> blob;
    try {
        blob = ParseHex(message_blob_hex);
    } catch (const std::exception& e) {
        throw jsonrpccxx::JsonRpcException(-1, std::string("invalid hex blob: ") + e.what());
    }

    if (blob.size() > 4096) {
        throw jsonrpccxx::JsonRpcException(-1, "message blob too large (max 4096 bytes)");
    }

    // Validate encrypted authority blob using V36 consensus validation path.
    auto err = ltc::validate_message_data(blob);
    if (!err.empty()) {
        throw jsonrpccxx::JsonRpcException(-1, "message blob rejected: " + err);
    }

    set_operator_message_blob(blob);
    scan_blob_for_featured_node(blob);  // freshest-wins featured-node banner at runtime
    return {
        {"ok", true},
        {"enabled", true},
        {"size", blob.size()},
        {"hex", message_blob_hex}
    };
}

nlohmann::json MiningInterface::getmessageblob(const std::string& request_id)
{
    auto blob = get_operator_message_blob();
    return {
        {"enabled", !blob.empty()},
        {"size", blob.size()},
        {"hex", to_hex(blob)}
    };
}

nlohmann::json MiningInterface::getpeerinfo(const std::string& request_id)
{
    // Prefer the live share-peer hook (real per-peer list from
    // p2p_node->get_peer_info_json) over the empty m_node stub. On the
    // embedded prod build m_node->get_connected_peers_count() returns 0 while
    // the node is fully peered -- the same founding-charter lie that getinfo/
    // getstats already route around. getpeerinfo must report the real peers.
    // #1985: the JSON-RPC POST path has no viewer context and sits on the
    // public dashboard port, so incoming peers are always masked (fail closed).
    if (m_peer_info_fn) {
        auto pi = peer_info_for_viewer(/*reveal_ips=*/false);
        if (pi.is_array())
            return pi;
    }

    nlohmann::json peers = nlohmann::json::array();
    if (m_node) {
        size_t count = m_node->get_connected_peers_count();
        // Fallback only (API-only mode, no live hook): minimal aggregate count.
        peers.push_back({
            {"connected_peers", count}
        });
    }
    return peers;
}

nlohmann::json MiningInterface::getpayoutinfo(const std::string& request_id)
{
    auto* pm = m_payout_manager_ptr ? m_payout_manager_ptr : m_payout_manager.get();
    if (!pm)
        return {{"error", "payout manager not available"}};

    return pm->get_payout_statistics();
}

nlohmann::json MiningInterface::getminerstats(const std::string& request_id)
{
    nlohmann::json result;
    auto* pm = m_payout_manager_ptr ? m_payout_manager_ptr : m_payout_manager.get();
    if (pm) {
        result["active_miners"] = pm->get_active_miners_count();
        result["pplns_active"] = pm->has_pplns_data();
        result["payout_statistics"] = pm->get_payout_statistics();
    }
    if (m_node) {
        result["hashrate"] = m_node->get_hashrate_stats();
        result["difficulty"] = m_node->get_difficulty_stats();
        result["stale_stats"] = m_node->get_stale_stats();
    }
    return result;
}

// ──────────────────────── p2pool-compatible REST endpoints ────────────────────

nlohmann::json MiningInterface::rest_local_rate()
{
    double rate = 0.0;
    if (m_node) {
        auto hs = m_node->get_hashrate_stats();
        if (hs.contains("global_hashrate"))
            rate = hs["global_hashrate"];
    }
    return rate;
}

double MiningInterface::coin_block_period() const
{
    // The block interval the node's network difficulty is tuned to, so that
    // difficulty * 2^32 / period is the network's rate ON THAT ALGORITHM.
    // Label first, then the enum (as /web/currency_info does): BCH, NMC and
    // BIP110 share the BITCOIN enum.
    std::string label = m_coin_label;
    for (auto& ch : label)
        if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 32);
    if (label == "BCH" || label == "NMC" || label == "BIP110")
        return 600.0;
    switch (m_blockchain) {
    case Blockchain::LITECOIN: return 150.0;
    case Blockchain::BITCOIN:  return 600.0;
    case Blockchain::DOGECOIN: return 60.0;
    case Blockchain::DASH:     return 150.0;
    // DigiByte: a block every 15 s over FIVE algorithms, each retargeted to
    // one block in 75 s. The node's difficulty is its own algorithm's.
    case Blockchain::DIGIBYTE: return 75.0;
    default:                   return 150.0;
    }
}

nlohmann::json MiningInterface::rest_global_rate()
{
    if (m_network_hashrate_fn) {
        const double hr = m_network_hashrate_fn();
        if (hr > 0) return hr;   // the coin's chain-work estimate (DASH)
    }
    // The difficulty of a coin that only the coin-work summary carries (DGB)
    // read 0 here until /local_stats was polled.
    refresh_coin_work();
    double net_diff = m_network_difficulty.load(std::memory_order_relaxed);
    if (net_diff > 0) {
        // network_hashrate = net_difficulty * 2^32 / block_period, at THIS
        // coin's block interval (coin_block_period), not LTC's 150 s.
        return net_diff * 4294967296.0 / coin_block_period();
    }
    double rate = 0.0;
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (!m_cached_template.is_null() && m_cached_template.contains("networkhashps"))
            rate = m_cached_template["networkhashps"].get<double>();
    }
    return rate;
}

std::string MiningInterface::primary_script_to_address(const std::vector<unsigned char>& s) const
{
    // Chain-specific version bytes, so Dash payouts render as 'X...' not
    // Bitcoin '1...'.
    if (m_blockchain == Blockchain::DASH) {
        uint8_t p2pkh = m_testnet ? 140 : 76;   // Dash: 'y' / 'X'
        uint8_t p2sh  = m_testnet ?  19 : 16;   // Dash: '7'
        return core::script_to_address(s, "", p2pkh, p2sh);
    }
    if (m_blockchain == Blockchain::DOGECOIN) {
        // DOGE version bytes: mainnet 0x1e ('D') / 0x16, testnet 0x71 / 0xc4.
        // Without this arm a primary-DOGE node falls through to the bool
        // overload's BTC branch (is_ltc==false) and renders DOGE payouts as
        // Bitcoin '1...' addresses. Display-only, reward-safe (scripts and
        // amounts are unchanged; only the human-readable address string is).
        uint8_t p2pkh = m_testnet ? 0x71 : 0x1e;
        uint8_t p2sh  = m_testnet ? 0xc4 : 0x16;
        return core::script_to_address(s, "", p2pkh, p2sh);
    }
    return core::script_to_address(s, m_blockchain == Blockchain::LITECOIN, m_testnet);
}

nlohmann::json MiningInterface::rest_current_payouts()
{
    nlohmann::json result = nlohmann::json::object();

    // #939: authoritative direct source, when a coin wires one (DASH has no
    // coinbase-builder PPLNS cache feeding this endpoint, so it returned {} on
    // a node with a full window and live balances). Only trust a non-empty
    // object -- an empty/absent feed falls through to the cache + fallback
    // below rather than masking them.
    if (m_current_payouts_fn) {
        auto direct = m_current_payouts_fn();
        if (direct.is_object() && !direct.empty())
            return direct;
    }

    // Script-to-address resolver (the row keys; /web/currency_info renders
    // the node-owner and donation addresses with the same one).
    auto resolve_addr = [this](const std::vector<unsigned char>& s) -> std::string {
        return primary_script_to_address(s);
    };

    // Primary source: cached PPLNS outputs from the coinbase builder.
    // These are always up-to-date with the latest share template and subsidy.
    auto cached = get_cached_pplns_outputs();
    if (!cached.empty()) {
        // Skip zero-address burn entries (20-byte zero hash: the PPLNS-empty
        // fallback of older builds; refresh_work never caches one now).
        static const std::string zero_burn = "0000000000000000000000000000000000000000";

        for (const auto& [script_hex, amount] : cached) {
            if (script_hex == zero_burn)
                continue;  // Don't expose the burn placeholder to the API

            // script_hex is a hex-encoded scriptPubKey — decode to bytes, then to address
            auto script_bytes = ParseHex(script_hex);
            std::string addr = resolve_addr(script_bytes);
            if (addr.empty() && script_bytes.size() > 33 && script_bytes.back() == 0xac) {
                // P2PK: PUSH<len> <pubkey> OP_CHECKSIG → hash pubkey → P2PKH address
                size_t pk_len = script_bytes[0];
                if (pk_len + 1 == script_bytes.size() - 1) {
                    // SHA256 → RIPEMD160 (Hash160)
                    unsigned char sha[32], rip[20];
                    CSHA256().Write(&script_bytes[1], pk_len).Finalize(sha);
                    CRIPEMD160().Write(sha, 32).Finalize(rip);
                    std::vector<unsigned char> p2pkh = {0x76, 0xa9, 0x14};
                    p2pkh.insert(p2pkh.end(), rip, rip + 20);
                    p2pkh.push_back(0x88);
                    p2pkh.push_back(0xac);
                    addr = resolve_addr(p2pkh);
                }
            }
            if (addr.empty())
                addr = script_hex;
            // p2pool returns coins (not satoshis)
            result[addr] = static_cast<double>(amount) / 1e8;
        }
        // Only short-circuit when we actually surfaced real payouts. If the
        // cache held ONLY the zero-address burn placeholder (PPLNS-empty
        // fallback state), result is empty here -- do NOT report {} as final;
        // fall through to the PayoutManager source below (#939).
        if (!result.empty())
            return result;
    }

    // Fallback: PayoutManager (for modes without coinbase builder)
    auto* pm = m_payout_manager_ptr ? m_payout_manager_ptr : m_payout_manager.get();
    if (pm && pm->has_pplns_data()) {
        uint64_t subsidy = 0;
        {
            std::lock_guard<std::mutex> lock(m_work_mutex);
            if (!m_cached_template.is_null())
                subsidy = m_cached_template.value("coinbasevalue", uint64_t(0));
        }
        if (subsidy > 0) {
            auto outputs = pm->calculate_pplns_outputs(subsidy);
            for (const auto& [script, amount] : outputs) {
                std::string addr = resolve_addr(script);
                if (addr.empty() && script.size() > 33 && script.back() == 0xac) {
                    size_t pk_len = script[0];
                    if (pk_len + 1 == script.size() - 1) {
                        unsigned char sha[32], rip[20];
                        CSHA256().Write(&script[1], pk_len).Finalize(sha);
                        CRIPEMD160().Write(sha, 32).Finalize(rip);
                        std::vector<unsigned char> p2pkh = {0x76, 0xa9, 0x14};
                        p2pkh.insert(p2pkh.end(), rip, rip + 20);
                        p2pkh.push_back(0x88);
                        p2pkh.push_back(0xac);
                        addr = resolve_addr(p2pkh);
                    }
                }
                if (addr.empty()) {
                    static const char* HEX = "0123456789abcdef";
                    addr.reserve(script.size() * 2);
                    for (unsigned char b : script) {
                        addr += HEX[b >> 4];
                        addr += HEX[b & 0x0f];
                    }
                }
                result[addr] = static_cast<double>(amount) / 1e8;
            }
        }
    }
    return result;
}

nlohmann::json MiningInterface::rest_users()
{
    // Prefer sharechain unique miners count (matches /global_stats)
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        if (sc.contains("shares_by_miner") && sc["shares_by_miner"].is_object()) {
            int count = static_cast<int>(sc["shares_by_miner"].size());
            if (count > 0) return nlohmann::json(count);
        }
    }
    // Fallback to payout manager
    auto* pm = m_payout_manager_ptr ? m_payout_manager_ptr : m_payout_manager.get();
    return pm ? nlohmann::json(pm->get_active_miners_count()) : nlohmann::json(0);
}

nlohmann::json MiningInterface::rest_fee()
{
    return m_pool_fee_percent;
}

std::string MiningInterface::block_explorer_prefix() const
{
    // Operator override wins on every coin (same source rest_web_currency_info
    // advertises as block_explorer_url_prefix), so a node configured for chainz
    // or any other explorer links found blocks through it.
    if (!m_custom_block_explorer.empty())
        return m_custom_block_explorer;
    // Label-keyed coins that share a Blockchain enum value (BCH on BITCOIN;
    // NMC AuxPoW) resolve from the coin label so a BCH node does not emit
    // Bitcoin's block explorer. Enum-native coins never match these labels.
    {
        std::string label = m_coin_label;
        for (auto& ch : label) if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 32);
        if (label == "BCH") return "https://blockchair.com/bitcoin-cash/block/";
        if (label == "NMC") return "https://nmc.tokenview.io/en/blockdetail/";
        // BIP-110 runs on Blockchain::BITCOIN, but a Bitcoin explorer holds
        // none of its fork blocks: the node's own explorer, or no link.
        if (label == "BIP110") return own_explorer_block_prefix();
    }
    switch (m_blockchain) {
    case Blockchain::LITECOIN:
        return m_testnet ? "https://blockchair.com/litecoin/testnet/block/"
                         : "https://blockchair.com/litecoin/block/";
    case Blockchain::BITCOIN:  return "https://blockchair.com/bitcoin/block/";
    case Blockchain::DOGECOIN: return "https://blockchair.com/dogecoin/block/";
    case Blockchain::DASH:     return "https://blockchair.com/dash/block/";
    // Blockchair does not list DigiByte; digiexplorer.info is the live DGB
    // explorer (matches rest_web_currency_info + classify.ts + c2pool-qt).
    case Blockchain::DIGIBYTE: return "https://digiexplorer.info/block/";
    default:                   return "";   // unknown coin -> caller emits null
    }
}

std::string MiningInterface::own_explorer_block_prefix() const
{
    if (!m_explorer_enabled)
        return "";
    std::string base = m_explorer_url.empty() ? std::string("/explorer") : m_explorer_url;
    while (!base.empty() && base.back() == '/')
        base.pop_back();
    return base + "/block?q=";
}

std::string MiningInterface::merged_block_explorer_prefix(const std::string& chain_label,
                                                          bool testnet)
{
    // No public testnet explorer is named for an aux chain, so on testnet the
    // link is null rather than a mainnet URL that cannot resolve the hash.
    // The node's network decides: aux rows carry the mainnet label ("DOGE")
    // on testnet too; a "t"-prefixed label is testnet by its name.
    if (testnet || (chain_label.size() > 1 && chain_label[0] == 't'))
        return "";
    std::string label = chain_label;
    for (auto& ch : label) if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 32);
    if (label == "DOGE") return "https://blockchair.com/dogecoin/block/";
    if (label == "NMC")  return "https://nmc.tokenview.io/en/blockdetail/";
    return "";
}

bool MiningInterface::found_block_chain_is_primary(const std::string& chain_label,
                                                   const std::string& parent_hash,
                                                   const std::string& node_symbol)
{
    // Only a merged (aux) row names the parent block it rode (#946).
    if (!parent_hash.empty())
        return false;
    if (node_symbol.empty() || chain_label.empty())
        return true;
    auto upper = [](std::string s) {
        for (auto& ch : s) if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 32);
        return s;
    };
    std::string label = chain_label;
    if (label.size() > 1 && label[0] == 't')   // testnet: "tLTC" is LTC
        label.erase(0, 1);
    return upper(label) == upper(node_symbol);
}

bool MiningInterface::is_primary_found_block(const FoundBlock& b) const
{
    return found_block_chain_is_primary(b.chain, b.parent_hash, node_symbol());
}

std::string MiningInterface::found_block_share_hash(const FoundBlock& b) const
{
    if (b.share_hash.empty() || !is_primary_found_block(b))
        return b.share_hash;
    auto lower = [](std::string s) {
        for (auto& ch : s) if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + 32);
        return s;
    };
    return lower(b.share_hash) == lower(b.hash) ? b.share_hash : std::string();
}

std::string MiningInterface::found_block_miner_display(const std::string& stored)
{
    if (stored.empty() || stored.size() % 2 != 0)
        return stored;
    for (char c : stored)
        if (!std::isxdigit(static_cast<unsigned char>(c)))
            return stored;   // an address: base58 / bech32 are never all-hex
    // All-hex: the pre-fix LTC peer path's HexStr(...). Decode it; an address
    // string comes back printable (v34/v35 m_address), a 20-byte pubkey hash
    // (v36) does not and has no script type to render it with.
    std::string decoded;
    decoded.reserve(stored.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return c - 'A' + 10;
    };
    for (size_t i = 0; i < stored.size(); i += 2)
        decoded.push_back(static_cast<char>((nib(stored[i]) << 4) | nib(stored[i + 1])));
    if (decoded.size() < 26 || decoded.size() > 90)
        return "";
    for (char c : decoded)
        if (!std::isalnum(static_cast<unsigned char>(c)))
            return "";
    return decoded;
}

namespace {
// A measured luck is "accurate" when the pool rate history covers at least
// this share of its round; below it the uncovered part was filled in at the
// covered mean, and the row is flagged approximate.
constexpr double kLuckAccurateCoverage = 0.9;
} // namespace

nlohmann::json MiningInterface::found_block_row_locked(const FoundBlock& b) const
{
    static const char* status_str[] = {"pending", "confirmed", "orphaned", "stale"};

    // actual_hash_difficulty: how far below target the WINNING hash landed,
    // = diff1 / block_hash (the p2pool-dash formula, web.py:1754). It is the
    // "quality of the found hash" the dashboard's drawDiffRatioBars / diamond
    // elevation / Hash Difficulty column all read, and which no backend has
    // ever emitted (#1137) -- so those visuals have been dead on every lane.
    //
    // It is ONLY meaningful where the BLOCK HASH IS the PoW hash: DASH (X11)
    // and BTC (SHA256d). On scrypt lanes (LTC/DOGE) and multi-algo DGB the
    // block identity hash is SHA256d while the PoW is a different function, so
    // diff1/block_hash would describe the WRONG hash. Those lanes emit null
    // here until a pow_hash is captured at find time -- a larger change,
    // deliberately scoped out (it needs a FoundBlock field + mint-path plumbing
    // on every scrypt lane). Emitting a plausible-but-wrong number would be the
    // exact fabricated-value defect the honest-null rule above exists to stop.
    const bool block_hash_is_pow_hash =
        (m_blockchain == Blockchain::DASH || m_blockchain == Blockchain::BITCOIN);
    auto actual_hash_difficulty = [&](const std::string& hash_hex) -> nlohmann::json {
        if (!block_hash_is_pow_hash || hash_hex.size() != 64)
            return nlohmann::json(nullptr);
        uint256 h;
        h.SetHex(hash_hex);
        if (h.IsNull()) return nlohmann::json(nullptr);
        double d = chain::target_to_difficulty(h);   // diff1 / hash
        return d > 0.0 ? nlohmann::json(d) : nlohmann::json(nullptr);
    };

    // #57 oracle parity: coin-generic block-explorer deep link (chainz-style),
    // block reward in whole coins, luck-provenance sample counts, and a
    // first-row pool luck aggregate. All DISPLAY-ONLY and honest-null (#942):
    // an unmeasured value is null, never a fabricated 0.
    // A merged (aux) row reachable here through /found_block/<hash> links its
    // OWN chain's explorer: the parent prefix sent a DOGE id to
    // blockchair/litecoin, which answers "not found".
    const bool primary_row = is_primary_found_block(b);
    const std::string explorer_prefix = primary_row
        ? block_explorer_prefix() : merged_block_explorer_prefix(b.chain, m_testnet);
    auto explorer_url = [&](const std::string& hash_hex) -> nlohmann::json {
        if (explorer_prefix.empty() || hash_hex.empty())
            return nlohmann::json(nullptr);
        return nlohmann::json(explorer_prefix + hash_hex);
    };
    // Node-role honesty (#942): a block with no local share_hash AND no
    // miner address is one this node did NOT find -- it was learned from a
    // peer over P2P relay. A relay node therefore has no local timing for
    // it, so luck_method must not fabricate a computed-luck label
    // ("first_block" wrongly implied a luck computation was attempted), and
    // the timing-derived fields are honest-absent (null) rather than a
    // real-looking 0.
    //
    // NAMING (2026-08-07): this predicate asks "do we hold a local record
    // of the block", NOT "did we find it" — a sharechain peer's block
    // satisfies it, because the gossiped share carries both fields. The
    // two questions were conflated under one name; authorship now has its
    // own field (b.authorship, emitted as found_by) set at the call site
    // that knows. The wire key `found_locally` keeps its existing meaning
    // and its existing consumers; read `found_by` for authorship.
    // An imported row (import_found_blocks) holds another node's record, not
    // this node's: it is learned, like a relayed one.
    const bool have_local_record = !b.imported
        && !(b.share_hash.empty() && b.miner.empty());
    // luck_method keeps its values; what they say after the effort rework:
    //   relayed              the row was learned from a peer with no local
    //                        record (found_locally false) and HAS a luck.
    //                        PROVENANCE only: its effort and luck are computed
    //                        like any other row's.
    //   first_block          no earlier main-chain block of the chain: effort
    //                        1.0 / luck 100 by definition (effort_method says
    //                        the same).
    //   simple_avg           a computed luck (effort_method says how:
    //                        "integrated" or "single_sample").
    //   netdiff_unavailable  no luck: the block's network difficulty cannot be
    //                        had (no header, none stored, none in the history).
    //   hashrate_unavailable no luck: no pool rate for the round (no history
    //                        over it and none sampled at find).
    //   interval_unavailable no luck for any other reason (not expected).
    // The predecessor is the previous main-chain block BY TIME, so a row at
    // an unknown or wrong height (the stale-job block of 2026-10-25 recorded
    // at height 0, the LTC rows stored at the share absheight) is timed like
    // any other.
    const bool first_block = b.effort_method == core::luck::EffortMethod::first_block;
    // Finite numbers only: a luck the JSON would render as null never goes
    // out under a method that claims a value (core::luck::effort_over drops
    // such an effort already).
    const bool has_effort = b.effort > 0.0 && b.luck > 0.0
        && std::isfinite(b.effort) && std::isfinite(b.luck);
    // A row with NO luck names the input that cannot be had, whatever its
    // provenance: that is the one thing a reader of a null needs to know.
    std::string method;
    if (first_block || has_effort)
        method = !have_local_record ? "relayed"
               : first_block        ? "first_block" : "simple_avg";
    else if (b.luck_missing == core::luck::MissingInput::difficulty)
        method = "netdiff_unavailable";
    else if (b.luck_missing == core::luck::MissingInput::rate)
        method = "hashrate_unavailable";
    else
        method = "interval_unavailable";
    // #942 second slice, extended to EVERY unmeasured field (production node,
    // 2026-08-05): the primary's rows for our own blocks rendered
    // network_difficulty=0.0, subsidy=0, pool_hashrate=0.0 as if they
    // were data. A zero that was never measured is emitted as null — the
    // same honesty rule the timing fields already follow — so the UI
    // renders '-' instead of a fabricated measurement. A luck of 0 on a
    // found_locally row means "not computed" (first block, or recorded
    // with no difficulty), never "0% lucky": also null.
    auto num_or_null = [](double v) {
        return v > 0.0 && std::isfinite(v) ? nlohmann::json(v) : nlohmann::json(nullptr);
    };
    // A MEASURED luck: an effort computed over a real round. The first
    // block's 100 % is a definition, not a measurement, so it carries no
    // luck_approximate. A measured luck is approximate unless the pool rate
    // history covers (nearly) the whole round.
    const bool luck_measured = has_effort && !first_block;
    // An imported effort is another node's integral over the same round:
    // accurate on the same terms, by the coverage of that node's history.
    const bool imported_effort = b.effort_method == core::luck::EffortMethod::imported;
    const bool luck_accurate = luck_measured
        && (b.effort_method == core::luck::EffortMethod::integrated || imported_effort)
        && b.history_coverage >= kLuckAccurateCoverage;
    // The network difficulty of the row's OWN chain. A merged (aux) row
    // stored before the aux difficulty was recorded holds the parent's, which
    // is not this block's: null.
    const double own_difficulty = found_block_luck_difficulty(b);
    // block_reward: the raw-duff subsidy expressed in whole coins, kept
    // ALONGSIDE the existing integer `subsidy` field. 1e8 base units per
    // coin holds for every lane this build serves (DASH/LTC/DOGE/BTC/DGB).
    nlohmann::json block_reward = b.subsidy != 0
        ? nlohmann::json(static_cast<double>(b.subsidy) / 1e8)
        : nlohmann::json(nullptr);
    auto str_or_null = [](const std::string& s) {
        return s.empty() ? nlohmann::json(nullptr) : nlohmann::json(s);
    };
    // Sample-count provenance. avg_*_used are the mean gross pool rate and
    // the mean network difficulty behind the effort: over the rate history
    // segments of the round (effort_method "integrated"), or the one reading
    // captured at find time ("single_sample" / first block). 0 samples and
    // null when the input was never measured (honest-null, #942) -- and for
    // an imported effort, which no rate or difficulty of this node's is
    // behind.
    const double rate_used = imported_effort ? 0.0
        : b.rate_used > 0.0 ? b.rate_used : b.rate_at_find.value;
    const double diff_used = imported_effort ? 0.0
        : b.difficulty_used > 0.0 ? b.difficulty_used : own_difficulty;
    const uint32_t rate_samples = imported_effort ? 0
                                : b.rate_used > 0.0 ? std::max<uint32_t>(b.luck_samples, 1)
                                : b.rate_at_find.value > 0.0 ? 1 : 0;
    const uint32_t diff_samples = imported_effort ? 0
                                : b.difficulty_used > 0.0 ? std::max<uint32_t>(b.luck_samples, 1)
                                : own_difficulty > 0.0 ? 1 : 0;
    // The share of the round measured behind the effort shown: this node's
    // rate history's, or, for an imported effort, the source node's.
    nlohmann::json history_coverage = nullptr;
    if (b.effort_method == core::luck::EffortMethod::integrated
        || b.effort_method == core::luck::EffortMethod::single_sample
        || imported_effort)
        history_coverage = b.history_coverage;
    // Evaluated before the initializer: "miner" sets it, "miner_unknown" reads it.
    bool miner_unknown = false;
    const std::string row_miner_shown = found_block_row_miner(b.miner, &miner_unknown);
    return {
        {"ts", b.ts},
        {"hash", b.hash},
        {"number", b.height},
        {"height", b.height},
        {"status", status_str[static_cast<int>(b.status)]},
        {"verified", b.status == BlockStatus::confirmed},
        {"checks", b.check_count},
        {"chain", b.chain},
        {"confirmations", b.confirmations},
        // Rendered on read so a pre-fix peer row's raw hex never reaches the
        // UI as if it were an address (found_block_miner_display).
        {"miner", row_miner_shown},
        {"miner_unknown", miner_unknown},
        // #946: no share behind the find (e.g. an aux solve that missed the
        // share target) is null, never "". A pre-fix finder row naming the
        // winner's PARENT share is null too (found_block_share_hash).
        {"share", str_or_null(found_block_share_hash(b))},
        {"found_locally", have_local_record},
        // Authorship, set at the call site that knows. "unknown" is a real
        // answer -- a coin lane that has not labelled its sites -- and the
        // UI must render it as unknown rather than folding it into either
        // claim.
        {"found_by", b.authorship == BlockAuthorship::this_node
                         ? "this_node"
                         : b.authorship == BlockAuthorship::sharechain_peer
                               ? "sharechain_peer" : "unknown"},
        {"network_difficulty", num_or_null(own_difficulty)},
        {"actual_hash_difficulty", actual_hash_difficulty(b.hash)},
        {"share_difficulty", num_or_null(b.share_difficulty)},
        // The GROSS pool rate sampled when the block was recorded (the
        // sharechain estimator over 1 - stale proportion) -- as far as it can
        // be trusted. pool_hashrate_source says which:
        //   "recorded"  the stored value;
        //   "history"   the rate history's reading at the block's own time,
        //               standing in (in memory, never on disk) for a stored
        //               value that is missing or is not plausibly a pool
        //               rate (core::luck::rate_at_find_plausible);
        //   null        neither: no usable rate at find.
        {"pool_hashrate_at_find", num_or_null(b.rate_at_find.value)},
        {"pool_hashrate_source",
             b.rate_at_find.source == RateAtFindSource::recorded ? nlohmann::json("recorded")
           : b.rate_at_find.source == RateAtFindSource::history  ? nlohmann::json("history")
                                                                  : nlohmann::json(nullptr)},
        {"subsidy", b.subsidy != 0 ? nlohmann::json(b.subsidy)
                                   : nlohmann::json(nullptr)},
        // Luck as effort (core/pool_luck.hpp). time_to_find runs from
        // prev_block_hash, the previous MAIN-CHAIN block of the chain by
        // time; expected_time = time_to_find / effort; luck = 100 / effort.
        // Every row gets them, a peer-learned ("relayed") one too. null only
        // when an input cannot be had (luck_method names it) -- and
        // time_to_find on a first block, which has no round.
        {"expected_time", num_or_null(b.expected_time)},
        {"time_to_find", num_or_null(b.time_to_find)},
        {"luck", num_or_null(b.luck)},
        {"luck_method", method},
        {"effort", num_or_null(b.effort)},
        // "integrated" | "single_sample" | "first_block", or "imported": the
        // node this history was imported from (--import-found-blocks)
        // integrated the same round over more of it than this node's own
        // history covers; history_coverage is then THAT node's coverage.
        {"effort_method", b.effort_method == core::luck::EffortMethod::none
                              ? nlohmann::json(nullptr)
                              : nlohmann::json(core::luck::effort_method_name(b.effort_method))},
        {"prev_block_hash", str_or_null(b.prev_block_hash)},
        {"history_coverage", history_coverage},
        // The row is a block of the main chain for luck: it ends a round, is
        // a predecessor and counts as found. false when orphaned or stale,
        // and when still pending while the node's header chain, which spans
        // the block's time, does not hold it.
        {"main_chain", b.luck_main_chain},
        // What a PERIOD counts of this row, so a consumer summing rows gets
        // the server's period luck: luck = sum(measured) / sum(effort_covered)
        // (+ current_round.effort_covered).
        //   effort_covered  the round's contribution to blocks_expected: the
        //                   integral over the time the rate history covers
        //                   (NOT scaled to the whole round, unlike `effort`);
        //                   the whole effort for a single_sample round; 1.0
        //                   for a first block; null without an effort.
        //   measured        the block counts in k: on the main chain, with
        //                   an effort, and (integrated) found while the
        //                   history was watching.
        {"effort_covered", num_or_null(b.effort_covered)},
        {"measured", b.luck_measured},
        // #57 oracle-parity residual fields (all DISPLAY-ONLY, honest-null):
        {"block_reward", block_reward},
        {"explorer_url", explorer_url(b.hash)},
        {"from_history", b.from_history},
        // Where the row came from: "imported" from another node's history
        // (--import-found-blocks; its hash validated against this node's
        // header chain, the rest trusted from the source), "recorded" by
        // this node.
        {"provenance", b.imported ? "imported" : "recorded"},
        // true: a measured luck from a single sample or a partly covered
        // round; false: integrated over a (nearly) fully covered round; null
        // (not false) when no luck was measured, so the UI renders '-'
        // rather than claiming a precise measurement.
        {"luck_approximate", luck_measured ? nlohmann::json(!luck_accurate)
                                           : nlohmann::json(nullptr)},
        {"avg_hashrate_used", num_or_null(rate_used)},
        {"hashrate_samples_used", rate_samples},
        {"avg_difficulty_used", num_or_null(diff_used)},
        {"diff_samples_used", diff_samples},
        // #946 explorer fields. Missing = null, never "" or 0 (restored
        // pre-#946 records included).
        {"parent_hash", str_or_null(b.parent_hash)},
        {"parent_height", b.parent_height && *b.parent_height > 0
                              ? nlohmann::json(*b.parent_height)
                              : nlohmann::json(nullptr)},
        {"coinbase_txid", str_or_null(b.coinbase_txid)},
        {"tx_count", b.tx_count ? nlohmann::json(*b.tx_count)
                                : nlohmann::json(nullptr)}
    };
}

nlohmann::json MiningInterface::rest_recent_blocks()
{
    return rest_recent_blocks_at(static_cast<double>(std::time(nullptr)));
}

nlohmann::json MiningInterface::rest_recent_blocks_at(double now)
{
    nlohmann::json arr = nlohmann::json::array();

    // How each measured luck was derived (first-row counts below).
    uint64_t integrated = 0, single_sample = 0, imported = 0, accurate = 0, approximate = 0;

    std::lock_guard<std::mutex> lock(m_blocks_mutex);
    // Derived fields are recomputed from the inputs on every read: the rate
    // history grows by a sample a minute, and a row's round is whatever the
    // rows around it say it is right now. One pass yields the rows and the
    // pool luck below.
    PoolLuck pl;
    derive_found_block_luck_locked(&pl, now);
    for (const auto& b : m_found_blocks) {
        // THIS chain's blocks only. A merged (aux) find shares the ledger --
        // record_merged_found_block keeps it there for verification and
        // persistence -- but it is not a block of this chain: it belongs on
        // /recent_merged_blocks, and must not count toward the "Recent Blocks"
        // total or the pool luck below. The finder listed its DOGE 6454700
        // here as a second row (2026-11-12); its peers, which learn aux finds
        // only into the merged list, did not.
        if (!is_primary_found_block(b)) continue;
        auto row = found_block_row_locked(b);
        if (row["luck_approximate"].is_boolean()) {
            if (row["luck_approximate"].get<bool>()) ++approximate; else ++accurate;
            if (b.effort_method == core::luck::EffortMethod::integrated) ++integrated;
            else if (b.effort_method == core::luck::EffortMethod::imported) ++imported;
            else ++single_sample;
        }
        arr.push_back(std::move(row));
    }

    // First-row pool luck (#57): the summary keys ride on arr[0] so a
    // consumer reads them without a second request.
    //
    // pool_avg_luck is the PERIOD luck over all time: blocks found over
    // blocks expected, k / sum(effort), the open round's effort so far
    // included (the same figure as /luck_stats periods.all). It was the
    // arithmetic mean of the per-block luck values: E[1/effort] is infinite,
    // so that mean read 1281 % on DASH (true 101 %) and 4,416,464 % on an LTC
    // node holding three rows recorded at its own 4 MH/s.
    if (!arr.empty()) {
        auto pct = [](bool has, double v) {
            return has ? nlohmann::json(v) : nlohmann::json(nullptr);
        };
        arr[0]["blocks_for_luck"]            = pl.all.k;
        arr[0]["pool_avg_luck"]              = pct(pl.all.has_luck, pl.all.luck);
        arr[0]["blocks_found"]               = pl.all.k;
        arr[0]["blocks_expected"]            = pct(pl.all.has_luck, pl.all.expected);
        arr[0]["pool_luck_ci95_low"]         = pct(pl.all.has_luck, pl.all.ci_low);
        arr[0]["pool_luck_ci95_high"]        = pct(pl.all.has_luck, pl.all.ci_high);
        arr[0]["accurate_luck_count"]        = accurate;
        arr[0]["approximate_luck_count"]     = approximate;
        arr[0]["time_weighted_luck_count"]   = integrated;
        arr[0]["simple_avg_luck_count"]      = 0;
        arr[0]["single_hashrate_luck_count"] = single_sample;
        arr[0]["imported_luck_count"]        = imported;
        arr[0]["luck_note"] =
            "Luck is 100 / effort. Effort is the number of blocks the pool "
            "expected to find over the round: the gross pool hashrate over "
            "network difficulty, integrated from the previous main-chain block "
            "(effort_method \"integrated\"; history_coverage is the share of the "
            "round the rate history covers), or one sample taken at find time "
            "where no history covers the round (\"single_sample\"), or the "
            "integral of the node the history was imported from where it covers "
            "more of the round (\"imported\"; history_coverage is that node's). "
            "The first block counts as 1 found for 1 expected. pool_avg_luck is "
            "blocks found over blocks expected, never a mean of per-block luck.";
    }
    return arr;
}

nlohmann::json MiningInterface::rest_found_block(const std::string& hash)
{
    // Stored hashes are uint256::GetHex() (lowercase); accept any case.
    std::string want = hash;
    for (auto& c : want)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    std::lock_guard<std::mutex> lock(m_blocks_mutex);
    recompute_found_block_luck_locked();
    for (const auto& b : m_found_blocks)
        if (b.hash == want)
            return found_block_row_locked(b);
    return nlohmann::json(nullptr);
}

nlohmann::json MiningInterface::rest_checkpoint()
{
    if (m_checkpoint_latest_fn)
        return m_checkpoint_latest_fn();
    return nlohmann::json::object({{"error", "checkpoint store not configured"}});
}

nlohmann::json MiningInterface::rest_checkpoints()
{
    if (m_checkpoints_all_fn)
        return m_checkpoints_all_fn();
    return nlohmann::json::array();
}

nlohmann::json MiningInterface::rest_uptime()
{
    // Return daemon uptime in seconds (m_start_time set at MiningInterface construction)
    auto now = std::chrono::steady_clock::now();
    auto uptime_seconds = std::chrono::duration_cast<std::chrono::seconds>(now - m_start_time).count();
    return nlohmann::json(uptime_seconds);
}

nlohmann::json MiningInterface::rest_connected_miners()
{
    // p2pool returns a simple array of unique miner addresses
    auto workers = effective_stratum_workers();
    std::set<std::string> unique_addrs;
    for (const auto& [sid, w] : workers) {
        // Strip worker suffix: "addr.worker" → "addr"
        std::string base = w.username;
        auto dot = base.find('.');
        if (dot != std::string::npos) base = base.substr(0, dot);
        unique_addrs.insert(base);
    }
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& addr : unique_addrs)
        arr.push_back(addr);
    return arr;
}

nlohmann::json MiningInterface::rest_stratum_stats(bool reveal_ips)
{
    // p2pool format: { pool: {...}, workers: {...} }
    // stratum.html reads data.pool.* and data.workers.*
    // #1985: unless reveal_ips, every miner address below (remote_endpoint and
    // the ip_connections / ip_workers keys) is a mask_ip_endpoint() token.
    nlohmann::json result = nlohmann::json::object();
    auto workers = effective_stratum_workers();
    auto now = std::time(nullptr);
    auto now_steady = std::chrono::steady_clock::now();

    double total_hashrate = 0.0;
    uint64_t total_accepted = 0, total_rejected = 0, total_stale = 0;
    std::set<std::string> unique_addrs;
    std::map<std::string, int> ip_connections;   // IP → connection count
    std::map<std::string, std::set<std::string>> ip_workers_set; // IP → unique worker keys ("ADDRESS.worker")
    const auto liveness = observe_worker_liveness(workers, now_steady);
    int connections_silent = 0;
    int connections_hashing = 0, connections_standby = 0, connections_stalled = 0;
    int connections_standby_elsewhere = 0;
    // A worker with several connections takes its most active one's state:
    // hashing > stalled > standby.
    auto state_rank = [](const std::string& s) {
        return s == "hashing" ? 2 : s == "stalled" ? 1 : 0;
    };

    nlohmann::json workers_json = nlohmann::json::object();
    for (const auto& [sid, w] : workers) {
        const WorkerLiveness& lv = liveness.at(sid);
        if (lv.silent) ++connections_silent;
        const std::string state = session_state(lv);
        if (state == "hashing") ++connections_hashing;
        else if (state == "standby") {
            ++connections_standby;
            if (lv.hashing_elsewhere) ++connections_standby_elsewhere;
        }
        else ++connections_stalled;
        if (is_submitting(lv)) total_hashrate += w.hashrate;
        total_accepted += w.accepted;
        total_rejected += w.rejected;
        total_stale += w.stale;
        unique_addrs.insert(w.username);

        // Key by worker name: "ADDRESS.worker" (like p2pool)
        std::string worker_key = w.worker_name.empty()
            ? w.username
            : w.username + "." + w.worker_name;

        // Track connections per IP
        // #965 Phase-2: IPv6-aware split (endpoint is bracketed for v6 at the
        // stratum producer), so group by the bare host across both families.
        std::string ip = core::parse_host_port(w.remote_endpoint).host;
        if (!ip.empty()) {
            if (!reveal_ips)
                ip = core::mask_ip_endpoint(ip);
            ip_connections[ip]++;
            // A farm behind one NAT often pays every rig to one address and
            // tells them apart by the worker suffix; count those as separate
            // workers, or stratum.html flags ~1 conn/rig as "High".
            ip_workers_set[ip].insert(worker_key);
        }

        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            now_steady - w.connected_at).count();
        auto first_seen_ts = static_cast<uint64_t>(now) - static_cast<uint64_t>(elapsed);

        // Aggregate multiple connections for the same worker (p2pool behavior)
        if (workers_json.contains(worker_key)) {
            workers_json[worker_key]["connections"] = workers_json[worker_key]["connections"].get<int>() + 1;
            workers_json[worker_key]["connection_difficulties"].push_back(w.difficulty);
            workers_json[worker_key]["hash_rate"] = workers_json[worker_key]["hash_rate"].get<double>() + w.hashrate;
            workers_json[worker_key]["dead_hash_rate"] = workers_json[worker_key]["dead_hash_rate"].get<double>() + w.dead_hashrate;
            workers_json[worker_key]["accepted"] = workers_json[worker_key]["accepted"].get<uint64_t>() + w.accepted;
            workers_json[worker_key]["rejected"] = workers_json[worker_key]["rejected"].get<uint64_t>() + w.rejected;
            workers_json[worker_key]["stale"] = workers_json[worker_key]["stale"].get<uint64_t>() + w.stale;
            if (w.rtt_ms > workers_json[worker_key].value("rtt_ms", 0.0))
                workers_json[worker_key]["rtt_ms"] = w.rtt_ms;
            workers_json[worker_key]["shares"] = workers_json[worker_key]["shares"].get<uint64_t>() + w.accepted + w.stale;
            // Keep earliest first_seen
            if (first_seen_ts < workers_json[worker_key]["first_seen"].get<uint64_t>())
                workers_json[worker_key]["first_seen"] = first_seen_ts;
            // #959: a worker is silent only if every one of its connections is;
            // report the freshest connection's silence.
            auto& wj = workers_json[worker_key];
            wj["silent"] = wj["silent"].get<bool>() && lv.silent;
            if (lv.silent_seconds < wj["silent_seconds"].get<int64_t>()) {
                wj["silent_seconds"] = lv.silent_seconds;
                wj["silent_threshold_seconds"] = lv.threshold_seconds;
            }
            if (state_rank(state) > state_rank(wj["state"].get<std::string>()))
                wj["state"] = state;
            wj["hashing_elsewhere"] = wj["hashing_elsewhere"].get<bool>() && lv.hashing_elsewhere;
            if (lv.has_shared) {
                wj["ever_submitted"] = true;
                if (wj["last_share_age_s"].is_null()
                    || lv.silent_seconds < wj["last_share_age_s"].get<int64_t>())
                    wj["last_share_age_s"] = lv.silent_seconds;
            }
        } else {
            workers_json[worker_key] = {
                {"hash_rate", w.hashrate},
                {"dead_hash_rate", w.dead_hashrate},
                {"connections", 1},
                {"connection_difficulties", nlohmann::json::array({w.difficulty})},
                {"last_seen", static_cast<uint64_t>(now)},
                {"first_seen", first_seen_ts},
                {"difficulty", w.difficulty},
                {"accepted", w.accepted},
                {"rejected", w.rejected},
                {"stale", w.stale},
                {"shares", w.accepted + w.stale},
                {"connected_seconds", elapsed},
                {"remote_endpoint", reveal_ips || w.remote_endpoint.empty()
                                        ? w.remote_endpoint
                                        : core::mask_ip_endpoint(w.remote_endpoint)},
                {"rtt_ms", w.rtt_ms},
                {"silent", lv.silent},
                {"silent_seconds", lv.silent_seconds},
                {"silent_threshold_seconds", lv.threshold_seconds},
                {"state", state},
                // Not hashing here, and its payout address hashes through
                // another node (sharechain evidence; a failback session reads
                // standby with ever_submitted true).
                {"hashing_elsewhere", lv.hashing_elsewhere},
                {"ever_submitted", lv.has_shared},
                // Seconds since this worker's last accepted share on this node
                // (poll resolution); null when it never shared here.
                {"last_share_age_s", lv.has_shared
                                         ? nlohmann::json(lv.silent_seconds)
                                         : nlohmann::json(nullptr)}
            };
        }
        // The login's payout is not its own address ("address invalid →
        // redistributed"): shown with the worker.
        if (!w.payout_warning.empty())
            workers_json[worker_key]["payout_warning"] = w.payout_warning;
    }

    // Pool-level stats (stratum.html reads data.pool.*). The object is THIS
    // node's stratum only, as "scope" states; the name "pool" stays for
    // the readers that use it. Pool-wide numbers: /global_stats.
    auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
        now_steady - m_stratum_start_time).count();
    double total_shares = static_cast<double>(total_accepted + total_rejected + total_stale);
    double submission_rate = (uptime > 0) ? (total_shares / static_cast<double>(uptime)) : 0.0;

    nlohmann::json ip_workers_json = nlohmann::json::object();
    for (const auto& [ip, wset] : ip_workers_set)
        ip_workers_json[ip] = static_cast<int>(wset.size());

    result["pool"] = {
        {"scope", "node"},
        {"connections", static_cast<int>(workers.size())},
        {"connections_active", static_cast<int>(workers.size()) - connections_silent},
        {"connections_silent", connections_silent},
        {"connections_hashing", connections_hashing},
        {"connections_standby", connections_standby},
        {"connections_standby_elsewhere", connections_standby_elsewhere},
        {"connections_stalled", connections_stalled},
        {"workers", static_cast<int>(unique_addrs.size())},
        {"unique_addresses", static_cast<int>(unique_addrs.size())},
        {"total_accepted", total_accepted},
        {"total_rejected", total_rejected},
        {"total_stale", total_stale},
        {"submission_rate", submission_rate},
        {"uptime", static_cast<double>(uptime)},
        {"hashrate", total_hashrate},
        {"ip_connections", ip_connections},
        {"ip_workers", ip_workers_json}
    };
    result["workers"] = workers_json;

    return result;
}

nlohmann::json MiningInterface::rest_miner_thresholds()
{
    nlohmann::json result = nlohmann::json::object();

    // Get pool hashrate from global_stats computation
    auto gs = rest_global_stats();
    double pool_hr = gs.value("pool_hash_rate", 0.0);

    // Get block subsidy from cached GBT template
    uint64_t subsidy = 156250000; // default 1.5625 LTC
    if (m_cached_template.contains("coinbasevalue"))
        subsidy = m_cached_template.value("coinbasevalue", subsidy);

    // Network params (testnet defaults, overridden by config)
    uint32_t chain_length = 400;  // REAL_CHAIN_LENGTH
    uint32_t share_period = 4;    // SHARE_PERIOD
    if (m_node) {
        auto hs = m_node->get_hashrate_stats();
        if (hs.contains("chain_length"))
            chain_length = hs.value("chain_length", chain_length);
        if (hs.contains("share_period"))
            share_period = hs.value("share_period", share_period);
    }

    double window_sec = static_cast<double>(chain_length) * share_period;

    // min_hashrate = pool_hashrate / chain_length (1 share per window)
    double min_hr_normal = pool_hr / chain_length;
    double min_hr_dust = min_hr_normal / 30.0; // 30x DUST range

    // min_payout = subsidy / chain_length
    const double block_subsidy = static_cast<double>(subsidy) / 1e8;
    double min_payout = block_subsidy / chain_length;

    result["pool_hashrate"] = pool_hr;
    result["min_hashrate_normal"] = min_hr_normal;
    result["min_hashrate_dust"] = min_hr_dust;
    // #2065: coin-neutral keys, in the node's own coin. The *_ltc keys carry
    // the same values on every coin and are deprecated aliases.
    result["min_payout"] = min_payout;
    result["block_subsidy"] = block_subsidy;
    result["min_payout_ltc"] = min_payout;
    result["block_subsidy_ltc"] = block_subsidy;
    result["chain_length"] = chain_length;
    result["share_period"] = share_period;
    result["window_seconds"] = window_sec;
    result["dust_range"] = 30;

    // Human-readable formatting
    auto fmt_hr = [](double hr) -> std::string {
        char buf[32];
        if (hr >= 1e12) { snprintf(buf, sizeof(buf), "%.2f TH/s", hr / 1e12); return buf; }
        if (hr >= 1e9)  { snprintf(buf, sizeof(buf), "%.2f GH/s", hr / 1e9);  return buf; }
        if (hr >= 1e6)  { snprintf(buf, sizeof(buf), "%.2f MH/s", hr / 1e6);  return buf; }
        if (hr >= 1e3)  { snprintf(buf, sizeof(buf), "%.2f KH/s", hr / 1e3);  return buf; }
        snprintf(buf, sizeof(buf), "%.0f H/s", hr); return buf;
    };
    result["min_hashrate_display"] = fmt_hr(min_hr_dust);
    result["pool_hashrate_display"] = fmt_hr(pool_hr);

    return result;
}

// #921: observability-only additive V36 crossing summary. Flattens the real
// ratchet figures rest_version_signaling() already computes (the same numbers
// the /v36_status card and the debug.log crossing gauge read) into four flat
// keys, so a dashboard polling /global_stats or /local_stats sees the V35->V36
// cross without a second fetch. Additive only: no existing key is renamed or
// removed. Never a stub -- every value tracks live sharechain state.
static nlohmann::json v36_crossing_summary(const nlohmann::json& vs, int64_t cached_share_version)
{
    int64_t v36_shares = vs.value("overall_v36_shares", static_cast<int64_t>(0)); // format-latched
    int64_t v36_votes  = vs.value("overall_v36_votes",  static_cast<int64_t>(0)); // desired-version
    double  sampling   = vs.value("sampling_signaling", 0.0);                     // work-weighted %
    bool    active     = cached_share_version >= 36;
    if (vs.contains("auto_ratchet") && vs["auto_ratchet"].is_object())
        active = vs["auto_ratchet"].value("v36_active", active);
    return nlohmann::json{
        {"v36_active",     active},
        {"v36_percentage", sampling},
        {"v36signaling",   v36_votes > v36_shares ? v36_votes - v36_shares : static_cast<int64_t>(0)},
        {"v36native",      v36_shares},
    };
}

nlohmann::json MiningInterface::rest_global_stats()
{
    // Return p2pool-compatible pool statistics
    nlohmann::json result = nlohmann::json::object();
    
    double pool_rate = 0.0;
    int unique_miners = 0;
    int total_shares = 0;
    int orphan_shares = 0, dead_shares = 0;
    int chain_height = 0;

    // p2pool web.py get_global_stats() reports the pool's FLOOR share
    // difficulty, not the sharechain average:
    //     min_difficulty = target_to_difficulty(tracker.items[best_share].max_target)
    // These are different quantities -- max_target is the per-share difficulty
    // FLOOR carried in the share header, while the average is a window mean that
    // drifts with vardiff. The per-coin sharechain-stats hook publishes the
    // p2pool quantity as "min_difficulty"; a coin that does not publish it has
    // no honest answer, and p2pool itself returns None for the whole payload
    // while the chain is too young, so the field is emitted as null rather than
    // a literal 1.0 that reads as a real floor.
    std::optional<double> min_difficulty;
    // #1482: the sharechain provider's anchored get_average_stale_prop, when it
    // supplies one (see below).
    std::optional<double> sc_pool_stale_prop;

    // Populate from sharechain
    nlohmann::json sc_snapshot;  // #921: reused for the additive V36 crossing summary below
    if (m_sharechain_stats_fn) {
        sc_snapshot = m_sharechain_stats_fn();
        auto& sc = sc_snapshot;
        if (sc.contains("total_shares"))
            total_shares = sc["total_shares"].get<int>();
        if (sc.contains("orphan_shares"))
            orphan_shares = sc["orphan_shares"].get<int>();
        if (sc.contains("dead_shares"))
            dead_shares = sc["dead_shares"].get<int>();
        if (sc.contains("chain_height"))
            chain_height = sc["chain_height"].get<int>();
        if (sc.contains("min_difficulty") && sc["min_difficulty"].is_number()
            && sc["min_difficulty"].get<double>() > 0.0)
            min_difficulty = sc["min_difficulty"].get<double>();
        if (sc.contains("pool_stale_prop") && sc["pool_stale_prop"].is_number())
            sc_pool_stale_prop = sc["pool_stale_prop"].get<double>();
        if (sc.contains("shares_by_miner") && sc["shares_by_miner"].is_object())
            unique_miners = static_cast<int>(sc["shares_by_miner"].size());
    }

    // Pool hashrate from P2P node's get_pool_attempts_per_second (p2pool-correct)
    if (m_pool_hashrate_fn) {
        double hr = m_pool_hashrate_fn();
        if (hr > 0) pool_rate = hr;
    }
    
    // Network difficulty and hashrate. A coin whose difficulty only the
    // coin-work summary carries (DGB) read 0 here until /local_stats was
    // polled; the summary is read here too, once: the parent template
    // height below reuses it.
    const CoinWorkInfo coin_work = refresh_coin_work();
    double net_diff = m_network_difficulty.load(std::memory_order_relaxed);
    double net_hashrate = 0.0;
    if (net_diff > 0) {
        // network_hashrate = net_difficulty * 2^32 / block_period, at THIS
        // coin's block interval. It was a fixed 150 s (LTC's): 4x too high
        // on BTC / BCH (600 s), 2x too low on a DGB algo (75 s).
        net_hashrate = net_diff * 4294967296.0 / coin_block_period();
    }
    // A coin that knows its chain work over a window replaces the tip-difficulty
    // estimate (DASH: DarkGravityWave swings the tip difficulty ~2x within hours,
    // so the formula above read the network at 5.6 PH/s while Dash Core's
    // getnetworkhashps said 3.25 PH/s on 2026-11-16).
    if (m_network_hashrate_fn) {
        const double hr = m_network_hashrate_fn();
        if (hr > 0) net_hashrate = hr;
    }

    // p2pool field names the dashboard expects
    // pool_stale_prop = stales / (lookbehind + stales), matching p2pool's get_average_stale_prop()
    int stales = orphan_shares + dead_shares;
    int good = total_shares - stales;
    double pool_stale_prop = (good + stales > 0) ? static_cast<double>(stales) / (good + stales) : 0.0;
    // #1482: prefer the ANCHORED-window get_average_stale_prop the sharechain
    // stats provider computes over min(height, 3600/SHARE_PERIOD) from the LIVE
    // head, when it supplies one. The count-over-CHAIN_LENGTH value above flapped
    // (0.05<->0.40) because it changed with whichever raw fork was tallest; the
    // anchored value does not. Coin-generic: absent on lanes that don't set it,
    // so they keep the legacy value.
    if (sc_pool_stale_prop)
        pool_stale_prop = *sc_pool_stale_prop;
    // p2pool web.py get_global_stats():
    //     nonstale_hash_rate      = get_pool_attempts_per_second(...)
    //     pool_nonstale_hash_rate = nonstale_hash_rate
    //     pool_hash_rate          = nonstale_hash_rate / (1 - stale_prop)
    // get_pool_attempts_per_second sums the work of shares that actually made
    // the chain, so the estimator output IS the NON-STALE rate; the gross rate
    // is that grossed UP by the stale fraction. c2pool had the two fields
    // assigned the other way round (gross = estimator, nonstale = estimator
    // scaled DOWN), i.e. both wrong and in opposite directions. Masked so far
    // only because pool_stale_prop has been 0 in practice.
    result["pool_nonstale_hash_rate"] = pool_rate;
    result["pool_hash_rate"] = (pool_stale_prop < 1.0)
        ? pool_rate / (1.0 - pool_stale_prop)
        : pool_rate;  // degenerate all-stale window: do not divide by zero
    result["pool_stale_prop"] = pool_stale_prop;
    if (min_difficulty)
        result["min_difficulty"] = *min_difficulty;
    else
        result["min_difficulty"] = nullptr;
    result["network_block_difficulty"] = net_diff;
    // The author fee the pool pays now: the donation output's share of the
    // current PPLNS outputs. Pool-wide, so not /local_stats author_fee_percent
    // (each share carries its own minter's donation).
    result["pool_author_fee_percent"] = pool_author_fee_percent();

    // Additional fields
    result["network_hashrate"] = net_hashrate;
    result["shares_in_chain"] = total_shares;
    result["unique_miners"] = unique_miners;
    // WHAT unique_miners COUNTS, stated so the card can label it (production node,
    // 2026-08-05: the operator read 5 against ~33 connected rigs and called
    // it wrong — it was counting something else). It is the number of
    // DISTINCT PAYOUT ADDRESSES holding shares in the sharechain window,
    // POOL-WIDE (every node's miners, workers collapsed per address); the
    // rigs number the operator expected is local stratum sessions, published
    // separately here so the two can never be conflated again.
    result["unique_miners_scope"] = "sharechain-payout-addresses-pool-wide";
    {
        int local_workers = 0;
        auto workers = effective_stratum_workers();
        local_workers = static_cast<int>(workers.size());
        result["local_workers"] = local_workers;
    }
    result["current_height"] = chain_height;
    result["uptime_seconds"] = rest_uptime();
    result["status"] = "operational";
    // last_block: was a hardcoded 0 since the field's introduction — never
    // set on any chain (both production nodes showed 0 with 100+ ledger rows).
    // Sourced from the found-block ledger (persistent, so a restart does not
    // zero it): the newest parent-chain block that /recent_blocks lists as
    // main_chain, at or below the height the template builds
    // (last_parent_block_locked; /local_stats last_block_found is the same
    // row).
    {
        // Read before m_blocks_mutex (it takes m_work_mutex); the coin-work
        // summary read above is reused, not asked again.
        const uint64_t parent_height = parent_template_height(&coin_work);
        // network_height: the height of the block the parent chain's
        // template builds, the /local_stats network_height; null when
        // not known. current_height above is the sharechain's.
        result["network_height"] = parent_height
            ? nlohmann::json(static_cast<int64_t>(parent_height))
            : nlohmann::json(nullptr);
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        const LastParentBlock last = last_parent_block_locked(parent_height);
        result["last_block"] = last.height;
        result["last_block_ts"] =
            last.ts ? nlohmann::json(last.ts) : nlohmann::json(nullptr);
    }

    // #921: additive V36 crossing summary (see v36_crossing_summary). Reuses the
    // snapshot already read above; no key renamed or removed.
    result.update(v36_crossing_summary(
        rest_version_signaling(sc_snapshot.is_null() ? nullptr : &sc_snapshot),
        m_cached_share_version));

    return result;
}

nlohmann::json MiningInterface::rest_sharechain_stats()
{
    // Delegate to the live tracker callback if wired
    if (m_sharechain_stats_fn)
        return m_sharechain_stats_fn();

    // Fallback: return empty stub when no tracker is connected
    nlohmann::json result = nlohmann::json::object();
    result["total_shares"] = 0;
    result["shares_by_version"] = nlohmann::json::object();
    result["shares_by_miner"] = nlohmann::json::object();
    result["chain_height"] = 0;
    result["chain_tip_hash"] = "";
    result["fork_count"] = 0;
    result["heaviest_fork_weight"] = 0.0;
    result["average_difficulty"] = 1.0;
    result["difficulty_trend"] = nlohmann::json::array();
    auto now = std::time(nullptr);
    nlohmann::json timeline = nlohmann::json::array();
    for (int i = 5; i >= 0; --i) {
        nlohmann::json slot;
        slot["timestamp"] = now - (i * 600);
        slot["share_count"] = 0;
        slot["miner_distribution"] = nlohmann::json::object();
        timeline.push_back(slot);
    }
    result["timeline"] = timeline;
    return result;
}

nlohmann::json MiningInterface::rest_sharechain_window()
{
    if (m_sharechain_window_fn)
        return m_sharechain_window_fn();

    // Fallback stub
    nlohmann::json result;
    result["shares"] = nlohmann::json::array();
    result["total"] = 0;
    result["best_hash"] = "";
    result["chain_length"] = 0;
    return result;
}

void MiningInterface::start_pplns_precompute()
{
    // Guard: only spawn once. After detach(), joinable() is false, so
    // the old guard allowed re-spawning. Use atomic flag instead.
    if (m_pplns_precompute_started.exchange(true)) return;

    m_pplns_precompute_thread = std::thread([this]() {
        LOG_INFO << "[PPLNS-Cache] Background pre-computation thread started";

        // Wait for: PPLNS function + sharechain sync + valid work template
        uint256 block_target;
        uint64_t subsidy = 0;
        auto stop = [this]() { return m_pplns_precompute_stop.load(std::memory_order_relaxed); };
        // A sleep that ends at stop_background().
        auto nap = [&stop](std::chrono::milliseconds d) {
            const auto until = std::chrono::steady_clock::now() + d;
            while (!stop() && std::chrono::steady_clock::now() < until)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
        };
        for (int wait = 0; wait < 600 && !stop(); ++wait) {  // up to 10 minutes
            nap(std::chrono::seconds(1));
            if (stop())
                return;
            if (!m_pplns_fn || !m_sharechain_window_fn) continue;

            // Need meaningful chain
            bool chain_ok = false;
            if (auto tip = get_sharechain_tip(); tip && tip->height > 100)
                chain_ok = true;
            if (!chain_ok) continue;

            // Need valid work template with real block target
            {
                std::lock_guard<std::mutex> lock(m_work_mutex);
                if (!m_cached_template.is_null() && m_cached_template.contains("bits")) {
                    // bits is stored as hex string in the template
                    uint32_t bits = 0;
                    try {
                        if (m_cached_template["bits"].is_string())
                            bits = static_cast<uint32_t>(std::stoul(
                                m_cached_template["bits"].get<std::string>(), nullptr, 16));
                        else
                            bits = m_cached_template["bits"].get<uint32_t>();
                    } catch (...) {}
                    if (bits > 0 && (bits >> 24) < 0x21) {
                        block_target = chain::bits_to_target(bits);
                        if (m_cached_template.contains("coinbasevalue"))
                            subsidy = m_cached_template["coinbasevalue"].get<uint64_t>();
                    }
                }
            }
            if (!block_target.IsNull() && subsidy > 0) break;
        }
        if (stop())
            return;

        if (!m_pplns_fn || !m_sharechain_window_fn) {
            LOG_WARNING << "[PPLNS-Cache] No PPLNS function available, aborting pre-compute";
            return;
        }
        if (block_target.IsNull() || subsidy == 0) {
            LOG_WARNING << "[PPLNS-Cache] No valid work template after 10min, aborting pre-compute";
            return;
        }

        LOG_INFO << "[PPLNS-Cache] Sharechain + work template ready (subsidy=" << subsidy
                 << "), starting full PPLNS walk...";

        // Get the share list from window
        auto window = m_sharechain_window_fn();
        if (!window.contains("shares") || !window["shares"].is_array()) {
            LOG_WARNING << "[PPLNS-Cache] No shares in window, aborting";
            return;
        }

        auto& shares = window["shares"];
        int total = static_cast<int>(shares.size());
        int computed = 0;
        bool is_ltc = (m_blockchain == Blockchain::LITECOIN);

        LOG_INFO << "[PPLNS-Cache] Computing PPLNS for " << total << " shares...";
        auto start_time = std::chrono::steady_clock::now();

        // --- precompute pacing (confined to this entrypoint; live caller main_ltc.cpp:4349) ---
        // Each per-share m_pplns_fn walk takes the share-tracker lock that the boot
        // backfill / think loop also needs; an unpaced burst can starve the io_context
        // past its freeze-watchdog (~40s, main_ltc lambda) on a large persisted sharechain.
        // Pace by a wall-clock work budget far under that watchdog, yielding the lock
        // between bursts. BTC/DASH do not call this (comments only), so this is LTC-scoped.
        constexpr auto kPrecomputeBootSettle  = std::chrono::seconds(30);      // let boot backfill/think quiesce
        constexpr auto kPrecomputeBurstBudget = std::chrono::milliseconds(250); // ~160x under the 40s watchdog
        constexpr auto kPrecomputeYield       = std::chrono::milliseconds(50);  // hand the tracker lock back
        nap(kPrecomputeBootSettle);
        auto burst_start = std::chrono::steady_clock::now();

        for (int i = 0; i < total && !stop(); ++i) {
            auto& s = shares[i];
            if (!s.contains("H") || !s.contains("h")) continue;

            std::string full_hash = s["H"].get<std::string>();
            std::string short_hash = s["h"].get<std::string>();

            // Check if already cached (from live share arrivals)
            {
                std::lock_guard<std::mutex> lock(m_pplns_cache_mutex);
                if (m_pplns_per_tip.count(short_hash)) continue;
            }

            // Compute PPLNS from this share's perspective
            try {
                uint256 share_hash;
                share_hash.SetHex(full_hash);

                auto raw_pplns = m_pplns_fn(share_hash, block_target, subsidy, m_donation_script);
                if (raw_pplns.empty()) continue;

                // Convert script→address map to JSON {addr: amount}
                nlohmann::json pplns_json = nlohmann::json::object();
                for (const auto& [script, amount] : raw_pplns) {
                    std::string addr = core::script_to_address(script, is_ltc, m_testnet);
                    // P2PK: PUSH<len> <pubkey> OP_CHECKSIG → hash to P2PKH address
                    if (addr.empty() && script.size() > 33 && script.back() == 0xac) {
                        size_t pk_len = script[0];
                        if (pk_len + 1 == script.size() - 1) {
                            unsigned char sha[32], rip[20];
                            CSHA256().Write(&script[1], pk_len).Finalize(sha);
                            CRIPEMD160().Write(sha, 32).Finalize(rip);
                            std::vector<unsigned char> p2pkh = {0x76, 0xa9, 0x14};
                            p2pkh.insert(p2pkh.end(), rip, rip + 20);
                            p2pkh.push_back(0x88);
                            p2pkh.push_back(0xac);
                            addr = core::script_to_address(p2pkh, is_ltc, m_testnet);
                        }
                    }
                    if (addr.empty()) {
                        // Last resort: hex
                        static const char* HEX = "0123456789abcdef";
                        addr.reserve(script.size() * 2);
                        for (unsigned char b : script) {
                            addr += HEX[b >> 4];
                            addr += HEX[b & 0x0f];
                        }
                    }
                    pplns_json[addr] = amount / 1e8;
                }

                {
                    std::lock_guard<std::mutex> lock(m_pplns_cache_mutex);
                    m_pplns_per_tip[short_hash] = std::move(pplns_json);
                }
                ++computed;

                // Log progress every 500 shares
                if (computed % 500 == 0) {
                    LOG_INFO << "[PPLNS-Cache] Computed " << computed << "/" << total
                             << " (" << (computed * 100 / total) << "%)";
                }

                // Pace: once this burst has held the tracker for the work budget,
                // yield long enough for the io_context/think loop to reclaim the lock.
                if (std::chrono::steady_clock::now() - burst_start >= kPrecomputeBurstBudget) {
                    std::this_thread::sleep_for(kPrecomputeYield);
                    burst_start = std::chrono::steady_clock::now();
                }
            } catch (const std::exception& e) {
                // Skip shares that fail (e.g., at chain boundary)
                continue;
            }
        }
        if (stop())
            return;

        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - start_time).count();

        // Convert flat pre-computed entries to merged format with DOGE data
        // Fetch current merged payouts once as a template for DOGE amounts
        auto merged_template = rest_current_merged_payouts();
        if (merged_template.is_object() && !merged_template.empty()) {
            // Build DOGE lookup: addr → {symbol, address, amount_per_ltc_unit}
            // For each address, compute DOGE/LTC ratio from the template
            std::map<std::string, nlohmann::json> doge_info;  // addr → merged array
            for (auto& [addr, entry] : merged_template.items()) {
                if (entry.contains("merged") && entry["merged"].is_array()) {
                    doge_info[addr] = entry["merged"];
                }
            }
            // Compute total LTC in template for proportion scaling
            double template_ltc_total = 0;
            for (auto& [addr, entry] : merged_template.items()) {
                if (entry.contains("amount"))
                    template_ltc_total += entry["amount"].get<double>();
            }

            std::lock_guard<std::mutex> lock(m_pplns_cache_mutex);
            int upgraded = 0;
            for (auto& [hash, pplns] : m_pplns_per_tip) {
                // Skip entries already in merged format
                if (pplns.empty()) continue;
                auto first_val = pplns.begin().value();
                if (first_val.is_object()) continue;  // already merged format

                // Convert flat {addr: ltc_amount} → merged {addr: {amount, merged:[]}}
                double share_ltc_total = 0;
                for (auto& [a, v] : pplns.items()) {
                    if (v.is_number()) share_ltc_total += v.get<double>();
                }

                nlohmann::json merged_pplns = nlohmann::json::object();
                for (auto& [addr, ltc_val] : pplns.items()) {
                    double ltc_amt = ltc_val.is_number() ? ltc_val.get<double>() : 0;
                    double ltc_pct = share_ltc_total > 0 ? ltc_amt / share_ltc_total : 0;

                    nlohmann::json entry = {{"amount", ltc_amt}, {"merged", nlohmann::json::array()}};

                    // Match DOGE data from template by address
                    auto dit = doge_info.find(addr);
                    if (dit != doge_info.end()) {
                        // Use exact DOGE data for this address, scaled by LTC proportion
                        for (auto& m : dit->second) {
                            double template_doge = m.value("amount", 0.0);
                            // Scale: this share's LTC pct vs template LTC pct for this addr
                            double template_addr_ltc = 0;
                            if (merged_template.contains(addr) && merged_template[addr].contains("amount"))
                                template_addr_ltc = merged_template[addr]["amount"].get<double>();
                            double scale = (template_addr_ltc > 0) ? (ltc_amt / template_addr_ltc) : 1.0;
                            entry["merged"].push_back({
                                {"symbol", m.value("symbol", "")},  // honesty: never fabricate a coin label
                                {"address", m.value("address", "")},
                                {"amount", template_doge * scale}
                            });
                        }
                    }
                    merged_pplns[addr] = std::move(entry);
                }
                pplns = std::move(merged_pplns);
                ++upgraded;
            }
            LOG_INFO << "[PPLNS-Cache] Upgraded " << upgraded << " entries to merged format with DOGE data";
        }

        m_pplns_precompute_done.store(true);
        invalidate_window_cache();
        LOG_INFO << "[PPLNS-Cache] Pre-computation complete: " << computed
                 << " snapshots in " << elapsed << "s (cache size: "
                 << m_pplns_per_tip.size() << ")";
    });

    // Joined by stop_background() (not detached: it runs this object's
    // callbacks).
}

void MiningInterface::cache_pplns_at_tip()
{
    // Get current tip hash — absent tip = no-op (sharechain not ready yet).
    auto maybe_tip = get_sharechain_tip();
    if (!maybe_tip || maybe_tip->hash.empty()) return;
    std::string tip = maybe_tip->hash;

    // Compute full merged PPLNS (LTC + DOGE with donation) and cache
    auto pplns = compute_current_merged_payouts();
    if (pplns.is_null() || pplns.empty()) return;

    // Update dedicated merged payouts cache (for /current_merged_payouts endpoint)
    {
        std::lock_guard<std::mutex> lock(m_merged_payouts_mutex);
        m_cached_merged_payouts = pplns;
    }

    // Also store in per-tip cache (for window PPLNS overlay)
    std::lock_guard<std::mutex> lock(m_pplns_cache_mutex);
    m_pplns_per_tip[tip] = std::move(pplns);

    // Evict old entries to prevent unbounded growth. Cap at 5000 so Dash's
    // chain_length=4320 precompute + live tip churn both fit. LTC's older
    // 100-entry comment was sized for live tips only; precompute now stores
    // one entry per share in the window, so the cap has to be larger than
    // the biggest window we serve.
    constexpr size_t MAX_PPLNS_CACHE = 5000;
    if (m_pplns_per_tip.size() > MAX_PPLNS_CACHE * 2) {
        auto current = std::move(m_pplns_per_tip[tip]);
        m_pplns_per_tip.clear();
        m_pplns_per_tip[tip] = std::move(current);
    }
}

nlohmann::json MiningInterface::get_pplns_for_tip(const std::string& tip_hash)
{
    std::lock_guard<std::mutex> lock(m_pplns_cache_mutex);
    auto it = m_pplns_per_tip.find(tip_hash);
    if (it != m_pplns_per_tip.end())
        return it->second;
    // Cache miss — return empty. The previous fallback (returning an arbitrary
    // entry when the requested tip wasn't cached) was both incorrect (callers
    // check !empty to gate inclusion, so they ended up storing some other
    // share's PPLNS data labelled as the requested share's) and the dominant
    // memory consumer in the process (heaptrack identified ~17000 deep JSON
    // copies per refresh, every 2s). Honest miss is the right answer.
    return nlohmann::json::object();
}

std::pair<std::string, std::string> MiningInterface::get_cached_window_response()
{
    std::lock_guard<std::mutex> lock(m_window_cache_mutex);
    // Tip-keyed cache: the cached body is valid ONLY while it still describes
    // the CURRENT best share. Previously it was returned unconditionally while
    // the etag was non-empty, and the etag is only cleared by
    // invalidate_window_cache() — a call site reached by the LTC/DASH/BTC share
    // paths but NEVER on bip110 (MI stratum off; its own Bip110WorkSource fires
    // no MI tip-refresh event). So on bip110 the FIRST /sharechain/window
    // response froze the explorer forever (Chain Length stuck while the tracker
    // grew). Compare the live tip (m_best_share_hash_fn — RCU-cached and
    // HTTP-thread safe, does not take this mutex) against the etag; on a match
    // serve the cache, on a mismatch fall through and regenerate. On lanes that
    // invalidate on every tip this compare is a no-op (etag already == tip). If
    // the fn is unwired or the live tip is null, keep the prior behaviour and
    // serve whatever is cached (honest, never fabricated). Bounded staleness on
    // bip110 collapses from "forever" to one share-tip generation.
    if (!m_window_cache_etag.empty()) {
        bool tip_matches = true;
        if (m_best_share_hash_fn) {
            uint256 live_tip = m_best_share_hash_fn();
            if (!live_tip.IsNull()) {
                std::string tip = live_tip.GetHex();
                if (tip.size() > 16) tip = tip.substr(0, 16);
                tip_matches = (tip == m_window_cache_etag);
            }
        }
        if (tip_matches)
            return {m_window_cache_json, m_window_cache_etag};
        // else: the tip advanced past the cached body — regenerate below.
    }

    // Regenerate
    auto data = rest_sharechain_window();
    std::string tip;
    if (data.contains("best_hash")) {
        tip = data["best_hash"].get<std::string>();
        if (tip.size() > 16) tip = tip.substr(0, 16);
    }
    // A stub (no best_hash) is never cached. The window hook answers {} when it
    // cannot read the tracker at that moment (the LTC hook's read guard is a
    // try-lock), and early at startup before the hook is wired. Once a body has
    // been cached, a stub is answered with that last good body, one tip behind,
    // and the next request regenerates again. Only while nothing has been
    // cached yet is the stub itself returned.
    if (tip.empty()) {
        if (!m_window_cache_json.empty())
            return {m_window_cache_json, m_window_cache_etag};
        return {data.dump(), ""};
    }
    m_window_cache_json = data.dump();
    m_window_cache_etag = tip;
    return {m_window_cache_json, m_window_cache_etag};
}

bool MiningInterface::rate_check(const std::string& ip, int max_per_min)
{
    std::lock_guard<std::mutex> lock(m_rate_mutex);
    auto now = std::chrono::steady_clock::now();

    // Periodic cleanup: evict stale IPs (>1 hour idle) to prevent unbounded growth
    static int check_counter = 0;
    if (++check_counter >= 1000) {
        check_counter = 0;
        for (auto it = m_rate_buckets.begin(); it != m_rate_buckets.end(); ) {
            auto age = std::chrono::duration_cast<std::chrono::seconds>(
                now - it->second.last_refill).count();
            if (age > 3600) it = m_rate_buckets.erase(it);
            else ++it;
        }
    }
    auto& bucket = m_rate_buckets[ip];

    // Refill tokens (1 per second, up to max_per_min)
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - bucket.last_refill).count();
    if (elapsed > 0) {
        bucket.tokens = std::min(max_per_min, bucket.tokens + static_cast<int>(elapsed));
        bucket.last_refill = now;
    }
    // First access
    if (bucket.tokens == 0 && elapsed == 0 && bucket.last_refill.time_since_epoch().count() == 0) {
        bucket.tokens = max_per_min;
        bucket.last_refill = now;
    }

    if (bucket.tokens > 0) {
        bucket.tokens--;
        return true;  // allowed
    }
    return false;  // rate limited
}

void MiningInterface::sse_register(std::shared_ptr<tcp::socket> socket)
{
    std::lock_guard<std::mutex> lock(m_sse_mutex);
    // Cap at 200 subscribers
    if (m_sse_subscribers.size() >= 200) return;
    m_sse_subscribers.push_back({socket, ""});
}

void MiningInterface::sse_push(const std::string& event_data)
{
    std::lock_guard<std::mutex> lock(m_sse_mutex);
    std::string msg = "data: " + event_data + "\n\n";
    auto buf = std::make_shared<std::string>(msg);

    std::vector<SSESubscriber> alive;
    for (auto& sub : m_sse_subscribers) {
        if (!sub.socket || !sub.socket->is_open()) continue;
        try {
            boost::asio::async_write(*sub.socket, boost::asio::buffer(*buf),
                [buf, sock = sub.socket](beast::error_code ec, std::size_t) {
                    if (ec) {
                        beast::error_code close_ec;
                        sock->shutdown(tcp::socket::shutdown_send, close_ec);
                    }
                });
            alive.push_back(sub);
        } catch (...) {
            // dead socket, skip
        }
    }
    m_sse_subscribers = std::move(alive);
}

size_t MiningInterface::sse_subscriber_count() const
{
    // No lock needed for approximate count
    return m_sse_subscribers.size();
}

std::optional<SharechainTip> MiningInterface::get_sharechain_tip()
{
    if (m_sharechain_tip_fn)
        return m_sharechain_tip_fn();
    return std::nullopt;
}

nlohmann::json MiningInterface::rest_sharechain_tip()
{
    return to_json(get_sharechain_tip());
}

nlohmann::json MiningInterface::rest_sharechain_delta(const std::string& since_hash)
{
    // Check single-entry delta cache (pre-computed on main thread when tip changes).
    // All SSE clients request the same since_hash → near-100% hit rate.
    {
        std::lock_guard<std::mutex> lk(m_delta_cache_mutex);
        if (!m_delta_cache_since.empty() && m_delta_cache_since == since_hash)
            return m_delta_cache_result;
    }
    if (m_sharechain_delta_fn)
        return m_sharechain_delta_fn(since_hash);
    return nlohmann::json::object({{"shares", nlohmann::json::array()}, {"count", 0}});
}

void MiningInterface::precompute_delta(const std::string& prev_tip_hash)
{
    if (!m_sharechain_delta_fn_raw || prev_tip_hash.empty()) return;
    auto result = m_sharechain_delta_fn_raw(prev_tip_hash);
    std::lock_guard<std::mutex> lk(m_delta_cache_mutex);
    m_delta_cache_since = prev_tip_hash;
    m_delta_cache_result = std::move(result);
}

void MiningInterface::record_found_block(uint64_t height, const uint256& hash, uint64_t ts,
                                          const std::string& chain,
                                          const std::string& miner,
                                          const std::string& share_hash,
                                          double network_difficulty,
                                          double share_difficulty,
                                          double pool_hashrate,
                                          uint64_t subsidy,
                                          BlockAuthorship authorship,
                                          bool height_from_block)
{
    if (ts == 0) ts = static_cast<uint64_t>(std::time(nullptr));
    std::string hash_hex = hash.GetHex();

    // A row of this node's own chain, or of a merged (aux) chain riding the
    // same ledger. The node's template, its difficulty cache and its header
    // chain all speak for the PARENT: none of them is a fallback for an aux
    // row, whose difficulty is the aux chain's own (record_merged_found_block
    // passes it; 0 = not known).
    const bool own_chain = found_block_chain_is_primary(chain, /*parent_hash=*/"", node_symbol());

    // THE BLOCK'S OWN BITS FIRST. The difficulty a caller passes is the
    // node's reading at RECORD time (the live template); a block recorded
    // after the fact -- a sharechain replay, a win learned from a peer -- is
    // then stored with the difficulty of a later moment. Its header, when the
    // header chain already holds it, carries the exact one.
    bool difficulty_from_header = false;
    if (own_chain && m_block_diff_lookup_fn) {
        try {
            double d = m_block_diff_lookup_fn(hash_hex);
            if (d > 0.0) {
                network_difficulty = d;
                difficulty_from_header = true;
            }
        } catch (...) {}
    }

    // ── MEASUREMENT FALLBACKS (production node, 2026-08-05) ────────────────────────
    // Both record paths passed mi->get_network_difficulty(), which reads a
    // cache that is only refreshed when somebody polls /local_stats — so a
    // block found before the first dashboard hit was recorded with
    // network_difficulty=0, which zeroed expected_time, which zeroed luck,
    // which the chart then DREW as 0% luck (the operator's wrong-luck-trend
    // complaint, rows h=2516911/2516914). The live template knows the real
    // difficulty at find time; ask it before accepting a zero. Same for a
    // zero subsidy on the primary chain (row 2516914 recorded subsidy=0
    // because the embedded arm leaves get_current_work_template() empty).
    if (own_chain && (network_difficulty <= 0.0 || subsidy == 0)) {
        CoinWorkInfo cw;
        if (m_coin_work_fn) cw = m_coin_work_fn();
        if (cw.valid) {
            if (network_difficulty <= 0.0 && cw.network_difficulty > 0.0)
                network_difficulty = cw.network_difficulty;
            if (subsidy == 0 && chain == node_symbol())
                subsidy = cw.coinbase_value_sat;
        }
        if (network_difficulty <= 0.0)
            network_difficulty =
                m_network_difficulty.load(std::memory_order_relaxed);
        // The block's OWN header (its nBits) was asked first, above: when the
        // live template and the cache are both empty -- a sharechain-replay or
        // relayed win recorded early in boot, the case that persisted
        // network_difficulty=0 and lost the luck point of a winning block --
        // the header chain's answer is already in network_difficulty.
    }

    // Runtime dedup — with ENRICHMENT. Measured (primary node): rows for
    // OUR OWN blocks h=2516911/2516914 sat as miner="" share="" subsidy=0
    // junk forever, because they were persisted by an older binary before
    // attribution existed, restored at startup, and the plain early-return
    // here then blocked the attributed re-record (sharechain hook) for the
    // rest of time. An ATTRIBUTED record now upgrades an unattributed row in
    // place; nothing ever downgrades, and a second attributed record for the
    // same (hash, chain) still dedups exactly as before.
    bool handled = false;     // an existing row took this record
    bool reverify = false;    // its corrected height reopened the verdict
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        for (auto& existing : m_found_blocks) {
            if (existing.hash != hash_hex || existing.chain != chain)
                continue;
            handled = true;
            // AUTHORSHIP CLIMBS FIRST, and OUTSIDE the enrichment branch.
            // It was inside it, gated on the existing row being unattributed
            // -- which made the raise unreachable on the path it exists for.
            // Both DASH sites record miner+share_hash, so the second call for
            // a block always meets an ALREADY-ATTRIBUTED row, hit the plain
            // early return, and left authorship at whatever the first caller
            // happened to know. Attribution and authorship are independent
            // facts: a fully attributed row can still be wrong about WHO
            // found the block, and that is exactly the row this field exists
            // to correct. EnrichmentRaisesAuthorshipAndNeverLowersIt proved
            // this red before the fix.
            bool row_dirty = false;      // any field changed -> persist once
            bool luck_input_changed = false;  // netdiff/hashrate -> recompute luck

            // This node has now recorded the block itself: its own record
            // supersedes the imported provenance (what the import brought
            // stays, and the fills below never replace a known value).
            if (existing.imported) {
                existing.imported = false;
                row_dirty = true;
            }

            const bool authorship_raised = authorship > existing.authorship;
            if (authorship_raised) {
                existing.authorship = authorship;
                row_dirty = true;
                LOG_INFO << "[Pool] found-block AUTHORSHIP raised: h="
                         << existing.height << " hash="
                         << hash_hex.substr(0, 16) << " -> "
                         << (authorship == BlockAuthorship::this_node
                                 ? "THIS NODE" : "sharechain peer");
            }

            const bool existing_unattributed =
                existing.share_hash.empty() && existing.miner.empty();
            const bool incoming_attributed =
                !share_hash.empty() || !miner.empty();
            if (existing_unattributed && incoming_attributed) {
                existing.miner      = miner;
                existing.share_hash = share_hash;
                if (existing.share_difficulty <= 0.0)
                    existing.share_difficulty = share_difficulty;
                if (existing.network_difficulty <= 0.0 && network_difficulty > 0.0) {
                    existing.network_difficulty = network_difficulty;
                    luck_input_changed = true;
                }
                if (existing.pool_hashrate <= 0.0 && pool_hashrate > 0.0) {
                    existing.pool_hashrate = pool_hashrate;
                    luck_input_changed = true;
                }
                if (existing.subsidy == 0) existing.subsidy = subsidy;
                row_dirty = true;
                LOG_INFO << "[Pool] found-block row ENRICHED (was recorded"
                            " unattributed): h=" << existing.height
                         << " hash=" << hash_hex.substr(0, 16)
                         << " miner=" << miner;
            } else {
                // FIELD FILL on an attributed row. Two record paths meet on one
                // block -- the finder's own submit and the sharechain hook when
                // the winning share verifies -- and a submit with no stratum
                // context (JSON-RPC submitblock) knows the miner but no share.
                // Whatever one path lacked, the other fills. Fill-only: a known
                // value is never overwritten.
                // A pre-fix value that does not render (a raw-hex miner, a
                // parent row naming another share than its block) counts as
                // unknown: the record that knows the real one replaces it.
                const bool miner_unknown = existing.miner.empty()
                    || found_block_miner_display(existing.miner) != existing.miner;
                if (miner_unknown && !miner.empty()
                    && found_block_miner_display(miner) == miner
                    && miner != existing.miner) {
                    existing.miner = miner;
                    row_dirty = true;
                }
                const bool share_unknown = existing.share_hash.empty()
                    || found_block_share_hash(existing).empty();
                if (share_unknown && !share_hash.empty()
                    && share_hash != existing.share_hash) {
                    FoundBlock probe = existing;
                    probe.share_hash = share_hash;
                    if (!found_block_share_hash(probe).empty()) {
                        existing.share_hash = share_hash;
                        row_dirty = true;
                    }
                }
                if (existing.share_difficulty <= 0.0 && share_difficulty > 0.0) {
                    existing.share_difficulty = share_difficulty;
                    row_dirty = true;
                }
                if (existing.subsidy == 0 && subsidy != 0) {
                    existing.subsidy = subsidy;
                    row_dirty = true;
                }
            }

            // NETWORK-DIFFICULTY REPAIR — independent of attribution state.
            // A row can be fully attributed (a sharechain-peer win carries both
            // miner + share_hash) yet still hold network_difficulty=0, because
            // it was recorded off the fast path with no template/cache/header to
            // read at that instant. That row loses its luck point permanently:
            // the enrichment branch above never runs (the row is already
            // attributed), backfill_block_fields already ran at startup, and
            // recompute needs a non-zero difficulty. Fill it here from a later
            // record that carries one, or from the block's own header, whenever
            // the stored value is still absent. This is the general form of the
            // enrichment fill, lifted out of the unattributed-only branch.
            // A stored difficulty the block's own header contradicts (a
            // reading taken at record time, after the fact) is replaced too:
            // the header's bits are the block's difficulty.
            const bool header_contradicts = difficulty_from_header
                && existing.network_difficulty > 0.0
                && std::fabs(existing.network_difficulty - network_difficulty)
                       > 1e-9 * network_difficulty;
            // A merged (aux) row that only holds the parent's difficulty
            // (stored before the aux chain's own was recorded) takes the aux
            // difficulty a later record of the block carries.
            const bool aux_unknown = !own_chain && !existing.aux_difficulty_known
                && network_difficulty > 0.0;
            if (existing.network_difficulty <= 0.0 || header_contradicts || aux_unknown) {
                // The header chain was asked for this hash before the lock
                // was taken (a lookup can be an RPC): its answer, when it had
                // one, is network_difficulty.
                const double nd = network_difficulty > 0.0 ? network_difficulty : 0.0;
                if (nd > 0.0) {
                    existing.network_difficulty = nd;
                    if (!own_chain)
                        existing.aux_difficulty_known = true;
                    row_dirty = true;
                    luck_input_changed = true;
                    LOG_INFO << "[Pool] found-block network_difficulty filled: h="
                             << existing.height << " hash="
                             << hash_hex.substr(0, 16) << " diff=" << nd;
                }
            }

            // A changed luck input means the derived effort/luck are now
            // computable (or stale); recompute the whole series while we hold
            // the lock.
            if (luck_input_changed)
                recompute_found_block_luck_locked();

            // HEIGHT OUT OF 0. A row stored at height 0 is a block whose height
            // was unknown when it was recorded (the stale-job block 2561316 of
            // 2026-10-25). The first later record that knows the height -- the
            // sharechain hook re-records a block from its share's BIP34 height
            // -- gives it that height, so the confirm/orphan lane can resolve
            // it and it sorts into its place.
            //
            // A KNOWN height changes only for the block's OWN height
            // (height_from_block: its coinbase BIP34 push, or the header
            // chain's prev + 1) on a parent-chain row: the pre-fix LTC peer
            // path stored the share absheight (27707625 for block 3211872),
            // and the next record of the block from its share corrects it.
            const bool learn = existing.height == 0 && height != 0;
            const bool correct = height_from_block && height != 0
                && existing.height != 0 && existing.height != height
                && found_block_chain_is_primary(chain, existing.parent_hash, node_symbol());
            if (learn || correct) {
                // Re-sorts the list: `existing` is not used past this point.
                auto learned = learn_found_block_height_locked(hash_hex, chain, height,
                                                               /*replace_known=*/correct);
                if (learned && m_persist_block_fn) {
                    try { m_persist_block_fn(*learned); }
                    catch (const std::exception& e) {
                        LOG_WARNING << "[Pool] Failed to persist found block"
                                       " height: " << e.what();
                    }
                }
                reverify = correct && learned
                        && learned->status == BlockStatus::pending;
                break;
            }

            if (row_dirty && m_persist_block_fn) {
                try { m_persist_block_fn(existing); }
                catch (const std::exception& e) {
                    LOG_WARNING << "[Pool] Failed to persist updated found"
                                   " block: " << e.what();
                }
            }
            break;  // already recorded (possibly just enriched)
        }
    }
    if (handled) {
        // A corrected height reopens the verdict; scheduling takes
        // m_blocks_mutex, so it runs here, after the lock is released.
        if (reverify)
            schedule_block_verification(hash_hex);
        return;
    }

    FoundBlock blk{height, hash_hex, ts, BlockStatus::pending, 0, chain, 0,
                   miner, share_hash, network_difficulty, share_difficulty,
                   pool_hashrate, subsidy, 0, 0, 0, authorship};

    // The pool rate sampled at find. A caller that passes 0 gets the
    // sharechain pool estimator, GROSS (over 1 - stale proportion): the rate
    // every node records the same block with, and the rate luck is defined
    // over. It is the round's rate only where no rate history covers the
    // round (effort_method "single_sample").
    // Only while the block's time is within kLiveRateAtFindMaxLag of now
    // (gross_pool_hashrate_at, the rule a merged row learned from a peer is
    // stored by): a block recorded later than that (the startup scan of the
    // share chain, a win relayed after downtime) stores 0, never the rate of
    // the moment it is recorded. A row stored with 0 is served the history's
    // reading at its own time (rate_at_find_locked, in memory), and
    // repair_found_block_inputs_locked writes back the sample of its own
    // minute when the history is rebuilt; with no history near its time it
    // has no rate at find (pool_hashrate_at_find null, no single-sample luck).
    if (blk.pool_hashrate <= 0.0)
        blk.pool_hashrate = gross_pool_hashrate_at(static_cast<double>(ts),
                                                   static_cast<double>(std::time(nullptr)));
    // A merged (aux) row recorded with a difficulty carries the aux chain's
    // own (record_merged_found_block); the flag tells it from a row stored
    // earlier, which holds the parent's.
    blk.aux_difficulty_known = !own_chain && network_difficulty > 0.0;

    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        // Keep found-blocks ordered newest-first by chain height (canonical
        // chain order). Height is monotonic on-chain, so it is immune to the
        // block-header timestamp skew that can reverse a same-day cluster
        // relative to height; ts only breaks ties at equal height.
        m_found_blocks.push_back(blk);
        std::sort(m_found_blocks.begin(), m_found_blocks.end(),
            [](const FoundBlock& a, const FoundBlock& b) {
                if (a.height != b.height) return a.height > b.height;
                return a.ts > b.ts;
            });
        // Every derived field of every row, from the inputs: the new block
        // closes a round, and one learned late splits the round it fell in.
        recompute_found_block_luck_locked();
    }

    // Persist to LevelDB (Layer +2 — never pruned)
    if (m_persist_block_fn)
    {
        try { m_persist_block_fn(blk); }
        catch (const std::exception& e) {
            LOG_WARNING << "[Pool] Failed to persist found block: " << e.what();
        }
    }

    // Create THE checkpoint from current sharechain state
    // The state_root is already embedded in the block's coinbase — record it
    // so future nodes can verify sharechain integrity against the blockchain.
    if (m_checkpoint_create_fn)
    {
        try { m_checkpoint_create_fn(chain, height, hash.GetHex(), ts); }
        catch (const std::exception& e) {
            LOG_WARNING << "[THE] Failed to create checkpoint: " << e.what();
        }
    }

    // #922: a pool block was found -> a new sharechain round begins. Reset the
    // round best-share tracker so /best_share.round reflects THIS round rather
    // than staying pinned to the last winning share forever. Reached only for
    // genuinely new blocks -- the (hash, chain) dedup above returns early on
    // duplicates, so twin / replayed notifications never double-reset. Tied to
    // the block-found event, not a timer. A PARENT-chain block only: a merged
    // (aux) find ends no round -- the sharechain's round is the parent's, and
    // only the finder records its aux finds here, so resetting on them put the
    // finder's round boundary where no peer has one.
    if (found_block_chain_is_primary(chain, /*parent_hash=*/"", node_symbol()))
        reset_best_difficulty_round(ts);
}

void MiningInterface::set_found_block_body(const std::string& block_hash,
                                           const std::string& coinbase_txid,
                                           std::optional<uint32_t> tx_count)
{
    std::string h = block_hash;
    for (auto& c : h) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    std::vector<FoundBlock> changed;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        for (auto& blk : m_found_blocks) {
            if (blk.hash != h) continue;
            bool dirty = false;
            if (blk.coinbase_txid.empty() && !coinbase_txid.empty()) {
                blk.coinbase_txid = coinbase_txid;
                dirty = true;
            }
            if (!blk.tx_count && tx_count) {
                blk.tx_count = tx_count;
                dirty = true;
            }
            if (dirty) changed.push_back(blk);
        }
    }
    // Outside m_blocks_mutex: m_persist_block_fn is the LevelDB writer.
    if (m_persist_block_fn) {
        for (const auto& blk : changed) {
            try { m_persist_block_fn(blk); }
            catch (const std::exception& e) {
                LOG_WARNING << "[Pool] Failed to persist found-block body fields: " << e.what();
            }
        }
    }
}

void MiningInterface::set_found_block_parent(const std::string& block_hash,
                                             const std::string& parent_hash,
                                             std::optional<uint64_t> parent_height)
{
    if (parent_height && *parent_height == 0) parent_height.reset();
    auto lower = [](std::string s) {
        for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return s;
    };
    const std::string h = lower(block_hash);
    const std::string ph = lower(parent_hash);
    std::vector<FoundBlock> changed;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        for (auto& blk : m_found_blocks) {
            if (blk.hash != h) continue;
            bool dirty = false;
            if (blk.parent_hash.empty() && !ph.empty()) {
                blk.parent_hash = ph;
                dirty = true;
            }
            if (!blk.parent_height && parent_height) {
                blk.parent_height = parent_height;
                dirty = true;
            }
            if (dirty) changed.push_back(blk);
        }
    }
    // Outside m_blocks_mutex: m_persist_block_fn is the LevelDB writer.
    if (m_persist_block_fn) {
        for (const auto& blk : changed) {
            try { m_persist_block_fn(blk); }
            catch (const std::exception& e) {
                LOG_WARNING << "[Pool] Failed to persist found-block parent fields: " << e.what();
            }
        }
    }
}

namespace {
// The submitting thread's MergedSubmitScope (null outside check_merged_mining).
thread_local const MiningInterface::MergedSubmitContext* t_merged_submit_ctx = nullptr;
} // namespace

MiningInterface::MergedSubmitScope::MergedSubmitScope(MergedSubmitContext ctx)
    : m_ctx(std::move(ctx)), m_prev(t_merged_submit_ctx)
{
    t_merged_submit_ctx = &m_ctx;
}

MiningInterface::MergedSubmitScope::~MergedSubmitScope()
{
    t_merged_submit_ctx = m_prev;
}

namespace {
// The submitting thread's FoundBlockSubmitScope (null outside a stratum submit).
thread_local const core::FoundBlockSubmitContext* t_found_block_submit_ctx = nullptr;
} // namespace

MiningInterface::FoundBlockSubmitScope::FoundBlockSubmitScope(core::FoundBlockSubmitContext ctx)
    : m_ctx(std::move(ctx)), m_prev(t_found_block_submit_ctx)
{
    t_found_block_submit_ctx = &m_ctx;
}

MiningInterface::FoundBlockSubmitScope::~FoundBlockSubmitScope()
{
    t_found_block_submit_ctx = m_prev;
}

const core::FoundBlockSubmitContext* MiningInterface::found_block_submit_context()
{
    return t_found_block_submit_ctx;
}

void MiningInterface::record_merged_found_block(const std::string& symbol, int height,
                                                const std::string& block_hash, bool accepted,
                                                uint64_t coinbase_value)
{
    const MergedSubmitContext* ctx = t_merged_submit_ctx;
    uint256 h;
    h.SetHex(block_hash);
    // The minted share's payout script, rendered now that an aux block was
    // found: the address every peer reads off the gossiped share.
    std::string miner;
    if (ctx && !ctx->miner_script.empty())
        miner = core::script_to_address(ctx->miner_script, /*is_litecoin=*/true, m_testnet);
    if (miner.empty())
        miner = (ctx && !ctx->miner.empty()) ? ctx->miner : get_payout_address();
    // share = the one this submit minted; "" (JSON null) when the solve
    // missed the share target.
    const std::string share = ctx ? ctx->share_hash : std::string();
    // The AUX chain's own difficulty at find (#1738: it was the parent's, so
    // a DOGE block was measured against LTC's ~3x higher difficulty). The
    // merged manager read it off the bits of the aux block it just submitted;
    // failing that, the aux header chain names it by hash. 0 = not known --
    // never the parent's.
    double aux_difficulty = 0.0;
    if (m_mm_manager) {
        for (const auto& d : m_mm_manager->get_discovered_blocks())
            if (d.block_hash == h.GetHex() && d.symbol == symbol && d.difficulty > 0.0) {
                aux_difficulty = d.difficulty;
                break;
            }
    }
    if (aux_difficulty <= 0.0)
        aux_difficulty = chain_block_difficulty(symbol, h.GetHex());
    // Pool rate 0 -> the sharechain pool estimator: a merged block is found
    // by the whole pool's parent-chain hashing, not this node's own miners.
    record_found_block(static_cast<uint64_t>(height), h, 0, symbol,
                       miner, share, aux_difficulty, 0, /*pool_hashrate=*/0.0,
                       coinbase_value, BlockAuthorship::this_node);
    if (ctx) {
        std::optional<uint64_t> parent_height = ctx->parent_height;
        if (!parent_height && !ctx->parent_prev_hash.empty()) {
            auto tmpl = cached_work_template();
            if (tmpl.is_object() && tmpl.contains("previousblockhash") && tmpl.contains("height")
                && tmpl["previousblockhash"].is_string()
                && tmpl["previousblockhash"].get<std::string>() == ctx->parent_prev_hash
                && tmpl["height"].is_number_unsigned())
                parent_height = tmpl["height"].get<uint64_t>();
        }
        set_found_block_parent(h.GetHex(), ctx->parent_hash, parent_height);
    }
    if (accepted)
        schedule_block_verification(block_hash);
}

void MiningInterface::set_found_block_persistence(block_store_fn_t persist_fn, block_load_fn_t load_fn)
{
    m_persist_block_fn = std::move(persist_fn);
    m_load_blocks_fn = std::move(load_fn);
}

double MiningInterface::found_block_luck_difficulty(const FoundBlock& b) const
{
    if (is_primary_found_block(b) || b.aux_difficulty_known)
        return b.network_difficulty;
    return 0.0;   // a merged row holding only the parent's difficulty
}

namespace {
// The block interval the verification schedule spaces its checks by, for a
// found-block chain label (the testnet "t" prefix allowed).
int found_block_chain_block_time(const std::string& chain_name)
{
    std::string cn = chain_name;
    if (cn.size() > 1 && cn[0] == 't')   // strip testnet prefix (tLTC, tBTC, ...)
        cn = cn.substr(1);
    if (cn == "LTC")  return 150;   // 2.5 min
    if (cn == "DOGE") return 60;    // 1 min
    if (cn == "BTC")  return 600;   // 10 min
    if (cn == "BCH")  return 600;   // 10 min
    if (cn == "DASH") return 150;   // 2.5 min
    if (cn == "DGB")  return 15;    // ~15 s
    return 60;                      // safe fallback
}
} // namespace

bool MiningInterface::found_block_luck_main_chain(const FoundBlock& b)
{
    if (!found_block_is_main_chain(b))
        return false;
    // A pending row stands as a block of the chain unless the chain itself
    // says otherwise (not_on_chain: verify_found_block's evidence). A row
    // that is pending only because nobody can judge it stays.
    return !(b.status == BlockStatus::pending && b.not_on_chain);
}

uint64_t MiningInterface::parent_template_height(const CoinWorkInfo* coin_work)
{
    // NO LOCK HELD: m_work_mutex is taken here, m_coin_work_fn takes its own.
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (!m_cached_template.is_null() && m_cached_template.contains("height")
            && m_cached_template["height"].is_number_integer()) {
            const int64_t h = m_cached_template["height"].get<int64_t>();
            if (h > 0)
                return static_cast<uint64_t>(h);
        }
    }
    // Coin targets that drive their own work pipeline leave the template
    // empty: their coin-work summary knows the height.
    CoinWorkInfo cw;
    if (coin_work)
        cw = *coin_work;
    else if (m_coin_work_fn)
        cw = m_coin_work_fn();
    return cw.valid ? cw.height : 0;
}

MiningInterface::LastParentBlock
MiningInterface::last_parent_block_locked(uint64_t parent_height) const
{
    // CALLER HOLDS m_blocks_mutex.
    LastParentBlock last;
    for (const auto& b : m_found_blocks) {
        // The node's own chain (the testnet "tLTC" label is this chain too),
        // and a row /recent_blocks lists as main_chain.
        if (!is_primary_found_block(b) || !found_block_luck_main_chain(b))
            continue;
        // A known height, at or below the one the template builds: a block
        // just found has the template's height until the template moves.
        if (b.height == 0 || (parent_height != 0 && b.height > parent_height))
            continue;
        if (b.height > last.height) {
            last.height = b.height;
            last.ts = b.ts;
        }
    }
    return last;
}

MiningInterface::RateAtFind MiningInterface::rate_at_find_locked(const FoundBlock& b) const
{
    // CALLER HOLDS m_luck_history_mutex.
    return rate_at_find_locked(b.pool_hashrate, b.share_difficulty, static_cast<double>(b.ts));
}

MiningInterface::RateAtFind MiningInterface::rate_at_find_locked(double recorded,
                                                                 double share_difficulty,
                                                                 double ts) const
{
    // CALLER HOLDS m_luck_history_mutex.
    // The rate sampled at find, as far as it can be trusted. A recorded value
    // that is not plausibly a POOL rate (core::luck::rate_at_find_plausible:
    // the node's own stratum rate of an earlier build) is not used. Where
    // the history holds the rate at the block's own time, that stands in for
    // a missing or implausible one -- in memory only: what is stored is
    // rewritten only by repair_found_block_inputs_locked, under its own
    // stricter rule.
    RateAtFind rate;
    if (core::luck::rate_at_find_plausible(
            recorded, share_difficulty,
            m_luck_history.yardstick_rate(ts, kLuckYardstickSeconds))) {
        rate.value = recorded;
        rate.source = RateAtFindSource::recorded;
    } else if (const auto at = m_luck_history.at(ts); at.rate > 0.0) {
        rate.value = at.rate;
        rate.source = RateAtFindSource::history;
    }
    return rate;
}

MiningInterface::LuckRows MiningInterface::luck_rows_locked(bool primary,
                                                           const std::string& aux_chain) const
{
    // CALLER HOLDS m_blocks_mutex AND m_luck_history_mutex.
    LuckRows out;
    // The node's own chain runs against the difficulty sampled with the pool
    // rate; a merged chain against each block's own (the history's is the
    // parent's).
    out.options.history_difficulty = primary;
    for (size_t i = 0; i < m_found_blocks.size(); ++i) {
        const FoundBlock& b = m_found_blocks[i];
        const bool is_primary = is_primary_found_block(b);
        if (primary ? !is_primary : (is_primary || b.chain != aux_chain))
            continue;
        core::luck::RoundInput in;
        in.ts = static_cast<double>(b.ts);
        in.height = b.height;
        in.main_chain = found_block_luck_main_chain(b);
        in.difficulty = found_block_luck_difficulty(b);
        const RateAtFind rate = rate_at_find_locked(b);
        in.rate_at_find = rate.value;
        in.imported_effort = b.imported_effort;
        in.imported_coverage = b.imported_coverage;
        out.rows.push_back(in);
        out.index.push_back(i);
        out.rates.push_back(rate);
    }
    // An imported effort measured the round from imported_prev_hash: name
    // that row, if this chain holds it (compute_rounds uses the figure only
    // while this node's round runs from the same block).
    bool any_imported = false;
    for (const auto& in : out.rows)
        if (in.imported_effort > 0.0) { any_imported = true; break; }
    if (!any_imported)
        return out;
    std::unordered_map<std::string, int> row_of_hash;
    for (size_t k = 0; k < out.index.size(); ++k)
        row_of_hash.emplace(m_found_blocks[out.index[k]].hash, static_cast<int>(k));
    for (size_t k = 0; k < out.index.size(); ++k) {
        const FoundBlock& b = m_found_blocks[out.index[k]];
        if (!(b.imported_effort > 0.0) || b.imported_prev_hash.empty()) continue;
        auto it = row_of_hash.find(b.imported_prev_hash);
        if (it != row_of_hash.end()) out.rows[k].imported_prev = it->second;
    }
    return out;
}

void MiningInterface::recompute_found_block_luck_locked()
{
    derive_found_block_luck_locked(nullptr, 0.0);
}

void MiningInterface::derive_found_block_luck_locked(PoolLuck* pool, double now)
{
    // CALLER HOLDS m_blocks_mutex. Every derived field of every row, from the
    // stored inputs and the pool rate history; nothing survives from an
    // earlier pass. See core/pool_luck.hpp for the model. With `pool`, the
    // pool luck of the node's own chain as of `now` comes out of the SAME
    // rounds: a read computes them once.

    // The live rate and difficulty: what the open round falls back to where
    // the history does not reach, and what its expected time is quoted at.
    // Read before the history lock (gross_pool_hashrate takes it itself).
    double live_rate = pool ? gross_pool_hashrate() : 0.0;
    const double live_difficulty = m_network_difficulty.load(std::memory_order_relaxed);

    std::lock_guard<std::mutex> hlock(m_luck_history_mutex);
    auto apply = [this](const LuckRows& lr, const std::vector<core::luck::RoundResult>& res) {
        for (size_t i = 0; i < lr.index.size(); ++i) {
            FoundBlock& b = m_found_blocks[lr.index[i]];
            const core::luck::RoundResult& r = res[i];
            b.effort           = r.effort;
            b.effort_method    = r.method;
            b.luck_missing     = r.missing;
            b.luck             = r.luck;
            b.expected_time    = r.expected_time;
            b.time_to_find     = r.prev >= 0 ? r.time_to_find : 0.0;
            b.history_coverage = r.coverage;
            b.prev_block_hash  = r.prev >= 0 ? m_found_blocks[lr.index[r.prev]].hash
                                             : std::string();
            b.rate_used        = r.rate_used;
            b.difficulty_used  = r.difficulty_used;
            b.luck_samples     = r.samples;
            b.luck_main_chain  = lr.rows[i].main_chain;
            b.effort_covered   = core::luck::period_effort(r);
            b.luck_measured    = core::luck::counts_in_period(lr.rows[i], r);
            b.rate_at_find     = lr.rates[i];
        }
    };

    // The node's own chain.
    {
        const LuckRows lr = luck_rows_locked(/*primary=*/true, "");
        const auto res = core::luck::compute_rounds(lr.rows, m_luck_history, lr.options);
        apply(lr, res);
        if (pool) {
            *pool = PoolLuck{};
            for (const auto& r : lr.rows)
                if (r.main_chain) { pool->any = true; break; }
        }
        if (pool && pool->any) {
            // No estimator reading right now (it goes silent when its
            // sharechain snapshot is over 10 min old): the newest sampled
            // rate stands in while it is still fresh.
            if (!(live_rate > 0.0) && now - m_luck_history.last_time() <= kLuckLiveRateMaxAge)
                live_rate = m_luck_history.last_rate();
            pool->open = core::luck::open_round(lr.rows, m_luck_history, lr.options, now,
                                                live_rate, live_difficulty);
            if (pool->open.since >= 0)
                pool->since_block_hash = m_found_blocks[lr.index[pool->open.since]].hash;
            auto period = [&](double seconds) {
                return core::luck::period_luck(lr.rows, res, m_luck_history, lr.options,
                                               pool->open, seconds > 0.0 ? now - seconds : 0.0,
                                               now);
            };
            pool->d1  = period(86400.0);
            pool->d7  = period(7.0 * 86400.0);
            pool->d30 = period(30.0 * 86400.0);
            pool->d90 = period(90.0 * 86400.0);
            pool->all = period(0.0);
        }
    }

    // Each merged (aux) chain riding the ledger.
    std::set<std::string> aux_chains;
    for (const auto& b : m_found_blocks)
        if (!is_primary_found_block(b))
            aux_chains.insert(b.chain);
    for (const auto& chain : aux_chains) {
        const LuckRows lr = luck_rows_locked(/*primary=*/false, chain);
        apply(lr, core::luck::compute_rounds(lr.rows, m_luck_history, lr.options));
    }
}

double MiningInterface::gross_pool_hashrate() const
{
    double nonstale = 0.0;
    if (m_pool_hashrate_fn) {
        try { nonstale = m_pool_hashrate_fn(); } catch (...) { nonstale = 0.0; }
    }
    std::lock_guard<std::mutex> hlock(m_luck_history_mutex);
    return core::luck::gross_rate(nonstale, m_luck_history.last_stale_prop());
}

double MiningInterface::gross_pool_hashrate_at(double block_ts, double now) const
{
    if (!(block_ts > 0.0) || !(std::fabs(now - block_ts) <= kLiveRateAtFindMaxLag))
        return 0.0;
    return gross_pool_hashrate();
}

void MiningInterface::add_luck_rate_sample(double t, double nonstale_rate, double stale_prop,
                                           double network_difficulty)
{
    std::lock_guard<std::mutex> hlock(m_luck_history_mutex);
    m_luck_history.add_sample(t, nonstale_rate, stale_prop, network_difficulty);
    // Minute resolution is kept for kLuckFineSeconds (what the persisted stat
    // log holds); older samples are folded into hourly bins, a day's worth at
    // a time, so a long-running node holds ~45k minute segments and ~9k
    // hourly ones instead of 576k minute segments. Nothing moves in memory on
    // the other 1439 minutes of the day.
    const double fine_start = m_luck_history.fine_start();
    if (fine_start > 0.0 && fine_start < t - (kLuckFineSeconds + kLuckCoarsenSlack))
        m_luck_history.coarsen_before(
            std::floor((t - kLuckFineSeconds) / kLuckBinSeconds) * kLuckBinSeconds,
            kLuckBinSeconds);
    // Bounded like the year-scale graph store that seeds it.
    m_luck_history.trim_before(t - kLuckHistorySeconds);
}

size_t MiningInterface::luck_rate_history_size() const
{
    std::lock_guard<std::mutex> hlock(m_luck_history_mutex);
    return m_luck_history.size();
}

std::vector<MiningInterface::FoundBlock> MiningInterface::repair_found_block_inputs_locked()
{
    // CALLER HOLDS m_blocks_mutex. The pool rate sampled "at find" is a
    // stored input: the fallback of a round the rate history does not cover,
    // and what the row shows as pool_hashrate_at_find. Rows exist that hold a
    // wrong one -- this node's OWN stratum rate (the pre-fix LTC record paths:
    // three rows at ~4 MH/s on a ~180 GH/s pool), or the rate of the moment a
    // block was recorded long after it was found.
    //
    // A stored value is REWRITTEN (and written back to disk) only against a
    // sample of THE BLOCK'S OWN MINUTE. That is a reading which
    //   - is a sample, not a bin (the hourly bins of samples older than 31
    //     days, the ~29 h bins of the year-scale graph store: a bin is a
    //     mean, and a legitimate instantaneous rate sits well away from it --
    //     DASH at find: 4.4e13 .. 6.06e13 within days);
    //   - speaks for at most kLuckRepairSampleSpan seconds. The first sample
    //     after a restart reaches back over the outage, up to an hour;
    //   - was taken no more than one stat period after the block's time: a
    //     sample that reaches back over the block from minutes later is a
    //     reading of a later moment;
    //   - is borne out by the samples next to it (RateHistory::steady_at):
    //     the estimator fills its window after a restart, and what it reads
    //     meanwhile -- low, or a hundred times high -- is no pool rate.
    // Against such a sample a stored value is wrong when it is missing, not
    // plausibly a pool rate at all (core::luck::rate_at_find_plausible), or
    // more than kLuckRateRepairTolerance away from it: the same estimator at
    // the same moment says otherwise. The write is for good, so everything
    // short of that leaves the disk alone: a row keeps what was recorded, and
    // where that is missing or implausible the history's reading stands in
    // IN MEMORY (rate_at_find_locked).
    std::vector<FoundBlock> changed;
    std::lock_guard<std::mutex> hlock(m_luck_history_mutex);
    if (m_luck_history.empty())
        return changed;
    for (auto& b : m_found_blocks) {
        const double ts = static_cast<double>(b.ts);
        const auto at = m_luck_history.at(ts);
        const bool own_minute = at.rate > 0.0 && !at.binned
            && at.span <= kLuckRepairSampleSpan
            && at.end - ts <= kStatLogPeriodSeconds
            && m_luck_history.steady_at(ts, kLuckRepairSampleSpan, kLuckRateRepairTolerance);
        if (!own_minute)
            continue;
        const double have = b.pool_hashrate;
        const bool implausible =
            !core::luck::rate_at_find_plausible(have, b.share_difficulty, at.rate);
        const bool contradicted =
            std::fabs(have - at.rate) > kLuckRateRepairTolerance * at.rate;
        if (!implausible && !contradicted)
            continue;
        // Never replace it with a rate the row's own share rules out.
        if (!core::luck::rate_at_find_plausible(at.rate, b.share_difficulty, 0.0))
            continue;
        LOG_INFO << "[Pool] found-block pool rate at find repaired from the sample"
                    " of its own minute: h=" << b.height << " hash=" << b.hash.substr(0, 16)
                 << " " << have << " -> " << at.rate << " H/s ("
                 << (implausible ? "not a pool rate" : "contradicted by its own minute") << ")";
        b.pool_hashrate = at.rate;
        changed.push_back(b);
    }
    return changed;
}

void MiningInterface::rebuild_luck_history()
{
    // The fine samples: the flat stat log, one a minute over the last 31 days.
    struct Sample { double t, rate, stale, diff; };
    std::vector<Sample> samples;
    {
        std::lock_guard<std::mutex> lock(m_stat_log_mutex);
        samples.reserve(m_stat_log.size());
        for (const auto& e : m_stat_log)
            samples.push_back({e.time, e.pool_hash_rate, e.pool_stale_prop,
                               e.network_difficulty});
    }
    core::luck::RateHistory fresh;
    for (const auto& x : samples)
        fresh.add_sample(x.t, x.rate, x.stale, x.diff);

    // Before them: the year-scale graph bins (a bin is the MEAN of the
    // samples that fell in it), for a round older than the flat log. Coarse
    // -- a bin is ~29 h -- but a measured mean over the round's own days.
    // Only a store adopted from its sidecar holds more than the flat log; a
    // freshly seeded one is still being filled on another thread and holds
    // nothing older, so it is not read.
    std::vector<core::luck::RateSegment> older;
    if (m_views_ready.load(std::memory_order_acquire)
        && !m_views_freshly_seeded.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> hlock(m_history_mutex);
        auto year = [this](const char* name) -> const core::graph::DataView* {
            const auto* stream = m_history.stream(name);
            return stream ? stream->view("last_year") : nullptr;
        };
        const auto* rate_v = year("pool_hash_rate");
        const auto* stale_v = year("pool_stale_prop");
        const auto* diff_v = year("network_difficulty");
        // A scalar stream keeps its value under the key "null".
        auto mean_at = [](const core::graph::DataView* v, double t) -> double {
            if (!v || !(v->desc.bin_width > 0.0)) return 0.0;
            const double idx = std::floor((v->last_bin_end - t) / v->desc.bin_width);
            if (idx < 0.0 || idx >= static_cast<double>(v->bins.size())) return 0.0;
            const auto& bin = v->bins[static_cast<size_t>(idx)];
            auto it = bin.find("null");
            if (it == bin.end() || !(it->second.second > 0.0)) return 0.0;
            return it->second.first / it->second.second;
        };
        if (rate_v && rate_v->desc.bin_width > 0.0) {
            const double bw = rate_v->desc.bin_width;
            for (size_t i = 0; i < rate_v->bins.size(); ++i) {
                auto it = rate_v->bins[i].find("null");
                if (it == rate_v->bins[i].end() || !(it->second.second > 0.0))
                    continue;
                const double mean = it->second.first / it->second.second;
                core::luck::RateSegment seg;
                seg.t1 = rate_v->last_bin_end - bw * static_cast<double>(i);
                seg.t0 = seg.t1 - bw;
                const double mid = 0.5 * (seg.t0 + seg.t1);
                seg.rate = core::luck::gross_rate(mean, mean_at(stale_v, mid));
                seg.difficulty = mean_at(diff_v, mid);
                // The share of the bin its samples cover (one a minute).
                seg.weight = std::min(1.0, it->second.second * kStatLogPeriodSeconds / bw);
                older.push_back(seg);
            }
        }
    }
    fresh.prepend_older(std::move(older));

    {
        std::lock_guard<std::mutex> hlock(m_luck_history_mutex);
        m_luck_history = std::move(fresh);
    }

    // The history is an input of every row's luck, and the judge of the rate
    // each row stored at find.
    std::vector<FoundBlock> repaired;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        repaired = repair_found_block_inputs_locked();
        recompute_found_block_luck_locked();
    }
    // Outside m_blocks_mutex: m_persist_block_fn is the LevelDB writer.
    if (m_persist_block_fn) {
        for (const auto& b : repaired) {
            try { m_persist_block_fn(b); }
            catch (const std::exception& e) {
                LOG_WARNING << "[Pool] Failed to persist repaired found block: " << e.what();
            }
        }
    }
}

double MiningInterface::chain_block_difficulty(const std::string& chain,
                                               const std::string& block_hash)
{
    block_diff_lookup_fn fn;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        auto it = m_chain_diff_lookups.find(chain);
        if (it != m_chain_diff_lookups.end())
            fn = it->second;
    }
    if (!fn) return 0.0;
    try {
        const double d = fn(block_hash);
        return d > 0.0 ? d : 0.0;
    } catch (...) {
        return 0.0;
    }
}

void MiningInterface::add_chain_block_difficulty_lookup(const std::string& chain,
                                                        block_diff_lookup_fn diff_fn)
{
    // Snapshot the chain's merged rows, ask the aux header chain with the
    // lock released (it has locks of its own), as backfill_found_block_heights
    // does.
    std::vector<std::string> hashes;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        m_chain_diff_lookups[chain] = diff_fn;
        for (const auto& b : m_found_blocks)
            if (b.chain == chain && !is_primary_found_block(b) && !b.hash.empty())
                hashes.push_back(b.hash);
    }
    if (!diff_fn || hashes.empty())
        return;
    std::vector<FoundBlock> repaired;
    for (const auto& hash : hashes) {
        double d = 0.0;
        try { d = diff_fn(hash); } catch (...) { d = 0.0; }
        if (!(d > 0.0)) continue;
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        for (auto& b : m_found_blocks) {
            if (b.hash != hash || b.chain != chain) continue;
            if (b.aux_difficulty_known
                && std::fabs(b.network_difficulty - d) <= 1e-9 * d)
                break;
            b.network_difficulty = d;
            b.aux_difficulty_known = true;
            repaired.push_back(b);
            break;
        }
    }
    if (repaired.empty())
        return;
    LOG_INFO << "[Pool] " << chain << " found blocks given the aux chain's own"
                " difficulty from its header chain: " << repaired.size();
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        recompute_found_block_luck_locked();
    }
    if (m_persist_block_fn) {
        for (const auto& b : repaired) {
            try { m_persist_block_fn(b); }
            catch (const std::exception& e) {
                LOG_WARNING << "[Pool] Failed to persist aux difficulty: " << e.what();
            }
        }
    }
}

std::optional<MiningInterface::FoundBlock>
MiningInterface::learn_found_block_height_locked(const std::string& hash,
                                                 const std::string& chain,
                                                 uint64_t height,
                                                 bool replace_known)
{
    // CALLER HOLDS m_blocks_mutex.
    if (height == 0) return std::nullopt;
    auto it = std::find_if(m_found_blocks.begin(), m_found_blocks.end(),
        [&](const FoundBlock& b) { return b.hash == hash && b.chain == chain; });
    if (it == m_found_blocks.end() || it->height == height) return std::nullopt;
    if (it->height != 0 && !replace_known) return std::nullopt;
    const uint64_t old_height = it->height;
    LOG_INFO << "[Pool] found-block height " << (old_height ? "corrected" : "learned")
             << ": hash=" << hash.substr(0, 16)
             << " chain=" << chain << " h=" << old_height << " -> " << height;
    it->height = height;
    if (old_height != 0) {
        // A verdict taken at the wrong height says nothing about the block:
        // an orphan call there (another block, or none, at that height) is
        // withdrawn and the row is judged again at its real height.
        if (it->status == BlockStatus::orphaned) {
            it->status = BlockStatus::pending;
            it->confirmations = 0;
            it->check_count = 0;
        }
        // The row moves within its chain's order, so every interval of that
        // chain is re-derived from the new order, not only the unknown ones.
        for (auto& b : m_found_blocks) {
            if (b.chain != chain) continue;
            b.time_to_find = 0.0;
            b.expected_time = 0.0;
            b.luck = 0.0;
        }
    }
    // Same order record_found_block keeps: newest first by height, ts breaks
    // ties. The row's interval was derived from its old place (none, at the
    // bottom); the recompute re-derives every interval still unknown.
    std::sort(m_found_blocks.begin(), m_found_blocks.end(),
        [](const FoundBlock& a, const FoundBlock& b) {
            if (a.height != b.height) return a.height > b.height;
            return a.ts > b.ts;
        });
    recompute_found_block_luck_locked();
    for (const auto& b : m_found_blocks)
        if (b.hash == hash && b.chain == chain) {
            FoundBlock row = b;
            row.replaced_height = old_height;   // the persisted key to drop
            return row;
        }
    return std::nullopt;
}

void MiningInterface::backfill_found_block_heights(const block_height_lookup_fn& height_fn)
{
    if (!height_fn) return;
    // Snapshot the rows still at height 0, then ask the lookup with the lock
    // released: it may read a header chain or tracker with locks of its own.
    std::vector<std::pair<std::string, std::string>> unknown;   // (hash, chain)
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        for (const auto& b : m_found_blocks)
            if (b.height == 0 && !b.hash.empty())
                unknown.emplace_back(b.hash, b.chain);
    }
    std::vector<FoundBlock> learned;
    for (const auto& [hash, chain] : unknown) {
        uint64_t h = 0;
        try { h = height_fn(hash); } catch (...) { h = 0; }
        if (h == 0) continue;
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        if (auto row = learn_found_block_height_locked(hash, chain, h))
            learned.push_back(std::move(*row));
    }
    // Persist outside m_blocks_mutex (the LevelDB writer), as backfill does.
    if (m_persist_block_fn) {
        for (const auto& b : learned) {
            try { m_persist_block_fn(b); }
            catch (const std::exception& e) {
                LOG_WARNING << "[Pool] Failed to persist found block height: " << e.what();
            }
        }
    }
    if (!unknown.empty())
        LOG_INFO << "[Pool] found blocks at unknown height: " << unknown.size()
                 << ", height learned for " << learned.size();
}

void MiningInterface::correct_found_block_heights(const block_height_lookup_fn& height_fn,
                                                  uint64_t tip_height)
{
    if (!height_fn || tip_height == 0) return;
    // Snapshot under the lock, ask the lookup with it released (the header
    // chain has locks of its own), as backfill_found_block_heights does.
    struct Known { std::string hash, chain; uint64_t height; };
    std::vector<Known> known;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        // Only a height no block of this chain can have (above the tip):
        // the share absheight a pre-fix peer row stored. A height at or
        // below the tip is left alone -- a header chain built on a wrong
        // checkpoint would otherwise rewrite correct heights.
        for (const auto& b : m_found_blocks)
            if (b.height > tip_height && !b.hash.empty() && is_primary_found_block(b))
                known.push_back({b.hash, b.chain, b.height});
    }
    std::vector<FoundBlock> corrected;
    for (const auto& k : known) {
        uint64_t h = 0;
        try { h = height_fn(k.hash); } catch (...) { h = 0; }
        if (h == 0 || h == k.height) continue;
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        if (auto row = learn_found_block_height_locked(k.hash, k.chain, h,
                                                       /*replace_known=*/true))
            corrected.push_back(std::move(*row));
    }
    if (m_persist_block_fn) {
        for (const auto& b : corrected) {
            try { m_persist_block_fn(b); }
            catch (const std::exception& e) {
                LOG_WARNING << "[Pool] Failed to persist corrected found-block height: "
                            << e.what();
            }
        }
    }
    if (!corrected.empty())
        LOG_INFO << "[Pool] found-block heights corrected from the header chain: "
                 << corrected.size() << " of " << known.size();
    // Judge each corrected row again at its real height (a row an orphan call
    // at the wrong height had closed is pending again). Outside the lock:
    // scheduling takes m_blocks_mutex.
    for (const auto& b : corrected)
        if (b.status == BlockStatus::pending)
            schedule_block_verification(b.hash);
}

core::found_block_import::Report
MiningInterface::import_found_blocks(const std::vector<core::found_block_import::Row>& rows,
                                     const core::found_block_import::Source& source,
                                     double file_median_hint)
{
    namespace fbi = core::found_block_import;
    fbi::Report rep;
    rep.rows = rows.size();

    // The label this node records its own blocks under ("LTC", "tLTC").
    const std::string primary_label = !source.primary_chain.empty()
        ? source.primary_chain : node_symbol();
    auto same_label = [](const std::string& a, const std::string& b) {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i)
            if (std::toupper(static_cast<unsigned char>(a[i]))
                != std::toupper(static_cast<unsigned char>(b[i])))
                return false;
        return true;
    };

    // Each lookup is asked whether it can judge a block once per pass.
    std::map<const fbi::ChainLookup*, bool> ready_of;
    auto ready = [&ready_of](const fbi::ChainLookup& l) {
        auto it = ready_of.find(&l);
        if (it != ready_of.end()) return it->second;
        bool r = true;
        if (l.ready) {
            try { r = l.ready(); } catch (...) { r = false; }
        }
        ready_of[&l] = r;
        return r;
    };

    // ── Validate, with the ledger UNLOCKED (the lookups read header chains
    // with locks of their own). Only what the node's own header chain says
    // of a hash makes a row: its height, its time, its difficulty.
    struct Candidate {
        FoundBlock blk{};
        bool primary{true};
        bool pending{false};   // < 6 deep: verified like a find
        // The source's measured effort of the round, well-formed (judged on
        // this node's own round once the rows are in, below).
        bool   effort_offered{false};
        double effort{0.0};
        double effort_coverage{0.0};
        std::string effort_prev_hash;
    };
    std::vector<Candidate> cands;
    std::set<std::string> seen;
    size_t corrected_logged = 0;
    for (const auto& r : rows) {
        // The chain the row names, as the summary counts it: this node's own
        // label for its own chain (or no label), a merged chain's label as
        // the source lists it.
        std::string named = r.chain.empty() || same_label(r.chain, primary_label)
            ? primary_label : r.chain;
        for (const auto& kv : source.aux)
            if (same_label(kv.first, named)) named = kv.first;
        if (r.hash.empty()) { rep.reject(fbi::kMalformed, named); continue; }
        if (!seen.insert(r.hash).second) { rep.reject(fbi::kDuplicate, named); continue; }

        bool primary = true;
        std::string chain = primary_label;
        const fbi::ChainLookup* lookup = &source.primary;
        if (named != primary_label) {
            auto it = source.aux.find(named);
            if (it == source.aux.end()) {
                // A merged chain this node does not follow (or cannot check)
                // -- a row naming its parent block (#946), or a merged chain
                // of the LTC binary -- is skipped as such; anything else,
                // this coin on another network included, is another chain.
                const bool merged_row = !found_block_chain_is_primary(r.chain, "", node_symbol())
                    && (!r.parent_hash.empty() || same_label(r.chain, "DOGE")
                        || same_label(r.chain, "NMC"));
                rep.reject(merged_row ? fbi::kMergedUnvalidated : fbi::kOtherChain, named);
                continue;
            }
            primary = false;
            chain = it->first;
            lookup = &it->second;
        }
        if (!*lookup) {
            rep.reject(primary ? fbi::kNoHeaderChain : fbi::kMergedUnvalidated, chain);
            continue;
        }
        if (!ready(*lookup)) {
            rep.deferred.push_back(r);
            continue;
        }

        // The row's OWN chain judges it: the LTC header chain an LTC row, the
        // aux (DOGE) header chain a merged row -- each against its own root.
        fbi::Header h;
        try { h = lookup->header(r.hash); } catch (...) { h = fbi::Header{}; }
        if (!h.known && r.height && h.tip_height > 0 && *r.height > h.tip_height
            && *r.height - h.tip_height <= fbi::kAboveTipMaxBlocks
            && r.above_tip_waits < fbi::kAboveTipMaxWaits) {
            // Above the tip: not held YET (fbi::kAboveTipMaxWaits).
            fbi::Row wait = r;
            ++wait.above_tip_waits;
            rep.deferred.push_back(std::move(wait));
            continue;
        }
        if (!h.known) {
            uint64_t lowest = 0;
            if (lookup->lowest_height) {
                try { lowest = lookup->lowest_height(); } catch (...) { lowest = 0; }
            }
            // Below the chain's root the chain cannot say; anywhere else a
            // hash it does not hold is not a block of that chain.
            rep.reject(r.height && lowest > 0 && *r.height < lowest
                           ? fbi::kBelowHeaderChain : fbi::kNotOnChain, chain);
            continue;
        }
        if (!h.main_chain || h.height == 0) {
            rep.reject(fbi::kNotMainChain, chain);
            continue;
        }
        const uint64_t ts = h.ts != 0 ? h.ts : r.ts;
        if (ts == 0) { rep.reject(fbi::kMalformed, chain); continue; }

        // A POOL block? Only the coinbase can say, and only where its body is
        // at hand; elsewhere the source is trusted (provenance "imported").
        bool verified = false;
        if (primary && source.pays_pool) {
            std::optional<bool> pays;
            try { pays = source.pays_pool(r.hash, h.height); } catch (...) { pays.reset(); }
            if (pays && !*pays) { rep.reject(fbi::kNotPoolBlock, chain); continue; }
            verified = pays.has_value();
        }
        if (verified) ++rep.pool_verified;

        if (!r.height) {
            ++rep.height_filled;
        } else if (*r.height != h.height) {
            ++rep.height_corrected;
            if (corrected_logged++ < 5)
                LOG_WARNING << "[Pool] found-block import: " << chain << " block "
                            << r.hash.substr(0, 16) << " is at height " << h.height
                            << " in the header chain, not " << *r.height
                            << " as the file says; imported at " << h.height;
        }

        Candidate c;
        c.primary = primary;
        FoundBlock& b = c.blk;
        b.height = h.height;
        b.hash = r.hash;
        b.ts = ts;
        b.chain = chain;
        const uint64_t depth = h.tip_height >= h.height ? h.tip_height - h.height + 1 : 0;
        // The confirm lane's rule: final at 6 deep (ltc::coin::found_block::
        // kDepth); a shallower block is pending and checked like a find.
        if (depth >= 6) {
            b.status = BlockStatus::confirmed;
            b.confirmations = static_cast<uint32_t>(std::min<uint64_t>(depth, UINT32_MAX));
        } else {
            b.status = BlockStatus::pending;
            c.pending = true;
        }
        b.authorship = BlockAuthorship::unknown;   // which node found it is not known here
        b.imported = true;
        if (primary) {
            // The header's bits; the file's value only without them.
            b.network_difficulty = h.difficulty > 0.0 ? h.difficulty : r.network_difficulty;
            // A parent row's share IS its block (p2pool: share hash ==
            // header hash); anything else is not this block's share.
            if (r.share_hash == r.hash) b.share_hash = r.share_hash;
            // A share above the block's own difficulty would be a block
            // itself: not a share difficulty.
            if (r.share_difficulty > 0.0
                && (b.network_difficulty <= 0.0 || r.share_difficulty <= b.network_difficulty))
                b.share_difficulty = r.share_difficulty;
        } else {
            // The AUX chain's own difficulty, off the aux header; a file's
            // value may be the parent's (#1738), so none without the header.
            b.network_difficulty = h.difficulty > 0.0 ? h.difficulty : 0.0;
            b.aux_difficulty_known = h.difficulty > 0.0;
            b.share_hash = r.share_hash;
            b.share_difficulty = r.share_difficulty;
            // The parent block the aux solve rode, if this node's parent
            // header chain holds it on its best chain.
            if (!r.parent_hash.empty() && source.primary) {
                fbi::Header ph;
                try { ph = source.primary.header(r.parent_hash); } catch (...) { ph = fbi::Header{}; }
                if (ph.known && ph.main_chain && ph.height != 0) {
                    b.parent_hash = r.parent_hash;
                    b.parent_height = ph.height;
                }
            }
        }
        if (!r.miner.empty() && found_block_miner_display(r.miner) == r.miner)
            b.miner = r.miner;
        b.pool_hashrate = r.pool_hashrate;
        b.subsidy = r.subsidy;
        b.coinbase_txid = r.coinbase_txid;
        b.tx_count = r.tx_count;
        // The source's effort: an effort within its absolute bounds and a
        // coverage in (0, 1] (core::luck::imported_effort_valid), the block
        // the round was timed from (not this one).
        if (r.effort_offered) {
            const bool well_formed = core::luck::imported_effort_valid(r.effort, r.effort_coverage)
                && r.effort_prev_hash.size() == 64 && r.effort_prev_hash != r.hash;
            if (well_formed) {
                c.effort_offered = true;
                c.effort = r.effort;
                c.effort_coverage = r.effort_coverage;
                c.effort_prev_hash = r.effort_prev_hash;
            } else {
                ++rep.effort_refused;
            }
        }
        cands.push_back(std::move(c));
    }

    // ── Apply under the ledger lock.
    std::vector<FoundBlock> to_persist;
    std::vector<std::string> to_verify;
    if (!cands.empty()) {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        // The median of the file's own rates at find: the yardstick where the
        // rate history does not reach (the usual case for history from
        // before this node). A merged row's rate is the parent pool's too.
        double file_median = 0.0;
        {
            std::vector<double> file_rates;
            for (const auto& c : cands)
                if (c.blk.pool_hashrate > 0.0)
                    file_rates.push_back(c.blk.pool_hashrate);
            if (file_rates.size() >= 3) {
                std::nth_element(file_rates.begin(),
                                 file_rates.begin() + static_cast<std::ptrdiff_t>(file_rates.size() / 2),
                                 file_rates.end());
                file_median = file_rates[file_rates.size() / 2];
            }
            rep.file_median = file_median;
            // A later pass of the file (a row that waited above the tip) has
            // too few rows of its own: the file's earlier median.
            if (!(file_median > 0.0) && file_median_hint > 0.0)
                file_median = file_median_hint;
        }
        // A pool never hashes above its whole network: the rate a chain's
        // difficulty stands for over its block interval.
        const double period = coin_block_period();
        auto network_rate = [&](bool primary, const FoundBlock& b) -> double {
            const double d = found_block_luck_difficulty(b);
            const double t = primary ? period
                                     : static_cast<double>(found_block_chain_block_time(b.chain));
            return d > 0.0 && t > 0.0 ? d * core::luck::kHashesPerDifficulty / t : 0.0;
        };
        {
            // The pool rate at find, checked as luck checks a recorded one
            // (core::luck::rate_at_find_plausible): the share difficulty
            // bounds it from below, and so does the rate history near the
            // block -- or the file's median.
            std::lock_guard<std::mutex> hlock(m_luck_history_mutex);
            for (auto& c : cands) {
                FoundBlock& b = c.blk;
                if (!(b.pool_hashrate > 0.0)) continue;
                double yardstick = m_luck_history.yardstick_rate(static_cast<double>(b.ts),
                                                                 kLuckYardstickSeconds);
                if (!(yardstick > 0.0)) yardstick = file_median;
                bool ok = core::luck::rate_at_find_plausible(b.pool_hashrate,
                                                             b.share_difficulty, yardstick);
                if (ok && c.primary && b.network_difficulty > 0.0 && period > 0.0)
                    ok = b.pool_hashrate
                         <= b.network_difficulty * core::luck::kHashesPerDifficulty / period;
                if (!ok) {
                    b.pool_hashrate = 0.0;
                    ++rep.rate_refused;
                }
            }
        }

        // The ledger by (hash, chain), built once: a lookup per row, not a
        // scan of the ledger per row under the lock.
        auto key_of = [](const std::string& hash, const std::string& chain) {
            std::string k;
            k.reserve(hash.size() + 1 + chain.size());
            k.append(hash).push_back('\x1f');
            k.append(chain);
            return k;
        };
        std::unordered_map<std::string, size_t> held;
        held.reserve(m_found_blocks.size() + cands.size());
        for (size_t i = 0; i < m_found_blocks.size(); ++i)
            held.emplace(key_of(m_found_blocks[i].hash, m_found_blocks[i].chain), i);
        // What each candidate did to the ledger: a new row, or a held one
        // that gained a field (counted and persisted once the source's
        // effort, below, has had its say).
        struct Applied { size_t cand; bool fresh; bool dirty; };
        std::vector<Applied> applied;
        applied.reserve(cands.size());
        for (size_t ci = 0; ci < cands.size(); ++ci) {
            Candidate& c = cands[ci];
            FoundBlock& in = c.blk;
            auto found = held.find(key_of(in.hash, in.chain));
            if (found == held.end()) {
                held.emplace(key_of(in.hash, in.chain), m_found_blocks.size());
                m_found_blocks.push_back(in);
                applied.push_back({ci, true, true});
                ++rep.imported;
                ++rep.imported_by_chain[in.chain];
                if (!c.primary) ++rep.imported_aux;
                if (c.pending) {
                    ++rep.pending;
                    to_verify.push_back(in.hash);
                }
                continue;
            }
            // A block the ledger holds: STRICTLY FILL-ONLY. Nothing this node
            // recorded is replaced -- not its status, its authorship, its
            // finder, its rate or its time, not even a value that does not
            // render (a pre-fix raw-hex miner stays the node's own); only a
            // field it holds no value for is filled from the import.
            FoundBlock& ex = m_found_blocks[found->second];
            bool dirty = false;
            if (ex.height == 0 && in.height != 0) { ex.height = in.height; dirty = true; }
            if (ex.ts == 0) { ex.ts = in.ts; dirty = true; }
            if (ex.network_difficulty <= 0.0 && in.network_difficulty > 0.0) {
                ex.network_difficulty = in.network_difficulty;
                if (!c.primary) ex.aux_difficulty_known = in.aux_difficulty_known;
                dirty = true;
            } else if (!c.primary && !ex.aux_difficulty_known && in.aux_difficulty_known
                       && in.network_difficulty > 0.0) {
                // A merged row stored before the aux difficulty was recorded
                // holds the PARENT's (#1738), which is no value of its own
                // chain: the aux header's fills it, as a later record of the
                // block does (record_found_block).
                ex.network_difficulty = in.network_difficulty;
                ex.aux_difficulty_known = true;
                dirty = true;
            }
            if (ex.share_difficulty <= 0.0 && in.share_difficulty > 0.0) {
                ex.share_difficulty = in.share_difficulty; dirty = true;
            }
            if (ex.pool_hashrate <= 0.0 && in.pool_hashrate > 0.0) {
                ex.pool_hashrate = in.pool_hashrate; dirty = true;
            }
            if (ex.subsidy == 0 && in.subsidy != 0) { ex.subsidy = in.subsidy; dirty = true; }
            if (ex.miner.empty() && !in.miner.empty()) { ex.miner = in.miner; dirty = true; }
            if (ex.share_hash.empty() && !in.share_hash.empty()) {
                ex.share_hash = in.share_hash; dirty = true;
            }
            if (ex.coinbase_txid.empty() && !in.coinbase_txid.empty()) {
                ex.coinbase_txid = in.coinbase_txid; dirty = true;
            }
            if (!ex.tx_count && in.tx_count) { ex.tx_count = in.tx_count; dirty = true; }
            if (!c.primary && ex.parent_hash.empty() && !in.parent_hash.empty()) {
                ex.parent_hash = in.parent_hash;
                if (!ex.parent_height) ex.parent_height = in.parent_height;
                dirty = true;
            }
            applied.push_back({ci, false, dirty});
        }
        // The order record_found_block keeps (newest first by height, ts
        // breaks ties), and every derived field from the inputs: an imported
        // block before a held one becomes its predecessor, and every round
        // of the chain is re-derived.
        std::sort(m_found_blocks.begin(), m_found_blocks.end(),
            [](const FoundBlock& a, const FoundBlock& b) {
                if (a.height != b.height) return a.height > b.height;
                return a.ts > b.ts;
            });
        recompute_found_block_luck_locked();

        // Where each candidate's row is now (the sort moved them).
        std::unordered_map<std::string, size_t> at;
        at.reserve(m_found_blocks.size());
        for (size_t i = 0; i < m_found_blocks.size(); ++i)
            at.emplace(key_of(m_found_blocks[i].hash, m_found_blocks[i].chain), i);

        // ── The source's measured effort, judged on THIS node's round of the
        // row, as just derived from everything the ledger now holds. Kept
        // with the row -- a field it lacks, filled once -- only where it is
        // a better measurement of the same round (see found_block_import.hpp).
        // A merged row is judged on the LEDGER's rounds; /recent_merged_blocks
        // shows it on the union with the merged manager's rows and re-checks
        // the round there (KNOWN LIMIT in found_block_import.hpp).
        bool effort_filled = false;
        {
            std::lock_guard<std::mutex> hlock(m_luck_history_mutex);
            for (auto& a : applied) {
                const Candidate& c = cands[a.cand];
                if (!c.effort_offered) continue;
                auto pos = at.find(key_of(c.blk.hash, c.blk.chain));
                if (pos == at.end()) continue;   // cannot happen: just put there
                FoundBlock& b = m_found_blocks[pos->second];
                // Holds one already for this very round (fill-only), is no
                // round of the chain here, or this node's round runs from
                // another block (the first block runs from none). A held
                // figure of a round that has since changed (a block learned
                // between: imported_prev_hash is no longer the round's start)
                // applies to nothing (compute_rounds) and is no reason to
                // keep a valid figure of the round as it is now out.
                const bool holds = b.imported_effort > 0.0
                    && b.imported_prev_hash == b.prev_block_hash;
                if (holds || !b.luck_main_chain || b.prev_block_hash != c.effort_prev_hash) {
                    ++rep.effort_not_used;
                    continue;
                }
                // Measured over too little of the round to stand for it.
                if (c.effort_coverage < core::luck::kImportedCoverageFloor) {
                    ++rep.effort_not_used;
                    continue;
                }
                // Without the row's own difficulty (a merged row whose aux
                // difficulty is not known) or a round of any length, the
                // figure cannot be judged: counted apart, it is no refusal.
                const double difficulty = found_block_luck_difficulty(b);
                if (!(difficulty > 0.0) || !(b.time_to_find > 0.0)) {
                    ++rep.effort_not_judged;
                    continue;
                }
                // Plausibly the pool's, over this node's own round: the round
                // between two blocks of its ledger, against the block's own
                // difficulty, judged as a rate at find is.
                double yardstick = m_luck_history.yardstick_rate(static_cast<double>(b.ts),
                                                                 kLuckYardstickSeconds);
                if (!(yardstick > 0.0)) yardstick = file_median;
                if (!core::luck::imported_effort_plausible(
                        c.effort, b.time_to_find, difficulty,
                        b.share_difficulty, yardstick, network_rate(c.primary, b))) {
                    ++rep.effort_refused;
                    continue;
                }
                // This node's own measurement of the round, as just derived.
                core::luck::RoundResult own;
                own.method = b.effort_method;
                own.coverage = b.history_coverage;
                own.effort = b.effort;
                // Where the node integrated part of the round itself, the
                // figure must agree with what it saw (kImportedRateBand).
                if (!core::luck::imported_effort_agrees(own, c.effort)) {
                    ++rep.effort_refused;
                    continue;
                }
                // Better than this node's own measurement of the round.
                if (!core::luck::imported_effort_wins(own, c.effort, c.effort_coverage)) {
                    ++rep.effort_not_used;
                    continue;
                }
                b.imported_effort = c.effort;
                b.imported_coverage = c.effort_coverage;
                b.imported_prev_hash = c.effort_prev_hash;
                a.dirty = true;
                effort_filled = true;
                ++rep.effort_taken;
            }
        }
        if (effort_filled)
            recompute_found_block_luck_locked();

        for (const auto& a : applied) {
            if (!a.fresh) {
                if (a.dirty) ++rep.merged; else ++rep.unchanged;
            }
            if (!a.dirty) continue;
            auto pos = at.find(key_of(cands[a.cand].blk.hash, cands[a.cand].blk.chain));
            if (pos != at.end())
                to_persist.push_back(m_found_blocks[pos->second]);   // derived fields are not persisted
        }
    }

    // Outside m_blocks_mutex: m_persist_block_fn is the LevelDB writer.
    if (m_persist_block_fn) {
        for (const auto& b : to_persist) {
            try { m_persist_block_fn(b); }
            catch (const std::exception& e) {
                LOG_WARNING << "[Pool] Failed to persist imported found block: " << e.what();
            }
        }
    }
    // Scheduling takes m_blocks_mutex; it needs the io_context.
    for (const auto& h : to_verify)
        schedule_block_verification(h);
    return rep;
}

void MiningInterface::start_found_block_import(
    core::found_block_import::Parsed parsed,
    core::found_block_import::Source source,
    std::chrono::milliseconds retry,
    std::function<void(const core::found_block_import::Report&)> on_done)
{
    std::vector<core::found_block_import::File> files;
    files.push_back({std::string(), std::move(parsed)});
    start_found_block_import(std::move(files), std::move(source), retry, std::move(on_done));
}

void MiningInterface::start_found_block_import(
    std::vector<core::found_block_import::File> files,
    core::found_block_import::Source source,
    std::chrono::milliseconds retry,
    std::function<void(const core::found_block_import::Report&)> on_done)
{
    namespace fbi = core::found_block_import;
    // One file after the other, in the order given; each to the end (its
    // waits included) before the next starts.
    struct State {
        std::vector<fbi::File> files;
        size_t index{0};
        bool started{false};          // files[index] has begun
        std::vector<fbi::Row> rows;   // the next pass's rows
        uint64_t passes{0};           // of files[index]
        double file_median{0.0};      // files[index]'s, from an earlier pass
        fbi::Report file_total;       // files[index]'s
        fbi::Report total;            // every file's
        fbi::Source source;
        std::chrono::milliseconds retry{0};
        std::function<void(const fbi::Report&)> on_done;
    };
    auto st = std::make_shared<State>();
    st->files = std::move(files);
    st->source = std::move(source);
    st->retry = retry;
    st->on_done = std::move(on_done);

    // While a retry is armed its timer holds the step function (the function
    // itself holds only a weak reference: no cycle); nothing else does.
    auto step = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak_step = step;
    *step = [this, st, weak_step]() {
        for (;;) {
            if (st->index >= st->files.size()) {
                LOG_INFO << "[Pool] found-block import DONE (" << st->files.size()
                         << (st->files.size() == 1 ? " file): " : " files): ")
                         << st->total.summary()
                         << ". Imported rows carry provenance \"imported\": each hash is a"
                            " block of this node's header chain for its chain; that it is a"
                            " pool block is the source's word unless coinbase-verified.";
                if (st->on_done) st->on_done(st->total);
                return;
            }
            fbi::File& f = st->files[st->index];
            const std::string name = f.name.empty() ? std::string("input") : f.name;
            if (!st->started) {
                st->started = true;
                st->passes = 0;
                st->file_median = 0.0;
                st->file_total = fbi::Report{};
                if (!f.parsed.error.empty()) {
                    LOG_ERROR << "[Pool] found-block import " << name << ": " << f.parsed.error
                              << "; nothing imported from it";
                    ++st->index;
                    st->started = false;
                    continue;
                }
                for (const auto& p : f.parsed.problems)
                    LOG_WARNING << "[Pool] found-block import " << name << ": skipped " << p;
                st->file_total.rows = f.parsed.rows.size() + f.parsed.malformed;
                st->file_total.reject(fbi::kMalformed, fbi::kUnparsedChain, f.parsed.malformed);
                st->rows = std::move(f.parsed.rows);
                f.parsed.rows.clear();
            }

            ++st->passes;
            std::vector<fbi::Row> rows = std::move(st->rows);
            st->rows.clear();
            const fbi::Report r = import_found_blocks(rows, st->source, st->file_median);
            if (r.file_median > 0.0) st->file_median = r.file_median;
            st->file_total.add(r);
            // A file that had to wait logs each pass that decided anything.
            if ((st->passes > 1 || !r.deferred.empty()) && rows.size() > r.deferred.size())
                LOG_INFO << "[Pool] found-block import " << name << ", pass " << st->passes
                         << ": " << r.summary();
            if (!st->file_total.deferred.empty()) {
                auto self = weak_step.lock();
                if (m_context && self) {
                    // The first pass, then every tenth, says why it waits.
                    if (st->passes == 1 || st->passes % 10 == 0)
                        LOG_INFO << "[Pool] found-block import " << name << ": "
                                 << st->file_total.deferred.size()
                                 << " rows wait for their header chain to sync, or to reach"
                                    " their height, before they can be validated; retrying every "
                                 << st->retry.count() / 1000.0 << " s";
                    st->rows = std::move(st->file_total.deferred);
                    st->file_total.deferred.clear();
                    auto timer = std::make_shared<boost::asio::steady_timer>(*m_context, st->retry);
                    timer->async_wait([self, timer](boost::system::error_code ec) {
                        if (!ec) (*self)();
                    });
                    return;
                }
                LOG_WARNING << "[Pool] found-block import " << name << ": "
                            << st->file_total.deferred.size()
                            << " rows wait for a header chain to sync or to reach their height,"
                               " and no event loop runs to retry them; they are NOT imported";
            }
            LOG_INFO << "[Pool] found-block import " << name << ": "
                     << st->file_total.summary();
            st->total.rows += st->file_total.rows;
            st->total.add(st->file_total);
            ++st->index;
            st->started = false;
        }
    };
    (*step)();
}

void MiningInterface::load_persisted_found_blocks()
{
    if (!m_load_blocks_fn) return;

    std::vector<FoundBlock> repaired;   // rows to persist AFTER unlocking
    try {
        auto blocks = m_load_blocks_fn();
        if (blocks.empty()) return;

        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        // Merge loaded blocks with any already in memory (avoid duplicates)
        for (auto& blk : blocks)
        {
            bool exists = false;
            for (auto& existing : m_found_blocks)
            {
                if (existing.hash == blk.hash && existing.chain == blk.chain)
                {
                    exists = true;
                    // The persisted key carries the height, so a block whose
                    // height was learned after it was first stored can be on
                    // disk twice, the height-0 key listing first. A row only
                    // ever climbs out of height 0, so the record at a real
                    // height is the newer one: it wins whatever the order.
                    if (existing.height == 0 && blk.height != 0) {
                        existing = std::move(blk);
                        existing.from_history = true;
                    }
                    break;
                }
            }
            if (!exists) {
                // Provenance for the dashboard (#57): a block that arrives via
                // the load path is, by definition, from persisted history.
                blk.from_history = true;
                m_found_blocks.push_back(std::move(blk));
            }
        }

        // Sort newest-first by chain height (canonical, monotonic on-chain);
        // ts only breaks ties. Sorting by ts alone reversed same-day clusters
        // whose header timestamps disagree with height.
        std::sort(m_found_blocks.begin(), m_found_blocks.end(),
            [](const FoundBlock& a, const FoundBlock& b) {
                if (a.height != b.height) return a.height > b.height;
                return a.ts > b.ts;
            });

        // #159 (G3): derive the luck series of the restored rows. Nothing
        // derived is stored, so whatever an earlier build computed from a
        // bad input (or a predecessor picked in height order) is gone here.
        // The rate stored at find is checked against the rate history here
        // and when that is loaded (rebuild_luck_history), whichever comes
        // second: a row recorded at this node's own stratum rate is put
        // right, and written back below.
        repaired = repair_found_block_inputs_locked();
        recompute_found_block_luck_locked();

        LOG_INFO << "[Pool] Loaded " << blocks.size() << " found blocks from persistent storage";
    }
    catch (const std::exception& e) {
        LOG_WARNING << "[Pool] Failed to load found blocks: " << e.what();
    }
    // Outside m_blocks_mutex: m_persist_block_fn is the LevelDB writer.
    if (m_persist_block_fn) {
        for (const auto& b : repaired) {
            try { m_persist_block_fn(b); }
            catch (const std::exception& e) {
                LOG_WARNING << "[Pool] Failed to persist repaired found block: " << e.what();
            }
        }
    }

    // Rows still pending from before the restart were never given a verdict
    // (their checks died with the process): check them again.
    std::vector<std::string> pending;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        for (const auto& b : m_found_blocks)
            if (b.status == BlockStatus::pending)
                pending.push_back(b.hash);
    }
    if (!pending.empty() && m_context) {
        LOG_INFO << "[Pool] Re-checking " << pending.size() << " found blocks still pending";
        for (const auto& h : pending)
            schedule_block_verification(h);
    }
}

void MiningInterface::seed_netdiff_history_from_found_blocks()
{
    // #159 (G6): p2pool keeps a block-sampled network-difficulty series seeded
    // from block history at load. c2pool's found-block rows persist (ts,
    // network_difficulty) after #1351, so the diff curve is reconstructable even
    // from a wiped stat/.views file. Display-only; every step degrades to a
    // no-op on missing/empty data and never throws out of the function.
    try {
        // Snapshot (ts, nd) under the blocks lock, then release it before taking
        // any other lock (no nested lock-order coupling).
        std::vector<std::pair<double, double>> samples;  // (ts, nd), ascending
        {
            std::lock_guard<std::mutex> lock(m_blocks_mutex);
            samples.reserve(m_found_blocks.size());
            for (const auto& b : m_found_blocks) {
                const double ts = static_cast<double>(b.ts);
                if (ts > 0.0 && b.network_difficulty > 0.0)
                    samples.emplace_back(ts, b.network_difficulty);
            }
        }
        if (samples.empty()) return;
        std::sort(samples.begin(), samples.end(),
                  [](const std::pair<double, double>& a,
                     const std::pair<double, double>& b) {
                      return a.first < b.first;
                  });

        // (1) Rebuild the volatile block-sampled series unconditionally — it is
        // fully volatile (never persisted), so a wiped process starts empty and
        // this is the only source until live add_netdiff_sample() calls append.
        {
            std::lock_guard<std::mutex> lock(m_netdiff_mutex);
            std::vector<NetDiffSample> seeded;
            seeded.reserve(samples.size() + m_netdiff_history.size());
            for (const auto& s : samples)
                seeded.push_back({s.first, s.second, "block-restore"});
            // Defensive: preserve anything the live path already recorded
            // (normally none this early in startup), restored samples first.
            if (!m_netdiff_history.empty())
                seeded.insert(seeded.end(), m_netdiff_history.begin(),
                              m_netdiff_history.end());
            if (seeded.size() > 2000)
                seeded.erase(seeded.begin(), seeded.end() - 2000);
            m_netdiff_history = std::move(seeded);
        }

        // (2) Fold pre-flat-window rows into the binned 'network_difficulty'
        // stream — but ONLY when the views were freshly seeded this boot (so a
        // healthy .views sidecar is never double-counted across restarts), and
        // ONLY for rows older than the earliest flat stat_log entry (the dense
        // 60s samples already cover the recent window). DataView::add_datum
        // handles out-of-order/too-old timestamps safely, and the concurrent
        // background flat-seed thread locks m_history_mutex per datum too.
        if (!m_views_freshly_seeded.load(std::memory_order_acquire)) return;
        double earliest_flat = 0.0;
        {
            std::lock_guard<std::mutex> lock(m_stat_log_mutex);
            if (!m_stat_log.empty()) earliest_flat = m_stat_log.front().time;
        }
        {
            std::lock_guard<std::mutex> hlock(m_history_mutex);
            for (const auto& s : samples) {
                if (earliest_flat > 0.0 && s.first >= earliest_flat) continue;
                m_history.add_scalar("network_difficulty", s.first, s.second);
            }
        }
        LOG_INFO << "[NetDiffSeed] Seeded network-difficulty series from "
                 << samples.size() << " found-block row(s)";
    } catch (const std::exception& ex) {
        LOG_WARNING << "[NetDiffSeed] Failed: " << ex.what();
    }
}

void MiningInterface::reverify_pending_found_blocks()
{
    // Snapshot the pending hashes under the lock, then schedule outside it —
    // schedule_block_verification takes m_blocks_mutex itself.
    std::vector<std::string> pending;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        for (const auto& blk : m_found_blocks) {
            if (blk.status == BlockStatus::pending && !blk.hash.empty())
                pending.push_back(blk.hash);
        }
    }
    if (pending.empty()) return;
    for (const auto& hash : pending)
        schedule_block_verification(hash);
    LOG_INFO << "[Pool] Scheduled re-verification for " << pending.size()
             << " restored pending found block(s)";
}

void MiningInterface::set_block_field_lookups(block_diff_lookup_fn diff_fn, block_ts_lookup_fn ts_fn)
{
    m_block_diff_lookup_fn = std::move(diff_fn);
    m_block_ts_lookup_fn = std::move(ts_fn);
}

void MiningInterface::set_block_height_lookup(block_height_lookup_fn height_fn)
{
    m_block_height_lookup_fn = std::move(height_fn);
}

void MiningInterface::set_block_chain_span_fn(block_chain_span_fn span_fn)
{
    m_block_chain_span_fn = std::move(span_fn);
}

void MiningInterface::backfill_block_fields(block_diff_lookup_fn diff_fn, block_ts_lookup_fn ts_fn)
{
    // Snapshot the rows, ask the header chain with the ledger UNLOCKED (a
    // lookup can be an RPC, and a header chain has locks of its own), then
    // re-lock and apply by (hash, chain): the list may have been re-sorted or
    // grown meanwhile, and a row that is gone is skipped.
    struct Ask {
        std::string hash, chain;
        double   diff{0.0};   // 0 = the lookup does not hold the header
        uint32_t ts{0};
    };
    std::vector<Ask> asks;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        asks.reserve(m_found_blocks.size());
        for (const auto& blk : m_found_blocks)
            if (!blk.hash.empty())
                asks.push_back({blk.hash, blk.chain});
    }
    for (auto& a : asks) {
        if (diff_fn) {
            try { a.diff = diff_fn(a.hash); } catch (...) { a.diff = 0.0; }
        }
        if (ts_fn) {
            try { a.ts = ts_fn(a.hash); } catch (...) { a.ts = 0; }
        }
    }

    std::vector<FoundBlock> repaired;   // snapshot rows to persist AFTER unlocking
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        int diff_filled = 0, ts_filled = 0;
        for (const auto& a : asks) {
            if (!(a.diff > 0.0) && a.ts == 0)
                continue;
            auto it = std::find_if(m_found_blocks.begin(), m_found_blocks.end(),
                [&a](const FoundBlock& blk) { return blk.hash == a.hash && blk.chain == a.chain; });
            if (it == m_found_blocks.end())
                continue;
            FoundBlock& blk = *it;
            bool changed = false;
            // The header's bits are the block's difficulty: they fill a
            // missing value and replace one they contradict (a reading
            // taken at record time for a block recorded after the fact).
            // The lookup is the parent chain's and does not know a merged
            // (aux) block, whose row is left alone.
            if (a.diff > 0.0
                && std::fabs(blk.network_difficulty - a.diff) > 1e-9 * a.diff) {
                blk.network_difficulty = a.diff;
                ++diff_filled;
                changed = true;
            }
            if (a.ts > 0 && blk.ts != a.ts) { blk.ts = a.ts; ++ts_filled; changed = true; }
            if (changed) repaired.push_back(blk);
        }
        if (diff_filled > 0)
            LOG_INFO << "[Pool] Backfilled network_difficulty on " << diff_filled << " found block(s)";
        if (ts_filled > 0)
            LOG_INFO << "[Pool] Backfilled timestamp on " << ts_filled << " found block(s)";
        // #159 (G3/G5): a backfilled network_difficulty or timestamp is an input
        // to the luck series, so recompute the derived fields now that they are
        // known. Refresh the persist snapshot from the recomputed rows so the
        // luck/expected_time/time_to_find just derived are written too.
        if (diff_filled > 0 || ts_filled > 0) {
            recompute_found_block_luck_locked();
            for (auto& r : repaired)
                for (const auto& blk : m_found_blocks)
                    if (blk.hash == r.hash && blk.chain == r.chain) { r = blk; break; }
        }
    }
    // PERSIST the repaired rows. Previously backfill filled the fields in memory
    // ONLY, so every restart re-derived them transiently and a row whose header
    // was unavailable at record time never healed durably — it healed for the
    // lifetime of each process and reverted to network_difficulty=0 (luck null)
    // on the next load. Writing them back makes the repair permanent. Done
    // outside m_blocks_mutex: m_persist_block_fn is the LevelDB writer, which
    // must not run under the blocks lock.
    if (m_persist_block_fn) {
        for (const auto& blk : repaired) {
            try { m_persist_block_fn(blk); }
            catch (const std::exception& e) {
                LOG_WARNING << "[Pool] Failed to persist backfilled found block: " << e.what();
            }
        }
    }
}

void MiningInterface::set_merged_block_store(std::shared_ptr<void> store) { m_merged_block_store = std::move(store); }

void MiningInterface::set_block_verify_fn(block_verify_fn_t fn) { m_block_verify_fn = std::move(fn); }

void MiningInterface::add_chain_verify_fn(const std::string& chain, block_verify_fn_t fn) {
    m_chain_verify_fns[chain] = std::move(fn);
}

bool MiningInterface::found_block_absent_from_chain(const std::string& hash, uint64_t ts,
                                                    const std::string& earlier_hash,
                                                    const std::string& later_hash) const
{
    // NO LOCK HELD: the lookups may be RPCs.
    // 1 = the header chain holds the block, 0 = it does not answer for it
    // (not held -- or a lookup that swallowed its own failure), -1 = nobody
    // to ask: no by-hash lookup is wired, or it threw.
    auto known = [this](const std::string& h) -> int {
        try {
            if (m_block_height_lookup_fn) return m_block_height_lookup_fn(h) != 0 ? 1 : 0;
            if (m_block_diff_lookup_fn)   return m_block_diff_lookup_fn(h) > 0.0 ? 1 : 0;
        } catch (...) {}
        return -1;
    };
    if (known(hash) != 0)
        return false;   // held -- or nobody to ask
    // "Does not answer" is evidence only if the chain demonstrably reaches
    // over the block's time; otherwise it is a chain rooted later, a chain
    // still syncing, or a lookup that is down.
    bool reaches = false;
    if (m_block_chain_span_fn) {
        // The header chain's own span, a clear margin on each side.
        try {
            const auto span = m_block_chain_span_fn();
            const double t = static_cast<double>(ts);
            reaches = span.first > 0
                && static_cast<double>(span.first) + kChainSpanMargin <= t
                && static_cast<double>(span.second) >= t + kChainSpanMargin;
        } catch (...) {}
    }
    // Or: the same lookup finds a confirmed block of the pool from well
    // before this one and one from well after -- it works, and the chain it
    // reads is contiguous between the two.
    if (!reaches)
        reaches = !earlier_hash.empty() && !later_hash.empty()
            && known(earlier_hash) == 1 && known(later_hash) == 1;
    // Asked once more, after the lookup has just been seen working: a
    // lookup that failed for the one call above (an RPC that timed out and
    // answered "nothing") is not evidence.
    return reaches && known(hash) == 0;
}

void MiningInterface::verify_found_block(const std::string& block_hash)
{
    // The row is found by hash under the lock each time it is touched: the
    // verdict below runs unlocked, and record_found_block re-sorts the list
    // on every insert, so no index survives from one lock to the next.
    const std::string hash = block_hash;
    std::string chain;
    // What the unlocked lookups below need of the row and its neighbours.
    bool primary = false;
    bool height_unknown = false;
    uint64_t row_ts = 0;
    uint64_t pass = 0;                      // this check's number on the row
    std::string earlier_hash, later_hash;   // confirmed blocks of the chain around it
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        auto it = std::find_if(m_found_blocks.begin(), m_found_blocks.end(),
            [&](const FoundBlock& b) { return b.hash == hash; });
        if (it == m_found_blocks.end()) return;
        if (it->status != BlockStatus::pending) return;
        it->check_count++;
        pass = ++it->verify_pass;
        chain = it->chain;
        primary = is_primary_found_block(*it);
        height_unknown = it->height == 0;
        row_ts = it->ts;
        // The nearest confirmed blocks of the same chain a clear margin
        // before and after it (found_block_absent_from_chain).
        uint64_t earlier_ts = 0, later_ts = 0;
        const auto margin = static_cast<uint64_t>(kChainSpanMargin);
        for (const auto& b : m_found_blocks) {
            if (b.chain != chain || b.status != BlockStatus::confirmed
                || is_primary_found_block(b) != primary)
                continue;
            if (b.ts + margin <= row_ts && (earlier_hash.empty() || b.ts > earlier_ts)) {
                earlier_hash = b.hash;
                earlier_ts = b.ts;
            }
            if (b.ts >= row_ts + margin && (later_hash.empty() || b.ts < later_ts)) {
                later_hash = b.hash;
                later_ts = b.ts;
            }
        }
    }

    // Select chain-specific verifier, fall back to default
    block_verify_fn_t verify_fn;
    auto it = m_chain_verify_fns.find(chain);
    if (it != m_chain_verify_fns.end())
        verify_fn = it->second;
    else
        verify_fn = m_block_verify_fn;

    if (!verify_fn) return;

    // Callback returns: >0 confirmed, <0 orphaned, 0 unknown/pending
    int result = 0;
    try { result = verify_fn(hash); } catch (...) {}

    // The header chain's word on the block, asked with the lock RELEASED. On
    // a lane whose lookups are RPCs (DGB: digibyted getblockheader) they ran
    // under m_blocks_mutex, and a slow daemon stalled every reader of the
    // ledger -- every /recent_blocks, /luck_stats and found-block record.
    // The parent header chain answers for the node's own chain only.
    double header_difficulty = 0.0;
    uint64_t header_height = 0;
    bool absent_from_chain = false;
    if (primary && result > 0) {
        // VERDICT-TIME LUCK REPAIR. A block confirmed by the header chain has,
        // by definition, an on-chain header now — so its exact difficulty is
        // available even if it was not at record time. This closes the case the
        // record-path fallback cannot: a win learned via replay/relay whose
        // header had not yet synced when the row was created (network_difficulty
        // persisted as 0, luck lost). The header's bits also replace a stored
        // reading they contradict.
        if (m_block_diff_lookup_fn) {
            try { header_difficulty = m_block_diff_lookup_fn(hash); }
            catch (...) { header_difficulty = 0.0; }
        }
        // HEIGHT OUT OF 0 at the verdict: a row still at height 0 (recorded by
        // a lane that did not know the height of the block it found) takes
        // its height from the header, instead of waiting for the startup
        // backfill of the next run.
        if (height_unknown && m_block_height_lookup_fn) {
            try { header_height = m_block_height_lookup_fn(hash); }
            catch (...) { header_height = 0; }
        }
    } else if (primary && result == 0) {
        // No verdict. Is that "nobody can tell", or does the chain say the
        // block is not on it?
        absent_from_chain = found_block_absent_from_chain(hash, row_ts, earlier_hash,
                                                          later_hash);
    }

    std::lock_guard<std::mutex> lock(m_blocks_mutex);
    auto row = std::find_if(m_found_blocks.begin(), m_found_blocks.end(),
        [&](const FoundBlock& b) { return b.hash == hash && b.chain == chain; });
    if (row == m_found_blocks.end()) return;
    auto& blk = *row;
    if (blk.status != BlockStatus::pending) return;
    // Everything above was read with the lock released. If another check of
    // this row has started since the snapshot, what this one found is older
    // than what that one will find (or has found already): drop it. Applied
    // out of order, a slow "the chain does not hold it" overrode the later
    // "it does".
    if (blk.verify_pass != pass) return;

    const auto& cn = blk.chain.empty() ? std::string("unknown") : blk.chain;
    auto prev_status = blk.status;
    bool difficulty_repaired = false;
    // The evidence stands for as long as the row is pending and is re-read
    // at every check: a header that turns up later withdraws it.
    const bool evidence_changed = blk.not_on_chain != absent_from_chain;
    if (absent_from_chain && !blk.not_on_chain)
        LOG_WARNING << "[Pool] found block " << cn << " h=" << blk.height << " hash="
                    << blk.hash.substr(0, 16) << " is NOT on the chain: the header chain"
                       " spans its time and does not hold it. The row stays pending"
                       " (no verdict at its recorded height) and no longer counts as"
                       " a block for luck.";
    blk.not_on_chain = absent_from_chain;

    if (result > 0) {
        blk.confirmations = static_cast<uint32_t>(result);

        if (header_difficulty > 0.0
            && std::fabs(blk.network_difficulty - header_difficulty) > 1e-9 * header_difficulty) {
            blk.network_difficulty = header_difficulty;
            difficulty_repaired = true;
            LOG_INFO << "[Pool] found-block network_difficulty set from"
                        " its header at confirmation: h=" << blk.height
                     << " hash=" << blk.hash.substr(0, 16) << " diff=" << header_difficulty;
        }

        if (blk.status == BlockStatus::pending) {
            blk.status = BlockStatus::confirmed;
            auto age_sec = static_cast<uint64_t>(std::time(nullptr)) - blk.ts;
            // WHO FOUND IT, in words. On a p2pool sharechain the coinbase
            // pays every participant proportionally, so our payout address in
            // a block's coinbase means we earned a SHARE — never that we found
            // it. That ambiguity cost real debugging time on 2026-08-07, when
            // block 2517979 read as "ours" by its coinbase and was in fact
            // found by another sharechain node, which is also why none of this
            // node's pinned transactions were in it.
            const bool ours  = blk.authorship == BlockAuthorship::this_node;
            const bool peers = blk.authorship == BlockAuthorship::sharechain_peer;
            LOG_INFO << "\n"
                     << (ours  ? "  +++  BLOCK CONFIRMED — FOUND BY THIS NODE  +++\n"
                       : peers ? "  +++  POOL BLOCK CONFIRMED — found by ANOTHER "
                                 "sharechain node  +++\n"
                               : "  +++  POOL BLOCK CONFIRMED  +++\n")
                     << "  Chain:      " << cn << "\n"
                     << "  Height:     " << blk.height << "\n"
                     << "  Block hash: " << blk.hash << "\n"
                     << "  Found by:   "
                     << (ours  ? "THIS NODE (we built the template and"
                                 " dispatched it)"
                       : peers ? "ANOTHER NODE on the sharechain — its"
                                 " template, not ours"
                               : "UNKNOWN — this coin lane does not record"
                                 " which node found the block")
                     << "\n"
                     // The miner address is the payout of the WINNING SHARE,
                     // i.e. the finder's own address, not the pool's and not
                     // ours. It is meaningful on all three branches: on a
                     // peer-found block it names the peer who found it.
                     << "  Payout to:  " << (blk.miner.empty() ? "(unattributed)"
                                                               : blk.miner)
                     << (ours ? ""
                              : "   [payout of the winning share — the finder."
                                " Our address may ALSO appear in the coinbase"
                                " as our SHARE of the pool payout]")
                     << "\n"
                     << "  Share hash: " << (blk.share_hash.empty()
                                                 ? "(none)" : blk.share_hash)
                     << "\n"
                     << "  Verified:   check #" << (int)blk.check_count
                     << " (" << age_sec << "s after submission)"
                     << " confirmations=" << blk.confirmations
                     << (peers
                            ? "\n  Note:       transactions this node pins or"
                              " serves are NOT in this block — the finder built"
                              " its own template."
                            : "");
        }
        // Already confirmed — just update confirmation count silently
    } else if (result < 0) {
        // Explicit orphan signal from verifier
        if (blk.status == BlockStatus::confirmed) {
            // Deep reorg: was confirmed, now orphaned
            LOG_WARNING << "[Pool] DEEP REORG — " << cn << " height " << blk.height
                        << " was CONFIRMED but now ORPHANED (had " << blk.confirmations << " confs)";
        }
        blk.status = BlockStatus::orphaned;
        blk.confirmations = 0;
        auto age_sec = static_cast<uint64_t>(std::time(nullptr)) - blk.ts;
        LOG_WARNING << "\n"
                    << "  ---  BLOCK ORPHANED — " << cn << " height " << blk.height << "  ---\n"
                    << "  Chain:      " << cn << "\n"
                    << "  Height:     " << blk.height << "\n"
                    << "  Block hash: " << blk.hash << "\n"
                    << "  Checked:    " << (int)blk.check_count
                    << " times over " << age_sec << "s — not in best chain";
    }
    // result == 0: still pending, keep checking

    // Persist any status/confirmation change to LevelDB
    const bool status_changed = blk.status != prev_status;
    if ((status_changed || blk.confirmations > 0 || difficulty_repaired) && m_persist_block_fn)
    {
        try { m_persist_block_fn(blk); }
        catch (...) {}
    }
    // A verdict moves rounds: an orphaned block stops being the predecessor
    // of the block after it and no longer counts as found.
    if (status_changed || difficulty_repaired || evidence_changed)
        recompute_found_block_luck_locked();

    // HEIGHT OUT OF 0 at the verdict (header_height, asked above with the
    // lock released). The re-sort invalidates `blk`: nothing reads it past
    // this point.
    if (result > 0 && blk.height == 0 && header_height != 0) {
        if (auto learned = learn_found_block_height_locked(hash, chain, header_height)) {
            if (m_persist_block_fn) {
                try { m_persist_block_fn(*learned); } catch (...) {}
            }
        }
    }
}

int MiningInterface::run_block_verification_now(const std::string& block_hash)
{
    // verify_found_block() takes m_blocks_mutex itself — must not hold it here.
    // It finds the row by hash (an unknown hash is a no-op), and the outcome
    // is read back by hash too.
    verify_found_block(block_hash);

    std::lock_guard<std::mutex> lock(m_blocks_mutex);
    for (const auto& blk : m_found_blocks) {
        if (blk.hash != block_hash) continue;
        switch (blk.status) {
            case BlockStatus::confirmed:
                return static_cast<int>(blk.confirmations);
            case BlockStatus::orphaned:
                return -1;
            default:
                return 0;
        }
    }
    return std::numeric_limits<int>::min();
}

void MiningInterface::schedule_block_verification(const std::string& block_hash)
{
    if (!m_context) {
        LOG_WARNING << "schedule_block_verification: io_context not set (this=" << this
                    << "), skipping hash=" << block_hash.substr(0,16);
        return;
    }

    // Find the block index by hash
    size_t idx = SIZE_MAX;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        for (size_t i = 0; i < m_found_blocks.size(); ++i) {
            if (m_found_blocks[i].hash == block_hash) {
                idx = i;
                break;
            }
        }
    }
    if (idx == SIZE_MAX) return;

    // Schedule verification checks for block acceptance.
    // Block acceptance (in best chain) typically confirmed within 6 blocks.
    // This is NOT coinbase maturity (100/240 confs for spending) — just
    // whether the block was accepted into the blockchain.
    //
    // Chain-specific block times:
    //   LTC: 2.5 min/block → check at +30s, +150s, +300s, +450s, +750s, +1500s
    //   DOGE: 1 min/block  → check at +10s, +60s, +120s, +180s, +360s, +600s
    //
    // After 6 confirmations the block is considered permanently accepted.
    // The coin's verifier gives the orphan verdict (another block at the
    // height, the chain 6 deep); a row pending after the last check is one
    // the chain could not judge, and stays pending rather than be called lost.
    std::string chain_name;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        if (idx < m_found_blocks.size())
            chain_name = m_found_blocks[idx].chain;
    }

    // Per-coin block target (seconds). Confirmation checks below are spaced by
    // this value, so it MUST track each chain's real block time. Previously only
    // LTC/DOGE were known and every other coin fell through to 60s -- meaning a
    // genuine found block on a slow chain (BTC/BCH ~10 min) exhausted all 6
    // confirmation checks inside ~1 real block and was falsely marked orphaned.
    // A dashboard must never lie that a real found block was lost.
    const int block_time_sec = found_block_chain_block_time(chain_name);

    // Check at: first_check, then every block_time for 6 blocks, at 10
    // blocks, then while still pending (a verdict needs the chain 6 deep
    // from the block's height, which can take longer than 10 block times)
    // at 15, 20, 30, 45, 60, 90 and 120 block times. A check of a row that
    // already has its verdict is a no-op.
    auto& ioc = *m_context;
    std::vector<int> delays = {
        block_time_sec / 5,         // quick first check
        block_time_sec,             // ~1 conf
        block_time_sec * 2,         // ~2 confs
        block_time_sec * 3,         // ~3 confs
        block_time_sec * 5,         // ~5 confs
        block_time_sec * 10,        // ~10 confs
        block_time_sec * 15,
        block_time_sec * 20,
        block_time_sec * 30,
        block_time_sec * 45,
        block_time_sec * 60,
        block_time_sec * 90,
        block_time_sec * 120,
    };

    // Each check finds the row by its HASH when it fires. The list is kept
    // newest-first by height and re-sorted on every insert, so an index taken
    // now names a different block as soon as another one is recorded inside
    // this window -- its checks then land on the newcomer and this block can
    // be left pending.
    for (int delay : delays) {
        auto timer = std::make_shared<boost::asio::steady_timer>(
            ioc, std::chrono::seconds(delay));
        timer->async_wait([this, block_hash, timer](boost::system::error_code ec) {
            if (!ec) (void)run_block_verification_now(block_hash);
        });
    }
}

// ──────────── p2pool legacy compatibility REST endpoints ─────────────────
// These endpoints reproduce the exact JSON shape that the original p2pool
// dashboard (Forrest Voight) and jtoomim fork expect, enabling third-party
// dashboards built for the classic p2pool lineage to work unchanged.

bool MiningInterface::embedded_display() const
{
    const ServedArm served = served_arm();
    if (served != ServedArm::Unset)
        return served == ServedArm::Embedded;
    return embedded_display_or(m_coin_node && m_coin_node->is_embedded());
}

nlohmann::json MiningInterface::rest_local_stats()
{
    nlohmann::json result = nlohmann::json::object();

    // peers — legacy format: {incoming, outgoing}
    result["peers"] = {{"incoming", 0}, {"outgoing", 0}};
    if (m_peer_info_fn) {
        auto pi = m_peer_info_fn();
        if (pi.is_array()) {
            int incoming = 0, outgoing = 0;
            for (const auto& p : pi) {
                if (p.value("incoming", false)) ++incoming;
                else ++outgoing;
            }
            result["peers"] = {{"incoming", incoming}, {"outgoing", outgoing}};
        }
    } else if (m_node) {
        auto hs = m_node->get_hashrate_stats();
        if (hs.contains("peer_count"))
            result["peers"]["outgoing"] = hs["peer_count"];
    }

    // miner_hash_rates / miner_dead_hash_rates — from stratum worker registry,
    // sessions that are currently submitting only (submitting_miner_rates).
    {
        const auto workers = effective_stratum_workers();
        const auto liveness = observe_worker_liveness(workers, std::chrono::steady_clock::now());
        auto [miner_rates, miner_dead] = submitting_miner_rates(workers, liveness);
        result["miner_hash_rates"] = std::move(miner_rates);
        result["miner_dead_hash_rates"] = std::move(miner_dead);
    }

    // #919 per-node LOCAL hashrate (local_hashps) -- the series a local-hashrate
    // graph polls over time. This is THIS node's own work rate, read from the
    // real stratum work-rate counter (m_stratum_hashrate_fn, the same live
    // per-node source the node-fee "local_hr" leg below trusts), NOT the empty
    // m_node stub that produced the founding poolhashps=0 lie. Distinct from
    // poolhashps, which is the pool-wide attempts/s the "Pool: X GH/s" print
    // reports. Honest-absent: with no work-rate source wired the counter is
    // COLD and we emit null, never a flat 0 that would falsely claim this node
    // mines nothing. A wired source reporting 0.0 is a TRUE reading (no active
    // local miners) and is surfaced as 0, not null.
    if (m_stratum_hashrate_fn)
        result["local_hashps"] = m_stratum_hashrate_fn();
    else
        result["local_hashps"] = nullptr;

    // #942 node_role -- what kind of node this is, so the dashboard can say
    // "not applicable here" instead of rendering zero miners / 0 H/s as a
    // measurement. "mining" = a miner-facing Stratum acceptor runs on this
    // node; "relay" = none does (e.g. c2pool-dash without --stratum), so it
    // only relays the sharechain and cannot have local miners. The signal is
    // the same seam local_hashps reads: every acceptor (WebServer's own on
    // the LTC path; c2pool-dash, btc and bip110 their own) wires
    // set_stratum_hashrate_fn only once it is actually listening. Display
    // only; reads a std::function set at startup, no tracker or peer state,
    // so no new lock surface.
    //
    // Daemonless basis (#942 residual): an acceptor with no template source
    // cannot hand a miner any work, so that node is a relay too. "none" is
    // asserted ONLY when a coin node is attached and reports neither an
    // embedded template source nor an RPC client. Lanes that never attach one
    // (btc, dgb, bch) emit template_source null, meaning unknown, and keep the
    // Stratum basis: a missing signal is not evidence that there is no daemon.
    // Same flags /api/node_topology reads on this thread; no tracker or peer
    // state, so no new lock surface.
    //
    // Served-arm basis (c2pool-dash, no coin node): once the work source has
    // published the arm of a template re-source, that arm alone decides
    // template_source. Embedded -> "embedded" ("embedded+rpc" with a dashd RPC
    // configured as the fallback), DashdFallback -> "rpc", None -> "none". A
    // configured RPC never turns a None arm into "rpc". The arm is loaded once
    // per response, so one response never mixes two publications.
    const ServedArm served = served_arm();
    const bool ts_rpc = (m_coin_node && m_coin_node->has_rpc())
                        || m_coin_rpc_available.load(std::memory_order_relaxed);
    const char* template_source = nullptr;
    if (served == ServedArm::Embedded) {
        template_source = ts_rpc ? "embedded+rpc" : "embedded";
    } else if (served == ServedArm::DashdFallback) {
        template_source = "rpc";
    } else if (served == ServedArm::None) {
        template_source = "none";
    } else {
        const bool ts_embedded = embedded_display_or(
            m_coin_node && m_coin_node->is_embedded());
        if (ts_embedded && ts_rpc) template_source = "embedded+rpc";
        else if (ts_embedded)      template_source = "embedded";
        else if (ts_rpc)           template_source = "rpc";
        else if (m_coin_node)      template_source = "none";
    }
    if (template_source)
        result["template_source"] = template_source;
    else
        result["template_source"] = nullptr;

    // A published None arm is a mining node whose template sources currently
    // produce no mineable work (a declined embedded arm, an empty or failed
    // dashd template): its miners stay connected and idle. It keeps the
    // "mining" role under its own basis "no_work", so the dashboard names the
    // decline instead of calling the node a relay. "no_template_source"
    // (relay) stays the coin-node verdict for a node with no source at all.
    const bool has_acceptor = static_cast<bool>(m_stratum_hashrate_fn);
    const bool no_work      = served == ServedArm::None;
    const bool no_template  = !no_work && template_source
                              && std::string(template_source) == "none";
    result["node_role"] = (has_acceptor && !no_template) ? "mining" : "relay";
    result["node_role_basis"] = !has_acceptor ? "no_stratum"
                              : no_work       ? "no_work"
                              : no_template   ? "no_template_source"
                                              : "stratum";

    // #959 active/total: a session count alone hides dead rigs that stay
    // authorized, so the headline splits live contributors from SILENT
    // sessions (authorized, no accepted share past the threshold). Reads the
    // worker registry copy under its own short mutex, no tracker/peer lock.
    {
        const auto workers = effective_stratum_workers();
        const auto liveness = observe_worker_liveness(
            workers, std::chrono::steady_clock::now());
        int silent = 0, hashing = 0, standby = 0, stalled = 0, standby_elsewhere = 0;
        for (const auto& [sid, lv] : liveness) {
            if (lv.silent) ++silent;
            const std::string st = session_state(lv);
            if (st == "hashing") ++hashing;
            else if (st == "standby") { ++standby; if (lv.hashing_elsewhere) ++standby_elsewhere; }
            else ++stalled;
        }
        const int total = static_cast<int>(workers.size());
        result["stratum_sessions"] = {
            {"total", total},
            {"active", total - silent},
            {"silent", silent},
            {"hashing", hashing},
            {"standby", standby},
            // Of the standby sessions, those whose payout address is hashing
            // through another node (failback included; core/hashing_elsewhere.hpp).
            {"standby_elsewhere", standby_elsewhere},
            {"stalled", stalled},
            {"silent_floor_seconds", kSilentFloorSeconds}
        };
        // #959 slice B: name the silent workers and how long each has been
        // silent, so the operator sees which rig died, not just a count.
        result["workers_silent"] = silent_workers_list(workers, liveness);
        // Logins whose payout is not their own address (empty, invalid,
        // another coin's: redistributed by --redistribute).
        nlohmann::json redistributed = nlohmann::json::array();
        for (const auto& [sid, w] : workers)
            if (!w.payout_warning.empty() && redistributed.size() < 50)
                redistributed.push_back({{"worker", w.worker_name.empty() ? w.username : w.username + "." + w.worker_name},
                                         {"warning", w.payout_warning}});
        result["workers_payout_warnings"] = redistributed;
    }

    // shares — {total, orphan, dead}
    // Sharechain stats now use O(log n) StatsSkipList — no caching needed.
    nlohmann::json cached_sc;
    int total_shares = 0, orphan_shares = 0, dead_shares = 0;
    double share_diff = 1.0;
    if (m_sharechain_stats_fn) {
        cached_sc = m_sharechain_stats_fn();
        if (cached_sc.contains("total_shares"))
            total_shares = cached_sc["total_shares"].get<int>();
        if (cached_sc.contains("orphan_shares"))
            orphan_shares = cached_sc["orphan_shares"].get<int>();
        if (cached_sc.contains("dead_shares"))
            dead_shares = cached_sc["dead_shares"].get<int>();
        if (cached_sc.contains("average_difficulty"))
            share_diff = cached_sc["average_difficulty"].get<double>();
    }
    result["shares"] = {{"total", total_shares}, {"orphan", orphan_shares}, {"dead", dead_shares}};

    // local_shares — fate of the shares THIS node minted (display only).
    // shares{orphan,dead} above is the sharechain-wide StaleInfo tally, which
    // by construction cannot see a locally minted share that was accepted and
    // then lost the head race (we stamp StaleInfo::none on our own mints). A
    // coin whose stats fn publishes the local-mint gauge (DASH) gets this extra
    // object; every other coin's payload is byte-identical to before.
    if (cached_sc.contains("local_minted_shares")) {
        result["local_shares"] = {
            {"minted",      cached_sc.value("local_minted_shares",   uint64_t(0))},
            {"on_chain",    cached_sc.value("local_on_chain_shares", uint64_t(0))},
            {"orphan",      cached_sc.value("local_orphan_shares",   uint64_t(0))},
            {"pending",     cached_sc.value("local_pending_shares",  uint64_t(0))},
            {"gone",        cached_sc.value("local_gone_shares",     uint64_t(0))},
            {"orphan_rate", cached_sc.value("local_orphan_rate",     0.0)},
        };
    }

    // Coin-provided display objects, copied verbatim when the coin's stats fn
    // publishes them (absent on every other coin, so its payload is
    // unchanged):
    //   node_shares  this node's own shares since it started, p2pool
    //                get_stale_counts: {total, orphan, dead, stale_rate,
    //                orphan_announced, dead_announced};
    //   pplns_window the payout window and its decay: {window_shares,
    //                share_period, window_seconds, half_life_shares,
    //                half_life_seconds}.
    for (const char* key : {"node_shares", "pplns_window"}) {
        auto it = cached_sc.find(key);
        if (it != cached_sc.end() && it->is_object())
            result[key] = *it;
    }

    // efficiency = valid / total (null if no shares)
    if (total_shares > 0) {
        int valid = total_shares - orphan_shares - dead_shares;
        result["efficiency"] = static_cast<double>(valid) / total_shares;
    } else {
        result["efficiency"] = nullptr;
    }

    result["uptime"] = rest_uptime();

    // Live coin-template summary for coin targets (c2pool-dash) that drive
    // their own work pipeline and leave WebServer's m_cached_template empty.
    // Display only; NEVER drives coinbase or consensus. Also refreshes the
    // network-difficulty cache so attempts_to_block reads the real value on
    // the DASH path (where refresh_work() never runs).
    const CoinWorkInfo coin_work = refresh_coin_work();

    // block_value in coins (not satoshis)
    double block_value = 0.0;
    double payment_amount = 0.0;
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (!m_cached_template.is_null()) {
            block_value = m_cached_template.value("coinbasevalue", uint64_t(0)) / 1e8;
            // Dash: payment_amount = masternode + superblock + platform payments
            // These are deducted from miner payout before PPLNS distribution
            payment_amount = m_cached_template.value("payment_amount", uint64_t(0)) / 1e8;
        }
    }
    // Fall back to the coin target's live template when WebServer has none.
    double burn_amount = 0.0;
    if (block_value == 0.0 && coin_work.valid) {
        block_value    = static_cast<double>(coin_work.coinbase_value_sat) / 1e8;
        // MEASURED WRONG SPLIT (production node, 2026-08-05, DASH mainnet). The
        // dashboard said miner_gross=0.9404 (53% of the block) while the
        // ACCEPTED coinbase of our own h=2516911 paid miners 0.4428 (25%):
        // payment_amount_sat carries only the projected MN payee — it rides
        // in share serialization and MUST keep that meaning — so the 0.4979
        // DIP-0027 platform OP_RETURN burn was silently counted as miner
        // money. payments_total_sat is the display-side truth: the sum of
        // EVERY non-miner coinbase output (MN payee + operator split +
        // superblock + burn). Fall back to the legacy field only when the
        // producer did not fill it (LTC path: both 0, byte-identical).
        payment_amount = static_cast<double>(
            coin_work.payments_total_sat != 0 ? coin_work.payments_total_sat
                                              : coin_work.payment_amount_sat) / 1e8;
        burn_amount    = static_cast<double>(coin_work.burn_sat) / 1e8;
    }
    result["block_value"] = block_value;
    // WHICH template the number describes, and how old it is. block_value
    // renders identically whether the template is live or was last sourced
    // an hour ago (primary node: 0 local miners => nothing refreshes it) —
    // the height + age let the dashboard say so instead of presenting a
    // stale number as current.
    if (coin_work.valid) {
        result["block_value_height"] = coin_work.height;
        result["block_value_age_sec"] =
            coin_work.template_age_sec >= 0
                ? nlohmann::json(coin_work.template_age_sec)
                : nlohmann::json(nullptr);
        // Honest provenance: "template" = read off a sourced work template
        // (live block value, has an age); "projected" = derived from the
        // header follower's published tip + pure subsidy formulas on a
        // daemonless zero-rig relay (exact miner share, no wall-clock age,
        // superblock/fee extras not reflected). Lets the card label it.
        result["block_value_basis"] =
            coin_work.projected ? "projected" : "template";
        // Superblock honesty: when the tip height is a DASH governance
        // superblock, the real coinbase ALSO pays the voted treasury budget as
        // extra outputs. A daemonless node cannot know the voted total, so
        // block_value / block_value_payments EXCLUDE that lane here — flag the
        // height rather than fabricate a payout. The miner share is exact
        // regardless (superblock payouts come from the 20% carve-out already
        // deducted from every block's subsidy). Emitted only when true so the
        // key stays absent on ordinary heights and all non-DASH coins.
        if (coin_work.superblock)
            result["block_value_superblock"] = true;
    }
    // #948 gross-vs-net honesty. block_value_miner has always been NET of the
    // pool fee while block_value_payments is GROSS: two sibling fields sharing
    // the block_value_ prefix carry different conventions, and nothing in the
    // name says so. Worse, block_value_miner + block_value_payments does NOT
    // equal block_value, so a consumer that assumes the parts sum silently
    // loses the fee. Fix additively -- the legacy keys keep their exact values
    // (block_value_miner stays NET), and we expose the gross miner share, the
    // fee deduction, and explicit *_gross / *_net aliases whose names state
    // pre- vs post-fee. The reconciliation identity then holds on a fee'd node:
    //     block_value_miner_gross + block_value_payments == block_value   (DASH)
    //     block_value_miner_gross == block_value_miner + block_value_fee
    double fee_ratio = m_pool_fee_percent / 100.0;
    double miner_subsidy = std::max(0.0, block_value - payment_amount);  // GROSS miner share (pre-fee)
    double miner_fee     = miner_subsidy * fee_ratio;                    // pool fee taken from the miner share
    double miner_net     = miner_subsidy - miner_fee;                    // POST-fee miner share
    result["block_value_miner"]       = miner_net;     // legacy key: unchanged value, now documented as NET
    result["block_value_miner_net"]   = miner_net;     // explicit post-fee alias
    result["block_value_miner_gross"] = miner_subsidy; // explicit pre-fee miner share (dashboard displays this)
    result["block_value_fee"]         = miner_fee;     // visible pool-fee deduction, so the parts reconcile
    result["block_value_payments"] = (m_blockchain == Blockchain::DASH) ? payment_amount : block_value;
    // The burn split out of payments, so the card's arithmetic is auditable
    // against the real coinbase: payments == masternode-lane outputs + burn.
    if (m_blockchain == Blockchain::DASH)
        result["block_value_burn"] = burn_amount;

    // Node fee amounts per block: fee% × (local_hashrate / pool_hashrate) × block_value
    // Matches p2pool: operator gets fee% of THIS node's contribution, not the whole block.
    {
        double local_hr = m_stratum_hashrate_fn ? m_stratum_hashrate_fn() : 0.0;
        double pool_hr = m_pool_hashrate_fn ? m_pool_hashrate_fn() : 0.0;
        double node_share = (pool_hr > 0 && local_hr > 0) ? local_hr / pool_hr : 0.0;
        double primary_fee = miner_subsidy * fee_ratio * node_share;

        // COIN-NEUTRAL key. There is exactly ONE shared web-static/dashboard
        // .html for every coin, so a per-coin key name is something the page
        // cannot read without knowing which coin it is serving. The Node Fee
        // card read `node_fee_ltc` unconditionally, which is absent on DASH —
        // d3.format('.4f')(undefined) renders nothing, so the card sat at "-"
        // on a node that had computed the number correctly (measured live:
        // node_fee_dash = 0.00424, node_fee_ltc absent). This is the key the
        // dashboard reads first, on every coin.
        result["node_fee"] = primary_fee;
        // Merged-child equivalent, likewise coin-neutral. Absent (not zero)
        // when nothing is merged, so the page can tell "no merged chain" from
        // "merged chain owes zero".
        //
        // The coin-SUFFIXED keys below stay byte-unchanged: they are the
        // p2pool-compat surface external tooling reads, and the same
        // keep-the-legacy-key rule #1127 followed for the fee fields. The
        // dashboard falls back to them so a NEW page dropped on an OLD binary
        // (e.g. --dashboard-dir pointed at a newer web-static) still renders.
        switch (m_blockchain) {
        case Blockchain::DASH:
            result["node_fee_dash"] = primary_fee; break;
        case Blockchain::DOGECOIN:
            result["node_fee_doge"] = primary_fee;
            result["node_fee_ltc"] = primary_fee; break;  // compat
        default:
            result["node_fee_ltc"] = primary_fee; break;
        }
        if (m_mm_manager) {
            auto chain_infos = m_mm_manager->get_chain_infos();
            bool first_merged = true;
            for (const auto& ci : chain_infos) {
                double merged_bv = ci.coinbase_value / 1e8;
                std::string sym = ci.symbol;
                for (auto& c : sym) c = std::tolower(c);
                double merged_fee = merged_bv * fee_ratio * node_share;
                result["node_fee_" + sym] = merged_fee;
                if (first_merged) {
                    result["node_fee_merged"]        = merged_fee;
                    result["node_fee_merged_symbol"] = ci.symbol;
                    first_merged = false;
                }
            }
        }
    }

    // Warnings: daemon health, version alerts, merged chain status.
    // Notices: neutral node state that is not a fault (rendered as info).
    {
        auto warnings = nlohmann::json::array();
        auto notices = nlohmann::json::array();

        // #940 D-EMB.940: coin-P2P dial-reachability snapshot, taken ONCE and
        // used both as a top-level node-state field (result["coin_p2p"]) and for
        // the always-on dial-failure banner below. The DASH coin-sync provider
        // derives s["coin_p2p"]; surfacing it makes "0 peers because every dial
        // failed" DISTINCT from "connected but empty" and from "idle". Display /
        // observability only -- no dial or scoring behaviour changes.
        bool coin_dial_failing = false;
        uint64_t coin_dial_failures = 0;
        if (m_coin_sync_status_fn) {
            auto css = m_coin_sync_status_fn();
            if (css.is_object() && css.contains("coin_p2p") && css["coin_p2p"].is_object()) {
                const auto& cp2p = css["coin_p2p"];
                result["coin_p2p"] = cp2p;
                coin_dial_failures = cp2p.value("dial_failures", static_cast<uint64_t>(0));
                coin_dial_failing = !cp2p.value("network_reachable", true)
                                    && coin_dial_failures > 0;
            }
            // Coin-specific fold-lane counters (DASH: blocks the DML fold
            // refused with its state unchanged). Passed through as-is;
            // absent for every other coin.
            if (css.is_object() && css.contains("dml_fold") && css["dml_fold"].is_object())
                result["dml_fold"] = css["dml_fold"];
            // The coin's UTXO set (DASH: full / accrual, assumeutxo state).
            if (css.is_object() && css.contains("utxo") && css["utxo"].is_object())
                result["utxo"] = css["utxo"];
            // DASH: the Dash Core v24 deployment state of the next block (and
            // the cross-check latch), and the credit-pool follower (balance
            // history, the next block's unlock limit). Passed through as-is.
            for (const char* k : {"v24", "credit_pool"})
                if (css.is_object() && css.contains(k) && css[k].is_object())
                    result[k] = css[k];
        }

        // 1. Coin block-source contact check (issue #1482).
        // The threshold is >=3x the coin block_period (from the same source as
        // /web/currency_info), NEVER the old hardcoded 60 s: at LTC's 150 s
        // target a 60-136 s gap is a perfectly NORMAL Poisson inter-block wait,
        // so the banner fired routinely on a synced, advancing node. It is also
        // gated on "coin peers > 0 AND tip not advancing over the window" -- a
        // recent work refresh means a new block arrived (tip advancing). Zero
        // coin peers is a SEPARATE, LOUDER condition: warning #4 below counts
        // POOL (sharechain) peers, a different network, so it does NOT surface a
        // coin-P2P isolation -- when the tip is stalled AND the coin provider
        // reports 0 parent-chain peers, that is a genuine outage and gets its own
        // red "NO COIN P2P PEERS" banner (blocker B). Only the benign
        // sub-threshold gap on a still-peered node is left SILENT ("awaiting next
        // block, normal") instead of a red LOST CONTACT banner.
        auto now_s = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        {
            // Coin block period in seconds, mirroring rest_web_currency_info's
            // label-first-then-enum resolution so BCH/NMC/BIP110 (which share the
            // BITCOIN enum) are not read as 150 s.
            int64_t block_period = 150;  // LTC/DASH default
            std::string cl = m_coin_label;
            for (auto& ch : cl)
                if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 32);
            if (cl == "BCH" || cl == "NMC" || cl == "BIP110") {
                block_period = 600;
            } else {
                switch (m_blockchain) {
                case Blockchain::LITECOIN: block_period = 150; break;
                case Blockchain::BITCOIN:  block_period = 600; break;
                case Blockchain::DOGECOIN: block_period = 60;  break;
                case Blockchain::DASH:     block_period = 150; break;
                case Blockchain::DIGIBYTE: block_period = 15;  break;
                default: break;
                }
            }
            const int64_t threshold = block_period * 3;  // >=3x mean block interval

            // Coin peers: prefer the embedded coin-sync provider's peer array
            // (the parent-chain P2P peers that actually deliver new blocks). When
            // no provider is wired the count is unknown -> treat as "have peers"
            // so a lane without the hook still fires on a genuine long stall
            // (already 3x-gated); never fabricate a peer count.
            bool have_coin_peers = true;
            if (m_coin_sync_status_fn) {
                auto ss = m_coin_sync_status_fn();
                if (ss.is_object() && ss.contains("peers") && ss["peers"].is_array())
                    have_coin_peers = !ss["peers"].empty();
                else if (ss.is_object() && ss.contains("connected_peers")
                         && ss["connected_peers"].is_number())
                    have_coin_peers = ss["connected_peers"].get<int>() > 0;
            }

            const bool tip_stalled =
                m_last_work_update_time > 0 &&
                now_s - m_last_work_update_time > threshold;
            // An MWEB HOLD keeps the previous template, so the work timestamp
            // stops while blocks still arrive: say so instead of LOST CONTACT.
            const int64_t hold_since_ms = m_mweb_hold_since_ms.load(std::memory_order_relaxed);
            if (hold_since_ms != 0) {
                warnings.push_back("MWEB HOLD for "
                    + std::to_string(std::max<int64_t>(0, now_s - hold_since_ms / 1000))
                    + "s: waiting for MWEB state of the new tip");
            } else if (tip_stalled && have_coin_peers) {
                std::string src = (m_coin_node && m_coin_node->is_embedded()) ? "EMBEDDED LTC NODE" : "LTC DAEMON";
                warnings.push_back("LOST CONTACT WITH " + src + " for "
                    + std::to_string(now_s - m_last_work_update_time) + "s! "
                    + ((m_coin_node && m_coin_node->is_embedded()) ? "No new blocks received from P2P peers."
                                       : "Check that it isn't frozen or dead!"));
            } else if (tip_stalled && !have_coin_peers) {
                // Tip stalled past the 3x-block-period window AND the coin sync
                // provider reports ZERO parent-chain peers -- a real coin-network
                // isolation, distinct from the benign "awaiting next block". This
                // branch only reaches when the provider IS wired and returns 0
                // (have_coin_peers defaults true without the hook), so it never
                // fires on a lane lacking the hook. Warning #4 counts POOL peers,
                // not these, so without this the outage would be SILENT (blocker
                // B). Name the coin P2P peers explicitly.
                warnings.push_back("NO COIN P2P PEERS — the "
                    + std::string((m_coin_node && m_coin_node->is_embedded())
                                      ? "embedded coin node" : "coin daemon")
                    + " has 0 parent-chain peers and the tip has not advanced for "
                    + std::to_string(now_s - m_last_work_update_time)
                    + "s; no new blocks can arrive until a peer connects.");
            }
        }

        // 1b. #940 D-EMB.940: coin-P2P dial FAILURE banner -- ALWAYS-ON, not
        // gated on tip_stalled. A node that never dialed a peer never advanced
        // work (m_last_work_update_time==0), so warning #1's tip-stall gate can
        // NEVER catch the "healthy-looking node, silently empty" failure #940 is
        // about. This makes 0-reachable-peers-with-dial-failures LOUD and DISTINCT
        // from connected-but-empty and from idle.
        if (coin_dial_failing) {
            warnings.push_back("COIN P2P DIAL FAILING -- the embedded coin node "
                "has 0 reachable (handshaked) parent-chain peers after "
                + std::to_string(coin_dial_failures) + " failed dial attempt(s); "
                "it CANNOT reach the coin network, so any empty/zero node state is "
                "a FAULT, not idle. (dashd RPC fallback, if configured, still applies.)");
        }

        // 2. No work template yet
        // Coin targets that drive their own work pipeline (c2pool-dash)
        // don't populate m_cached_template; suppress this warning when
        // the dashboard-always-ready flag is set.
        if (!m_dashboard_always_ready.load(std::memory_order_relaxed)) {
            std::lock_guard<std::mutex> lock(m_work_mutex);
            if (!m_work_valid)
                warnings.push_back("No block template received yet — waiting for daemon connection");
        }

        // 3. Merged chain daemon contact check
        // Threshold: 3x expected block time (LTC ~150s → 450s, DOGE ~60s → 180s).
        // Aux work updates on each new block — brief gaps between blocks are normal.
        if (m_mm_manager) {
            auto chain_infos = m_mm_manager->get_chain_infos();
            for (const auto& ci : chain_infos) {
                int64_t threshold = 180; // 3 minutes default (covers DOGE 1min blocks)
                if (ci.last_update_age_s > threshold) {
                    std::string src = (m_coin_node && m_coin_node->is_embedded()) ? " EMBEDDED NODE" : " DAEMON";
                    warnings.push_back("LOST CONTACT WITH " + ci.symbol + src + " for "
                        + std::to_string(ci.last_update_age_s) + "s!"
                        + ((m_coin_node && m_coin_node->is_embedded()) ? " No new blocks from P2P peers." : ""));
                }
            }
        }

        // 4. No peers connected — use P2P peer info callback if available
        {
            int peers = 0;
            if (m_peer_info_fn) {
                auto pi = m_peer_info_fn();
                peers = pi.is_array() ? static_cast<int>(pi.size()) : 0;
            } else if (m_node) {
                peers = static_cast<int>(m_node->get_connected_peers_count());
            }
            if (peers == 0)
                warnings.push_back("No pool peers connected — share propagation disabled");
        }

        // 5. No miners on this node. The pool is one share chain served by
        // many nodes, so a node with no local stratum sessions is normal while
        // the share chain carries hashrate from other nodes: that is a notice,
        // not a warning. The warning stays when the pool rate is 0 or the share
        // chain tip has not moved within kShareChainLiveWindowS.
        if (effective_stratum_workers().empty() && !m_solo_mode) {
            double pool_hr = 0.0;
            if (m_pool_hashrate_fn) {
                try { pool_hr = m_pool_hashrate_fn(); } catch (...) { pool_hr = 0.0; }
            }
            if (std::isfinite(pool_hr) && pool_hr > 0.0 && observe_share_chain_live(now_s))
                notices.push_back("No miners on this node — the pool is active on other nodes. "
                                  "Connect a miner to this node's stratum port to mine through it.");
            else
                warnings.push_back("No miners connected — pool is idle (no new shares on the share chain)");
        }

        // 6. Version signaling: majority voting for unsupported version
        if (m_node) {
            // Reuse cached sharechain stats to avoid a second expensive chain walk
            auto vs = rest_version_signaling(&cached_sc);
            if (vs.contains("versions") && vs["versions"].is_object()) {
                int64_t total_votes = 0;
                int64_t max_version = 0;
                int64_t max_count = 0;
                for (auto& [ver_str, entry] : vs["versions"].items()) {
                    int64_t v = std::stoll(ver_str);
                    int64_t c = entry.is_object() ? entry.value("weight", int64_t(0)) : entry.get<int64_t>();
                    total_votes += c;
                    if (c > max_count) { max_count = c; max_version = v; }
                }
                if (max_version > 36 && total_votes > 0 && max_count * 2 > total_votes)
                    warnings.push_back("MAJORITY VOTING FOR V" + std::to_string(max_version)
                        + " (" + std::to_string(max_count * 100 / total_votes)
                        + "% support) — an upgrade may be necessary!");
            }
        }

        result["warnings"] = warnings;
        result["notices"] = notices;
    }

    // #921: additive V36 crossing summary (see v36_crossing_summary). Reuses the
    // cached sharechain snapshot; no key renamed or removed.
    result.update(v36_crossing_summary(
        rest_version_signaling(cached_sc.is_null() ? nullptr : &cached_sc),
        m_cached_share_version));

    // Two fees, as p2pool keeps them apart (web.py get_local_stats):
    //   fee, fee_percent: the node-owner fee (--fee), percent;
    //   donation_proportion, donation_percent: the AUTHOR fee
    //   (--give-author; p2pool's donation_proportion =
    //   donation_percentage/100), the donation field this node's shares
    //   carry: donation_u16/65535, as a proportion and in percent.
    // author_fee_percent is the author fee under its own name.
    // UNITS, stated (production node, 2026-08-05: the operator could not tell from the
    // payload whether fee=1.0 meant 1% or a proportion of 1.0 = 100%, because
    // the sibling donation_proportion IS a proportion where 1.0 would mean
    // 100%). `fee` and /fee stay p2pool-compat percent; the *_percent keys
    // name their unit so no consumer has to guess again.
    std::function<double()> author_fee_fn;
    {
        std::lock_guard<std::mutex> lk(m_author_fee_fn_mutex);
        author_fee_fn = m_author_fee_percent_fn;
    }
    const uint16_t author_fee_u16 = author_fee_fn
        ? core::donation_percent_to_u16(author_fee_fn())
        : m_author_fee_u16.load(std::memory_order_relaxed);
    const double author_fee_percent = author_fee_u16 * 100.0 / 65535.0;
    result["fee"]                 = m_pool_fee_percent;           // 1.0 == 1%
    result["fee_percent"]         = m_pool_fee_percent;           // 1.0 == 1%
    result["donation_proportion"] = author_fee_u16 / 65535.0;     // 0.01 == 1%
    result["donation_percent"]    = author_fee_percent;           // 1.0 == 1%
    result["author_fee_percent"]  = author_fee_percent;           // 1.0 == 1%
    result["fee_units"]           = "percent";

    // attempts_to_{share,block} — estimate from difficulty.
    // BTC-scale net difficulty (~1.26e14) times 2^32 is ~5.4e23, far beyond
    // int64 range, so a bare static_cast<int64_t> is undefined behaviour and
    // rendered INT64_MIN (-9223372036854775808) on the BTC lane. Saturate to
    // int64 max instead — cross-coin safe, display-only, and LTC/DASH values
    // (small enough to fit) are unchanged. Lambda keeps the guard local.
    auto sat_i64 = [](double v) -> int64_t {
        if (!(v > 0.0)) return 0;
        constexpr double kMax = 9223372036854775807.0;  // ~= (double)INT64_MAX
        return v >= kMax ? std::numeric_limits<int64_t>::max()
                         : static_cast<int64_t>(v);
    };
    double net_diff = m_network_difficulty.load(std::memory_order_relaxed);
    result["attempts_to_share"] = sat_i64(share_diff * 4294967296.0);
    result["attempts_to_block"] = sat_i64(net_diff * 4294967296.0);

    // attempts_to_merged_block — from aux chain difficulty
    int64_t merged_attempts = 0;
    if (m_mm_manager && m_mm_manager->has_chains()) {
        auto chain_infos = m_mm_manager->get_chain_infos();
        if (!chain_infos.empty() && chain_infos.front().difficulty > 0) {
            merged_attempts = static_cast<int64_t>(chain_infos.front().difficulty * 4294967296.0);
        }
    }
    result["attempts_to_merged_block"] = merged_attempts;

    // p2pool-compat: my_hash_rates_in_last_hour — aggregate from the local
    // workers that are currently submitting (submitting_miner_rates rule)
    double total_hr = 0, total_dead = 0;
    {
        auto workers = effective_stratum_workers();
        const auto liveness = observe_worker_liveness(workers, std::chrono::steady_clock::now());
        for (const auto& [sid, w] : workers) {
            const auto lv = liveness.find(sid);
            if (lv == liveness.end() || !is_submitting(lv->second)) continue;
            total_hr += w.hashrate;
            total_dead += w.dead_hashrate;
        }
    }
    result["my_hash_rates_in_last_hour"] = {
        {"nonstale", total_hr - total_dead},
        {"rewarded", total_hr - total_dead},
        {"actual", total_hr},
        {"note", "from stratum worker hashrates"}
    };

    // p2pool-compat: my_share_counts_in_last_hour
    result["my_share_counts_in_last_hour"] = {
        {"shares", total_shares},
        {"unstale_shares", total_shares - orphan_shares - dead_shares},
        {"stale_shares", orphan_shares + dead_shares},
        {"orphan_stale_shares", orphan_shares},
        {"doa_stale_shares", dead_shares}
    };

    // p2pool-compat: my_stale_proportions_in_last_hour
    double stale_prop = total_shares > 0 ? static_cast<double>(orphan_shares + dead_shares) / total_shares : 0.0;
    double orphan_prop = total_shares > 0 ? static_cast<double>(orphan_shares) / total_shares : 0.0;
    double dead_prop = total_shares > 0 ? static_cast<double>(dead_shares) / total_shares : 0.0;
    result["my_stale_proportions_in_last_hour"] = {
        {"stale", stale_prop}, {"orphan_stale", orphan_prop}, {"dead_stale", dead_prop}
    };

    // p2pool-compat: efficiency_if_miner_perfect
    if (total_shares > 0)
        result["efficiency_if_miner_perfect"] = 1.0 - stale_prop;
    else
        result["efficiency_if_miner_perfect"] = nullptr;

    // p2pool-compat: miner_last_difficulties — from stratum workers
    nlohmann::json miner_diffs = nlohmann::json::object();
    {
        auto workers = effective_stratum_workers();
        for (const auto& [sid, w] : workers) {
            std::string key = w.username;
            miner_diffs[key] = w.difficulty;
        }
    }
    result["miner_last_difficulties"] = miner_diffs;

    // Best-share summary (highest-difficulty pseudoshare seen). Mirrors the
    // dedicated /best_share endpoint so /local_stats consumers get the "how
    // close did the best share get to a block" metric inline. Display only.
    {
        std::lock_guard<std::mutex> lock(m_best_diff_mutex);
        auto bs_entry = [&](double diff, double at_share, const std::string& miner,
                            const std::string& hash, uint64_t ts) {
            auto e = best_share_leg_json(diff, at_share, net_diff);
            e["miner"] = miner;
            e["hash"] = hash;
            e["timestamp"] = ts;
            return e;
        };
        result["best_share"] = {
            {"network_difficulty", net_diff},
            {"round", bs_entry(m_best_difficulty.round, m_best_difficulty.round_net_diff,
                               m_best_difficulty.miner,
                               m_best_difficulty.hash, m_best_difficulty.timestamp)},
            {"session", bs_entry(m_best_difficulty.session, m_best_difficulty.session_net_diff,
                                 m_best_difficulty.session_miner,
                                 m_best_difficulty.session_hash, m_best_difficulty.session_ts)},
            {"all_time", bs_entry(m_best_difficulty.all_time, m_best_difficulty.all_time_net_diff,
                                  m_best_difficulty.all_time_miner,
                                  m_best_difficulty.all_time_hash, m_best_difficulty.all_time_ts)}
        };
    }

    // p2pool-compat: version and protocol_version
    result["version"] = m_pool_version;
    result["protocol_version"] = m_protocol_version.load(std::memory_order_relaxed);

    // Submit-path health: shares offered to the merged-mining check, blocks
    // and templates refused on the MWEB shape check, time spent in HOLD.
    result["aux_checks"] = get_aux_checks();
    result["mweb_refusals"] = get_mweb_refusals();
    result["mweb_template_refusals"] = get_mweb_template_refusals();
    result["mweb_hold_seconds"] = get_mweb_hold_seconds();
    result["mweb_degraded"] = is_work_degraded();
    result["mweb_refusals_by_code"] = get_mweb_refusals_by_code_json();
    // V36 merged-commitment rule (log-only this release): shares checked and
    // the ones it would reject (aux_commitment_rule.hpp).
    {
        auto& st = c2pool::merged::merged_rule_stats();
        std::string last;
        {
            std::lock_guard<std::mutex> l(st.mu);
            last = st.last_reason;
        }
        result["merged_commitment_rule"] = {{"mode", "log-only"},
                                            {"checked", st.checked.load()},
                                            {"would_reject", st.would_reject.load()},
                                            {"last_reason", last}};
    }
    // Merged (aux) blocks refused at assembly, e.g. DOGE above 1,000,000 bytes.
    result["merged_block_refusals_by_code"] = m_mm_manager ? m_mm_manager->get_block_refusals_json()
                                                           : nlohmann::json::object();
    result["template_tx_refusals"] = get_template_tx_refusals_json();
    result["template_fee_outliers"] = get_template_fee_outliers();
    // Template rebuilds by cause (tx, share, block, mweb) and the last one's ms.
    result["template_refresh"] = get_template_refresh_json();
    // Templates the coin node built without the pool's txs, by code
    // (embedded LTC: mempool-not-cleaned-for-tip, utxo-view-not-at-tip).
    {
        std::lock_guard<std::mutex> lk(m_template_tx_mutex);
        nlohmann::json d = nlohmann::json::object();
        for (const auto& [code, n] : m_template_degraded_by_code)
            d[code] = n;
        result["template_degraded"] = std::move(d);
    }
    result["template_tx_check"] = template_tx_check_strict() ? "strict" : "warn";
    // Merged (aux) templates fetched degraded (built before the tip's body
    // cleaned the mempool: coinbase only) and fetched again clean, per chain.
    if (m_mm_manager)
        result["merged_template_gate"] = m_mm_manager->get_template_gate_json();
    // Merged-work rebuilds that got no payouts, by reason, and what they did
    // with the chain's commitment (kept the last block / dropped it).
    if (m_mm_manager) {
        result["merged_rebuild"] = m_mm_manager->get_rebuild_stats_json();
        result["merged_rebuild"]["jobs_merged_other_best"] = m_merged_basis_mismatch_jobs.load();
    }

    // Pool-stats-site fields, additive (the fields p2pool forks serve for
    // pool listing monitors; p2poolBCH web.py local_stats):
    //   network_height       the height of the block the template builds
    //                        (getblocktemplate "height"); null without one.
    //   payment_scheme       set_payment_scheme ("PPLNS" unless the node
    //                        pays one address: "SOLO").
    //   last_block_found     ts of /global_stats last_block: the newest
    //                        parent-chain block that /recent_blocks lists as
    //                        main_chain, at or below network_height
    //                        (last_parent_block_locked); null if none.
    //   miner_count          distinct miner addresses among the connected
    //                        stratum workers (a rig suffix is not a miner).
    //   min_payout_threshold the smallest payout, in coins
    //                        (set_min_payout_threshold_sat); null when unset.
    {
        // Read before m_blocks_mutex below (the coin-work summary read above
        // is reused, not asked again).
        const uint64_t parent_height = parent_template_height(&coin_work);
        result["network_height"] = parent_height
            ? nlohmann::json(static_cast<int64_t>(parent_height))
            : nlohmann::json(nullptr);
        {
            std::lock_guard<std::mutex> lk(m_local_stats_meta_mutex);
            result["payment_scheme"] = m_payment_scheme;
        }
        {
            std::lock_guard<std::mutex> lock(m_blocks_mutex);
            const LastParentBlock last = last_parent_block_locked(parent_height);
            result["last_block_found"] = last.ts ? nlohmann::json(last.ts) : nlohmann::json(nullptr);
        }
        {
            std::set<std::string> miners;
            for (const auto& [sid, w] : effective_stratum_workers()) {
                const std::string base = w.username.substr(0, w.username.find('.'));
                if (!base.empty())
                    miners.insert(base);
            }
            result["miner_count"] = static_cast<uint64_t>(miners.size());
        }
        const int64_t dust = m_min_payout_threshold_sat.load(std::memory_order_relaxed);
        result["min_payout_threshold"] = dust >= 0 ? nlohmann::json(static_cast<double>(dust) / 1e8)
                                                   : nlohmann::json(nullptr);
    }

    // Coin-side metrics (LTC embedded: "ltc_mweb" — the MWEB state window,
    // compact-block and full-block fetch counters).
    coin_metrics_fn_t coin_metrics;
    {
        std::lock_guard<std::mutex> lock(m_coin_metrics_mutex);
        coin_metrics = m_coin_metrics_fn;
    }
    if (coin_metrics) {
        try {
            const nlohmann::json extra = coin_metrics();
            if (extra.is_object())
                for (auto it = extra.begin(); it != extra.end(); ++it)
                    result[it.key()] = it.value();
        } catch (const std::exception& e) {
            LOG_WARNING << "[Stats] coin metrics unavailable: " << e.what();
        }
    }

    return result;
}

nlohmann::json MiningInterface::rest_p2pool_global_stats()
{
    // Original p2pool /global_stats shape — delegate to full implementation
    auto full = rest_global_stats();
    nlohmann::json result = nlohmann::json::object();
    result["pool_hash_rate"] = full.value("pool_hash_rate", 0.0);
    result["pool_stale_prop"] = full.value("pool_stale_prop", 0.0);
    // Propagate the null through rather than substituting a literal 1.0: an
    // unknown floor must read as unknown on the p2pool-shaped endpoint too.
    result["min_difficulty"] = (full.contains("min_difficulty") && full["min_difficulty"].is_number())
        ? full["min_difficulty"]
        : nlohmann::json(nullptr);
    result["pool_nonstale_hash_rate"] = full.value("pool_nonstale_hash_rate", 0.0);
    result["network_block_difficulty"] = full.value("network_block_difficulty", 0.0);
    result["network_hashrate"] = full.value("network_hashrate", 0.0);
    return result;
}

nlohmann::json MiningInterface::rest_web_version()
{
    return m_pool_version;
}

nlohmann::json MiningInterface::rest_coin_peers(const std::string& remote_ip, bool reveal_ips)
{
    // Rate limit: max 6 requests per minute per IP
    auto now = std::chrono::steady_clock::now();
    auto it = m_coin_peers_rate_limit.find(remote_ip);
    if (it != m_coin_peers_rate_limit.end()) {
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            now - it->second).count();
        if (elapsed < 10) {
            return {{"error", "rate_limited"}, {"retry_after", 10 - elapsed}};
        }
    }
    m_coin_peers_rate_limit[remote_ip] = now;

    // Prune old entries (prevent unbounded growth)
    if (m_coin_peers_rate_limit.size() > 1000) {
        for (auto rl = m_coin_peers_rate_limit.begin();
             rl != m_coin_peers_rate_limit.end(); ) {
            if (std::chrono::duration_cast<std::chrono::seconds>(
                    now - rl->second).count() > 60)
                rl = m_coin_peers_rate_limit.erase(rl);
            else
                ++rl;
        }
    }

    // No embedded-coin-peer source wired for this node: return an EMPTY
    // object rather than a fabricated {ltc,doge} skeleton. Inventing a fixed
    // LTC+DOGE shape lies about a node that may run a different coin set (or
    // none) -- the dashboard must reflect THIS node's real topology, never a
    // hardcoded one. Empty object => dashboard shows no embedded chains.
    if (!m_coin_peers_fn)
        return nlohmann::json::object();

    nlohmann::json feed = m_coin_peers_fn();
    if (reveal_ips)
        return feed;   // local viewer: the lane's feed as it is

    // Any other viewer, a remote c2pool node fetching seeds included: the
    // publicly routable "ip:port" entries this node does not use now. With no
    // in-use hook, a hook that throws or one that returns no object, the peers
    // in use are not known: every list is empty.
    nlohmann::json in_use;   // null: the peers in use are not known
    if (m_coin_peers_in_use_fn) {
        try { in_use = m_coin_peers_in_use_fn(); } catch (...) { in_use = nullptr; }
    }
    if (!in_use.is_object()) {
        nlohmann::json none = nlohmann::json::object();
        if (feed.is_object())
            for (auto it = feed.begin(); it != feed.end(); ++it)
                none[it.key()] = nlohmann::json::array();
        return none;
    }
    return core::coin_peer_seeds_for_remote_viewer(feed, in_use);
}

namespace {
// The P2PKH script of a P2PK script's pubkey (p2pool shows a P2PK output by
// its key's P2PKH address, as /current_payouts keys the pre-V36 donation);
// empty for any other script.
std::vector<unsigned char> p2pk_as_p2pkh(const std::vector<unsigned char>& s)
{
    if (s.size() < 35 || s.back() != 0xac || static_cast<size_t>(s[0]) + 2 != s.size()
        || (s[0] != 33 && s[0] != 65))
        return {};
    unsigned char sha[32], rip[20];
    CSHA256().Write(&s[1], s[0]).Finalize(sha);
    CRIPEMD160().Write(sha, 32).Finalize(rip);
    std::vector<unsigned char> p2pkh = {0x76, 0xa9, 0x14};
    p2pkh.insert(p2pkh.end(), rip, rip + 20);
    p2pkh.push_back(0x88);
    p2pkh.push_back(0xac);
    return p2pkh;
}
} // namespace

void MiningInterface::note_pplns_payees(
    const std::vector<std::pair<std::string, uint64_t>>& outputs)
{
    std::vector<std::string> addrs;
    for (const auto& [script_hex, amount] : outputs) {
        (void)amount;
        const auto addr = primary_script_to_address(ParseHex(script_hex));
        if (!addr.empty()) addrs.push_back(addr);
    }
    std::lock_guard<std::mutex> lock(m_pplns_payees_mutex);
    for (auto& a : addrs) {
        if (m_pplns_payees.size() >= 4096) break;
        m_pplns_payees.insert(std::move(a));
    }
}

std::string MiningInterface::found_block_row_miner(const std::string& stored, bool* unknown) const
{
    if (unknown) *unknown = false;
    const std::string shown = found_block_miner_display(stored);
    if (!shown.empty()) return shown;
    if (stored.size() == 40) {
        std::lock_guard<std::mutex> lock(m_pplns_payees_mutex);
        for (const auto& addr : m_pplns_payees)
            if (found_block_miner_pays(stored, addr)) return addr;
    }
    // No miner known: the parent coinbase's donation address, on a coin with
    // an address form for it (as /web/currency_info's donation_address).
    if (unknown) *unknown = true;
    std::string label = m_coin_label;
    for (auto& c : label) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    if (label == "BCH" || label == "NMC" || label == "BIP110")
        return {};
    switch (m_blockchain) {
    case Blockchain::LITECOIN:
    case Blockchain::BITCOIN:
    case Blockchain::DOGECOIN:
    case Blockchain::DASH:
        break;
    default:
        return {};
    }
    const auto donation = m_donation_script;
    if (donation.empty()) return {};
    auto addr = primary_script_to_address(donation);
    if (addr.empty()) {
        const auto p2pkh = p2pk_as_p2pkh(donation);
        if (!p2pkh.empty()) addr = primary_script_to_address(p2pkh);
    }
    return addr;
}

nlohmann::json MiningInterface::pool_author_fee_percent()
{
    std::vector<unsigned char> donation;
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        donation = m_donation_script;
    }
    if (donation.empty())
        return nullptr;
    // The donation output's row key in /current_payouts: its address, a
    // P2PK script by its key's P2PKH address, else the script's hex.
    std::string key = primary_script_to_address(donation);
    if (key.empty()) {
        const auto p2pkh = p2pk_as_p2pkh(donation);
        if (!p2pkh.empty()) key = primary_script_to_address(p2pkh);
    }
    if (key.empty())
        key = HexStr(std::span<const unsigned char>(donation.data(), donation.size()));

    const auto payouts = rest_current_payouts();
    double total = 0.0, to_donation = 0.0;
    for (auto it = payouts.begin(); it != payouts.end(); ++it) {
        if (!it.value().is_number())
            continue;
        const double v = it.value().get<double>();
        total += v;
        if (it.key() == key)
            to_donation += v;
    }
    if (!(total > 0.0))
        return nullptr;
    return to_donation * 100.0 / total;
}

namespace {

// A merged chain's address of a script on the node's network, from the
// chain's own versions in c2pool::merged::aux_chain_params_table (the table
// main_ltc sets each AuxChainConfig's address_version / p2sh_version from,
// i.e. the bytes /current_merged_payouts renders its merged rows with). ""
// for a chain c2pool has no address parameters for, or a script with no
// address form.
std::string merged_chain_script_to_address(const std::vector<unsigned char>& script,
                                           const std::string& symbol, bool testnet)
{
    const auto* p = c2pool::merged::find_aux_chain_params(symbol);
    if (!p)
        return {};
    const auto& v = testnet ? p->test : p->main;
    if (v.p2pkh.empty() || v.p2sh.empty())
        return {};
    return core::script_to_address(script, v.hrps.empty() ? std::string() : v.hrps.front(),
                                   v.p2pkh.front(), v.p2sh.front());
}

std::string upper_symbol(std::string s)
{
    for (auto& ch : s)
        if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 32);
    return s;
}
} // namespace

nlohmann::json MiningInterface::rest_web_currency_info()
{
    nlohmann::json result = nlohmann::json::object();

    // Coin capability flag consumed by the dashboard's Miners-Block-Value card.
    // Only DASH carries protocol lanes deducted from the coinbase before the
    // miner split (masternode payment + platform/treasury DIP-0027 burn); the
    // card must NOT claim MN/treasury deductions on a Bitcoin-family coin
    // (BTC/LTC/DOGE/DGB/BCH/NMC/BIP110), whose block value IS the plain coinbase
    // subsidy. Default false here; the DASH case flips it true. This is the
    // authority — the front-end falls back to sym==='DASH' only if it is absent.
    result["has_treasury"] = false;

    // Label-keyed coins that share a Blockchain enum value with another chain
    // resolve their identity from the configured coin label, NOT the enum:
    //   - BCH runs on Blockchain::BITCOIN + set_coin_label("BCH") (it has no
    //     dedicated enum entry — see src/impl/bch/pool_entrypoint.hpp), so the
    //     BITCOIN switch case below would otherwise advertise Bitcoin's
    //     symbol/name/explorer on a Bitcoin-Cash node.
    //   - NMC is an AuxPoW child (no primary binary); handled here for
    //     completeness / operator custom deployments.
    // Enum-native coins (LTC/BTC/DOGE/DASH/DGB) never match these labels, so
    // they fall through to the switch UNCHANGED (byte-identical behaviour).
    std::string coin_label_uc = m_coin_label;
    for (auto& ch : coin_label_uc)
        if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 32);
    if (coin_label_uc == "BCH") {
        result["symbol"] = "BCH";
        result["name"] = "Bitcoin Cash";
        result["block_period"] = 600;  // 10 min average (SHA256d)
        if (!m_custom_address_explorer.empty()) {
            result["address_explorer_url_prefix"] = m_custom_address_explorer;
            result["block_explorer_url_prefix"]   = m_custom_block_explorer;
            result["tx_explorer_url_prefix"]      = m_custom_tx_explorer;
        } else {
            result["address_explorer_url_prefix"] = "https://blockchair.com/bitcoin-cash/address/";
            result["block_explorer_url_prefix"]   = "https://blockchair.com/bitcoin-cash/block/";
            result["tx_explorer_url_prefix"]      = "https://blockchair.com/bitcoin-cash/transaction/";
        }
    } else if (coin_label_uc == "NMC") {
        result["symbol"] = "NMC";
        result["name"] = "Namecoin";
        result["block_period"] = 600;  // 10 min average (SHA256d AuxPoW under BTC)
        if (!m_custom_address_explorer.empty()) {
            result["address_explorer_url_prefix"] = m_custom_address_explorer;
            result["block_explorer_url_prefix"]   = m_custom_block_explorer;
            result["tx_explorer_url_prefix"]      = m_custom_tx_explorer;
        } else {
            // Blockchair does not list Namecoin; Tokenview is a live NMC explorer
            // (namecoin.org "Blockchain Explorers"). Operator-verifiable value.
            result["address_explorer_url_prefix"] = "https://nmc.tokenview.io/en/address/";
            result["block_explorer_url_prefix"]   = "https://nmc.tokenview.io/en/blockdetail/";
            result["tx_explorer_url_prefix"]      = "https://nmc.tokenview.io/en/tx/";
        }
    } else if (coin_label_uc == "BIP110") {
        // BIP-110 (Bitcoin Knots BLAKE2b hard fork) runs on Blockchain::BITCOIN
        // + set_coin_label("BIP110"); without this branch the BITCOIN switch case
        // would advertise Bitcoin's symbol/name/explorer on a BIP-110 node.
        result["symbol"] = "BIP110";
        result["name"] = "Bitcoin BIP-110";
        result["block_period"] = 600;  // 10 min average (BTC retarget schedule)
        if (!m_custom_address_explorer.empty()) {
            result["address_explorer_url_prefix"] = m_custom_address_explorer;
            result["block_explorer_url_prefix"]   = m_custom_block_explorer;
            result["tx_explorer_url_prefix"]      = m_custom_tx_explorer;
        } else if (const std::string own = own_explorer_block_prefix(); !own.empty()) {
            // No public explorer indexes the BIP-110 fork. The node's bundled
            // explorer serves blocks (/block?q=); it has no address page and
            // resolves mempool txs only, so those two prefixes stay absent.
            result["block_explorer_url_prefix"] = own;
        }
        // else (explorer off): no prefixes -> the frontend renders no explorer
        // link, never a mainnet-Bitcoin URL for a fork-chain hash.
    } else
    switch (m_blockchain) {
    case Blockchain::LITECOIN:
        result["symbol"] = "LTC";
        result["name"] = "Litecoin";
        // LTC parent merge-mines DOGE across the fleet; expose the child so
        // the dashboard renders the merged worker-username format. Standalone
        // coins (DASH/BTC/DGB) set NO merged child -> field absent -> parent-
        // only instructions. Never advertise a merged child a coin lacks.
        result["merged_child_symbol"] = "DOGE";
        // Companion to merged_child_symbol: the child chain's address-explorer
        // prefix, so the dashboard links merged (DOGE) payout addresses through
        // currency_info instead of a hardcoded blockchair URL. Absent on
        // standalone coins -> no merged link rendered.
        result["merged_child_address_explorer_url_prefix"] = "https://blockchair.com/dogecoin/address/";
        result["block_period"] = 150;  // 2.5 min average
        if (!m_custom_address_explorer.empty()) {
            result["address_explorer_url_prefix"] = m_custom_address_explorer;
            result["block_explorer_url_prefix"]   = m_custom_block_explorer;
            result["tx_explorer_url_prefix"]      = m_custom_tx_explorer;
        } else if (m_testnet) {
            result["address_explorer_url_prefix"] = "https://blockchair.com/litecoin/testnet/address/";
            result["block_explorer_url_prefix"]   = "https://blockchair.com/litecoin/testnet/block/";
            result["tx_explorer_url_prefix"]      = "https://blockchair.com/litecoin/testnet/transaction/";
        } else {
            result["address_explorer_url_prefix"] = "https://blockchair.com/litecoin/address/";
            result["block_explorer_url_prefix"]   = "https://blockchair.com/litecoin/block/";
            result["tx_explorer_url_prefix"]      = "https://blockchair.com/litecoin/transaction/";
        }
        break;
    case Blockchain::BITCOIN:
        result["symbol"] = "BTC";
        result["name"] = "Bitcoin";
        result["block_period"] = 600;  // 10 min average
        if (!m_custom_address_explorer.empty()) {
            result["address_explorer_url_prefix"] = m_custom_address_explorer;
            result["block_explorer_url_prefix"]   = m_custom_block_explorer;
            result["tx_explorer_url_prefix"]      = m_custom_tx_explorer;
        } else {
            result["address_explorer_url_prefix"] = "https://blockchair.com/bitcoin/address/";
            result["block_explorer_url_prefix"]   = "https://blockchair.com/bitcoin/block/";
            result["tx_explorer_url_prefix"]      = "https://blockchair.com/bitcoin/transaction/";
        }
        break;
    case Blockchain::DOGECOIN:
        result["symbol"] = "DOGE";
        result["name"] = "Dogecoin";
        result["block_period"] = 60;   // 1 min average
        if (!m_custom_address_explorer.empty()) {
            result["address_explorer_url_prefix"] = m_custom_address_explorer;
            result["block_explorer_url_prefix"]   = m_custom_block_explorer;
            result["tx_explorer_url_prefix"]      = m_custom_tx_explorer;
        } else {
            result["address_explorer_url_prefix"] = "https://blockchair.com/dogecoin/address/";
            result["block_explorer_url_prefix"]   = "https://blockchair.com/dogecoin/block/";
            result["tx_explorer_url_prefix"]      = "https://blockchair.com/dogecoin/transaction/";
        }
        break;
    case Blockchain::DASH:
        result["symbol"] = "DASH";
        result["name"] = "Dash";
        result["has_treasury"] = true;  // MN payment + platform/treasury (DIP-0027) lanes
        result["block_period"] = 150;  // 2.5 min average
        if (!m_custom_address_explorer.empty()) {
            result["address_explorer_url_prefix"] = m_custom_address_explorer;
            result["block_explorer_url_prefix"]   = m_custom_block_explorer;
            result["tx_explorer_url_prefix"]      = m_custom_tx_explorer;
        } else {
            result["address_explorer_url_prefix"] = "https://blockchair.com/dash/address/";
            result["block_explorer_url_prefix"]   = "https://blockchair.com/dash/block/";
            result["tx_explorer_url_prefix"]      = "https://blockchair.com/dash/transaction/";
        }
        break;
    case Blockchain::DIGIBYTE:
        result["symbol"] = "DGB";
        result["name"] = "DigiByte";
        result["block_period"] = 15;   // ~15 s average (multi-algo)
        if (!m_custom_address_explorer.empty()) {
            result["address_explorer_url_prefix"] = m_custom_address_explorer;
            result["block_explorer_url_prefix"]   = m_custom_block_explorer;
            result["tx_explorer_url_prefix"]      = m_custom_tx_explorer;
        } else {
            // Blockchair does NOT list DigiByte (blockchair.com/digibyte/* are
            // dead links); digiexplorer.info is the live DGB explorer and is
            // already what the bundled explorer (classify.ts) and c2pool-qt
            // (CoinBridge) use — align the server so all three agree. Note the
            // path segment is /tx/ (digiexplorer), not /transaction/ (blockchair).
            result["address_explorer_url_prefix"] = "https://digiexplorer.info/address/";
            result["block_explorer_url_prefix"]   = "https://digiexplorer.info/block/";
            result["tx_explorer_url_prefix"]      = "https://digiexplorer.info/tx/";
        }
        break;
    default:
        // Per-node truthfulness: never fabricate a coin identity we do not know.
        // Honor an operator-configured custom explorer if present; otherwise leave
        // symbol/name unset so the dashboard shows unknown rather than a wrong coin.
        if (!m_custom_address_explorer.empty()) {
            result["address_explorer_url_prefix"] = m_custom_address_explorer;
            result["block_explorer_url_prefix"]   = m_custom_block_explorer;
            result["tx_explorer_url_prefix"]      = m_custom_tx_explorer;
        }
        break;
    }

    // algo_block_period: the block interval of the ALGORITHM this node mines,
    // i.e. what turns its network difficulty into a network rate
    // (difficulty * 2^32 / algo_block_period, as /global_stats
    // network_hashrate does). It equals block_period on every coin but
    // DigiByte, whose chain makes a block every 15 s over five algorithms,
    // each retargeted to one block in 75 s: a consumer that divided by
    // block_period there read the scrypt network 5x high.
    if (result.contains("block_period"))
        result["algo_block_period"] = static_cast<int>(coin_block_period());

    // Expose explorer state so dashboard JS can link to internal explorer
    result["explorer_enabled"] = m_explorer_enabled;
    if (m_explorer_enabled && !m_explorer_url.empty())
        result["explorer_url"] = m_explorer_url;
    if (m_explorer_enabled && m_explorer_local_only)
        result["explorer_local_only"] = true;

    // Mode indicators for conditional UI. Coin targets whose daemon RPC is an
    // external NodeRPC arm (c2pool-dash dashd) rather than an ICoinNode set the
    // m_coin_rpc_available flag so has_rpc is truthful.
    result["embedded"] = embedded_display();
    result["has_rpc"]  = (m_coin_node && m_coin_node->has_rpc())
                         || m_coin_rpc_available.load(std::memory_order_relaxed);

    // p2pool share version for the current coin — consumed by the
    // bundled @c2pool/sharechain-explorer to classify share cells.
    // For the V35/V36-ratcheting coins this MUST be the node's LIVE
    // ratchet-selected version (m_cached_share_version, fed from the
    // AutoRatchet), never a static 36: during the V35->V36 cross a node that
    // is still VOTING is actually producing V35 shares, and reporting 36 would
    // make the explorer misclassify live V35 share cells as V36 — a lie about
    // the crossing state. DASH (v16, non-ratcheting on this path) keeps its
    // protocol version since the LTC AutoRatchet does not drive its cache.
    switch (m_blockchain) {
    case Blockchain::DASH:     result["share_version"] = 16; break;
    case Blockchain::LITECOIN:
    case Blockchain::BITCOIN:
    case Blockchain::DOGECOIN:
    default:                   result["share_version"] = m_cached_share_version; break;
    }

    // ─── Per-coin explorer map (operator 2026-06-23: each coin = a distinct
    // blockchain). On merged-mining nodes (e.g. LTC primary + DOGE aux) the
    // dashboard switcher must link each coin's blocks/txs/addresses to the
    // RIGHT explorer, never the primary coin's. Sourced from live MM state —
    // never hardcoded per node.
    {
        // Per-coin {address,block,tx} explorer prefixes. Blockchair covers the
        // SHA256d/scrypt/X11 majors, but does NOT list DigiByte or Namecoin —
        // those use their own explorers with chain-correct path segments
        // (digiexplorer uses /tx/, not blockchair's /transaction/). Returns an
        // empty object when no public explorer is known -> no link rendered.
        auto explorer_prefixes = [](const std::string& sym) -> nlohmann::json {
            auto bc = [](const char* slug) {
                std::string base = std::string("https://blockchair.com/") + slug + "/";
                return nlohmann::json{
                    {"address_explorer_url_prefix", base + "address/"},
                    {"block_explorer_url_prefix",   base + "block/"},
                    {"tx_explorer_url_prefix",      base + "transaction/"}};
            };
            if (sym == "LTC")  return bc("litecoin");
            if (sym == "DOGE") return bc("dogecoin");
            if (sym == "BTC")  return bc("bitcoin");
            if (sym == "DASH") return bc("dash");
            if (sym == "BCH")  return bc("bitcoin-cash");
            if (sym == "DGB")  return nlohmann::json{
                {"address_explorer_url_prefix", "https://digiexplorer.info/address/"},
                {"block_explorer_url_prefix",   "https://digiexplorer.info/block/"},
                {"tx_explorer_url_prefix",      "https://digiexplorer.info/tx/"}};
            if (sym == "NMC")  return nlohmann::json{
                {"address_explorer_url_prefix", "https://nmc.tokenview.io/en/address/"},
                {"block_explorer_url_prefix",   "https://nmc.tokenview.io/en/blockdetail/"},
                {"tx_explorer_url_prefix",      "https://nmc.tokenview.io/en/tx/"}};
            return nlohmann::json::object();
        };
        nlohmann::json coins = nlohmann::json::array();
        // Primary coin: reuse the prefixes already resolved above so we never
        // diverge from the top-level fields (honors operator custom-explorer).
        if (result.contains("symbol")) {
            nlohmann::json primary = {
                {"symbol", result.value("symbol", std::string())},
                {"name",   result.value("name",   std::string())},
                {"primary", true},
            };
            // Each prefix on its own: a coin may carry a block prefix alone.
            for (const char* key : {"address_explorer_url_prefix",
                                    "block_explorer_url_prefix",
                                    "tx_explorer_url_prefix"}) {
                if (result.contains(key))
                    primary[key] = result[key];
            }
            coins.push_back(primary);
        }
        // Merged aux chains (DOGE-into-LTC, NMC-into-BTC, ...) from live MM state.
        if (m_mm_manager) {
            for (const auto& ci : m_mm_manager->get_chain_infos()) {
                nlohmann::json c = {{"symbol", ci.symbol}, {"merged", true}};
                c["current_height"] = ci.current_height;
                if (!ci.current_tip.empty()) c["current_tip"] = ci.current_tip;
                nlohmann::json ex = explorer_prefixes(ci.symbol);
                if (!ex.empty()) {
                    c["address_explorer_url_prefix"] = ex["address_explorer_url_prefix"];
                    c["block_explorer_url_prefix"]   = ex["block_explorer_url_prefix"];
                    c["tx_explorer_url_prefix"]      = ex["tx_explorer_url_prefix"];
                }
                coins.push_back(c);
            }
        }
        result["coins"] = coins;
    }

    // ─── Payee identities for the PPLNS treemap (node-owner fee, donation) ───
    // Explicit fields so the dashboard never guesses an output's role from an
    // address prefix. Each is rendered from the script the node actually pays,
    // in the form /current_payouts and /current_merged_payouts key their rows
    // by, so a tile is matched by string equality. "" / {} when the node pays
    // no such output, and on a coin this function has no address form for
    // (BCH CashAddr, DGB, NMC, BIP110: an empty field, never a Bitcoin-format
    // address the chain does not pay).
    {
        bool parent_renderable = false;
        if (coin_label_uc != "BCH" && coin_label_uc != "NMC" && coin_label_uc != "BIP110") {
            switch (m_blockchain) {
            case Blockchain::LITECOIN:
            case Blockchain::BITCOIN:
            case Blockchain::DOGECOIN:
            case Blockchain::DASH:
                parent_renderable = true;
                break;
            default:
                break;
            }
        }
        auto parent_address = [&](const std::vector<unsigned char>& s) -> std::string {
            if (!parent_renderable || s.empty())
                return {};
            auto a = primary_script_to_address(s);
            if (a.empty()) {
                const auto p2pkh = p2pk_as_p2pkh(s);
                if (!p2pkh.empty())
                    a = primary_script_to_address(p2pkh);
            }
            return a;
        };

        const auto chain_infos = m_mm_manager ? m_mm_manager->get_chain_infos()
                                              : std::vector<c2pool::merged::MergedMiningManager::ChainInfo>{};

        // node_owner_address: the --node-owner-address the --fee shares are
        // minted to (set_node_fee_from_address). "" without a fee.
        std::string owner;
        if (m_node_fee_percent > 0.0)
            owner = parent_address(m_node_fee_script);
        result["node_owner_address"] = owner;

        // node_owner_merged_addresses: per merged chain this node mines, the
        // address the fee shares carry there (set_operator_merged_scripts: the
        // effective one of resolve_operator_merged_script's cascade, i.e.
        // --node-owner-merged-address for DOGE when it is set, else the one
        // derived from the owner key, else the donation script). A chain that
        // is not configured, or is disabled, is not named.
        nlohmann::json owner_merged = nlohmann::json::object();
        if (!owner.empty()) {
            for (const auto& ci : chain_infos) {
                if (!ci.config_error.empty())
                    continue;
                const auto op = m_operator_merged_scripts.find(ci.chain_id);
                if (op == m_operator_merged_scripts.end())
                    continue;
                const auto addr = merged_chain_script_to_address(op->second, ci.symbol, m_testnet);
                if (!addr.empty())
                    owner_merged[upper_symbol(ci.symbol)] = addr;
            }
        }
        result["node_owner_merged_addresses"] = owner_merged;

        // donation_address: the parent coinbase's donation output (the
        // donation script the share version's coinbase pays, kept current by
        // the coin's PPLNS hook). A pre-V36 P2PK donation is shown by its
        // key's P2PKH address, as /current_payouts does.
        result["donation_address"] = parent_address(m_donation_script);

        // merged_donation_addresses: every merged chain whose block c2pool
        // builds itself (multiaddress; build_pplns_coinbase_hex always pays
        // merged_donation_script(), the single P2PKH key) and that is not
        // disabled. A createauxblock-mode chain's coinbase is the daemon's,
        // with no donation output: not listed.
        nlohmann::json donation_merged = nlohmann::json::object();
        const auto& merged_donation = c2pool::merged::merged_donation_script();
        for (const auto& ci : chain_infos) {
            if (!ci.multiaddress || !ci.config_error.empty())
                continue;
            const auto addr = merged_chain_script_to_address(merged_donation, ci.symbol, m_testnet);
            if (!addr.empty())
                donation_merged[upper_symbol(ci.symbol)] = addr;
        }
        result["merged_donation_addresses"] = donation_merged;
    }

    return result;
}

nlohmann::json MiningInterface::rest_payout_addr()
{
    return m_payout_address;
}

nlohmann::json MiningInterface::rest_payout_addrs()
{
    // p2pool: returns the node operator's address(es) so the dashboard
    // can look them up in /current_payouts and display operator earnings.
    // The probabilistic fee replacement puts shares under this address.
    nlohmann::json arr = nlohmann::json::array();
    if (!m_payout_address.empty())
        arr.push_back(m_payout_address);
    if (!m_node_fee_address.empty() && m_node_fee_address != m_payout_address)
        arr.push_back(m_node_fee_address);
    return arr;
}

nlohmann::json MiningInterface::rest_web_best_share_hash()
{
    if (m_best_share_hash_fn) {
        uint256 h = m_best_share_hash_fn();
        return h.GetHex();
    }
    return "0000000000000000000000000000000000000000000000000000000000000000";
}

nlohmann::json MiningInterface::rest_sync_status()
{
    nlohmann::json result;

    // Check if sharechain has data
    bool has_shares = false;
    int chain_size = 0, verified_size = 0;
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        chain_size = sc.value("chain_height", 0);
        verified_size = sc.value("verified_count", 0);
        has_shares = chain_size > 0;
    }

    // Check if best share exists
    bool has_best = false;
    if (m_best_share_hash_fn) {
        auto h = m_best_share_hash_fn();
        has_best = !h.IsNull();
    }

    // Check if a valid work template exists (SPV synced + UTXO mature).
    // The placeholder template has height=1 and coinbasevalue=5000000000 —
    // reject it by requiring height > 100.
    bool has_work = false;
    if (m_dashboard_always_ready.load(std::memory_order_relaxed)) {
        // Coin-driven work pipelines (c2pool-dash) manage their own work;
        // report has_work=true so the loading gate doesn't stall.
        has_work = true;
    } else {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        has_work = !m_cached_template.is_null()
            && m_cached_template.value("coinbasevalue", uint64_t(0)) > 0
            && m_cached_template.value("height", 0) > 100;
    }

    // Node is truly ready when:
    // 1. Has verified shares (for PPLNS)
    // 2. Has a valid work template (SPV synced, UTXO matured)
    // Without both, the dashboard shows empty sections.
    result["ready"] = has_best && has_shares && verified_size > 0 && has_work;
    result["has_best_share"] = has_best;
    result["has_shares"] = has_shares;
    result["has_work"] = has_work;
    result["chain_size"] = chain_size;
    result["verified_size"] = verified_size;
    result["uptime_seconds"] = static_cast<int>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - m_start_time).count());

    // SPV sync progress
    if (m_spv_progress_fn) {
        auto spv = m_spv_progress_fn();
        result["spv"] = spv;
    }

    return result;
}

bool MiningInterface::is_node_ready()
{
    // Coin targets that drive their own work pipeline (c2pool-dash) can
    // bypass the internal readiness gate — their dashboard is ready as
    // soon as the HTTP server is up.
    if (m_dashboard_always_ready.load(std::memory_order_relaxed))
        return true;

    // Check sharechain has verified shares
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        if (sc.value("verified_count", 0) <= 0)
            return false;
    } else {
        return false;
    }

    // Check work template exists (not a placeholder — height > 100)
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (m_cached_template.is_null() ||
            m_cached_template.value("coinbasevalue", uint64_t(0)) == 0 ||
            m_cached_template.value("height", 0) <= 100)
            return false;
    }

    // Check sharechain window has data (not a stub)
    if (m_sharechain_window_fn) {
        // Don't call the fn here (expensive) — just check if it's wired
        // The window cache will be populated on first real request
    } else {
        return false;
    }

    return true;
}

// ── Log endpoints (read directly from debug.log) ───────────────────────

static std::string tail_file(const std::filesystem::path& path, size_t max_lines)
{
    std::ifstream f(path, std::ios::ate);
    if (!f.is_open()) return {};

    const auto size = f.tellg();
    if (size <= 0) return {};

    // Scan backwards for newlines
    std::string result;
    size_t lines = 0;
    std::streamoff pos = size;
    while (pos > 0 && lines <= max_lines) {
        --pos;
        f.seekg(pos);
        char c;
        f.get(c);
        if (c == '\n' && pos + 1 < size)
            ++lines;
    }
    if (pos > 0) {
        // skip the newline we're on
        f.seekg(pos + 1);
    } else {
        f.seekg(0);
    }
    result.resize(static_cast<size_t>(size - f.tellg()));
    f.read(result.data(), static_cast<std::streamsize>(result.size()));
    return result;
}

std::string MiningInterface::rest_web_log()
{
    auto path = core::filesystem::config_path() / "debug.log";
    return tail_file(path, 500);
}

std::string MiningInterface::rest_logs_export(const std::string& scope,
                                               int64_t /*from_ts*/, int64_t /*to_ts*/,
                                               const std::string& format)
{
    // Read all lines, optionally filter by scope keyword
    auto path = core::filesystem::config_path() / "debug.log";
    std::ifstream f(path);
    if (!f.is_open()) return "# log file not found\n";

    std::string out;
    std::string line;
    while (std::getline(f, line)) {
        // Scope filter: if scope is "node","stratum","security" etc, check if keyword appears
        if (!scope.empty() && scope != "all") {
            std::string upper_scope = scope;
            for (auto& c : upper_scope) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            if (line.find(upper_scope) == std::string::npos &&
                line.find(scope) == std::string::npos)
                continue;
        }
        if (format == "csv") {
            out += "0," + scope + "," + line + '\n';
        } else if (format == "jsonl") {
            nlohmann::json j;
            j["ts"] = 0;
            j["scope"] = scope;
            j["line"] = line;
            out += j.dump() + '\n';
        } else {
            out += line + '\n';
        }
    }
    return out;
}

// address_to_script is in address_utils.hpp (included via web_server.hpp)

// ──────────── Additional p2pool-compatible REST endpoints ────────────────

nlohmann::json MiningInterface::rest_rate()
{
    // Use sharechain-based pool hashrate (same source as /global_stats)
    if (m_pool_hashrate_fn) {
        double hr = m_pool_hashrate_fn();
        if (hr > 0) return hr;
    }
    // Fallback to node hashrate tracker
    double rate = 0.0;
    if (m_node) {
        auto hs = m_node->get_hashrate_stats();
        if (hs.contains("global_hashrate"))
            rate = hs["global_hashrate"];
    }
    return rate;
}

nlohmann::json MiningInterface::rest_difficulty()
{
    double diff = m_network_difficulty.load(std::memory_order_relaxed);
    if (diff <= 0.0) {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (!m_cached_template.is_null() && m_cached_template.contains("difficulty"))
            diff = m_cached_template["difficulty"].get<double>();
    }
    return diff;
}

nlohmann::json MiningInterface::rest_user_stales()
{
    // Map of address → stale proportion
    return nlohmann::json::object();
}

std::string MiningInterface::rest_peer_addresses(bool reveal_ips)
{
    std::string result;
    if (m_peer_info_fn) {
        auto peers = m_peer_info_fn();
        for (const auto& p : peers) {
            // #1985: this list is read as host:port dial targets, so a masked
            // entry would be a broken target. Unless reveal_ips, incoming peers
            // are dropped instead; a peer without an "incoming" flag is dropped
            // too (fail closed). Outgoing peers are public listeners we dialed.
            if (!reveal_ips && (!p.is_object() || p.value("incoming", true)))
                continue;
            if (!result.empty()) result += ' ';
            result += p.value("address", "");
        }
    }
    return result;
}

nlohmann::json MiningInterface::peer_info_for_viewer(bool reveal_ips)
{
    if (!m_peer_info_fn)
        return nlohmann::json::array();
    auto peers = m_peer_info_fn();
    if (reveal_ips || !peers.is_array())
        return peers;
    // #1985: an incoming peer's address is the remote host that dialed us.
    // A peer without an "incoming" flag is masked too (fail closed).
    for (auto& p : peers) {
        if (!p.is_object() || !p.contains("address") || !p["address"].is_string())
            continue;
        if (p.value("incoming", true))
            p["address"] = core::mask_ip_endpoint(p["address"].get<std::string>());
    }
    return peers;
}

nlohmann::json MiningInterface::rest_peer_versions(bool reveal_ips)
{
    nlohmann::json result = nlohmann::json::object();
    for (const auto& p : peer_info_for_viewer(reveal_ips))
        result[p.value("address", "")] = p.value("version", "unknown");
    return result;
}

nlohmann::json MiningInterface::rest_peer_txpool_sizes(bool reveal_ips)
{
    // #2601: an entry only for a peer whose producer reports a numeric
    // txpool_size (the peer's remembered_txs_size in bytes). A peer without
    // it has no key, so the dashboard shows "–" for it instead of a made-up 0.
    nlohmann::json result = nlohmann::json::object();
    for (const auto& p : peer_info_for_viewer(reveal_ips)) {
        const auto it = p.find("txpool_size");   // end() for a non-object too
        if (it == p.end() || !it->is_number())
            continue;
        result[p.value("address", "")] = *it;
    }
    return result;
}

nlohmann::json MiningInterface::rest_peer_list(bool reveal_ips)
{
    return peer_info_for_viewer(reveal_ips);
}

nlohmann::json MiningInterface::rest_pings(bool reveal_ips)
{
    nlohmann::json result = nlohmann::json::object();
    if (m_peer_info_fn) {
        auto peers = peer_info_for_viewer(reveal_ips);
        for (const auto& p : peers)
            result[p.value("address", "")] = p.value("ping_ms", 0.0);
    }
    return result;
}

nlohmann::json MiningInterface::rest_stale_rates()
{
    nlohmann::json result = nlohmann::json::object();
    result["good"] = 0.0;
    result["orphan"] = 0.0;
    result["dead"] = 0.0;
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        uint64_t total = sc.value("total_shares", uint64_t(0));
        if (total > 0) {
            // If stale counts available, compute proportions
            uint64_t orphan = sc.value("orphan_shares", uint64_t(0));
            uint64_t dead = sc.value("dead_shares", uint64_t(0));
            uint64_t good = total - orphan - dead;
            result["good"] = static_cast<double>(good) / static_cast<double>(total);
            result["orphan"] = static_cast<double>(orphan) / static_cast<double>(total);
            result["dead"] = static_cast<double>(dead) / static_cast<double>(total);
        }
    }
    return result;
}

// The public IP from ifconfig.me ("" when none): blocking, on the probe's thread.
static std::string fetch_public_ip()
{
    // Bounded: a response over 16 KiB or not complete by core::kHttpGetDeadline
    // is dropped; A records only. A failure throws, so the probe logs it.
    const std::string req =
        "GET /ip HTTP/1.0\r\n"
        "Host: ifconfig.me\r\n"
        "User-Agent: curl/8.0\r\n"
        "Accept: text/plain\r\n"
        "Connection: close\r\n\r\n";
    const auto fetched = core::http_get_bounded("ifconfig.me", 80, req, 16 * 1024,
                                                core::kHttpGetDeadline, /*ipv4_only=*/true);
    if (!fetched.ok)
        throw std::runtime_error(fetched.error);
    const std::string& response = fetched.response;

    auto body_pos = response.find("\r\n\r\n");
    if (body_pos == std::string::npos)
        return {};
    std::string ip = response.substr(body_pos + 4);
    // Trim whitespace
    while (!ip.empty() && (ip.back() == '\n' || ip.back() == '\r'
           || ip.back() == ' '))
        ip.pop_back();
    if (ip.find('.') == std::string::npos)
        return {};
    return ip;
}

// An IPv4 or IPv6 address literal (not a host name).
static bool is_address_literal(const std::string& s)
{
    boost::system::error_code ec;
    boost::asio::ip::make_address(s, ec);
    return !s.empty() && !ec;
}

// A configured value that is shown as it is: an address other than 0.0.0.0.
static bool is_configured_address(const std::string& s)
{
    return s != "0.0.0.0" && is_address_literal(s);
}

std::string MiningInterface::resolve_host_address(const std::string& host)
{
    if (host.empty())
        return {};
    boost::asio::io_context tmp_ioc;
    boost::asio::ip::tcp::resolver resolver(tmp_ioc);
    boost::system::error_code ec;
    // No AI_ADDRCONFIG: a name is resolved whatever interfaces are up.
    const auto results = resolver.resolve(host, "0",
        boost::asio::ip::resolver_base::flags(), ec);
    if (ec)
        return {};
    std::vector<boost::asio::ip::address> addrs;
    for (const auto& entry : results)
        addrs.push_back(entry.endpoint().address());
    return pick_host_address(addrs);
}

std::string MiningInterface::pick_host_address(const std::vector<boost::asio::ip::address>& addrs)
{
    for (const auto& addr : addrs)
        if (addr.is_v4())
            return addr.to_string();
    return addrs.empty() ? std::string() : addrs.front().to_string();
}

void MiningInterface::set_external_ip_probe(std::function<std::string()> fetch)
{
    m_ip_probe_fetch = std::move(fetch);
}

void MiningInterface::set_external_host_resolver(std::function<std::string(const std::string&)> resolve)
{
    m_ip_host_resolver = std::move(resolve);
}

std::string MiningInterface::external_ip() const
{
    if (is_configured_address(m_external_ip))
        return m_external_ip;
    std::lock_guard<std::mutex> lk(m_ip_probe->m);
    return m_ip_probe->ip.empty() ? "0.0.0.0" : m_ip_probe->ip;
}

std::string MiningInterface::external_ip_state() const
{
    if (is_configured_address(m_external_ip))
        return "ok";
    std::lock_guard<std::mutex> lk(m_ip_probe->m);
    if (!m_ip_probe->ip.empty())
        return "ok";
    if (!m_ip_probe->started)
        return "offline";
    return m_ip_probe->finished ? "failed" : "pending";
}

std::string MiningInterface::external_host() const
{
    if (m_external_ip.empty() || is_address_literal(m_external_ip))
        return {};
    return m_external_ip;
}

void MiningInterface::auto_detect_external_info()
{
    // A configured address: nothing to find. A configured host name: its
    // address, never the probe's. Nothing configured: the public-IP probe.
    // The thread is detached (the lookup can block without end) and holds
    // the probe's state, never this object: from stop_background() on it
    // writes and logs nothing.
    if (is_configured_address(m_external_ip))
        return;
    auto probe = m_ip_probe;
    const std::string host = external_host();
    std::function<std::string()> lookup;
    if (!host.empty()) {
        auto resolve = m_ip_host_resolver
            ? m_ip_host_resolver
            : std::function<std::string(const std::string&)>(resolve_host_address);
        lookup = [resolve, host] { return resolve(host); };
    } else {
        lookup = m_ip_probe_fetch ? m_ip_probe_fetch : std::function<std::string()>(fetch_public_ip);
    }
    {
        std::lock_guard<std::mutex> lk(probe->m);
        probe->started = true;
    }
    std::thread([probe, lookup, host]() {
        std::string ip, failure;
        try {
            ip = lookup();
        } catch (const std::exception& e) {
            failure = e.what();
        }
        if (host.empty() && !ip.empty()) {
            // The probe's answer is kept only when it is an IPv4 address.
            boost::system::error_code parse_ec;
            const auto addr = boost::asio::ip::make_address(ip, parse_ec);
            if (parse_ec || !addr.is_v4())
                ip.clear();
        }
        std::lock_guard<std::mutex> lk(probe->m);
        if (probe->closed)
            return;
        probe->finished = true;
        if (!ip.empty())
            probe->ip = ip;
        if (!host.empty()) {
            if (!ip.empty())
                LOG_INFO << "[AUTO] External host " << host << " resolves to " << ip;
            else
                LOG_WARNING << "[AUTO] External host " << host << " does not resolve"
                            << (failure.empty() ? std::string() : ": " + failure)
                            << "; external_ip stays 0.0.0.0";
        } else if (!ip.empty()) {
            LOG_INFO << "[AUTO] Public IP detected: " << ip;
        } else {
            LOG_WARNING << "[AUTO] Public IP detection failed: "
                        << (failure.empty() ? std::string("no IPv4 address in the answer") : failure);
        }
    }).detach();

    // Version is set at build time via C2POOL_VERSION from git describe.
    // No runtime GitHub fetch needed (requires HTTPS which we can't do
    // with raw TCP sockets).
}

// D0.2/D0.3 -- truthful per-node topology. Each node in the 6-coin fleet
// (LTC/DOGE/BTC/DGB/DASH/BCH) runs a different coin set + embedded daemons;
// the dashboard must reflect THAT node's REAL shape, auto-detected from live
// state -- never a hardcoded LTC+DOGE shape. Web/diagnostic layer only.
// Embedded ORACLE-SHADOW validator stats (/embedded_oracle). Returns the
// per-block dashd cross-check coverage ledger + objective GRADUATION verdict
// (the safe-to-disable-dashd gate) when the wiring layer feeds the hook;
// otherwise a {mode:disabled} shape. OBSERVE-only reporting.
nlohmann::json MiningInterface::rest_embedded_oracle()
{
    if (m_embedded_oracle_fn) {
        auto j = m_embedded_oracle_fn();
        if (!j.is_null())
            return j;
    }
    return nlohmann::json{{"mode", "disabled"},
        {"note", "embedded-oracle-shadow not wired on this node"}};
}

nlohmann::json MiningInterface::rest_embedded_template()
{
    if (m_embedded_template_fn) {
        auto j = m_embedded_template_fn();
        if (!j.is_null())
            return j;
    }
    return nlohmann::json{{"state", "unavailable"},
        {"note", "embedded-template endpoint not wired on this node"}};
}

nlohmann::json MiningInterface::rest_mempool_entry(const std::string& txid_hex)
{
    // A txid is 64 hex digits; anything else never reaches the coin target.
    const bool well_formed = txid_hex.size() == 64
        && std::all_of(txid_hex.begin(), txid_hex.end(),
                       [](unsigned char c) { return std::isxdigit(c) != 0; });
    if (!well_formed)
        return nlohmann::json{{"error", "txid must be 64 hex digits"}, {"http_status", 400}};
    if (!m_mempool_entry_fn)
        return nlohmann::json{{"error", "mempool-entry-not-wired"}, {"http_status", 404}};
    nlohmann::json j;
    try {
        j = m_mempool_entry_fn(txid_hex);   // producer thread, bounded wait
    } catch (const std::exception&) {
        j = nullptr;                        // producer busy past PRODUCER_DISPATCH_TIMEOUT
    }
    if (j.is_null())
        return nlohmann::json{{"error", "mempool-entry-unavailable"}, {"http_status", 503}};
    return j;
}

nlohmann::json MiningInterface::rest_config()
{
    // Control-plane M1 (SAFE): read-only resolved LAUNCH config. The fn reads
    // the immutable published snapshot (config_endpoint::resolved_config_json).
    if (m_config_fn) {
        auto j = m_config_fn();
        if (!j.is_null())
            return j;
    }
    return nlohmann::json{{"error", "config endpoint not wired"}};
}

nlohmann::json MiningInterface::rest_config_schema()
{
    // Control-plane M1 (SAFE): read-only param-catalog schema (compiled
    // constants; feeds qt form generation in M2).
    if (m_config_schema_fn) {
        auto j = m_config_schema_fn();
        if (!j.is_null())
            return j;
    }
    return nlohmann::json{{"error", "config schema endpoint not wired"}};
}

nlohmann::json MiningInterface::rest_config_apply(const std::string& body)
{
    // Slice A (#157): route the POST body through the installed gated-apply fn
    // (control token + two-phase money nonce + AddressValidator + tripwire).
    // Unwired => the caller (http_session) never reaches here; it answers 503.
    if (m_config_apply_fn) {
        auto j = m_config_apply_fn(body);
        if (!j.is_null())
            return j;
    }
    return nlohmann::json{{"armed", false},
        {"error", "config-apply not armed; runtime mutation is operator-gated"},
        {"http_status", 503}};
}

nlohmann::json MiningInterface::rest_tx_inject_submit(const std::string& body)
{
    // Slice B (#157): route the POST body through the installed submit fn, which
    // (in main_dash) deserializes the raw tx and calls the armed
    // NodeCoinState::submit_inject on the node io_context (via thread_safe_wrap,
    // so the IO-confined inject state is never touched from the WEB thread).
    // Unwired => the caller (http_session) answers 503 before reaching here.
    if (m_tx_inject_submit_fn) {
        auto j = m_tx_inject_submit_fn(body);
        if (!j.is_null())
            return j;
    }
    return nlohmann::json{{"armed", false},
        {"error", "tx-inject submit not wired"},
        {"http_status", 503}};
}

nlohmann::json MiningInterface::rest_tx_inject_validate(const std::string& body)
{
    // N3: the installed fn runs NodeCoinState::validate_inject on the node
    // io_context (thread_safe_wrap), like the submit; nothing is admitted.
    if (m_tx_inject_validate_fn) {
        auto j = m_tx_inject_validate_fn(body);
        if (!j.is_null())
            return j;
    }
    return nlohmann::json{{"ok", false},
        {"error", "tx-inject validate not wired"},
        {"http_status", 503}};
}

// ── GET /api/utxo/scan: the dedicated scan thread ─────────────────────────────

void MiningInterface::set_utxo_scan_fn(utxo_scan_fn_t fn)
{
    std::lock_guard<std::mutex> lk(m_utxo_scan_mu);
    if (m_utxo_scan_stopping)
        return;
    m_utxo_scan_fn = std::move(fn);
    if (m_utxo_scan_fn && !m_utxo_scan_thread.joinable())
        m_utxo_scan_thread = std::thread([this] { utxo_scan_worker(); });
}

bool MiningInterface::has_utxo_scan_fn() const
{
    std::lock_guard<std::mutex> lk(m_utxo_scan_mu);
    return static_cast<bool>(m_utxo_scan_fn) && !m_utxo_scan_stopping;
}

void MiningInterface::set_utxo_scan_timeout(std::chrono::milliseconds t)
{
    std::lock_guard<std::mutex> lk(m_utxo_scan_mu);
    m_utxo_scan_timeout = t;
}

void MiningInterface::utxo_scan_worker()
{
    std::unique_lock<std::mutex> lk(m_utxo_scan_mu);
    for (;;) {
        m_utxo_scan_cv.wait(lk, [this] { return m_utxo_scan_stopping || m_utxo_scan_job.has_value(); });
        if (!m_utxo_scan_job)
            return;   // stopping, nothing queued
        UtxoScanJob job = std::move(*m_utxo_scan_job);
        m_utxo_scan_job.reset();
        const utxo_scan_fn_t fn = m_utxo_scan_fn;
        lk.unlock();
        nlohmann::json j;
        try {
            j = fn ? fn(job.query, m_utxo_scan_cancel)
                   : nlohmann::json{{"ok", false}, {"error", "utxo-scan-not-wired"}, {"http_status", 404}};
        } catch (const std::exception& e) {
            LOG_WARNING << "[utxo-scan] scan failed: " << e.what();
            j = {{"ok", false}, {"error", "utxo-scan-failed"}, {"detail", e.what()}, {"http_status", 500}};
        } catch (...) {
            j = {{"ok", false}, {"error", "utxo-scan-failed"}, {"http_status", 500}};
        }
        lk.lock();
        m_utxo_scan_busy = false;   // before the answer: a caller that has it may scan again
        lk.unlock();
        job.done->set_value(std::move(j));
        lk.lock();
    }
}

nlohmann::json MiningInterface::rest_utxo_scan(const std::string& query)
{
    using Clock = std::chrono::steady_clock;
    std::future<nlohmann::json> fut;
    std::optional<Clock::time_point> prev_start;
    Clock::time_point start;
    std::chrono::milliseconds timeout;
    {
        std::lock_guard<std::mutex> lk(m_utxo_scan_mu);
        if (!m_utxo_scan_fn || m_utxo_scan_stopping)
            return {{"ok", false}, {"error", "utxo-scan-not-wired"}, {"http_status", 404}};
        if (m_utxo_scan_busy)
            return {{"ok", false}, {"error", "utxo-scan-busy"},
                    {"detail", "one scan at a time"}, {"http_status", 409}};
        start = Clock::now();
        if (m_utxo_scan_last_start && start - *m_utxo_scan_last_start < kUtxoScanMinInterval) {
            const auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(
                kUtxoScanMinInterval - (start - *m_utxo_scan_last_start));
            return {{"ok", false}, {"error", "utxo-scan-rate"},
                    {"detail", "one scan per " + std::to_string(kUtxoScanMinInterval.count()) + " s"},
                    {"retry_after_ms", wait.count()}, {"http_status", 429}};
        }
        prev_start = m_utxo_scan_last_start;
        m_utxo_scan_last_start = start;
        m_utxo_scan_busy = true;
        auto done = std::make_shared<std::promise<nlohmann::json>>();
        fut = done->get_future();
        m_utxo_scan_job = UtxoScanJob{query, std::move(done)};
        timeout = m_utxo_scan_timeout;
    }
    m_utxo_scan_cv.notify_one();
    if (fut.wait_for(timeout) != std::future_status::ready)
        return {{"ok", false}, {"error", "utxo-scan-timeout"},
                {"detail", "the scan did not finish in time; it still runs and its result is dropped"},
                {"http_status", 504}};
    nlohmann::json j = fut.get();
    if (!j.is_object() || !j.contains("scanned")) {
        // Refused before the pass: the interval stays free.
        std::lock_guard<std::mutex> lk(m_utxo_scan_mu);
        if (m_utxo_scan_last_start == start)
            m_utxo_scan_last_start = prev_start;
    }
    return j;
}

void MiningInterface::stop_utxo_scan()
{
    {
        std::lock_guard<std::mutex> lk(m_utxo_scan_mu);
        m_utxo_scan_stopping = true;
    }
    m_utxo_scan_cancel.store(true);
    m_utxo_scan_cv.notify_all();
    if (m_utxo_scan_thread.joinable() && m_utxo_scan_thread.get_id() != std::this_thread::get_id())
        m_utxo_scan_thread.join();
}

nlohmann::json MiningInterface::rest_node_topology()
{
    // D0.3 seam: prefer the per-coin StatsProvider hook when the wiring layer
    // feeds one (richer -- per-coin synced flag + hashrate). Falls back to the
    // D0.2 auto-detect below when unset, so the endpoint is always truthful.
    if (m_node_topology_fn) {
        auto t = m_node_topology_fn();
        if (!t.is_null()) {
            // Normalize a flat single-coin emit ({"coin": ...} with no coins
            // array -- the BTC/BCH lane shape) into the {coins:[...]} wrapper
            // the dashboard's renderNodeTopology() requires; a flat emit was
            // previously invisible to the card. Display-shape only.
            if (!t.contains("coins") && t.contains("coin")) {
                nlohmann::json wrapped = nlohmann::json::object();
                wrapped["node_symbol"]   = t.value("coin", std::string{});
                wrapped["auto_detected"] = false;
                if (!t.contains("primary")) t["primary"] = true;
                wrapped["coins"] = nlohmann::json::array({std::move(t)});
                t = std::move(wrapped);
            }
            // Enrich the primary coin row with the embedded header-sync
            // provider fields (header_height/target_height/sync_percent/
            // synced) when the lane's topology emit does not already carry
            // them -- the same coin-generic source /broadcaster_status uses.
            // Additive: rows that already publish header_height (DASH) are
            // untouched, and with no provider nothing is fabricated.
            if (m_coin_sync_status_fn && t.contains("coins") && t["coins"].is_array()) {
                nlohmann::json sync = nlohmann::json::object();
                augment_with_coin_sync_status(sync);
                if (sync.value("target_height", 0ull) > 0) {
                    for (auto& c : t["coins"]) {
                        if (!c.is_object() || c.contains("header_height")) continue;
                        // The provider describes the node's PRIMARY coin chain.
                        if (!c.value("primary", false) && t["coins"].size() > 1) continue;
                        c["header_height"] = sync["header_height"];
                        c["target_height"] = sync["target_height"];
                        c["sync_percent"]  = sync["sync_percent"];
                        if (!c.contains("synced")) c["synced"] = sync["synced"];
                    }
                }
            }
            return t;
        }
    }

    auto upper = [](std::string str) {
        for (auto& ch : str)
            if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 32);
        return str;
    };

    // This node's own chain. node_symbol() falls back to the config-driven
    // coin label for chains with no Blockchain enum entry (BCH / NMC-aux),
    // so a node never advertises a blank primary symbol.
    std::string primary = node_symbol();

    // Primary coin's REAL current block height from the embedded daemon's cached
    // template -- the same source rest_local_stats uses. Lets the auto-detect
    // fallback emit "height" (tip) so the topology card shows the primary tip even
    // when no per-coin StatsProvider hook is wired. A truthful embedded-daemon
    // "synced" flag is intentionally NOT emitted in this fallback: the only
    // authoritative source is the per-coin StatsProvider hook (m_node_topology_fn),
    // which reads the embedded daemon's own getblockchaininfo. The
    // explorer_chaininfo_fn reports c2pool SHARECHAIN height -- a different thing --
    // so deriving synced from it would lie. Omit rather than guess.
    uint64_t primary_height = 0;
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (!m_cached_template.is_null() && m_cached_template.contains("height"))
            primary_height = m_cached_template["height"].get<uint64_t>();
    }
    // Coin targets (c2pool-dash) leave m_cached_template empty; use the live
    // template summary's height instead.
    if (primary_height == 0 && m_coin_work_fn) {
        auto cw = m_coin_work_fn();
        if (cw.valid) primary_height = cw.height;
    }

    nlohmann::json coins = nlohmann::json::array();
    auto has_coin = [&](const std::string& sym) {
        for (const auto& c : coins)
            if (c.value("coin", std::string{}) == sym) return true;
        return false;
    };
    auto add_coin = [&](const std::string& sym, bool is_primary, int peers) {
        if (sym.empty() || has_coin(sym)) return;
        nlohmann::json entry = nlohmann::json::object();
        entry["coin"]    = sym;
        entry["primary"] = is_primary;
        entry["peers"]   = peers;
        if (is_primary) {
            // Real embedded/RPC flags for this node's own daemon. Coin targets
            // with an external NodeRPC arm (c2pool-dash) set m_coin_rpc_available.
            entry["embedded"] = embedded_display();
            entry["has_rpc"]  = (m_coin_node && m_coin_node->has_rpc())
                                || m_coin_rpc_available.load(std::memory_order_relaxed);
            // Truthful tip from the embedded daemon's cached template (front-end
            // renders it only when > 0, so omit a meaningless 0).
            if (primary_height > 0)
                entry["height"] = primary_height;
        }
        coins.push_back(std::move(entry));
    };

    // Auto-detect the embedded/aux coin set from the live coin-peer map keys
    // (e.g. an LTC node also runs embedded DOGE) -- the node's REAL shape, not
    // a baked-in assumption.
    nlohmann::json peer_map = m_coin_peers_fn ? m_coin_peers_fn()
                                              : nlohmann::json::object();
    if (peer_map.is_object()) {
        for (auto it = peer_map.begin(); it != peer_map.end(); ++it) {
            std::string sym = upper(it.key());
            int peers = it.value().is_array()
                          ? static_cast<int>(it.value().size()) : 0;
            add_coin(sym, sym == primary, peers);
        }
    }
    // Guarantee the primary chain is always present even if absent from the map.
    add_coin(primary, true, 0);

    nlohmann::json result = nlohmann::json::object();
    result["node_symbol"]   = primary;
    result["auto_detected"] = true;
    result["coins"]         = coins;
    return result;
}

nlohmann::json MiningInterface::rest_node_info()
{
    nlohmann::json result = nlohmann::json::object();
    result["version"] = m_pool_version;
    result["external_ip"] = external_ip();
    result["external_ip_state"] = external_ip_state();
    // --external-ip given as a host name: the name, beside its address.
    if (const std::string host = external_host(); !host.empty())
        result["external_host"] = host;
    result["worker_port"] = m_worker_port;
    result["p2p_port"] = m_p2p_port;

    // Identity resolves label-FIRST, mirroring rest_web_currency_info's
    // precedence. This matters for coins that deliberately share a Blockchain
    // enum value with another chain: BCH runs on Blockchain::BITCOIN +
    // set_coin_label("BCH"), so an enum switch alone would advertise
    // bitcoin/BTC on a Bitcoin-Cash pool. The enum-native coins each set a coin
    // label equal to their enum symbol (LTC/BTC/DOGE/DASH/DGB), so resolving
    // through the label yields byte-identical output for them — zero regression
    // — while BCH now correctly reports bitcoincash/BCH and any future
    // label-keyed coin (e.g. an NMC-primary deployment) resolves through the
    // same registry row. Network names come from the coin registry; an unknown
    // label falls back to its own lowercased form (honesty: never fabricated).
    std::string sym = m_coin_label;
    for (auto& c : sym) if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 32);
    if (sym.empty()) sym = node_symbol();   // enum fallback when no label set
    if (!sym.empty()) {
        result["symbol"] = sym;
        const auto* d = core::coin_descriptor(sym);
        std::string net;
        if (d) {
            net = d->chain_name;
        } else {
            net = sym;
            for (auto& c : net) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
        }
        result["network"] = m_testnet ? (net + "_testnet") : net;
    }
    return result;
}

nlohmann::json MiningInterface::rest_luck_stats()
{
    return rest_luck_stats_at(static_cast<double>(std::time(nullptr)));
}

nlohmann::json MiningInterface::rest_luck_stats_at(double now)
{
    nlohmann::json result = nlohmann::json::object();
    std::lock_guard<std::mutex> lock(m_blocks_mutex);
    // One pass: the rows' derived fields and the pool luck, from one set of
    // rounds.
    PoolLuck pl;
    derive_found_block_luck_locked(&pl, now);

    // THIS chain's blocks only (the /recent_blocks rule). A merged (aux) row
    // has its own chain's rounds and difficulty and is served, with its luck,
    // on /recent_merged_blocks. The open round runs from the newest
    // MAIN-CHAIN parent block by time -- never from the highest-height row
    // (on an LTC finder that is any DOGE row), never from an orphan.
    bool any_primary = false;
    nlohmann::json blocks = nlohmann::json::array();
    for (const auto& b : m_found_blocks) {
        if (!is_primary_found_block(b)) continue;
        any_primary = true;
        // null = no luck could be computed (an input cannot be had), so the
        // trend SKIPS the point instead of plotting a fabricated 0 %.
        blocks.push_back({{"ts", b.ts}, {"hash", b.hash},
                          {"luck", b.luck > 0.0 ? nlohmann::json(b.luck)
                                                : nlohmann::json(nullptr)},
                          {"effort", b.effort > 0.0 ? nlohmann::json(b.effort)
                                                    : nlohmann::json(nullptr)},
                          // false: the row ends no round and is not a block
                          // found (orphaned, stale, or a pending row the
                          // chain demonstrably does not hold).
                          {"main_chain", b.luck_main_chain},
                          // What a period counts of this row (see
                          // /recent_blocks rows): the same pair the periods
                          // below are sums of.
                          {"effort_covered", b.effort_covered > 0.0
                                                 ? nlohmann::json(b.effort_covered)
                                                 : nlohmann::json(nullptr)},
                          {"measured", b.luck_measured}});
    }
    result["luck_available"] = any_primary;
    result["blocks"] = blocks;

    auto num = [](bool has, double v) {
        return has ? nlohmann::json(v) : nlohmann::json(nullptr);
    };

    // The round in progress. effort is the number of blocks the pool has
    // expected to find since the last main-chain block (integrated over the
    // rate history; 1.0 = the round has run its expected length);
    // expected_time is the expected time to a block at the live gross pool
    // rate and network difficulty.
    nlohmann::json round = nullptr;
    if (pl.any && pl.open.since >= 0) {
        const bool has_effort = pl.open.effort > 0.0;
        round = {
            {"elapsed", pl.open.elapsed},
            {"expected_time", num(pl.open.expected_time > 0.0, pl.open.expected_time)},
            {"effort", num(has_effort, pl.open.effort)},
            // What the periods count of the open round: the integral over the
            // time the rate history covers, not scaled up to the whole round
            // (the single-sample effort when no history covers it).
            {"effort_covered", num(has_effort,
                 pl.open.method == core::luck::EffortMethod::integrated
                     ? pl.open.covered_effort : pl.open.effort)},
            {"since_block_hash", pl.since_block_hash},
            {"effort_method", has_effort
                 ? nlohmann::json(core::luck::effort_method_name(pl.open.method))
                 : nlohmann::json(nullptr)},
            {"history_coverage", has_effort ? nlohmann::json(pl.open.coverage)
                                            : nlohmann::json(nullptr)},
        };
    }
    result["current_round"] = round;

    // DEPRECATED, kept for pages that predate current_round: the open
    // round's luck so far, 100 / current_round.effort. It starts in the
    // thousands of percent and falls through 100 at the expected time.
    result["current_luck_trend"] =
        (pl.any && pl.open.effort > 0.0 && pl.open.elapsed > 1.0)
            ? nlohmann::json(100.0 / pl.open.effort) : nlohmann::json(nullptr);

    // Period luck: blocks found over blocks expected in the window, with the
    // exact Poisson 95 % interval. blocks_expected is the effort of the
    // window's rounds (each clipped to the window), the open round included
    // -- over the time the rate history covers: nothing is extrapolated
    // across a gap, and a block found in one is left out with it
    // (k_unmeasured). See core::luck::period_luck.
    auto period = [&num](const core::luck::PeriodLuck& p) {
        return nlohmann::json{
            {"k", p.k},
            {"blocks_expected", num(p.has_luck, p.expected)},
            {"luck", num(p.has_luck, p.luck)},
            {"ci95_low", num(p.has_luck, p.ci_low)},
            {"ci95_high", num(p.has_luck, p.ci_high)},
            {"span_s", p.span},
            // Main-chain blocks in the window left out of k: the round has
            // no effort (an input cannot be had), or the block was found
            // while the rate history was not watching.
            {"k_unmeasured", p.unmeasured},
        };
    };
    result["periods"] = {
        {"1d", period(pl.d1)},
        {"7d", period(pl.d7)},
        {"30d", period(pl.d30)},
        {"90d", period(pl.d90)},
        {"all", period(pl.all)},
    };
    return result;
}

nlohmann::json MiningInterface::rest_stratum_security()
{
    // Honesty over a fake all-clear. There is no stratum DDoS/rate-limit/ban
    // instrumentation reachable from the web layer on this build, and the
    // operator-facing stratum.html security panel expects a rich schema
    // (rate_10s / rate_60s / burst_ratio / banned_*_count / threat_level /
    // limits) that this endpoint never produced. The old body returned fixed
    // zeros under DIFFERENT keys (connections_per_second / potential_ddos /
    // blacklisted_ips), so the panel silently painted "0.0 / normal / 0 banned
    // / Normal" forever -- a security widget that can never go red. That is the
    // founding-charter lie class. Until real stratum security metrics are wired,
    // signal not-instrumented so the page guard (`secData.error`) trips and the
    // panel shows "-" (no data) rather than a fabricated green all-clear.
    nlohmann::json result = nlohmann::json::object();
    result["available"] = false;
    result["error"] = "not_instrumented";
    result["note"] = "stratum security metrics are not instrumented in this build";
    return result;
}

nlohmann::json MiningInterface::rest_miner_stats(const std::string& address)
{
    nlohmann::json result = nlohmann::json::object();
    result["address"] = address;

    // Aggregate from stratum workers matching this address
    double total_hr = 0, dead_hr = 0, diff = 0;
    uint64_t accepted = 0, rejected = 0, stale = 0;
    bool found = false;
    // Rolling submit outcomes (core::stratum::SubmitOutcomeWindow), summed over
    // the sessions that carry one.
    core::stratum::SubmitOutcomeWindow::Counts win;
    uint64_t unknown_job = 0;
    bool has_window = false;
    {
        const auto now = std::chrono::steady_clock::now();
        auto workers = effective_stratum_workers();
        const auto liveness = observe_worker_liveness(workers, now);
        for (const auto& [sid, w] : workers) {
            // Match base address (strip worker suffix)
            std::string base = w.username;
            auto dot = base.find('.');
            if (dot != std::string::npos) base = base.substr(0, dot);
            if (base == address) {
                // Rate: currently submitting sessions only (submitting_miner_rates).
                const auto lv = liveness.find(sid);
                if (lv != liveness.end() && is_submitting(lv->second)) {
                    total_hr += w.hashrate;
                    dead_hr += w.dead_hashrate;
                }
                diff = w.difficulty;  // last seen difficulty
                accepted += w.accepted;
                rejected += w.rejected;
                stale += w.stale;
                found = true;
                if (w.submit_window) {
                    const auto c = w.submit_window->window(now);
                    win.accepted    += c.accepted;
                    win.stale       += c.stale;
                    win.unknown_job += c.unknown_job;
                    unknown_job     += w.submit_window->unknown_job_total();
                    has_window = true;
                }
            }
        }
    }

    result["active"] = found;
    result["hashrate"] = total_hr;
    result["estimated_hashrate"] = false;
    result["dead_hashrate"] = dead_hr;
    result["doa_rate"] = (accepted + stale > 0) ? static_cast<double>(stale) / (accepted + stale) : 0.0;
    result["share_difficulty"] = diff;
    result["time_to_share"] = (total_hr > 0 && diff > 0) ? (diff * 4294967296.0 / total_hr) : 0.0;
    result["current_payout"] = 0.0;
    result["merged_payouts"] = nlohmann::json::array();

    // Global stale proportion
    double global_stale_prop = 0.0;
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        uint64_t total_shares = sc.value("total_shares", uint64_t(0));
        uint64_t orphan_shares = sc.value("orphan_shares", uint64_t(0));
        uint64_t dead_shares = sc.value("dead_shares", uint64_t(0));
        if (total_shares > 0)
            global_stale_prop = static_cast<double>(orphan_shares + dead_shares) / total_shares;
    }
    result["global_stale_prop"] = global_stale_prop;

    // Best difficulty data
    {
        std::lock_guard<std::mutex> lock(m_best_diff_mutex);
        result["best_difficulty_all_time"] = m_best_difficulty.all_time;
        result["best_difficulty_session"] = m_best_difficulty.session;
        result["best_difficulty_round"] = m_best_difficulty.round;
    }

    result["hashrate_periods"] = {
        {"1m", {{"hashrate", total_hr}, {"dead_hashrate", dead_hr}}},
        {"10m", {{"hashrate", total_hr}, {"dead_hashrate", dead_hr}}},
        {"1h", {{"hashrate", total_hr}, {"dead_hashrate", dead_hr}}}
    };

    // Try to get current payout from PPLNS
    auto* pm = m_payout_manager_ptr ? m_payout_manager_ptr : m_payout_manager.get();
    if (pm && pm->has_pplns_data()) {
        uint64_t subsidy = 0;
        {
            std::lock_guard<std::mutex> lock(m_work_mutex);
            if (!m_cached_template.is_null())
                subsidy = m_cached_template.value("coinbasevalue", uint64_t(0));
        }
        if (subsidy > 0) {
            auto outputs = pm->calculate_pplns_outputs(subsidy);
            auto script = address_to_script(address);
            if (!script.empty()) {
                for (const auto& [scr, amt] : outputs) {
                    if (scr == script) {
                        result["current_payout"] = static_cast<double>(amt) / 1e8;
                        result["active"] = true;
                        break;
                    }
                }
            }
        }
    }

    // Network difficulty
    double net_diff = m_network_difficulty.load(std::memory_order_relaxed);
    result["network_difficulty"] = net_diff;
    result["chance_to_find_block"] = (net_diff > 0 && total_hr > 0)
        ? (total_hr / (net_diff * 4294967296.0) * 100.0) : 0.0;
    // Per-worker share-outcome breakdown. The stratum layer tracks three
    // counters (accepted / rejected / stale); map them onto the wire fields
    // using this codebase's own stale_info enum (253=orphan, 254=doa):
    //   - stale    = job template expired at submit -> ORPHAN (stale_info 253)
    //   - rejected = low-diff / invalid submission  -> never counted as a share
    // There is no per-worker daemon-DOA *share* counter; DOA is surfaced as
    // dead_hashrate instead, so doa_shares is honestly 0 here rather than a
    // copy of the stale counter (the prior code reported doa=stale, orphan=0).
    result["total_shares"] = accepted + stale;
    result["unstale_shares"] = accepted;
    result["dead_shares"] = stale;            // dead = orphan + doa; only orphans counted per-worker
    result["orphan_shares"] = stale;          // stale-template shares are orphans
    result["doa_shares"] = 0;                 // no per-worker DOA share counter (see dead_hashrate)
    result["rejected_shares"] = rejected;     // invalid/low-diff submissions, never counted as shares

    // doa_rate and the share counts above are cumulative since connect and
    // count every submit whose job was not active, including the burst of
    // results rigs flush after a node restart for jobs the previous process
    // issued. The fields below cover only the last window_seconds and keep
    // those unknown-job submits out of the rate; the miner page headline
    // reads doa_rate_window. Only emitted when the sessions carry a window
    // (otherwise absent, and the page falls back to doa_rate).
    if (has_window) {
        result["window_seconds"] = core::stratum::SubmitOutcomeWindow::kWindowSeconds;
        result["window_accepted_shares"] = win.accepted;
        result["window_dead_shares"] = win.stale;             // job issued on this connection, since expired
        result["window_unknown_job_shares"] = win.unknown_job; // job id never issued on this connection
        result["doa_rate_window"] = (win.accepted + win.stale > 0)
            ? static_cast<double>(win.stale) / (win.accepted + win.stale) : 0.0;
        result["unknown_job_shares"] = unknown_job;           // since connect; included in dead_shares
    }

    return result;
}

/*static*/
nlohmann::json MiningInterface::best_share_leg_json(double difficulty, double at_share,
                                                    double live)
{
    const bool known = at_share > 0.0;
    const double basis = known ? at_share : live;
    nlohmann::json e;
    e["difficulty"] = difficulty;
    e["network_difficulty_at_share"] = known ? at_share : 0.0;
    e["pct_of_block"] = (basis > 0.0) ? (difficulty / basis * 100.0) : 0.0;
    e["pct_basis"] = known ? "at_share" : "current";
    return e;
}

double MiningInterface::merged_network_difficulty_now(std::string* symbol) const
{
    if (!m_mm_manager || !m_mm_manager->has_chains()) return 0.0;
    const auto chain_infos = m_mm_manager->get_chain_infos();
    if (chain_infos.empty()) return 0.0;
    if (symbol && !chain_infos.front().symbol.empty())
        *symbol = chain_infos.front().symbol;
    return chain_infos.front().difficulty;
}

nlohmann::json MiningInterface::rest_best_share()
{
    nlohmann::json result = nlohmann::json::object();

    double net_diff = m_network_difficulty.load(std::memory_order_relaxed);
    result["network_difficulty"] = net_diff;

    // Read under the lock: the stratum handlers (io thread) raise the merged
    // legs while this runs on the HTTP thread.
    double merged_all_time_seen = 0.0;
    {
        std::lock_guard<std::mutex> lock(m_best_diff_mutex);
        auto now_ts = static_cast<uint64_t>(std::time(nullptr));
        merged_all_time_seen = m_best_difficulty.merged_all_time;

        // Honest-absent: until a real record share is seen, best-share
        // difficulty reads 0. We deliberately do NOT substitute the sharechain
        // AVERAGE here (#945) -- an average is not a record, yet the card labels
        // this a "Best Share" / "record", so the average masqueraded as the
        // all-time/round best. The window average legitimately surfaces on its
        // own below as median_pct; has_best_share lets the card render
        // honest-absent instead of a fake average-as-record value.
        double best_all = m_best_difficulty.all_time;
        double best_sess = m_best_difficulty.session;
        double best_round = m_best_difficulty.round;

        // pct_of_block is against the network difficulty in effect when the
        // record's hash was found (network_difficulty_at_share); the live
        // network_difficulty above only when that is unknown (pct_basis).
        auto make_entry = [&](double diff, double at_share, const std::string& miner,
                              uint64_t ts, const std::string& hash) {
            auto e = best_share_leg_json(diff, at_share, net_diff);
            e["miner"] = miner;
            e["timestamp"] = ts;
            e["hash"] = hash;   // pow-hash of the record share (empty until wired)
            return e;
        };

        result["all_time"] = make_entry(best_all, m_best_difficulty.all_time_net_diff,
            m_best_difficulty.all_time_miner, m_best_difficulty.all_time_ts,
            m_best_difficulty.all_time_hash);
        auto session = make_entry(best_sess, m_best_difficulty.session_net_diff,
            m_best_difficulty.session_miner, m_best_difficulty.session_ts,
            m_best_difficulty.session_hash);
        session["started"] = m_start_time.time_since_epoch().count() / 1000000000ULL;
        result["session"] = session;
        auto round = make_entry(best_round, m_best_difficulty.round_net_diff,
            m_best_difficulty.miner, m_best_difficulty.timestamp,
            m_best_difficulty.hash);
        round["started"] = m_best_difficulty.round_start;
        result["round"] = round;

        // A real record was recorded iff the all-time best difficulty is > 0.
        // The card gates on this so it never presents a 0 (or, pre-#945, a
        // sharechain average) as a "best share" record.
        result["has_best_share"] = (best_all > 0.0);
    }

    // ── Merged (aux) chain best share stats - symbol from the real aux chain, never hardcoded ──
    std::string merged_symbol;  // empty until sourced from the live aux chain
    const double merged_net_diff = merged_network_difficulty_now(&merged_symbol);

    if (merged_net_diff > 0 || merged_all_time_seen > 0) {
        std::lock_guard<std::mutex> lock(m_best_diff_mutex);
        auto all_time = best_share_leg_json(m_best_difficulty.merged_all_time,
            m_best_difficulty.merged_all_time_net_diff, merged_net_diff);
        all_time["miner"] = m_best_difficulty.merged_all_time_miner;
        all_time["timestamp"] = m_best_difficulty.merged_all_time_ts;
        auto round = best_share_leg_json(m_best_difficulty.merged_round,
            m_best_difficulty.merged_round_net_diff, merged_net_diff);
        round["miner"] = m_best_difficulty.merged_round_miner;
        round["timestamp"] = m_best_difficulty.merged_round_ts;
        round["started"] = m_best_difficulty.merged_round_start;
        result["merged"] = {
            {"network_difficulty", merged_net_diff},
            {"symbol", merged_symbol},
            {"all_time", std::move(all_time)},
            {"round", std::move(round)}
        };
    }

    // ── Median share % (p2pool web.py: median of the window's share targets) ──
    // median_difficulty is published by coins whose stats fn walks the window
    // (LTC); others fall back to the window average.
    double window_diff = 0.0;
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        window_diff = sc.value("median_difficulty", 0.0);
        if (!(window_diff > 0.0))
            window_diff = sc.value("average_difficulty", 0.0);
    }
    result["median_pct"] = (window_diff > 0 && net_diff > 0)
        ? window_diff / net_diff * 100.0 : 0.0;
    // Merged median (same share difficulties, different network target)
    if (result.contains("merged") && window_diff > 0 && merged_net_diff > 0)
        result["median_merged_pct"] = window_diff / merged_net_diff * 100.0;

    return result;
}

namespace {
// The script an address pays, for comparing two spellings of one payee: LTC
// P2SH as 3... or M..., testnet 2... or Q..., an all-uppercase bech32 (BIP173
// allows it). {} when the address does not decode.
std::vector<unsigned char> payee_script(const std::string& address)
{
    if (address.empty()) return {};
    auto script = core::address_to_script(address);
    if (script.empty()) {
        std::string lower = address;
        for (auto& c : lower)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (lower != address) script = core::address_to_script(lower);
    }
    return script;
}

// The 20-byte hash a P2PKH, P2WPKH or P2SH script pays to; nullptr otherwise.
const unsigned char* script_hash160(const std::vector<unsigned char>& s)
{
    if (s.size() == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14
        && s[23] == 0x88 && s[24] == 0xac)
        return s.data() + 3;
    if (s.size() == 22 && s[0] == 0x00 && s[1] == 0x14)
        return s.data() + 2;
    if (s.size() == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87)
        return s.data() + 2;
    return nullptr;
}
} // namespace

bool MiningInterface::found_block_miner_pays(const std::string& stored,
                                             const std::string& address)
{
    if (address.empty()) return true;
    const std::string shown = found_block_miner_display(stored);
    if (!shown.empty()) {
        if (shown == address) return true;
        const auto want = payee_script(address);
        return !want.empty() && payee_script(shown) == want;
    }
    // A pre-fix v36 row: the share's pubkey hash as uint160::GetHex, i.e. the
    // 20 script bytes in reverse order, with no script type.
    if (stored.size() != 40) return false;
    const auto want = payee_script(address);
    const unsigned char* h = script_hash160(want);
    if (!h) return false;
    static const char* kHex = "0123456789abcdef";
    const auto lc = [](char c) {
        return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    };
    for (size_t i = 0; i < 20; ++i) {
        const unsigned char byte = h[19 - i];
        if (lc(stored[2 * i]) != kHex[byte >> 4] || lc(stored[2 * i + 1]) != kHex[byte & 0x0f])
            return false;
    }
    return true;
}

nlohmann::json MiningInterface::rest_miner_payouts(const std::string& address)
{
    nlohmann::json result = nlohmann::json::object();
    result["address"] = address;
    result["current_payout"] = 0.0;
    result["blocks_found"] = 0;
    result["total_estimated_rewards"] = 0.0;
    result["confirmed_rewards"] = 0.0;
    result["maturing_rewards"] = 0.0;
    result["blocks"] = nlohmann::json::array();

    // Get current payout from PPLNS
    auto* pm = m_payout_manager_ptr ? m_payout_manager_ptr : m_payout_manager.get();
    if (pm && pm->has_pplns_data()) {
        uint64_t subsidy = 0;
        {
            std::lock_guard<std::mutex> lock(m_work_mutex);
            if (!m_cached_template.is_null())
                subsidy = m_cached_template.value("coinbasevalue", uint64_t(0));
        }
        if (subsidy > 0) {
            auto outputs = pm->calculate_pplns_outputs(subsidy);
            auto script = address_to_script(address);
            if (!script.empty()) {
                for (const auto& [scr, amt] : outputs) {
                    if (scr == script) {
                        result["current_payout"] = static_cast<double>(amt) / 1e8;
                        break;
                    }
                }
            }
        }
    }

    // Populate from found blocks history
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        static const char* status_str[] = {"pending", "confirmed", "orphaned", "stale"};
        nlohmann::json blocks_arr = nlohmann::json::array();
        int blocks_found = 0;
        double confirmed_rewards = 0, maturing_rewards = 0;
        // The coin's own block explorer (the /recent_blocks prefix); none
        // known -> explorer_url null.
        const std::string explorer_prefix = block_explorer_prefix();

        // One payee, however the address is spelled: compared by the script
        // it pays (found_block_miner_pays; a pre-fix raw-hex row by the hash
        // it holds).
        for (const auto& b : m_found_blocks) {
            // Parent-chain blocks only: a merged (DOGE) row counted as a block
            // this miner found, added its aux reward to the parent-coin totals
            // and linked its aux hash through the parent explorer.
            if (!is_primary_found_block(b)) continue;
            // The miner the row is shown under (an unknown one: the donation
            // address), or a pre-fix pubkey-hash row's own payee.
            if (found_block_miner_pays(found_block_row_miner(b.miner), address)
                || found_block_miner_pays(b.miner, address)) {
                ++blocks_found;
                double payout_estimate = b.subsidy > 0 ? static_cast<double>(b.subsidy) / 1e8 : 0;
                if (b.status == BlockStatus::confirmed)
                    confirmed_rewards += payout_estimate;
                else if (b.status == BlockStatus::pending)
                    maturing_rewards += payout_estimate;

                if (blocks_arr.size() < 20) {
                    blocks_arr.push_back({
                        {"timestamp", b.ts},
                        {"block_height", b.height},
                        {"block_hash", b.hash},
                        {"block_reward", payout_estimate},
                        {"explorer_url", explorer_prefix.empty()
                                             ? nlohmann::json(nullptr)
                                             : nlohmann::json(explorer_prefix + b.hash)},
                        {"status", status_str[static_cast<int>(b.status)]},
                        {"estimated_payout", payout_estimate},
                        {"confirmations", b.confirmations},
                        {"confirmations_required", 100}
                    });
                }
            }
        }
        result["blocks_found"] = blocks_found;
        result["total_estimated_rewards"] = confirmed_rewards + maturing_rewards;
        result["confirmed_rewards"] = confirmed_rewards;
        result["maturing_rewards"] = maturing_rewards;
        result["blocks"] = blocks_arr;
    }
    return result;
}

nlohmann::json MiningInterface::rest_merged_miner_payouts(const std::string& address)
{
    nlohmann::json result = nlohmann::json::object();
    result["address"] = address;
    result["symbol"] = nullptr;
    result["blocks_found"] = 0;
    result["total_estimated_rewards"] = 0.0;
    result["confirmed_rewards"] = 0.0;
    result["maturing_rewards"] = 0.0;
    result["blocks"] = nlohmann::json::array();

    // The rows /recent_merged_blocks serves, one per aux block hash: this
    // node's own finds from the found-block ledger, the finds peers' shares
    // carried from the merged manager. A ledger row keeps its status; the
    // manager's row gives the miner where the ledger row has none.
    struct Row {
        std::string symbol, hash, miner, status;
        uint64_t height{0};
        uint64_t ts{0};
        uint64_t reward{0};
        uint32_t confirmations{0};
    };
    static const char* status_str[] = {"pending", "confirmed", "orphaned", "stale"};
    std::vector<Row> rows;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        for (const auto& b : m_found_blocks) {
            if (is_primary_found_block(b) || b.hash.empty()) continue;
            Row r;
            r.symbol = b.chain;
            r.hash = b.hash;
            r.miner = b.miner;
            r.status = status_str[static_cast<int>(b.status)];
            r.height = b.height;
            r.ts = b.ts;
            r.reward = b.subsidy;
            r.confirmations = b.confirmations;
            rows.push_back(std::move(r));
        }
    }
    if (m_mm_manager) {
        for (const auto& d : m_mm_manager->get_discovered_blocks()) {
            if (d.block_hash.empty()) continue;
            auto it = std::find_if(rows.begin(), rows.end(),
                                   [&d](const Row& r) { return r.hash == d.block_hash; });
            if (it != rows.end()) {
                if (!d.miner.empty()) it->miner = d.miner;
                if (it->reward == 0 && d.coinbase_value > 0) it->reward = d.coinbase_value;
                continue;
            }
            Row r;
            r.symbol = d.symbol;
            r.hash = d.block_hash;
            r.miner = d.miner;
            // As /discovered_merged_blocks labels it.
            r.status = d.accepted ? "confirmed" : "orphaned";
            r.height = d.height > 0 ? static_cast<uint64_t>(d.height) : 0;
            r.ts = d.timestamp > 0 ? static_cast<uint64_t>(d.timestamp) : 0;
            r.reward = d.coinbase_value;
            rows.push_back(std::move(r));
        }
    }

    std::vector<const Row*> mine;
    std::map<std::string, int> per_symbol;
    for (const auto& r : rows) {
        if (!found_block_miner_pays(found_block_row_miner(r.miner), address)
            && !found_block_miner_pays(r.miner, address)) continue;
        mine.push_back(&r);
        ++per_symbol[r.symbol];
    }
    std::sort(mine.begin(), mine.end(),
              [](const Row* a, const Row* b) { return a->ts > b->ts; });
    // The totals are in one coin: the aux chain with the most of these blocks.
    std::string symbol;
    int most = 0;
    for (const auto& [sym, n] : per_symbol)
        if (n > most) { most = n; symbol = sym; }

    double confirmed = 0.0, maturing = 0.0;
    nlohmann::json blocks = nlohmann::json::array();
    for (const Row* r : mine) {
        const double reward = r->reward > 0 ? static_cast<double>(r->reward) / 1e8 : 0.0;
        if (r->symbol == symbol) {
            if (r->status == "confirmed") confirmed += reward;
            else if (r->status == "pending") maturing += reward;
        }
        if (blocks.size() >= 20) continue;
        const std::string prefix = merged_block_explorer_prefix(r->symbol, m_testnet);
        blocks.push_back({
            {"timestamp", r->ts},
            {"symbol", r->symbol},
            {"block_height", r->height},
            {"block_hash", r->hash},
            {"block_reward", reward},
            {"estimated_payout", reward},
            {"explorer_url", prefix.empty() ? nlohmann::json(nullptr)
                                            : nlohmann::json(prefix + r->hash)},
            {"status", r->status},
            {"confirmations", r->confirmations},
            {"confirmations_required", 240}
        });
    }
    if (!symbol.empty()) result["symbol"] = symbol;
    result["blocks_found"] = static_cast<int>(mine.size());
    result["total_estimated_rewards"] = confirmed + maturing;
    result["confirmed_rewards"] = confirmed;
    result["maturing_rewards"] = maturing;
    result["blocks"] = blocks;
    return result;
}

nlohmann::json MiningInterface::rest_version_signaling(const nlohmann::json* cached_sc)
{
    // V35→V36 transition tracking applies to every v36-ratcheting coin
    // (LTC/DOGE/BTC/DGB, plus BCH which reaches this path as its embedded base
    // coin). DASH runs its OWN v16→v36 crossing (auto_ratchet.hpp lifts the accept
    // floor 1700→3600 on ≥95% work-weighted v36 desire): its sharechain-stats fn
    // (main_dash.cpp) emits the same shares_by_desired_version / sampling weight /
    // propagation fields, so DASH flows through the identical gauge computation
    // below — the crossing banner stays hidden until there is real vote data
    // (overall_total<10 or no shares_by_* → empty result). A prior hardcoded early
    // return suppressed the DASH crossing banner outright — a charter #3 blind
    // spot now that DASH ratchets. Coins whose stats carry no vote data simply
    // fall through to an empty result, so the banner stays hidden.

    // Matches p2pool's get_version_signaling() — all fields the dashboard JS expects.
    constexpr int TARGET_VERSION = 36;
    // Dust floor for "is a HIGHER version genuinely being signalled?" (display
    // only — see the transition-detection block below). A desired version only
    // counts as a real upgrade signal once it holds at least this share of the
    // vote. The tally denominators are the full-chain window (8640 shares for
    // the LTC family, 4320 for DASH), so 1% is ~86 / ~43 shares — far above a
    // stray or replayed single share, and orders of magnitude below any real
    // rollout (LTC's live v35→v36 cross sits at 59.8% flat / 19.2% work-weighted).
    constexpr double DESIRED_SIGNAL_FLOOR_PCT = 1.0;
    // ETA cadence for the propagation countdown (display only): DASH mints one
    // share every 20s, the LTC-family every 10s.
    const int share_period_sec = (m_blockchain == Blockchain::DASH) ? 20 : 10;
    // Wire type 36 is MergedMiningShare on the LTC family and DashV36Share on
    // DASH (the private/isolated DASH v36 sharechain's share type).
    const std::map<int, std::string> share_type_names = {
        {16, "DashShare"},
        {17, "Share"}, {32, "PreSegwitShare"}, {33, "NewShare"},
        {34, "SegwitMiningShare"}, {35, "PaddingBugfixShare"},
        {36, m_blockchain == Blockchain::DASH ? "DashV36Share" : "MergedMiningShare"},
        {3601, "MergedMiningShareV3601"}   // LTC: the share version 3601 flag day
    };

    nlohmann::json result = nlohmann::json::object();

    // ── Featured developer-node banner (signed subtype 0x06, freshest-wins) ──
    // Emitted BEFORE the version-signaling early returns so the banner is shown
    // independent of any transition state (a fresh/empty chain returns {} for
    // the signaling fields, but a verified banner must still render). Fold in
    // the operator message blob so a runtime /msg/load_blob (the DASH delivery
    // seam until share-embedding Phase B lands) updates the banner without a
    // restart. featured_node_json() applies expiry/retract and returns null
    // when there is nothing to show → the field is OMITTED, so an old dashboard
    // sees no key and a new dashboard hides the div (version-coupling safe).
    {
        auto op_blob = get_operator_message_blob();
        if (!op_blob.empty()) scan_blob_for_featured_node(op_blob);
        auto fn = featured_node_json();
        if (!fn.is_null()) result["featured_node"] = fn;
    }

    // Use pre-computed sharechain stats if provided
    nlohmann::json sc;
    if (cached_sc && !cached_sc->is_null())
        sc = *cached_sc;
    else if (m_sharechain_stats_fn)
        sc = m_sharechain_stats_fn();

    if (sc.is_null()) return result;

    int chain_height = sc.value("chain_height", 0);
    int chain_length = sc.value("chain_length", 8640);
    int overall_total = sc.value("total_shares", 0);

    if (overall_total < 10) return result;

    // ── Share type counts (format VERSION) ──
    int overall_v36_shares = 0;
    int current_share_type = 0;
    // Lowest share FORMAT still present in the window — the shares that would
    // have to move for an upgrade to complete. current_share_type is the MAX
    // format seen, so during a mixed window it already reads the new version;
    // the gate below needs the laggard side of the same window.
    int lowest_share_type = 0;
    nlohmann::json share_types_json = nlohmann::json::object();
    if (sc.contains("shares_by_version") && sc["shares_by_version"].is_object()) {
        auto& sv = sc["shares_by_version"];
        for (auto& [ver, count] : sv.items()) {
            int v = std::stoi(ver);
            int c = count.get<int>();
            auto it = share_type_names.find(v);
            std::string name = (it != share_type_names.end()) ? it->second : "V" + ver;
            double pct = overall_total > 0 ? (c * 100.0 / overall_total) : 0;
            share_types_json[ver] = {{"name", name}, {"count", c}, {"percentage", pct}};
            if (v >= TARGET_VERSION) overall_v36_shares += c;
            if (v > current_share_type) current_share_type = v;
            if (c > 0 && (lowest_share_type == 0 || v < lowest_share_type)) lowest_share_type = v;
        }
    }

    // Highest desired version that clears DESIRED_SIGNAL_FLOOR_PCT on either the
    // flat full-chain vote tally or the work-weighted sampling window. Both are
    // consulted (whichever is higher wins) because a fresh signal shows up in the
    // full-chain tally long before it ages into the sampling window — that is
    // exactly the "propagating" phase the banner exists to announce.
    int dominant_desired = 0;

    // ── Desired version counts (voting — full chain) ──
    int overall_v36_votes = 0;
    nlohmann::json full_chain_versions = nlohmann::json::object();
    nlohmann::json versions_json = nlohmann::json::object();  // populated below from sampling window
    if (sc.contains("shares_by_desired_version") && sc["shares_by_desired_version"].is_object()) {
        auto& dv = sc["shares_by_desired_version"];
        for (auto& [ver, count] : dv.items()) {
            int v = std::stoi(ver);
            int c = count.get<int>();
            double pct = overall_total > 0 ? (c * 100.0 / overall_total) : 0;
            full_chain_versions[ver] = {{"count", c}, {"percentage", pct}};
            if (v >= TARGET_VERSION) overall_v36_votes += c;
            if (pct >= DESIRED_SIGNAL_FLOOR_PCT && v > dominant_desired) dominant_desired = v;
        }
    }

    double overall_v36_vote_pct = overall_total > 0 ? (overall_v36_votes * 100.0 / overall_total) : 0;
    double overall_v36_share_pct = overall_total > 0 ? (overall_v36_shares * 100.0 / overall_total) : 0;

    // ── Chain maturity ──
    double chain_maturity = chain_length > 0 ? std::min(chain_height / static_cast<double>(chain_length), 1.0) * 100.0 : 0;
    bool chain_ready = chain_height >= chain_length;

    // ── Current share name ──
    auto cit = share_type_names.find(current_share_type);
    std::string current_share_name = (cit != share_type_names.end()) ? cit->second : "V" + std::to_string(current_share_type);

    // ── Target version: successor if V35 has one (V36), else dominant vote ──
    int target_version = TARGET_VERSION;  // V35's successor is V36
    auto tit = share_type_names.find(target_version);
    std::string target_version_name = (tit != share_type_names.end()) ? tit->second : "V" + std::to_string(target_version);

    // ── Sampling window signaling (CHAIN_LENGTH/10 shares from tip, work-weighted like p2pool) ──
    int sampling_window_size = chain_length / 10;
    double sampling_v36_weight = 0;
    double sampling_total_weight = 0;
    if (sc.contains("sampling_desired_version") && sc["sampling_desired_version"].is_object()) {
        versions_json = nlohmann::json::object();
        for (auto& [ver, weight] : sc["sampling_desired_version"].items()) {
            int v = std::stoi(ver);
            double w = weight.get<double>();
            sampling_total_weight += w;
            if (v >= TARGET_VERSION) sampling_v36_weight += w;
        }
        // Build versions_json with percentages from work weights
        for (auto& [ver, weight] : sc["sampling_desired_version"].items()) {
            int v = std::stoi(ver);
            double w = weight.get<double>();
            double pct = sampling_total_weight > 0 ? (w * 100.0 / sampling_total_weight) : 0;
            versions_json[ver] = {{"weight", w}, {"percentage", pct}};
            if (pct >= DESIRED_SIGNAL_FLOOR_PCT && v > dominant_desired) dominant_desired = v;
        }
    }
    double sampling_signaling = sampling_total_weight > 0
        ? (sampling_v36_weight * 100.0 / sampling_total_weight) : 0;
    // [V36-GATE] Authoritative work-weighted signaling time series: emit the
    // ratchet gate figure on every evaluation. This is the only site where
    // sampling_signaling is computed; it previously reached only the HTTP JSON
    // (result["sampling_signaling"]) and was otherwise dropped, so no time
    // series existed anywhere. Log-only: does NOT touch the >=95/>=60 predicate
    // below or the sampling-window definition above.
    LOG_INFO << "[V36-GATE] sampling_signaling=" << sampling_signaling
             << "% sampling_v36_weight=" << sampling_v36_weight
             << " sampling_total_weight=" << sampling_total_weight
             << " window=" << sampling_window_size;

    // ── Transition detection ─────────────────────────────────────────────────
    // The crossing banner, the signed authority notice and the progress bar are
    // PENDING-UPGRADE UI. They may only light while an upgrade is genuinely
    // pending, i.e. when there IS a current share version AND a *different,
    // HIGHER* desired version is actually being signalled for it. That is the
    // pool-level aggregate of the per-share rule the dashboard already applies
    // to its "Signals V36" tag (share.dv >= 36 && share.V < 36): desired
    // STRICTLY HIGHER than what is being produced.
    //
    // Previously this was:
    //     successor_transition = (current_share_type < TARGET_VERSION);
    //     classic_transition   = false;                 // never computed
    //     is_transitioning     = classic || successor;
    //     show_transition      = (is_transitioning || !confirmed) && !confirmed && !all_target;
    // The "dominant vote differs from current" term was hardcoded false, so the
    // whole gate reduced to "show whenever the chain is not 100% target-FORMAT".
    // On a coin whose share format never becomes 36 — DASH stays wire-format v16
    // across its entire v16→v36 accept-floor crossing — that is permanently true,
    // so the banner, authority message and progress bar would have hung on
    // forever while the pool signalled 100% desired-v16 and nobody signalled 36.
    bool has_current_share_version = (current_share_type > 0);
    bool higher_desired_signalled =
        (lowest_share_type > 0 && dominant_desired > lowest_share_type);
    bool classic_transition = has_current_share_version && higher_desired_signalled;
    bool is_transitioning = classic_transition;

    // ── show_transition: golden border ──
    bool all_target = (overall_total > 0 && overall_v36_shares == overall_total);
    bool confirmed = all_target && chain_height >= chain_length * 3;
    // Completion signal for coins whose share FORMAT never reaches the target, so
    // the format-count all_target above can never fire for them: those coins hand
    // the ratchet-derived version through the stats fn as "live_share_version"
    // (DASH — see main_dash.cpp). Only an explicitly reported value counts; the
    // m_cached_share_version fallback used by the auto_ratchet block below
    // defaults to 36 and would wrongly read as "already latched" on a coin that
    // never sets it.
    bool latched = sc.contains("live_share_version") && sc["live_share_version"].is_number()
                   && sc["live_share_version"].get<int64_t>() >= TARGET_VERSION;
    bool show_transition = is_transitioning && !confirmed && !all_target && !latched;

    // ── Propagation depth (needed for status logic) ──
    int deepest_v36_pos = sc.value("deepest_v36_position", 0);

    // ── Status and message (matching p2pool phases) ──
    std::string status, message;
    double transition_progress = 0;

    if (!is_transitioning && all_target) {
        status = "no_transition";
        message = "No version transition in progress";
        transition_progress = 100;
    } else if (!chain_ready) {
        status = "building_chain";
        int remaining = chain_length - chain_height;
        message = "Building chain: " + std::to_string(chain_height) + "/" +
                  std::to_string(chain_length) + " shares (need " +
                  std::to_string(remaining) + " more before upgrade checks activate)";
        transition_progress = chain_maturity;
    } else if (sampling_signaling >= 95) {
        status = "activating";
        char buf[128];
        snprintf(buf, sizeof(buf), "V%d activation threshold reached! %.1f%% in sampling window — switchover imminent",
                 target_version, sampling_signaling);
        message = buf;
        transition_progress = 100;
    } else if (sampling_signaling >= 60) {
        status = "signaling_strong";
        char buf[128];
        snprintf(buf, sizeof(buf), "Strong V%d signaling — activation approaching (need 95%%)", target_version);
        message = buf;
        transition_progress = sampling_signaling;
    } else if (sampling_signaling > 0) {
        // Votes present in sampling window but below 60%
        status = "signaling";
        char buf[256];
        snprintf(buf, sizeof(buf), "Network is signaling for V%d upgrade", target_version);
        message = buf;
        transition_progress = sampling_signaling;
    } else if (overall_v36_votes > 0 && deepest_v36_pos < chain_length) {
        // V36 votes exist but haven't reached the sampling window yet
        status = "propagating";
        int shares_to = std::max(0, chain_length - deepest_v36_pos);
        int eta_sec = shares_to * share_period_sec;  // per-coin share cadence
        int eta_min = eta_sec / 60;
        int eta_h = eta_min / 60;
        int eta_m = eta_min % 60;
        char buf[256];
        snprintf(buf, sizeof(buf),
                 "V%d votes propagating: %d votes (%.1f%% of chain), deepest at position %d/%d. Reach sampling window in ~%s",
                 target_version, overall_v36_votes, overall_v36_vote_pct,
                 deepest_v36_pos, chain_length,
                 eta_h > 0 ? (std::to_string(eta_h) + "h " + std::to_string(eta_m) + "m").c_str()
                           : (std::to_string(eta_m) + "m").c_str());
        message = buf;
        double prop_pct = chain_length > 0
            ? std::min(deepest_v36_pos * 100.0 / chain_length, 100.0) : 0;
        transition_progress = prop_pct;
    } else if (overall_v36_votes > 0) {
        // V36 votes reached window position but 0% weighted (edge case)
        status = "signaling";
        char buf[256];
        snprintf(buf, sizeof(buf), "V%d votes appearing in sampling window. %d votes (%.1f%%) in chain overall",
                 target_version, overall_v36_votes, overall_v36_vote_pct);
        message = buf;
        transition_progress = overall_v36_vote_pct;
    } else {
        status = "waiting";
        char buf[256];
        snprintf(buf, sizeof(buf), "Waiting for miners to upgrade. No V%d votes in chain yet (0/%d shares)",
                 target_version, overall_total);
        message = buf;
        transition_progress = 0;
    }

    // ── Populate result ──
    result["chain_height"] = chain_height;
    result["chain_length_required"] = chain_length;
    result["chain_ready"] = chain_ready;
    result["chain_maturity"] = std::round(chain_maturity * 100) / 100.0;
    result["lookbehind"] = std::min(chain_height, chain_length / 10);
    result["total_weight"] = overall_total;
    result["sampling_window_size"] = sampling_window_size;
    result["sampling_signaling"] = std::round(sampling_signaling * 100) / 100.0;
    result["share_types"] = share_types_json;
    result["current_share_type"] = current_share_type;
    result["current_share_name"] = current_share_name;
    result["target_version"] = target_version;
    result["target_version_name"] = target_version_name;
    result["versions"] = versions_json;
    result["full_chain_versions"] = full_chain_versions;
    result["overall_v36_votes"] = overall_v36_votes;
    result["overall_v36_vote_pct"] = std::round(overall_v36_vote_pct * 100) / 100.0;
    result["overall_v36_shares"] = overall_v36_shares;
    result["overall_v36_share_pct"] = std::round(overall_v36_share_pct * 100) / 100.0;
    result["overall_total"] = overall_total;
    result["show_transition"] = show_transition;
    result["is_transitioning"] = is_transitioning;
    // Gate inputs, surfaced so an operator can see WHY the banner is (not) lit
    // instead of guessing. Display-only, additive.
    result["dominant_desired_version"] = dominant_desired;
    result["lowest_share_type"] = lowest_share_type;
    result["desired_signal_floor_pct"] = DESIRED_SIGNAL_FLOOR_PCT;
    result["transition_progress"] = std::round(transition_progress * 100) / 100.0;
    result["thresholds"] = {{"accept", 60}, {"activate", 95}};
    result["status"] = status;
    result["message"] = message;

    // ── Propagation tracking (V36 votes aging toward sampling window) ──
    int v36_contiguous = sc.value("v36_contiguous_from_tip", 0);
    int propagation_target = chain_length;  // 8640 for LTC
    double propagation_pct = propagation_target > 0
        ? std::min(deepest_v36_pos * 100.0 / propagation_target, 100.0) : 0;
    int shares_to_window = std::max(0, propagation_target - deepest_v36_pos);
    double time_to_window_seconds = shares_to_window * share_period_sec;  // per-coin cadence
    result["propagation_pct"] = std::round(propagation_pct * 100) / 100.0;
    result["propagation_target"] = propagation_target;
    result["deepest_v36_position"] = deepest_v36_pos;
    result["v36_contiguous_from_tip"] = v36_contiguous;
    result["shares_to_window"] = shares_to_window;
    result["time_to_window_seconds"] = std::round(time_to_window_seconds);
    result["chain_length"] = chain_length;

    // ── Transition message + authority announcements ──
    // First try live messages from best share, then fall back to cached blob files.
    result["transition_message"] = nullptr;
    result["authority_announcements"] = nlohmann::json::array();

    // Try live messages from best share's message_data
    if (m_protocol_messages_fn) {
        try {
            auto pm = m_protocol_messages_fn();
            if (pm.value("decrypted", false) && pm.contains("messages") && pm["messages"].is_array()) {
                auto now = static_cast<uint32_t>(std::time(nullptr));
                // Signer identity: the authority pubkey whose signature verified the
                // blob (unpack returns it only on a good ECDSA check). Surfaced so the
                // dashboard can show "✓ Verified — signed by <pubkey>" on the notice.
                std::string signer = pm.value("authority_pubkey_hex", "");
                nlohmann::json announcements = nlohmann::json::array();
                for (auto& msg : pm["messages"]) {
                    int msg_type = msg.value("type", 0);
                    uint32_t ts = msg.value("timestamp", uint32_t(0));
                    std::string payload_hex = msg.value("payload_hex", "");
                    bool is_authority = msg.value("protocol_authority", false);
                    auto payload_bytes = ParseHex(payload_hex);
                    std::string payload_text(payload_bytes.begin(), payload_bytes.end());
                    nlohmann::json payload_json;
                    try { payload_json = nlohmann::json::parse(payload_text); } catch (...) {}

                    if (msg_type == 0x20 && is_authority && result["transition_message"].is_null()) {
                        nlohmann::json tmsg = {{"timestamp", ts}, {"verified", true}, {"authority", true}, {"signer", signer}};
                        if (payload_json.is_object()) {
                            tmsg["msg"] = payload_json.value("msg", "");
                            tmsg["url"] = payload_json.value("url", "");
                            tmsg["urgency"] = payload_json.value("urg", "info");
                            tmsg["from_ver"] = payload_json.value("from", "");
                            tmsg["to_ver"] = payload_json.value("to", "");
                        } else { tmsg["msg"] = payload_text; tmsg["urgency"] = "info"; }
                        result["transition_message"] = tmsg;
                    } else if (msg_type == 0x06 && is_authority) {
                        // Featured dev-node banner via share-embedded gossip
                        // (delivery inherits automatically when DASH Phase B
                        // share-embedding lands). The best share was already
                        // ECDSA-validated upstream, so this is authority-proven.
                        if (payload_json.is_object()) {
                            uint64_t fseq = payload_json.value("seq", uint64_t(0));
                            apply_featured_node_message(fseq, ts, payload_text, signer);
                        }
                    } else if (msg_type == 0x03 || msg_type == 0x10) {
                        nlohmann::json ann = {
                            {"type", (msg_type == 0x10) ? "EMERGENCY" : "POOL_ANNOUNCE"},
                            {"type_id", msg_type}, {"timestamp", ts},
                            {"age", (now > ts) ? int(now - ts) : 0},
                            {"verified", true}, {"authority", is_authority}, {"signer", signer}
                        };
                        if (payload_json.is_object()) {
                            ann["text"] = payload_json.value("msg", payload_json.value("text", ""));
                            ann["urgency"] = payload_json.value("urg", "info");
                            ann["url"] = payload_json.value("url", "");
                        } else { ann["text"] = payload_text; ann["urgency"] = (msg_type == 0x10) ? "alert" : "info"; }
                        announcements.push_back(ann);
                    }
                }
                if (!announcements.empty())
                    result["authority_announcements"] = announcements;
            }
        } catch (...) {}
    }

    // Fall back to cached blob files (loaded at startup via load_transition_blobs)
    if (result["transition_message"].is_null() && !m_cached_transition_message.is_null())
        result["transition_message"] = m_cached_transition_message;
    if (result["authority_announcements"].empty() && !m_cached_authority_announcements.empty())
        result["authority_announcements"] = m_cached_authority_announcements;

    // ── Address format warnings (node-generated, matches p2pool) ──
    //
    // Two registry-driven gates keep these off coins the text does not describe
    // (the crossing-card native-v36 class, generalised to the warning endpoint):
    //
    //   * v35_addr_limitation — a "during the V35 phase…" caveat. A NATIVE-v36
    //     coin (genesis share-version == target, no lower predecessor; only bip110
    //     opts in via set_native_share_version(true)) never had a V35 phase, so
    //     this warning is a pure lie there. Suppress it when m_native_share_version.
    //     LTC/DASH/BTC/DGB/BCH DID cross V35→V36 → flag false → byte-identical.
    //
    //   * multiaddr_format / auto_convert / invalid_addr_redist — merged-mining
    //     (LTC,DOGE) instructions. They only apply to a coin that HAS a merged
    //     child. The single such coin is LTC (m_mm_manager != null, DOGE); every
    //     standalone lane (bip110/BTC/DASH/DGB/BCH/NMC) has no mm_manager and was
    //     emitting "configure LTC_ADDRESS,DOGE_ADDRESS" — wrong-coin content. Gate
    //     on m_mm_manager so only merged-capable coins emit them.
    {
        bool ratchet_confirmed = all_target && confirmed;
        const bool has_merged_child = (m_mm_manager != nullptr);
        nlohmann::json warnings = nlohmann::json::array();

        if (!ratchet_confirmed && TARGET_VERSION >= 36 && !m_native_share_version) {
            warnings.push_back({
                {"id", "v35_addr_limitation"},
                {"urgency", "recommended"},
                {"title", "V35 Address Limitation (Current Phase)"},
                {"text", "During V35 (current share format), shares cannot carry "
                         "explicit merged mining addresses. Even if you configure "
                         "LTC,DOGE in stratum, PPLNS will use ONLY auto-converted "
                         "DOGE addresses derived from your LTC public key hash. "
                         "Explicit address support activates after V36 transition."}
            });
        }

        if (has_merged_child) {
            warnings.push_back({
                {"id", "multiaddr_format"},
                {"urgency", "recommended"},
                {"title", "Multi-Address Mining Format"},
                {"text", "V36 introduces merged mining. To receive rewards on both "
                         "chains, configure your miner's stratum username as: "
                         "LTC_ADDRESS,DOGE_ADDRESS.worker_name  "
                         "Example: ltc1q...abc,D9ab...def.rig1"}
            });

            warnings.push_back({
                {"id", "auto_convert"},
                {"urgency", "info"},
                {"title", "Address Auto-Conversion"},
                {"text", "If you only provide a LTC address, a DOGE address will be "
                         "auto-derived from its public key hash. This derived address "
                         "may NOT match your actual DOGE wallet \u2014 you could lose "
                         "merged mining rewards. Always specify your own DOGE address "
                         "explicitly."}
            });

            warnings.push_back({
                {"id", "invalid_addr_redist"},
                {"urgency", "info"},
                {"title", "Invalid Address Redistribution"},
                {"text", "Miners with invalid or unparseable addresses are handled "
                         "per case: (1) Invalid LTC + no DOGE = both redistributed. "
                         "(2) Invalid LTC + valid DOGE = DOGE preserved, LTC "
                         "reverse-derived from DOGE key (Case 4). "
                         "Redistributed shares go probabilistically to PPLNS miners."}
            });
        }

        result["address_warnings"] = warnings;
    }

    // ── AutoRatchet effective state (matches p2pool web.py:382-391) ──
    // c2pool has no live AutoRatchet object, so derive state from chain data.
    // p2pool: confirmed = chain_height >= chain_length*3 AND 100% v36 shares
    //         activated = sampling >= 95%
    //         voting = otherwise (transition in progress)
    {
        std::string effective_state;
        if (confirmed) {
            effective_state = "confirmed";
        } else if (sampling_signaling >= 95) {
            effective_state = "activated";
        } else {
            effective_state = "voting";
        }
        // The chain-derived state above can momentarily disagree with what the
        // node is ACTUALLY mining: the live ratchet output (the version stamped on
        // this node's new shares) is ground truth so a transient sampling dip
        // cannot make the dashboard claim "voting" while the node has already
        // latched to V36 (charter #3). LTC-family sources it from m_cached_share_version;
        // DASH (whose shares stay wire-format v16 across the whole crossing) hands
        // the ratchet-derived version through the stats fn as "live_share_version".
        int64_t live_share_version = sc.value("live_share_version", static_cast<int64_t>(m_cached_share_version));
        result["auto_ratchet"] = {
            {"state", effective_state},
            {"persisted_state", effective_state},
            {"live_share_version", live_share_version},
            {"v36_active", live_share_version >= TARGET_VERSION},
            {"activated_at", nullptr},
            {"activated_height", nullptr},
            {"confirmed_at", nullptr}
        };

        // Protocol-floor gauge pass-through (display only). DASH's stats fn emits
        // the live accept-floor + advert; surface them so the dashboard can show
        // "min-protocol floor 1700 → 3600" and "advertised vs current share version"
        // alongside the vote gauge. Harmless for coins that don't emit these keys.
        for (const char* k : {"min_protocol_version", "cold_min_protocol_version",
                              "new_min_protocol_version", "advertised_protocol_version"}) {
            if (sc.contains(k)) result[k] = sc[k];
        }
    }

    // #940 D-EMB.940: coin-P2P dial-reachability, so a node whose embedded coin
    // arm cannot dial ANY peer is DISTINGUISHABLE from one that connected but
    // holds an empty state. Derived DASH-side; passed through verbatim (display
    // only). Harmless for coins that do not emit it.
    if (m_coin_sync_status_fn) {
        auto ss = m_coin_sync_status_fn();
        if (ss.is_object() && ss.contains("coin_p2p") && ss["coin_p2p"].is_object())
            result["coin_p2p"] = ss["coin_p2p"];
    }

    return result;
}

nlohmann::json MiningInterface::rest_v36_status()
{
    nlohmann::json result = nlohmann::json::object();

    // Source the real ratchet state + share counts from rest_version_signaling()
    // â the canonical, chain-derived V35âV36 computation â so /v36_status never
    // lies about the cross. The old body returned a frozen "voting" / 0 v36
    // shares regardless of reality (the founding-charter stub class). On
    // non-transition coins version_signaling returns {}, leaving the truthful
    // zeros below; on a too-short chain it early-returns before populating the
    // overall_* fields, which .value() defaults handle.
    nlohmann::json vs = rest_version_signaling();

    std::string state = "voting";
    int64_t live_share_version = m_cached_share_version;
    bool v36_active = live_share_version >= 36;
    if (vs.contains("auto_ratchet")) {
        const auto& ar = vs["auto_ratchet"];
        state = ar.value("state", std::string("voting"));
        live_share_version = ar.value("live_share_version", live_share_version);
        v36_active = ar.value("v36_active", v36_active);
    }

    // Native-version coins (genesis share-version == target, no lower
    // predecessor) never cross and never vote. Override the vs-derived state
    // AFTER it is read so a latched-native coin (bip110: v36 from genesis)
    // reports 'native' instead of the fabricated 'voting'/V36->V36 crossing.
    // Display-only; leaves live_share_version / v36_active as computed and does
    // not touch any share_chain counts. Only bip110 opts in via
    // set_native_share_version(true) -> DASH/LTC output is byte-identical.
    if (m_native_share_version)
        state = "native";

    result["auto_ratchet"] = {
        {"state", state},
        {"persisted_state", state},
        {"live_share_version", live_share_version},
        {"v36_active", v36_active},
        {"activated_at", nullptr},
        {"activated_height", nullptr},
        {"confirmed_at", nullptr}
    };

    int sample_size = vs.value("overall_total", 0);
    // Crossing counter must reflect the DESIRED-version tally the AutoRatchet
    // keys on (get_desired_version_weights), NOT the per-share FORMAT flag.
    // p2p-received shares relayed from the V35 seed carry format V35 even while
    // their miners are voting V36, so overall_v36_shares (a format-flag count)
    // stays 0 straight through a real crossing -- the founding-charter class of
    // lie, here in the very fields the operator curls to watch the ratchet.
    // Re-source from the desired-version data (the same swap #288 made for the
    // ratchet mint gate): the headline percentage is the work-weighted sampling
    // signal -- the exact "N% old version" figure the journal logs and the
    // integrator reads to fire the crossing-event ping -- and the counts are the
    // flat desired-version vote counts over the chain. Both climb with the cross;
    // neither is the format-flag stub. (overall_v36_shares stays available on the
    // parent version_signaling object for anyone who wants the format breakdown.)
    int v36_shares  = vs.value("overall_v36_votes", 0);
    int v35_shares  = std::max(0, sample_size - v36_shares);
    double v36_pct  = vs.value("sampling_signaling", 0.0);

    int height = 0;
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        height = sc.value("chain_height", 0);
        if (sample_size == 0)
            sample_size = sc.value("total_shares", 0);
    }

    result["share_chain"] = {
        {"height", height},
        {"sample_size", sample_size},
        {"v35_shares", v35_shares},
        {"v36_shares", v36_shares},
        {"v36_percentage", v36_pct}
    };

    // #940 D-EMB.940: surface coin-P2P dial-reachability in /v36_status too, so
    // the V36 diagnostic distinguishes a node that cannot dial ANY peer from one
    // that connected but holds empty state. Same verbatim pass-through as
    // rest_version_signaling()/rest_local_stats(); harmless for coins that do
    // not emit it.
    if (m_coin_sync_status_fn) {
        auto ss = m_coin_sync_status_fn();
        if (ss.is_object() && ss.contains("coin_p2p") && ss["coin_p2p"].is_object())
            result["coin_p2p"] = ss["coin_p2p"];
    }

    return result;
}

nlohmann::json MiningInterface::rest_patron_sendmany(const std::string& total)
{
    // Builds a sendmany JSON string that splits <total> among current miners
    nlohmann::json result = nlohmann::json::object();
    result["note"] = "patron_sendmany stub";
    result["total"] = total;
    result["destinations"] = nlohmann::json::object();
    return result;
}

nlohmann::json MiningInterface::rest_tracker_debug()
{
    nlohmann::json result = nlohmann::json::object();
    if (m_sharechain_stats_fn) {
        result = m_sharechain_stats_fn();
    }
    result["best_share_hash"] = rest_web_best_share_hash();
    return result;
}

// ──────────── Merged mining endpoints ────────────────────────────────────

nlohmann::json MiningInterface::rest_merged_stats(bool reveal_ips)
{
    nlohmann::json result = nlohmann::json::object();
    if (!m_mm_manager || !m_mm_manager->has_chains()) {
        result["total_blocks"] = 0;
        result["networks"] = nlohmann::json::object();
        result["recent"] = nlohmann::json::array();
        return result;
    }

    result["total_blocks"] = m_mm_manager->get_total_blocks();

    // Primary chain block_value + symbol for dashboard card
    auto chain_infos = m_mm_manager->get_chain_infos();
    if (!chain_infos.empty()) {
        const auto& primary = chain_infos.front();
        // block_value in coins (coinbase_value is in satoshis; 1e8 sat/coin)
        result["block_value"] = primary.coinbase_value / 1e8;
        result["symbol"] = primary.symbol;
        result["difficulty"] = primary.difficulty;
    }

    // Per-network stats
    nlohmann::json networks = nlohmann::json::object();
    for (const auto& ci : chain_infos) {
        nlohmann::json net;
        net["chain_id"]       = ci.chain_id;
        net["blocks_found"]   = m_mm_manager->get_chain_block_count(ci.chain_id);
        net["current_height"] = ci.current_height;
        net["current_tip"]    = ci.current_tip;
        // The merged daemon's configured host name or IP: a local viewer
        // only (HttpSession::admin_ok). No token for the others: the dashboard does not read
        // this key, and a host name is not an IP endpoint.
        if (reveal_ips)
            net["rpc_host"]   = ci.rpc_host;
        net["rpc_port"]       = ci.rpc_port;
        net["p2p_port"]       = ci.p2p_port;
        net["multiaddress"]   = ci.multiaddress;
        net["block_value"]    = ci.coinbase_value / 1e8;
        net["difficulty"]     = ci.difficulty;
        networks[ci.symbol]   = std::move(net);
    }
    result["networks"] = std::move(networks);

    // Recent blocks (last 20) – field names match dashboard renderMergedBlocks()
    nlohmann::json recent = nlohmann::json::array();
    for (const auto& blk : m_mm_manager->get_recent_blocks(20)) {
        nlohmann::json j;
        j["ts"]          = blk.timestamp;
        j["symbol"]      = blk.symbol;
        j["network"]     = blk.symbol;
        j["chainid"]     = blk.chain_id;
        j["pow_hash"]    = blk.block_hash;
        j["parent_hash"] = blk.parent_hash;
        j["height"]      = blk.height;
        j["miner"]       = nullptr;
        j["verified"]    = blk.accepted ? nlohmann::json(true) : nlohmann::json(nullptr);
        recent.push_back(std::move(j));
    }
    result["recent"] = std::move(recent);

    return result;
}

nlohmann::json MiningInterface::compute_current_merged_payouts()
{
    // Full computation — called by cache_pplns_at_tip() on main thread.
    // Format: { "LTC_ADDRESS": { "amount": 0.123, "merged": [{"symbol":"DOGE","address":"D...","amount":0.456}] } }
    nlohmann::json result = nlohmann::json::object();

    // Get parent chain (LTC) payouts
    auto payouts_json = rest_current_payouts();
    if (!payouts_json.is_object()) return result;

    // Convert current_payouts {addr: amount_float} to merged format
    for (auto& [addr, amount] : payouts_json.items()) {
        result[addr] = {{"amount", amount}, {"merged", nlohmann::json::array()}};
    }

    // Add merged chain payouts via the payout provider. Each merged output is
    // shown under the parent address(es) it is paid for, with its source:
    //   "explicit"     the shares gave this merged address (stratum login
    //                  LTC_ADDRESS,DOGE_ADDRESS, Tier 1; or Tier 1.5 for V36);
    //   "auto-convert" no merged address in the shares: the parent key's own
    //                  script on the merged chain (same hash160);
    //   "donation"     the donation output.
    // Both come from the provider's origins (get_payout_detail: the same PPLNS
    // weights the amounts are split by). One merged output paid for several
    // parent addresses (one DOGE address given by several LTC addresses) is
    // listed under each of them with its part of the amount by PPLNS weight;
    // such an entry carries "output_amount" (the whole output) and "fraction".
    // A provider without origins (solo/custodial, other parents) keeps the old
    // view: attached by equal hash160, labelled "auto-convert".
    if (m_mm_manager) {
        static const char* HEX = "0123456789abcdef";
        auto h160_of = [](const std::vector<unsigned char>& sc) -> std::string {
            int off = -1;
            if (sc.size() == 25 && sc[0] == 0x76) off = 3;        // P2PKH
            else if (sc.size() == 23 && sc[0] == 0xa9) off = 2;   // P2SH
            else if (sc.size() == 22 && sc[0] == 0x00) off = 2;   // P2WPKH
            if (off < 0) return {};
            std::string h;
            h.reserve(40);
            for (int i = off; i < off + 20; ++i) { h += HEX[sc[i] >> 4]; h += HEX[sc[i] & 0x0f]; }
            return h;
        };
        // The parent rows by script and by hash160 (the rows are keyed by the
        // parent address /current_payouts renders).
        std::map<std::vector<unsigned char>, std::string> row_by_script;
        std::map<std::string, std::string> row_by_h160;
        for (auto& [parent_addr, entry] : result.items()) {
            auto ps = address_to_script(parent_addr);
            if (ps.empty()) continue;
            row_by_script.emplace(ps, parent_addr);
            auto h = h160_of(ps);
            if (!h.empty()) row_by_h160.emplace(h, parent_addr);
        }
        const bool parent_is_ltc = (m_blockchain == Blockchain::LITECOIN);
        auto row_for_parent = [&](const std::vector<unsigned char>& parent_script) -> std::string {
            auto it = row_by_script.find(parent_script);
            if (it != row_by_script.end()) return it->second;
            // A parent with no parent-chain payout in the current window (the
            // merged weights are flat, the parent's decay): its own row.
            std::string addr = core::script_to_address(parent_script, parent_is_ltc, m_testnet);
            if (addr.empty()) {
                for (auto b : parent_script) { addr += HEX[b >> 4]; addr += HEX[b & 0x0f]; }
            }
            if (!result.contains(addr))
                result[addr] = {{"amount", 0.0}, {"merged", nlohmann::json::array()}};
            row_by_script.emplace(parent_script, addr);
            return addr;
        };

        auto chain_infos = m_mm_manager->get_chain_infos();
        for (const auto& ci : chain_infos) {
            if (ci.coinbase_value == 0) continue;

            // The same payouts build_multiaddress_block uses, with their origins.
            auto detail = m_mm_manager->get_payout_detail(ci.chain_id, ci.coinbase_value);
            const auto& merged_payouts = detail.payouts;
            if (merged_payouts.empty()) continue;

            // Per merged script: (parent script -> {explicit, fraction}). A
            // parent paid both ways to one script (its explicit address equal
            // to its own derived one) is one entry, explicit.
            std::map<std::vector<unsigned char>,
                     std::map<std::vector<unsigned char>, std::pair<bool, double>>> origins_by_script;
            for (const auto& o : detail.origins) {
                auto& e = origins_by_script[o.script][o.parent_script];
                e.first = e.first || o.explicit_address;
                e.second += o.fraction;
            }

            // Per-coin aux-payout address version bytes from the merged
            // chain's own config -- never a hardcoded DOGE assumption, so a
            // node merging NMC/other into its primary renders truthful aux
            // payout addresses. Falls back to DOGE mainnet bytes (0x1e/0x16)
            // only when the chain config leaves them unset (legacy DOGE).
            uint8_t merged_p2pkh_ver = ci.address_version ? ci.address_version : 0x1e;
            uint8_t merged_p2sh_ver  = ci.p2sh_version    ? ci.p2sh_version    : 0x16;

            // The aux coinbase pays every entry with its donation script or
            // the old combined P2SH (a "donate"-mode share) as ONE output, to
            // merged_donation_script(): shown as that one entry, its amount
            // the sum, so each chain has a single donation row equal to the
            // coinbase's donation output.
            std::vector<std::pair<std::vector<unsigned char>, uint64_t>> merged_outputs;
            merged_outputs.reserve(merged_payouts.size());
            uint64_t aux_donation = 0;
            bool has_aux_donation = false;
            for (const auto& [script, amount] : merged_payouts) {
                if (c2pool::merged::is_merged_donation_output(script)) {
                    aux_donation += amount;
                    has_aux_donation = true;
                } else {
                    merged_outputs.emplace_back(script, amount);
                }
            }
            if (has_aux_donation)
                merged_outputs.emplace_back(c2pool::merged::merged_donation_script(), aux_donation);

            for (auto& [script, amount] : merged_outputs) {
                // Donation: the aux coinbase's donation (merged_donation_script,
                // the single P2PKH key) or the combined P2SH folded into it
                // (is_merged_donation_output), P2PK (ends with OP_CHECKSIG), or
                // the parent donation_script from MiningInterface
                bool is_donation = c2pool::merged::is_merged_donation_output(script);
                if (!is_donation && script.size() > 33 && script.back() == 0xac)
                    is_donation = true; // P2PK
                if (!is_donation && !m_donation_script.empty() && script == m_donation_script)
                    is_donation = true; // matches configured donation script
                std::string source = is_donation ? "donation" : "auto-convert";

                // Convert merged script to proper DOGE address
                std::string merged_addr = script_to_address(script, "", merged_p2pkh_ver, merged_p2sh_ver);
                if (merged_addr.empty()) {
                    if (source == "donation") {
                        merged_addr = "donation";
                    }
                }

                // Extract hash160 from merged script for matching to parent LTC address
                std::string hash160_hex = h160_of(script);

                bool attached = false;

                // Origins known: under each parent address it is paid for.
                const auto oit = is_donation ? origins_by_script.end() : origins_by_script.find(script);
                if (oit != origins_by_script.end() && !oit->second.empty()) {
                    const auto& parents = oit->second;
                    const bool split = parents.size() > 1;
                    for (const auto& [parent_script, how] : parents) {
                        const bool expl = how.first;
                        const double part = split ? how.second : 1.0;
                        const std::string row = row_for_parent(parent_script);
                        nlohmann::json m = {
                            {"symbol", ci.symbol},
                            {"address", merged_addr.empty() ? hash160_hex : merged_addr},
                            {"amount", amount * part / 1e8},
                            {"source", expl ? "explicit" : "auto-convert"},
                            {"parent", row},
                        };
                        if (split) {
                            m["output_amount"] = amount / 1e8;
                            m["fraction"] = part;
                        }
                        // A parent P2SH key paid as the merged chain's P2SH:
                        // unsafe for a segwit-wrapped wallet address (M...).
                        if (!expl && parent_script.size() == 23 && parent_script[0] == 0xa9)
                            m["parent_p2sh"] = true;
                        result[row]["merged"].push_back(std::move(m));
                    }
                    attached = true;
                }

                // No origins: the parent address with the same hash160.
                if (!attached && !hash160_hex.empty()) {
                    auto rit = row_by_h160.find(hash160_hex);
                    if (rit != row_by_h160.end()) {
                        result[rit->second]["merged"].push_back({
                            {"symbol", ci.symbol},
                            {"address", merged_addr.empty() ? hash160_hex : merged_addr},
                            {"amount", amount / 1e8},
                            {"source", source}
                        });
                        attached = true;
                    }
                }
                // Donation not matched by hash160 — attach to LTC donation address
                // by name (p2pool web.py:1164). DONATION_SCRIPT (P2PK → LeD2f on mainnet)
                // and COMBINED_DONATION_SCRIPT (P2SH → MLhSm on mainnet) have different
                // hash160 values, so hash160 matching won't find the parent.
                if (!attached && is_donation) {
                    // Without an address of its own (a P2PK script): the
                    // address of the aux coinbase's donation output on this
                    // chain, from the script bytes and the chain's versions.
                    std::string doge_donation_addr = merged_addr;
                    if (doge_donation_addr.empty() || doge_donation_addr == "donation")
                        doge_donation_addr = script_to_address(c2pool::merged::merged_donation_script(), "",
                                                               merged_p2pkh_ver, merged_p2sh_ver);

                    // Find LTC donation address: try known prefixes
                    std::string ltc_donation_key;
                    for (auto& [parent_addr, entry] : result.items()) {
                        // Pre-V36: LeD2fnn... (hash160 of DONATION_SCRIPT pubkey)
                        // V36+:    MLhSmVQ... (COMBINED_DONATION_SCRIPT P2SH)
                        if (parent_addr.rfind("LeD2f", 0) == 0 ||
                            parent_addr.rfind("MLhSm", 0) == 0)
                        {
                            ltc_donation_key = parent_addr;
                            break;
                        }
                    }
                    if (!ltc_donation_key.empty()) {
                        result[ltc_donation_key]["merged"].push_back({
                            {"symbol", ci.symbol},
                            {"address", doge_donation_addr},
                            {"amount", amount / 1e8},
                            {"source", "donation"}
                        });
                        attached = true;
                    }
                }
                if (!attached && amount > 0) {
                    std::string key = merged_addr.empty() ? (hash160_hex.empty() ? "unknown" : hash160_hex) : merged_addr;
                    if (!result.contains(key))
                        result[key] = {{"amount", 0.0}, {"merged", nlohmann::json::array()}};
                    result[key]["merged"].push_back({
                        {"symbol", ci.symbol},
                        {"address", key},
                        {"amount", amount / 1e8},
                        {"source", source}
                    });
                }
            }
        }
    }

    // Filter out entries with a zero primary amount and no merged payouts.
    // Only zero: the donation output is emitted even at --give-author 0 as a
    // 1-satoshi/duff dust marker (1e-8), which a "< 1e-6" cut dropped from
    // the "Current Payouts" card while /current_payouts still listed it.
    // p2pool web.py lists every payout regardless of amount.
    nlohmann::json filtered = nlohmann::json::object();
    for (auto& [key, entry] : result.items()) {
        double ltc_amount = entry.value("amount", 0.0);
        auto& merged = entry["merged"];
        bool has_merged = merged.is_array() && !merged.empty();
        if (ltc_amount <= 0.0 && !has_merged) continue;
        // Filter out overflow merged entries (< 0.01 DOGE or > 1B — clearly wrong).
        // Exempt source="donation": p2pool web.py forces donation_reward to >=1
        // satoshi when the V36-signaling shares all set m_donation=0, so the
        // legitimate donation entry can be 1e-8 DOGE — must not be dropped as
        // "garbage". Matches p2pool web.py:1150 which attaches donation
        // unconditionally regardless of amount.
        if (has_merged) {
            nlohmann::json good = nlohmann::json::array();
            for (auto& m : merged) {
                double amt = m.value("amount", 0.0);
                bool is_donation = (m.value("source", "") == "donation");
                if (is_donation || (amt >= 0.01 && amt < 1e9))
                    good.push_back(m);
            }
            entry["merged"] = good;
            if (ltc_amount <= 0.0 && good.empty()) continue;
        }
        filtered[key] = entry;
    }
    return filtered;
}

nlohmann::json MiningInterface::wrap_primary_payouts_as_merged()
{
    // Cold-cache fallback (see header). Wrap the live /current_payouts seam in
    // the merged {addr:{amount,merged:[]}} shape — the EXACT shape
    // compute_current_merged_payouts() produces for a node with no merged
    // children (web_server.cpp compute path :6717-6719). Read-only: it only
    // re-shapes rest_current_payouts(), which reads m_current_payouts_fn under
    // its own guard; it touches neither m_cached_merged_payouts nor m_mm_manager,
    // so it is safe on the REST thread.
    nlohmann::json out = nlohmann::json::object();
    auto payouts_json = rest_current_payouts();
    if (!payouts_json.is_object()) return out;
    for (auto& [addr, amount] : payouts_json.items())
        out[addr] = {{"amount", amount}, {"merged", nlohmann::json::array()}};
    return out;
}

nlohmann::json MiningInterface::rest_current_merged_payouts()
{
    // Return pre-computed cache from cache_pplns_at_tip() (main thread, every 2s)
    {
        std::lock_guard<std::mutex> lock(m_merged_payouts_mutex);
        if (!m_cached_merged_payouts.is_null() && !m_cached_merged_payouts.empty())
            return m_cached_merged_payouts;
    }
    // Cold-cache fallback for lanes that never run the tip cache pump (bip110:
    // MI stratum off, no fire_share_tip_refresh -> cache_pplns_at_tip is never
    // called, so the cache stays {} even though /current_payouts is populated).
    // Serve the primary /current_payouts seam wrapped in the merged shape so the
    // "Current Payouts" card (loadPayouts fetches THIS endpoint), the main-page
    // PPLNS treemap (loadMainPPLNS) and /pplns/current all fill. On LTC/DASH the
    // cache is populated by the pump, so this branch is unreachable there — the
    // behaviour where it IS reached today is {}, so this is strictly additive.
    return wrap_primary_payouts_as_merged();
}

namespace {

// Name mapping for the top-level "coin" field.
// frstrtr/the/docs/c2pool-pplns-view-module-task.md §5.1 expects the
// short symbol (e.g. "LTC"), not a class-name or lowercase variant.
const char* blockchain_short_symbol(Blockchain b)
{
    switch (b) {
        case Blockchain::LITECOIN: return "LTC";
        case Blockchain::BITCOIN:  return "BTC";
        case Blockchain::DOGECOIN: return "DOGE";
        case Blockchain::DASH:     return "DASH";
        case Blockchain::DIGIBYTE: return "DGB";
        case Blockchain::ETHEREUM: return "ETH";
        case Blockchain::MONERO:   return "XMR";
        case Blockchain::ZCASH:    return "ZEC";
        case Blockchain::UNKNOWN:
        default:                   return "UNKNOWN";
    }
}

} // namespace

nlohmann::json MiningInterface::rest_pplns_current()
{
    // Shape per frstrtr/the/docs/c2pool-pplns-view-module-task.md §5.1.
    //
    // Strategy: the existing merged-payouts cache already carries
    // primary amount + per-miner DOGE split (cached every 2s on the
    // main thread via cache_pplns_at_tip → compute_current_merged_payouts).
    // We enrich it here with per-miner aggregates (shares_in_window,
    // version, desired_version, last_share_at) derived by a single
    // walk over the sharechain window. hashrate_hps is deferred to a
    // follow-up; spec tolerates its absence.

    // Snapshot the payouts cache under the mutex, then release.
    nlohmann::json cache;
    {
        std::lock_guard<std::mutex> lock(m_merged_payouts_mutex);
        cache = m_cached_merged_payouts;
    }
    // Cold-cache fallback (parity with rest_current_merged_payouts): on lanes
    // that never run the tip cache pump the cache is {}, which would leave
    // miners[] empty even though /current_payouts is live. Wrap the primary
    // seam so the PPLNS view aggregate fills. Strictly additive — only reached
    // when the cache is empty, where today's behaviour is {}.
    if (!cache.is_object() || cache.empty())
        cache = wrap_primary_payouts_as_merged();

    // Build enrichment table from the current window. Non-fatal if the
    // window isn't available — the module degrades gracefully.
    struct Enrich {
        int    shares_in_window = 0;
        int    version          = 0;
        int    desired_version  = 0;
        double last_share_at    = 0;
    };
    std::unordered_map<std::string, Enrich> enrich;
    if (m_sharechain_window_fn) {
        auto window = m_sharechain_window_fn();
        if (window.contains("shares") && window["shares"].is_array()) {
            for (const auto& s : window["shares"]) {
                std::string addr;
                if (s.contains("m") && s["m"].is_string())
                    addr = s["m"].get<std::string>();
                if (addr.empty()) continue;
                auto& e = enrich[addr];
                e.shares_in_window++;
                double t = s.value("t", 0.0);
                if (t > e.last_share_at) {
                    e.last_share_at   = t;
                    e.version         = s.value("V",  0);
                    e.desired_version = s.value("dv", 0);
                }
            }
        }
    }

    // Compose output.
    nlohmann::json out;
    {
        std::string tip;
        int32_t     chain_length = 0;
        if (auto t = get_sharechain_tip()) {
            tip = t->hash;
            chain_length = static_cast<int32_t>(t->height);
        }
        // Short-hash (16 hex) per spec §5.1 "short-hash of current tip".
        if (tip.size() > 16) tip = tip.substr(0, 16);
        out["tip"]          = tip;
        out["window_size"]  = chain_length > 0 ? chain_length : 4320;
        // Label-aware coin symbol: a BCH / NMC / BIP110 node shares the
        // BITCOIN enum and must report its own coin, not "BTC"
        // (blockchain_short_symbol is enum-only). node_symbol() resolves the
        // configured label via the coin registry; keep the enum symbol as the
        // fallback for an unlabelled node.
        std::string coin_sym = node_symbol();
        out["coin"]         = coin_sym.empty()
                                  ? std::string(blockchain_short_symbol(m_blockchain))
                                  : coin_sym;
    }
    out["computed_at"]    = static_cast<int64_t>(std::time(nullptr));
    out["schema_version"] = "1.0";

    // Walk the cache to aggregate primary + per-chain merged totals,
    // and build the miners[] array.
    double total_primary = 0;
    std::map<std::string, double> merged_totals;
    std::vector<std::pair<std::string, nlohmann::json>> miners;
    miners.reserve(cache.is_object() ? cache.size() : 0);

    if (cache.is_object()) {
        for (const auto& [addr, entry] : cache.items()) {
            double amount = 0;
            if (entry.is_number()) {
                amount = entry.get<double>();
            } else if (entry.is_object() && entry.contains("amount")) {
                amount = entry["amount"].get<double>();
            }
            if (!(amount > 0)) continue;
            total_primary += amount;

            nlohmann::json m;
            m["address"] = addr;
            m["amount"]  = amount;
            m["pct"]     = 0;     // filled below once total is known
            // Enrichment from sharechain window.
            auto eit = enrich.find(addr);
            if (eit != enrich.end()) {
                m["shares_in_window"] = eit->second.shares_in_window;
                if (eit->second.version > 0)
                    m["version"] = eit->second.version;
                if (eit->second.desired_version > 0)
                    m["desired_version"] = eit->second.desired_version;
                if (eit->second.last_share_at > 0)
                    m["last_share_at"] = static_cast<int64_t>(eit->second.last_share_at);
            }
            // Rolling hashrate (H/s) from the in-memory ring populated
            // by record_share_difficulty. Tolerates 0 silently — the
            // spec treats hashrate_hps as optional.
            const double hps = m_hashrate_ring.hashrate(addr);
            if (hps > 0) m["hashrate_hps"] = hps;
            // Merged-chain breakdown.
            nlohmann::json merged_arr = nlohmann::json::array();
            if (entry.is_object() && entry.contains("merged")
                && entry["merged"].is_array()) {
                for (const auto& mm : entry["merged"]) {
                    double mm_amount = mm.value("amount", 0.0);
                    if (!(mm_amount > 0)) continue;
                    // Charter honesty: a merged entry must carry its real
                    // aux-chain symbol (producers set it from ci.symbol). If it
                    // is somehow absent we must NOT fabricate a specific coin --
                    // the old "DOGE" default lied on non-DOGE aux nodes and
                    // folded the amount into a bogus DOGE merged_total. Leave it
                    // unlabelled (== unknown) so it never masquerades as DOGE.
                    std::string sym = mm.value("symbol", std::string(""));
                    std::string mm_addr = mm.value("address", std::string(""));
                    if (mm_addr.empty() && mm.contains("addr"))
                        mm_addr = mm.value("addr", std::string(""));
                    if (!sym.empty())
                        merged_totals[sym] += mm_amount;
                    nlohmann::json me;
                    me["symbol"]  = sym;
                    me["address"] = mm_addr;
                    me["amount"]  = mm_amount;
                    me["pct"]     = 0;   // filled below
                    if (mm.contains("source") && mm["source"].is_string())
                        me["source"] = mm["source"];
                    merged_arr.push_back(std::move(me));
                }
            }
            m["merged"] = std::move(merged_arr);
            miners.emplace_back(addr, std::move(m));
        }
    }

    // Sort by primary amount desc, ties broken by address lex-asc
    // (spec §5.1 contract rule).
    std::sort(miners.begin(), miners.end(),
        [](const auto& a, const auto& b) {
            const double aa = a.second.value("amount", 0.0);
            const double bb = b.second.value("amount", 0.0);
            if (aa != bb) return aa > bb;
            return a.first < b.first;
        });

    // Fill pct fields now that totals are known.
    for (auto& [addr, entry] : miners) {
        (void)addr;
        double amt = entry.value("amount", 0.0);
        entry["pct"] = total_primary > 0 ? amt / total_primary : 0.0;
        if (entry.contains("merged") && entry["merged"].is_array()) {
            for (auto& mm : entry["merged"]) {
                std::string sym = mm.value("symbol", std::string(""));
                double mt = merged_totals[sym];
                mm["pct"] = mt > 0 ? mm.value("amount", 0.0) / mt : 0.0;
            }
        }
    }

    // Emit aggregate totals.
    out["total_primary"] = total_primary;
    nlohmann::json chains_arr = nlohmann::json::array();
    nlohmann::json totals_obj = nlohmann::json::object();
    for (const auto& [sym, tot] : merged_totals) {
        chains_arr.push_back(sym);
        totals_obj[sym] = tot;
    }
    out["merged_chains"] = std::move(chains_arr);
    out["merged_totals"] = std::move(totals_obj);

    // Emit miners array in sorted order.
    nlohmann::json miners_arr = nlohmann::json::array();
    miners_arr.get_ptr<nlohmann::json::array_t*>()->reserve(miners.size());
    for (auto& [addr, entry] : miners) {
        (void)addr;
        miners_arr.push_back(std::move(entry));
    }
    out["miners"] = std::move(miners_arr);
    return out;
}

nlohmann::json MiningInterface::rest_pplns_miner(const std::string& address)
{
    // Shape per frstrtr/the/docs/c2pool-pplns-view-module-task.md §5.2.
    // First-cut implementation: project from the /pplns/current miner
    // list and augment with recent_shares + sharechain lifetime counts.
    // Defers hashrate_series / version_history to a follow-up — the
    // current sharechain window gives us cadence, not a long-horizon
    // time-series.
    if (address.empty()) {
        nlohmann::json err;
        err["error"] = "miner_not_found";
        return err;
    }

    const auto current = rest_pplns_current();
    nlohmann::json out;
    out["address"] = address;

    // Scan miners[] for an exact match.
    bool in_window = false;
    if (current.contains("miners") && current["miners"].is_array()) {
        for (const auto& m : current["miners"]) {
            if (m.value("address", std::string("")) == address) {
                out["amount"]           = m.value("amount", 0.0);
                out["pct"]              = m.value("pct", 0.0);
                if (m.contains("shares_in_window"))
                    out["shares_in_window"] = m["shares_in_window"];
                if (m.contains("version"))
                    out["version"] = m["version"];
                if (m.contains("desired_version"))
                    out["desired_version"] = m["desired_version"];
                if (m.contains("last_share_at"))
                    out["last_share_at"] = m["last_share_at"];
                if (m.contains("merged"))
                    out["merged"] = m["merged"];
                in_window = true;
                break;
            }
        }
    }
    out["in_window"] = in_window;

    // recent_shares: scan the current window for this miner's shares.
    // Spec says "last N shares (configurable, default 50)"; we emit up
    // to 50 newest-first.
    //
    // While walking we also collect (t, V, dv) tuples so we can
    // compress them into version_history afterwards. Storing in a
    // local vector avoids assuming window order — we sort ascending
    // before compressing.
    nlohmann::json recent = nlohmann::json::array();
    int    shares_total = 0;
    double first_seen_at = 0;
    struct VerPoint { int64_t t; int v; int dv; };
    std::vector<VerPoint> ver_pts;
    if (m_sharechain_window_fn) {
        auto window = m_sharechain_window_fn();
        if (window.contains("shares") && window["shares"].is_array()) {
            for (const auto& s : window["shares"]) {
                if (s.value("m", std::string("")) != address) continue;
                ++shares_total;
                const double t = s.value("t", 0.0);
                if (first_seen_at == 0 || t < first_seen_at) first_seen_at = t;
                if (recent.size() < 50) {
                    nlohmann::json r;
                    if (s.contains("h")) r["h"] = s["h"];
                    if (s.contains("t")) r["t"] = s["t"];
                    if (s.contains("s")) r["s"] = s["s"];
                    if (s.contains("V")) r["V"] = s["V"];
                    recent.push_back(std::move(r));
                }
                const int v  = s.value("V",  0);
                const int dv = s.value("dv", 0);
                if (v > 0 && t > 0) {
                    ver_pts.push_back({static_cast<int64_t>(t), v, dv});
                }
            }
        }
    }
    if (!in_window && shares_total == 0) {
        nlohmann::json err;
        err["error"]   = "miner_not_found";
        err["address"] = address;
        return err;
    }
    out["shares_total"]  = shares_total;
    if (first_seen_at > 0) out["first_seen_at"] = static_cast<int64_t>(first_seen_at);
    out["recent_shares"] = std::move(recent);

    // version_history: compress the per-share (V, dv) stream into
    // transitions. First observed pair is always emitted, then each
    // pair that differs from the previous. Capped at 16 entries —
    // a runaway toggler shouldn't balloon the response.
    if (!ver_pts.empty()) {
        std::sort(ver_pts.begin(), ver_pts.end(),
            [](const VerPoint& a, const VerPoint& b) { return a.t < b.t; });
        nlohmann::json vh = nlohmann::json::array();
        int prev_v = -1, prev_dv = -1;
        for (const auto& p : ver_pts) {
            if (p.v == prev_v && p.dv == prev_dv) continue;
            nlohmann::json entry;
            entry["t"]       = p.t;
            entry["version"] = p.v;
            if (p.dv > 0) entry["desired_version"] = p.dv;
            vh.push_back(std::move(entry));
            prev_v  = p.v;
            prev_dv = p.dv;
            if (vh.size() >= 16) break;
        }
        if (!vh.empty()) out["version_history"] = std::move(vh);
    }

    // Hashrate (rolling + bucketed series) from the ring.
    const double hps = m_hashrate_ring.hashrate(address);
    if (hps > 0) out["hashrate_hps"] = hps;
    auto series = m_hashrate_ring.series(address);
    if (!series.empty()) {
        nlohmann::json series_json = nlohmann::json::array();
        for (const auto& p : series) {
            nlohmann::json point;
            point["t"]   = p.t;
            point["hps"] = p.hps;
            series_json.push_back(std::move(point));
        }
        out["hashrate_series"] = std::move(series_json);
    }
    return out;
}


nlohmann::json MiningInterface::rest_recent_merged_blocks()
{
    constexpr size_t kLimit = 50;
    nlohmann::json arr = nlohmann::json::array();

    // This node's OWN merged finds live in the found-block ledger
    // (record_merged_found_block: verified, persisted), the merged manager's
    // in-memory list holds them only until a restart -- the local submit never
    // reaches the merged block store, only peer-learned finds do. So a finder
    // that had restarted served [] here for the DOGE block it found while its
    // peers listed it (2026-11-12, DOGE 6454700). Serve the union, one row per
    // aux block hash; the ledger row fills what the manager's lacks (the
    // manager never learns the local miner, and its local parent_hash is the
    // scrypt PoW hash, not the parent block id).
    std::vector<FoundBlock> ledger;
    {
        std::lock_guard<std::mutex> lock(m_blocks_mutex);
        for (const auto& b : m_found_blocks)
            if (!is_primary_found_block(b))
                ledger.push_back(b);
    }
    std::vector<c2pool::merged::MergedMiningManager::ChainInfo> infos;
    std::vector<c2pool::merged::DiscoveredMergedBlock> discovered;      // the rows served
    std::vector<c2pool::merged::DiscoveredMergedBlock> discovered_all;  // every round's block
    if (m_mm_manager) {
        infos = m_mm_manager->get_chain_infos();
        discovered_all = m_mm_manager->get_discovered_blocks();
        discovered = discovered_all;
        if (discovered.size() > kLimit)
            discovered.erase(discovered.begin(),
                             discovered.end() - static_cast<std::ptrdiff_t>(kLimit));
    }
    auto chain_id_of = [&infos](const std::string& symbol) -> nlohmann::json {
        for (const auto& ci : infos)
            if (ci.symbol == symbol) return nlohmann::json(ci.chain_id);
        return nlohmann::json(nullptr);
    };
    auto explorer_of = [this](const std::string& symbol, const std::string& hash) -> nlohmann::json {
        const std::string prefix = merged_block_explorer_prefix(symbol, m_testnet);
        if (prefix.empty() || hash.empty()) return nlohmann::json(nullptr);
        return nlohmann::json(prefix + hash);
    };
    auto ledger_row = [&ledger](const std::string& hash) -> const FoundBlock* {
        for (const auto& b : ledger)
            if (b.hash == hash) return &b;
        return nullptr;
    };

    // ── Luck of the merged chain (core/pool_luck.hpp) ────────────────────
    // The same definitions as the parent chain, on the aux chain's own
    // rounds: the predecessor is the previous main-chain block of the SAME
    // aux chain by time, the rate is the pool's parent-chain rate (the hashes
    // that find an aux block are the parent's), the difficulty is the aux
    // block's own. Computed over the union of the manager's records and the
    // ledger rows -- every block, not only the kLimit rows served, so the
    // oldest served row still has its predecessor.
    struct AuxLuckRow {
        std::string symbol, hash;
        core::luck::RoundInput in;
        const FoundBlock* own{nullptr};   // its ledger row, if it has one
        double recorded_rate{0.0};        // the manager's rate at find (0 = none)
        RateAtFind rate;                  // the rate at find luck uses and the row serves
    };
    std::vector<AuxLuckRow> aux_rows;
    auto aux_row = [&aux_rows](const std::string& hash) -> AuxLuckRow* {
        for (auto& r : aux_rows)
            if (r.hash == hash) return &r;
        return nullptr;
    };
    for (const auto& d : discovered_all) {
        if (d.block_hash.empty() || aux_row(d.block_hash)) continue;
        AuxLuckRow r;
        r.symbol = d.symbol;
        r.hash = d.block_hash;
        r.in.ts = static_cast<double>(d.timestamp);
        r.in.height = d.height > 0 ? static_cast<uint64_t>(d.height) : 0;
        // Held by the aux daemon (accepted, a duplicate, or no clear answer):
        // a block of the aux chain until a verdict says otherwise. A refused
        // submit never was one.
        r.in.main_chain = d.accepted || d.verdict == "inconclusive"
                          || d.verdict.rfind("unknown: ", 0) == 0;
        r.in.difficulty = d.difficulty > 0.0 ? d.difficulty : 0.0;
        // The pool rate the node read when a peer's share brought the block
        // (DiscoveredMergedBlock::pool_hashrate); 0 on a record from before
        // it was kept, or one learned long after the find.
        r.recorded_rate = d.pool_hashrate > 0.0 ? d.pool_hashrate : 0.0;
        aux_rows.push_back(std::move(r));
    }
    for (const auto& b : ledger) {
        if (b.hash.empty()) continue;
        AuxLuckRow* r = aux_row(b.hash);
        if (!r) {
            AuxLuckRow fresh;
            fresh.symbol = b.chain;
            fresh.hash = b.hash;
            fresh.in.ts = static_cast<double>(b.ts);
            fresh.in.height = b.height;
            aux_rows.push_back(std::move(fresh));
            r = &aux_rows.back();
            r->in.main_chain = found_block_luck_main_chain(b);
        } else if (!found_block_luck_main_chain(b)) {
            r->in.main_chain = false;   // the ledger row carries the chain's verdict
        } else if (b.status == BlockStatus::confirmed) {
            r->in.main_chain = true;
        }
        if (b.aux_difficulty_known && b.network_difficulty > 0.0)
            r->in.difficulty = b.network_difficulty;
        r->own = &b;   // `ledger` is not touched again: the pointer stays good
    }
    // A difficulty nobody recorded: the aux header chain names it by hash.
    for (auto& r : aux_rows)
        if (!(r.in.difficulty > 0.0))
            r.in.difficulty = chain_block_difficulty(r.symbol, r.hash);

    struct AuxLuck {
        core::luck::RoundResult res;
        double difficulty{0.0};
        std::string prev_hash;
        bool main_chain{true};
        bool measured{false};
        RateAtFind rate;
    };
    std::map<std::string, AuxLuck> aux_luck;   // by aux block hash
    {
        std::set<std::string> symbols;
        for (const auto& r : aux_rows) symbols.insert(r.symbol);
        core::luck::RoundOptions opt;
        opt.history_difficulty = false;   // the history's difficulty is the parent's
        std::lock_guard<std::mutex> hlock(m_luck_history_mutex);
        // The rate at find, as far as it is a pool rate: the ledger row's,
        // else the one the manager recorded, else the history's reading at
        // the block's own time (rate_at_find_locked) -- as /recent_blocks.
        for (auto& r : aux_rows) {
            if (r.own) r.rate = rate_at_find_locked(*r.own);
            if (!(r.rate.value > 0.0) && (r.recorded_rate > 0.0 || !r.own))
                r.rate = rate_at_find_locked(r.recorded_rate,
                                             r.own ? r.own->share_difficulty : 0.0, r.in.ts);
            r.in.rate_at_find = r.rate.value;
            // Another node's measurement of the round (an imported row).
            if (r.own) {
                r.in.imported_effort = r.own->imported_effort;
                r.in.imported_coverage = r.own->imported_coverage;
            }
        }
        for (const auto& symbol : symbols) {
            std::vector<core::luck::RoundInput> in;
            std::vector<const AuxLuckRow*> who;
            for (const auto& r : aux_rows)
                if (r.symbol == symbol) { in.push_back(r.in); who.push_back(&r); }
            // The row an imported effort was timed from, among this chain's.
            for (size_t i = 0; i < in.size(); ++i) {
                const FoundBlock* own = who[i]->own;
                if (!own || !(own->imported_effort > 0.0) || own->imported_prev_hash.empty())
                    continue;
                for (size_t k = 0; k < who.size(); ++k)
                    if (who[k]->hash == own->imported_prev_hash) {
                        in[i].imported_prev = static_cast<int>(k);
                        break;
                    }
            }
            const auto res = core::luck::compute_rounds(in, m_luck_history, opt);
            for (size_t i = 0; i < res.size(); ++i) {
                AuxLuck l;
                l.res = res[i];
                l.difficulty = in[i].difficulty;
                l.main_chain = in[i].main_chain;
                l.measured = core::luck::counts_in_period(in[i], res[i]);
                l.rate = who[i]->rate;
                if (res[i].prev >= 0)
                    l.prev_hash = who[static_cast<size_t>(res[i].prev)]->hash;
                aux_luck[who[i]->hash] = std::move(l);
            }
        }
    }
    auto add_luck = [&aux_luck](nlohmann::json& j, const std::string& hash) {
        auto num = [](double v) {
            return v > 0.0 && std::isfinite(v) ? nlohmann::json(v) : nlohmann::json(nullptr);
        };
        auto it = aux_luck.find(hash);
        const AuxLuck none{};
        const AuxLuck& l = it != aux_luck.end() ? it->second : none;
        const auto m = l.res.method;
        // The aux chain's own difficulty at find; null when nobody recorded
        // it and the aux header chain does not hold the block.
        j["network_difficulty"] = num(l.difficulty);
        j["time_to_find"]       = l.res.prev >= 0 ? num(l.res.time_to_find)
                                                  : nlohmann::json(nullptr);
        j["expected_time"]      = num(l.res.expected_time);
        j["effort"]             = num(l.res.effort);
        j["luck"]               = num(l.res.luck);
        j["effort_method"]      = m == core::luck::EffortMethod::none
            ? nlohmann::json(nullptr)
            : nlohmann::json(core::luck::effort_method_name(m));
        j["prev_block_hash"]    = l.prev_hash.empty() ? nlohmann::json(nullptr)
                                                      : nlohmann::json(l.prev_hash);
        // effort_method "imported": the node this history was imported from
        // integrated the same round over more of it (history_coverage is that
        // node's coverage), as on /recent_blocks.
        j["history_coverage"]   = (m == core::luck::EffortMethod::integrated
                                   || m == core::luck::EffortMethod::single_sample
                                   || m == core::luck::EffortMethod::imported)
            ? nlohmann::json(l.res.coverage) : nlohmann::json(nullptr);
        // The pool rate at find, as /recent_blocks serves it: the GROSS
        // parent-chain pool rate (the hashes that find an aux block are the
        // parent's), "recorded" with the block or read off the rate
        // "history" at its time; null when neither. What another node's
        // --import-found-blocks takes for the row's single-sample effort.
        j["pool_hashrate_at_find"] = num(l.rate.value);
        j["pool_hashrate_source"]  =
              l.rate.source == RateAtFindSource::recorded ? nlohmann::json("recorded")
            : l.rate.source == RateAtFindSource::history  ? nlohmann::json("history")
                                                           : nlohmann::json(nullptr);
        // The row is a block of the aux chain for luck: it ends a round and
        // is a predecessor. false for a submit the aux daemon refused, an
        // orphaned or stale ledger row, and a pending one the aux chain does
        // not hold. A row with main_chain false still carries an effort and
        // a luck (timed from the last block that IS one): a consumer that
        // builds rounds from these rows must skip it, as the server does.
        j["main_chain"]         = l.main_chain;
        // What a period would count of the row (as on /recent_blocks rows).
        j["effort_covered"]     = num(core::luck::period_effort(l.res));
        j["measured"]           = l.measured;
        // Why there is no luck, when there is none.
        // (interval_unavailable: no round at all -- a row that is not a
        // block of the aux chain, with no block of the chain before it; the
        // label a parent row has in that case.)
        j["luck_method"] = m == core::luck::EffortMethod::first_block   ? "first_block"
            : m != core::luck::EffortMethod::none                       ? "simple_avg"
            : l.res.missing == core::luck::MissingInput::rate           ? "hashrate_unavailable"
            : l.res.missing == core::luck::MissingInput::difficulty     ? "netdiff_unavailable"
                                                                        : "interval_unavailable";
    };

    // #946 block detail, under the names /recent_blocks gives a parent row:
    //   tx_count       the ledger row's; null until its block body was seen
    //                  and for a block only the merged manager holds.
    //   block_reward   the coinbase value in whole coins: the ledger row's
    //                  subsidy, else the merged manager's coinbase_value (the
    //                  order /merged_miner_payouts takes them in); null when
    //                  neither holds one.
    //   confirmations  the ledger row's last recorded count, as /recent_blocks
    //                  serves it; null for a block only the merged manager
    //                  holds (it keeps no count).
    //   status         the ledger row's verdict ("pending" | "confirmed" |
    //                  "orphaned" | "stale"), as /recent_blocks serves it;
    //                  null for a block only the merged manager holds.
    //   coinbase_txid  the ledger row's; null when it has none and for a
    //                  block only the merged manager holds.
    static const char* status_str[] = {"pending", "confirmed", "orphaned", "stale"};
    auto add_detail = [](nlohmann::json& j, const FoundBlock* own, uint64_t manager_value) {
        j["tx_count"] = own && own->tx_count ? nlohmann::json(*own->tx_count)
                                             : nlohmann::json(nullptr);
        const uint64_t value = own && own->subsidy != 0 ? own->subsidy : manager_value;
        j["block_reward"] = value != 0 ? nlohmann::json(static_cast<double>(value) / 1e8)
                                       : nlohmann::json(nullptr);
        j["confirmations"] = own ? nlohmann::json(own->confirmations)
                                 : nlohmann::json(nullptr);
        j["status"] = own ? nlohmann::json(status_str[static_cast<int>(own->status)])
                          : nlohmann::json(nullptr);
        j["coinbase_txid"] = own && !own->coinbase_txid.empty() ? nlohmann::json(own->coinbase_txid)
                                                                : nlohmann::json(nullptr);
    };

    std::set<std::string> served;
    for (const auto& blk : discovered) {
        nlohmann::json j;
        // Field names match dashboard.html renderMergedBlocks() expectations
        const FoundBlock* own = ledger_row(blk.block_hash);
        std::string miner = blk.miner;
        std::string parent = blk.parent_hash;
        if (own) {
            if (miner.empty()) miner = own->miner;
            if (blk.is_local && !own->parent_hash.empty()) parent = own->parent_hash;
        }
        j["ts"]          = blk.timestamp;
        j["symbol"]      = blk.symbol;
        j["network"]     = blk.symbol;
        j["chainid"]     = blk.chain_id;
        j["pow_hash"]    = blk.block_hash;
        j["parent_hash"] = parent;
        j["height"]      = blk.height;
        bool miner_unknown = false;
        miner = found_block_row_miner(miner, &miner_unknown);
        j["miner"]       = miner.empty() ? nlohmann::json(nullptr) : nlohmann::json(miner);
        j["miner_unknown"] = miner_unknown;
        j["verified"]    = (blk.accepted || (own && own->status == BlockStatus::confirmed))
                               ? nlohmann::json(true) : nlohmann::json(nullptr);
        j["explorer_url"] = explorer_of(blk.symbol, blk.block_hash);
        add_luck(j, blk.block_hash);
        add_detail(j, own, blk.coinbase_value);
        served.insert(blk.block_hash);
        arr.push_back(std::move(j));
    }
    // Ledger rows the manager does not hold (newest first by height).
    for (const auto& b : ledger) {
        if (arr.size() >= kLimit) break;
        if (served.count(b.hash)) continue;
        served.insert(b.hash);
        nlohmann::json j;
        j["ts"]          = b.ts;
        j["symbol"]      = b.chain;
        j["network"]     = b.chain;
        j["chainid"]     = chain_id_of(b.chain);
        j["pow_hash"]    = b.hash;
        j["parent_hash"] = b.parent_hash.empty() ? nlohmann::json(nullptr)
                                                 : nlohmann::json(b.parent_hash);
        j["height"]      = b.height;
        bool miner_unknown = false;
        const std::string row_miner = found_block_row_miner(b.miner, &miner_unknown);
        j["miner"]       = row_miner.empty() ? nlohmann::json(nullptr) : nlohmann::json(row_miner);
        j["miner_unknown"] = miner_unknown;
        j["verified"]    = b.status == BlockStatus::confirmed ? nlohmann::json(true)
                         : b.status == BlockStatus::orphaned  ? nlohmann::json(false)
                                                              : nlohmann::json(nullptr);
        j["explorer_url"] = explorer_of(b.chain, b.hash);
        add_luck(j, b.hash);
        add_detail(j, &b, 0);
        arr.push_back(std::move(j));
    }
    return arr;
}

nlohmann::json MiningInterface::rest_all_merged_blocks()
{
    nlohmann::json arr = nlohmann::json::array();
    if (!m_mm_manager) return arr;

    for (const auto& blk : m_mm_manager->get_discovered_blocks()) {
        nlohmann::json j;
        j["ts"]          = blk.timestamp;
        j["symbol"]      = blk.symbol;
        j["chainid"]     = blk.chain_id;
        j["pow_hash"]    = blk.block_hash;
        j["parent_hash"] = blk.parent_hash;
        j["height"]      = blk.height;
        j["miner"]       = nullptr;
        j["verified"]    = blk.accepted ? nlohmann::json(true) : nlohmann::json(nullptr);
        arr.push_back(std::move(j));
    }
    return arr;
}

nlohmann::json MiningInterface::rest_discovered_merged_blocks()
{
    // Field names match dashboard.html renderDiscoveredMerged() expectations
    nlohmann::json arr = nlohmann::json::array();
    if (!m_mm_manager) return arr;

    for (const auto& blk : m_mm_manager->get_discovered_blocks()) {
        nlohmann::json j;
        j["ts"]               = blk.timestamp;
        j["number"]           = blk.parent_height > 0 ? nlohmann::json(blk.parent_height) : nlohmann::json(nullptr);
        j["hash"]             = blk.parent_hash;
        j["aux_block_height"] = blk.height;
        j["aux_hash"]         = blk.block_hash;
        j["aux_symbol"]       = blk.symbol;
        j["aux_reward"]       = blk.coinbase_value > 0 ? nlohmann::json(blk.coinbase_value / 1e8) : nlohmann::json(nullptr);
        bool miner_unknown = false;
        const std::string row_miner = found_block_row_miner(blk.miner, &miner_unknown);
        j["miner"]            = row_miner.empty() ? nlohmann::json(nullptr) : nlohmann::json(row_miner);
        j["miner_unknown"]    = miner_unknown;
        j["peer_addr"]        = blk.is_local ? "local" : "peer";
        j["status"]           = blk.accepted ? "confirmed" : "orphaned";
        arr.push_back(std::move(j));
    }
    return arr;
}

// ── Coin peer rows for a viewer that is not local ───────────────────────────
namespace {

// A key whose value is a peer address, whatever the value's form.
bool is_coin_peer_address_key(const std::string& key)
{
    static const char* const kAddressKeys[] = {
        "addr", "address", "addrlocal", "addrbind", "host", "ip", "endpoint", "peer", "remote"};
    for (const char* k : kAddressKeys)
        if (key == k)
            return true;
    return false;
}

// A string that names a peer, as an object key or as a value: an IP endpoint
// ("203.0.113.7", "203.0.113.7:9999", "[2001:db8::5]:9999"), a host name
// with a port ("seed.example.org:9999", "<56 base32>.onion:9999": one colon,
// a port in 1..65535, a host of letters, digits, '.', '-' and '_'), or an
// I2P host with port 0 ("<52 base32>.b32.i2p:0", the form Bitcoin Core
// writes for an I2P peer), or an onion or I2P host with no port
// ("<56 base32>.onion", "<52 base32>.b32.i2p"). Port 0 on any other host
// is not a peer, nor is a host name with no port. The .onion / .i2p
// suffixes are matched in any case.
bool is_coin_peer_endpoint(const std::string& s)
{
    if (core::is_ip_endpoint(s))
        return true;
    const core::HostPort hp = core::parse_host_port(s);
    std::string lower(s);
    for (char& c : lower)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    const bool i2p_port0 = !hp.port && lower.ends_with(".i2p:0");
    const bool bare_overlay = s.find(':') == std::string::npos && (lower.ends_with(".onion") || lower.ends_with(".i2p"));
    if (!(hp.port || i2p_port0 || bare_overlay) || hp.host.empty())
        return false;
    for (const char c : hp.host)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '.' && c != '-' && c != '_')
            return false;
    return true;
}

void mask_coin_peer_value(nlohmann::json& j, bool address_key);

// An object at any depth of the coin peer rows: each value by its key, and a
// key that names a peer replaced by its token. Keys that give one token keep
// one entry.
void mask_coin_peer_object(nlohmann::json& obj)
{
    nlohmann::json out = nlohmann::json::object();
    for (auto it = obj.begin(); it != obj.end(); ++it) {
        nlohmann::json value = std::move(it.value());
        mask_coin_peer_value(value, is_coin_peer_address_key(it.key()));
        const std::string key = is_coin_peer_endpoint(it.key()) ? core::mask_coin_peer_endpoint(it.key()) : it.key();
        out[key] = std::move(value);
    }
    obj = std::move(out);
}

// One value of the coin peer rows. A string under an address key becomes its
// core::mask_coin_peer_endpoint() token, and so does any other string that
// names a peer (is_coin_peer_endpoint(): an IP endpoint, "name:port", an
// onion or I2P endpoint), as a row, an array element or under any key; ""
// and "private" are kept. Under an address key a value that is not a string
// is null. Arrays and objects are walked; numbers, booleans and null under
// other keys are kept.
void mask_coin_peer_value(nlohmann::json& j, bool address_key)
{
    if (j.is_string()) {
        const std::string v = j.get<std::string>();
        if (v.empty() || v == "private")
            return;
        if (address_key || is_coin_peer_endpoint(v))
            j = core::mask_coin_peer_endpoint(v);
    } else if (address_key) {
        j = nullptr;
    } else if (j.is_array()) {
        for (auto& e : j)
            mask_coin_peer_value(e, false);
    } else if (j.is_object()) {
        mask_coin_peer_object(j);
    }
}

}  // namespace

void mask_coin_peer_rows(nlohmann::json& rows)
{
    if (!rows.is_array()) {
        // A "peers" value that is not an array: the same rule from its top.
        mask_coin_peer_value(rows, false);
        return;
    }
    for (auto& row : rows) {
        if (row.is_object())
            mask_coin_peer_object(row);
        else
            mask_coin_peer_value(row, false);
    }
}

namespace {

// The IP hosts of in_use[coin][set] (canonical text); entries that are not
// IP endpoints (a host name pin) match no feed entry.
std::set<std::string> coin_peer_in_use_ips(const nlohmann::json& in_use, const std::string& coin,
                                           const char* set)
{
    std::set<std::string> ips;
    const auto c = in_use.find(coin);
    if (c == in_use.end() || !c->is_object())
        return ips;
    const auto list = c->find(set);
    if (list == c->end() || !list->is_array())
        return ips;
    for (const auto& e : *list)
        if (e.is_string())
            if (const auto ip = core::coin_peer_endpoint_ip(e.get<std::string>()))
                ips.insert(ip->ip);
    return ips;
}

// The IPv4 address an IPv6 form carries (canonical IPv6 text in): 6to4
// 2002:AABB:CCDD::/48 (RFC 3056), NAT64 64:ff9b::/96 (RFC 6052) and
// IPv4-compatible ::/96 ([::7f00:1]). The shared classifier reads only
// ::ffff:0:0/96 that way (canonical_ip already gives that form as IPv4), so
// this feed judges the other three here.
std::optional<std::string> coin_peer_embedded_ipv4(const std::string& ip)
{
    boost::system::error_code ec;
    const auto a = boost::asio::ip::make_address(ip, ec);
    if (ec || !a.is_v6())
        return std::nullopt;
    const auto b = a.to_v6().to_bytes();
    auto v4_at = [&b](size_t i) {
        return boost::asio::ip::address_v4(
                   boost::asio::ip::address_v4::bytes_type{b[i], b[i + 1], b[i + 2], b[i + 3]})
            .to_string();
    };
    if (b[0] == 0x20 && b[1] == 0x02)
        return v4_at(2);   // 6to4
    const bool zero_4_to_12 = std::all_of(b.begin() + 4, b.begin() + 12, [](unsigned char x) { return x == 0; });
    if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b && zero_4_to_12)
        return v4_at(12);   // NAT64 well-known prefix
    if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && zero_4_to_12)
        return v4_at(12);   // IPv4-compatible
    return std::nullopt;
}

// fec0::/10, IPv6 site-local (deprecated by RFC 3879, never global); the
// shared classifier counts it routable.
bool coin_peer_site_local(const std::string& ip)
{
    boost::system::error_code ec;
    const auto a = boost::asio::ip::make_address(ip, ec);
    if (ec || !a.is_v6())
        return false;
    const auto b = a.to_v6().to_bytes();
    return b[0] == 0xfe && (b[1] & 0xc0) == 0xc0;
}

}  // namespace

nlohmann::json coin_peer_seeds_for_remote_viewer(const nlohmann::json& feed,
                                                 const nlohmann::json& in_use)
{
    nlohmann::json out = nlohmann::json::object();
    if (!feed.is_object())
        return out;
    for (auto it = feed.begin(); it != feed.end(); ++it) {
        const auto connected = coin_peer_in_use_ips(in_use, it.key(), "connected");
        const auto pinned = coin_peer_in_use_ips(in_use, it.key(), "pinned");
        nlohmann::json seeds = nlohmann::json::array();
        if (!it.value().is_array()) {
            out[it.key()] = std::move(seeds);
            continue;
        }
        const auto use = in_use.find(it.key());
        if (use == in_use.end() || !use->is_object()) {
            out[it.key()] = std::move(seeds);   // this coin's peers in use are not known
            continue;
        }
        for (const auto& e : it.value()) {
            if (!e.is_string())
                continue;
            const std::string entry = e.get<std::string>();
            const auto ip = core::coin_peer_endpoint_ip(entry);
            if (!ip || !ip->port)
                continue;   // not "ip:port"
            if (!::is_routable(ip->ip))
                continue;   // not publicly routable
            if (coin_peer_site_local(ip->ip))
                continue;   // fec0::/10
            const auto v4 = coin_peer_embedded_ipv4(ip->ip);
            if (v4 && !::is_routable(*v4))
                continue;   // carries an IPv4 that is not publicly routable
            if (connected.count(ip->ip) != 0)
                continue;   // connected now, inbound or outbound
            if (v4 && connected.count(*v4) != 0)
                continue;   // connected now, by the IPv4 it carries
            if (pinned.count(ip->ip) != 0)
                continue;   // a pinned or connect target
            if (v4 && pinned.count(*v4) != 0)
                continue;   // pinned, by the IPv4 it carries
            seeds.push_back(entry);
        }
        out[it.key()] = std::move(seeds);
    }
    return out;
}

// ── Embedded coin header-sync merge (dashboard telemetry only) ──────────────
// Folds the per-lane coin header-sync provider snapshot into a
// /broadcaster_status response so the dashboard's "embedded daemon REAL sync"
// card (header_height/target_height/sync_percent + synced flag) and the
// "Header Sync %" stat card (current_height vs max connected-peer
// startingheight) render real values instead of blanks. STRICTLY ADDITIVE:
// pre-existing keys (running, last_broadcast, peers, chains, ...) are never
// overwritten, so every current consumer keeps its exact contract.
//   header_height / current_height = the embedded coin header-chain TIP (the
//     real coin header chain the node syncs -- NOT the sharechain height).
//   target_height = the lane's best network-tip estimate, raised to the max
//     startingheight among the provider's connected peers; 0 when unknown.
//   sync_percent  = clamp(100 * header_height / target_height, 0..100);
//     100 when the target is unknown but the lane says synced, else 0.
//   synced        = the lane's verdict when it states one, else header within
//     2 blocks of a known target. syncing = !synced.
//   connected_peers = the provider's peer list (carries startingheight so the
//     dashboard can compute max itself); mirrored into "peers" only when no
//     other source populated that key.
void MiningInterface::augment_with_coin_sync_status(nlohmann::json& result)
{
    if (!m_coin_sync_status_fn) return;
    nlohmann::json s;
    try { s = m_coin_sync_status_fn(); } catch (...) { return; }
    if (!s.is_object()) return;

    const uint64_t header_height = s.value("header_height", 0ull);
    uint64_t target_height = s.value("target_height", 0ull);

    nlohmann::json peers = nlohmann::json::array();
    if (s.contains("peers") && s["peers"].is_array()) {
        peers = s["peers"];
        for (const auto& p : peers) {
            if (!p.is_object() || !p.value("connected", true)) continue;
            const uint64_t sh = p.value("startingheight", 0ull);
            if (sh > target_height) target_height = sh;
        }
    }

    bool synced;
    double sync_percent;
    if (target_height > 0) {
        sync_percent = 100.0 * static_cast<double>(header_height)
                             / static_cast<double>(target_height);
        if (sync_percent > 100.0) sync_percent = 100.0;
        if (sync_percent < 0.0)   sync_percent = 0.0;
        synced = (header_height + 2 >= target_height);
    } else {
        synced = s.value("synced", false);
        sync_percent = synced ? 100.0 : 0.0;
    }
    // The lane's own verdict, when it states one, wins over the heuristic.
    if (s.contains("synced") && s["synced"].is_boolean())
        synced = s["synced"].get<bool>();

    if (!result.contains("header_height"))   result["header_height"]   = header_height;
    if (!result.contains("current_height"))  result["current_height"]  = header_height;
    if (!result.contains("target_height"))   result["target_height"]   = target_height;
    if (!result.contains("sync_percent"))    result["sync_percent"]    = sync_percent;
    if (!result.contains("synced"))          result["synced"]          = synced;
    if (!result.contains("syncing"))         result["syncing"]         = !synced;
    if (!result.contains("connected_peers")) result["connected_peers"] = peers;
    if (!result.contains("peers") && !peers.empty()) result["peers"] = peers;
}

nlohmann::json MiningInterface::rest_broadcaster_status(bool reveal_ips)
{
    nlohmann::json result = broadcaster_status_body();
    if (!reveal_ips) {
        if (result.contains("peers"))
            core::mask_coin_peer_rows(result["peers"]);
        if (result.contains("connected_peers"))
            core::mask_coin_peer_rows(result["connected_peers"]);
    }
    return result;
}

nlohmann::json MiningInterface::rest_merged_broadcaster_status(bool reveal_ips)
{
    nlohmann::json result = merged_broadcaster_status_body();
    if (!reveal_ips && result.contains("peers"))
        core::mask_coin_peer_rows(result["peers"]);
    return result;
}

nlohmann::json MiningInterface::broadcaster_status_body()
{
    nlohmann::json result = nlohmann::json::object();

    // LTC / merged-mining path: broadcaster is driven by MM manager.
    if (m_mm_manager && m_mm_manager->has_chains()) {
        result["running"] = true;
        result["enabled"] = true;
        result["chains"] = m_mm_manager->chain_count();
        result["total_blocks_found"] = m_mm_manager->get_total_blocks();
        if (m_ltc_peer_info_fn)
            result["peers"] = m_ltc_peer_info_fn();
        augment_with_coin_sync_status(result);
        return result;
    }

    // Non-merged path (e.g. Dash SPV): coin_peer_info_fn provides the
    // daemon P2P peer list so the dashboard's "Parent Chain Peers" panel
    // can render dashd connections. Runs true iff the callback is wired
    // AND at least one peer is connected.
    if (m_coin_peer_info_fn) {
        auto peers = m_coin_peer_info_fn();
        bool any_connected = false;
        if (peers.is_array()) {
            for (const auto& p : peers)
                if (p.value("connected", false)) { any_connected = true; break; }
        }
        result["running"] = any_connected;
        result["enabled"] = true;
        result["peers"] = std::move(peers);
        result["total_blocks_found"] = 0;  // no coin-side found-block counter yet
        augment_with_coin_sync_status(result);
        return result;
    }

    // Fallback path. The historical {last_broadcast, running} pair stays --
    // the header-sync fields ride ADDITIVELY beside it. When the sync
    // provider reports at least one CONNECTED coin peer the embedded node IS
    // relaying, so running mirrors the coin_peer_info_fn semantics above
    // (running == any_connected); with no provider or no peers it remains
    // false, byte-identical to the old emit.
    result["running"] = false;
    result["last_broadcast"] = nullptr;
    augment_with_coin_sync_status(result);
    if (result.contains("connected_peers") && result["connected_peers"].is_array()) {
        for (const auto& p : result["connected_peers"]) {
            if (p.is_object() && p.value("connected", false)) {
                result["running"] = true;
                break;
            }
        }
    }
    return result;
}

nlohmann::json MiningInterface::merged_broadcaster_status_body()
{
    nlohmann::json result = nlohmann::json::object();
    if (!m_mm_manager || !m_mm_manager->has_chains()) {
        result["running"] = false;
        result["last_broadcast"] = nullptr;
        result["chains"] = nlohmann::json::object();
        return result;
    }

    result["running"] = true;

    nlohmann::json chains = nlohmann::json::object();
    for (const auto& ci : m_mm_manager->get_chain_infos()) {
        nlohmann::json ch;
        ch["chain_id"]       = ci.chain_id;
        ch["current_height"] = ci.current_height;
        ch["current_tip"]    = ci.current_tip;
        ch["p2p_port"]       = ci.p2p_port;
        ch["blocks_found"]   = m_mm_manager->get_chain_block_count(ci.chain_id);
        chains[ci.symbol]    = std::move(ch);
    }
    result["chains"] = std::move(chains);

    // DOGE P2P peer info
    if (m_doge_peer_info_fn)
        result["peers"] = m_doge_peer_info_fn();

    return result;
}

void MiningInterface::add_netdiff_sample(double difficulty, const std::string& source)
{
    if (difficulty <= 0) return;
    // Skip if unchanged from last sample (dedup same-block updates)
    if (difficulty == m_last_netdiff_sampled && source == "periodic") return;
    m_last_netdiff_sampled = difficulty;

    std::lock_guard<std::mutex> lock(m_netdiff_mutex);
    double now = static_cast<double>(std::time(nullptr));
    m_netdiff_history.push_back({now, difficulty, source});
    // Cap at 2000 samples (oldest first)
    while (m_netdiff_history.size() > 2000)
        m_netdiff_history.erase(m_netdiff_history.begin());
}

void MiningInterface::update_network_difficulty(double difficulty, const std::string& source)
{
    // Mirror of the refresh_work() network-difficulty commit (web_server.cpp
    // ~1590) for coin-tip sources that never run refresh_work() (daemonless
    // DASH). Store the atomic every consumer reads (/global_stats,
    // record_found_block's netdiff fallback, attempts_to_block) and append a
    // graph sample. add_netdiff_sample() already dedups & bounds the history.
    if (difficulty <= 0.0) return;
    m_network_difficulty.store(difficulty, std::memory_order_relaxed);
    if (m_on_network_difficulty_fn) {
        try { m_on_network_difficulty_fn(difficulty); } catch (...) {}
    }
    add_netdiff_sample(difficulty, source);
}

nlohmann::json MiningInterface::rest_network_difficulty()
{
    nlohmann::json arr = nlohmann::json::array();
    {
        std::lock_guard<std::mutex> lock(m_netdiff_mutex);
        for (const auto& s : m_netdiff_history)
            arr.push_back({{"ts", s.ts}, {"network_diff", s.difficulty}, {"source", s.source}});
    }
    // If empty, at least return current
    if (arr.empty()) {
        double diff = m_network_difficulty.load(std::memory_order_relaxed);
        arr.push_back({
            {"ts", static_cast<double>(std::time(nullptr))},
            {"network_diff", diff},
            {"source", "current"}
        });
    }
    return arr;
}

nlohmann::json MiningInterface::rest_network_difficulty(const std::string& period)
{
    std::vector<std::pair<double, double>> samples;
    {
        std::lock_guard<std::mutex> lock(m_netdiff_mutex);
        samples.reserve(m_netdiff_history.size());
        for (const auto& s : m_netdiff_history)
            samples.emplace_back(s.ts, s.difficulty);
    }
    return window_network_difficulty(
        samples, static_cast<double>(std::time(nullptr)), period,
        m_network_difficulty.load(std::memory_order_relaxed));
}

nlohmann::json MiningInterface::window_network_difficulty(
    const std::vector<std::pair<double, double>>& samples,
    double now, const std::string& period, double current_diff)
{
    // Same tables as p2pool-dash web.py get_network_difficulty_samples().
    struct PeriodSpec { const char* name; double seconds; size_t max_points; int num_fill; };
    static const PeriodSpec kSpecs[] = {
        {"hour",  3600.0,             30, 6},
        {"day",   86400.0,           600, 12},
        {"week",  86400.0 * 7,      1000, 14},
        {"month", 86400.0 * 30,     1500, 15},
        {"year",  86400.0 * 365,    2000, 26},
    };
    const PeriodSpec* spec = &kSpecs[1];
    for (const auto& k : kSpecs)
        if (period == k.name) { spec = &k; break; }
    const double min_time = now - spec->seconds;

    struct Point { double ts; double diff; const char* source; };
    std::vector<Point> out;
    const std::pair<double, double>* prior = nullptr;
    std::vector<Point> in_window;
    for (const auto& s : samples) {
        if (s.first < min_time) prior = &s;
        else in_window.push_back({s.first, s.second, "sample"});
    }

    if (!in_window.empty()) {
        if (prior) out.push_back({min_time, prior->second, "window_start"});
        out.insert(out.end(), in_window.begin(), in_window.end());
        if (current_diff > 0 && std::abs(out.back().ts - now) > 30)
            out.push_back({now, current_diff, "current"});
        if (out.size() > spec->max_points) {
            // Keep every Nth point plus the first and last.
            const double step = static_cast<double>(out.size()) / spec->max_points;
            std::vector<Point> ds{out.front()};
            for (double pos = step; static_cast<size_t>(pos) < out.size() - 1; pos += step)
                ds.push_back(out[static_cast<size_t>(pos)]);
            ds.push_back(out.back());
            out.swap(ds);
        }
    } else {
        // No sample inside the window: hold the last known value across it.
        const double start = prior ? prior->second : current_diff;
        if (start <= 0) return nlohmann::json::array();
        out.push_back({min_time, start, "window_start"});
        if (current_diff > 0) out.push_back({now, current_diff, "current"});
        // Gap interpolation so a sparse window still draws a line.
        const double step = spec->seconds / spec->num_fill;
        const std::vector<Point> known = out;
        for (int i = 1; i < spec->num_fill; ++i) {
            const double t = min_time + i * step;
            bool has_near = false;
            for (const auto& r : known)
                if (std::abs(r.ts - t) < step / 2) { has_near = true; break; }
            if (has_near) continue;
            const Point* prev = nullptr;
            const Point* next = nullptr;
            for (const auto& r : known) {
                if (r.ts <= t) prev = &r;
                else if (!next) next = &r;
            }
            double d = start;
            if (prev && next && next->ts > prev->ts)
                d = prev->diff + (t - prev->ts) / (next->ts - prev->ts) * (next->diff - prev->diff);
            else if (prev) d = prev->diff;
            else if (next) d = next->diff;
            out.push_back({t, d, "interpolated"});
        }
        std::stable_sort(out.begin(), out.end(),
                         [](const Point& a, const Point& b) { return a.ts < b.ts; });
    }

    nlohmann::json arr = nlohmann::json::array();
    for (const auto& p : out)
        arr.push_back({{"ts", p.ts}, {"network_diff", p.diff}, {"source", p.source}});
    return arr;
}

// ──────────── Stratum worker session tracking ───────────────────────────

void MiningInterface::register_stratum_worker(const std::string& session_id, const WorkerInfo& info)
{
    std::lock_guard<std::mutex> lock(m_stratum_workers_mutex);
    m_stratum_workers[session_id] = info;
}

void MiningInterface::unregister_stratum_worker(const std::string& session_id)
{
    std::lock_guard<std::mutex> lock(m_stratum_workers_mutex);
    m_stratum_workers.erase(session_id);
}

void MiningInterface::update_stratum_worker(const std::string& session_id,
                                             double hashrate, double dead_hashrate, double difficulty,
                                             uint64_t accepted, uint64_t rejected, uint64_t stale)
{
    std::lock_guard<std::mutex> lock(m_stratum_workers_mutex);
    auto it = m_stratum_workers.find(session_id);
    if (it != m_stratum_workers.end()) {
        if (accepted > it->second.accepted)
            it->second.last_accepted_at = std::chrono::steady_clock::now();
        it->second.hashrate = hashrate;
        it->second.dead_hashrate = dead_hashrate;
        it->second.difficulty = difficulty;
        it->second.accepted = accepted;
        it->second.rejected = rejected;
        it->second.stale = stale;
    }
}

void MiningInterface::update_stratum_worker_payout_warning(const std::string& session_id, const std::string& warning)
{
    std::lock_guard<std::mutex> lock(m_stratum_workers_mutex);
    auto it = m_stratum_workers.find(session_id);
    if (it != m_stratum_workers.end())
        it->second.payout_warning = warning;
}

void MiningInterface::update_stratum_worker_rtt(const std::string& session_id, double rtt_ms)
{
    std::lock_guard<std::mutex> lock(m_stratum_workers_mutex);
    auto it = m_stratum_workers.find(session_id);
    if (it != m_stratum_workers.end())
        it->second.rtt_ms = rtt_ms;
}

std::map<std::string, MiningInterface::WorkerInfo> MiningInterface::get_stratum_workers() const
{
    std::lock_guard<std::mutex> lock(m_stratum_workers_mutex);
    return m_stratum_workers;
}

std::map<std::string, MiningInterface::WorkerInfo> MiningInterface::effective_stratum_workers() const
{
    {
        std::lock_guard<std::mutex> lock(m_stratum_workers_mutex);
        if (!m_stratum_workers.empty())
            return m_stratum_workers;   // LTC path: dashboard-owned acceptor
    }
    // Coin targets (c2pool-dash) run their stratum acceptor against a separate
    // IWorkSource; its per-connection registry is the ground truth.
    if (m_stratum_workers_fn)
        return m_stratum_workers_fn();
    return {};
}

MiningInterface::CoinWorkInfo MiningInterface::refresh_coin_work()
{
    CoinWorkInfo coin_work;
    if (m_coin_work_fn) coin_work = m_coin_work_fn();
    if (coin_work.valid && coin_work.network_difficulty > 0.0)
        m_network_difficulty.store(coin_work.network_difficulty, std::memory_order_relaxed);
    return coin_work;
}

MiningInterface::WorkerLiveness MiningInterface::classify_worker_liveness(
    const WorkerInfo& w,
    std::optional<std::chrono::steady_clock::time_point> last_share_at,
    std::chrono::steady_clock::time_point now)
{
    WorkerLiveness out;
    out.has_shared = last_share_at.has_value();

    // Expected seconds between accepted shares at this session's vardiff.
    double expected_s = 0.0;
    if (w.hashrate > 0.0 && w.difficulty > 0.0)
        expected_s = w.difficulty * 4294967296.0 / w.hashrate;
    double scaled = expected_s * kSilentExpectedIntervals;
    int64_t thr = kSilentFloorSeconds;
    if (scaled > static_cast<double>(thr))
        thr = scaled >= static_cast<double>(kSilentCapSeconds)
            ? kSilentCapSeconds : static_cast<int64_t>(std::ceil(scaled));
    out.threshold_seconds = thr;

    // No share and no known connect time: nothing to measure from, so never
    // call it silent.
    if (!last_share_at && w.connected_at == std::chrono::steady_clock::time_point{})
        return out;

    const auto ref = last_share_at ? *last_share_at : w.connected_at;
    out.silent_seconds = std::max<int64_t>(0,
        std::chrono::duration_cast<std::chrono::seconds>(now - ref).count());
    out.silent = out.silent_seconds >= thr;
    return out;
}

std::pair<nlohmann::json, nlohmann::json> MiningInterface::submitting_miner_rates(
    const std::map<std::string, WorkerInfo>& workers,
    const std::map<std::string, WorkerLiveness>& liveness)
{
    nlohmann::json rates = nlohmann::json::object();
    nlohmann::json dead  = nlohmann::json::object();
    for (const auto& [sid, w] : workers) {
        const auto lv = liveness.find(sid);
        if (lv == liveness.end() || !is_submitting(lv->second)) continue;
        // Key by the FULL stratum username (ADDRESS.worker) so each D9/worker
        // gets its own bucket; fall back to the bare address when no worker
        // suffix was supplied. Read/web-stats path only — pool-wide aggregates
        // (poolhashps, shares, payouts) are unchanged.
        const std::string key = w.worker_name.empty()
                                    ? w.username
                                    : w.username + "." + w.worker_name;
        rates[key] = rates.value(key, 0.0) + w.hashrate;
        dead[key]  = dead.value(key, 0.0) + w.dead_hashrate;
    }
    return {rates, dead};
}

const char* MiningInterface::session_state(const WorkerLiveness& lv)
{
    if (!lv.has_shared) return "standby";
    if (!lv.silent) return "hashing";
    // Failback: silent here, but its address hashes through another node.
    return lv.hashing_elsewhere ? "standby" : "stalled";
}

void MiningInterface::mark_hashing_elsewhere(const std::map<std::string, WorkerInfo>& workers,
                                             std::map<std::string, WorkerLiveness>& liveness,
                                             const core::stratum::AddressActivity& activity,
                                             int64_t now_unix)
{
    // The relay's "no worker of that address is up here": an address with a
    // hashing session here is not hashing elsewhere, for any of its sessions.
    std::set<std::string> hashing_here;
    for (const auto& [sid, w] : workers) {
        const auto it = liveness.find(sid);
        if (it != liveness.end() && it->second.has_shared && !it->second.silent)
            hashing_here.insert(core::stratum::payout_address_of(w.username));
    }
    for (const auto& [sid, w] : workers) {
        const auto it = liveness.find(sid);
        if (it == liveness.end()) continue;
        WorkerLiveness& lv = it->second;
        lv.hashing_elsewhere = false;
        if (lv.has_shared && !lv.silent) continue;   // hashing here
        const std::string addr = core::stratum::payout_address_of(w.username);
        const auto newest = activity.newest(addr, now_unix);
        if (!newest) continue;                        // no evidence
        const int64_t last_here = lv.has_shared ? now_unix - lv.silent_seconds : 0;
        lv.hashing_elsewhere = core::stratum::hashing_elsewhere(
            *newest, last_here, now_unix, hashing_here.count(addr) > 0);
    }
}

std::map<std::string, MiningInterface::WorkerLiveness>
MiningInterface::observe_worker_liveness(const std::map<std::string, WorkerInfo>& workers,
                                         std::chrono::steady_clock::time_point now) const
{
    std::map<std::string, WorkerLiveness> out;
    {
        std::lock_guard<std::mutex> lock(m_share_seen_mutex);
        for (auto it = m_share_seen.begin(); it != m_share_seen.end();) {
            if (workers.count(it->first)) ++it;
            else it = m_share_seen.erase(it);   // session gone
        }
        for (const auto& [sid, w] : workers) {
            auto [it, fresh] = m_share_seen.try_emplace(sid);
            ShareSeen& seen = it->second;
            if (fresh || w.accepted != seen.accepted) {
                if (w.accepted > 0)
                    seen.last_share_at = now;
                else
                    seen.last_share_at.reset();
                seen.accepted = w.accepted;
            }
            // A registry that stamps the share time gives the exact age; the
            // poll stamp above is the fallback for one that does not.
            if (w.accepted > 0 && w.last_accepted_at != std::chrono::steady_clock::time_point{}
                && w.last_accepted_at <= now)
                seen.last_share_at = w.last_accepted_at;
            out[sid] = classify_worker_liveness(w, seen.last_share_at, now);
        }
    }
    // Failback evidence: one cached sharechain snapshot (no tracker access on
    // this thread), applied outside the share-seen lock.
    if (m_address_activity_fn && !out.empty())
        mark_hashing_elsewhere(workers, out, m_address_activity_fn(),
                               static_cast<int64_t>(std::time(nullptr)));
    return out;
}

nlohmann::json MiningInterface::silent_workers_list(
    const std::map<std::string, WorkerInfo>& workers,
    const std::map<std::string, WorkerLiveness>& liveness)
{
    struct Agg {
        bool silent{true};
        bool has_shared{false};
        bool hashing_elsewhere{true};   // every connection hashing elsewhere
        int64_t silent_seconds{std::numeric_limits<int64_t>::max()};
        int64_t threshold_seconds{0};
        int connections{0};
    };
    std::map<std::string, Agg> by_worker;
    for (const auto& [sid, w] : workers) {
        auto lv_it = liveness.find(sid);
        if (lv_it == liveness.end()) continue;
        const WorkerLiveness& lv = lv_it->second;
        const std::string key = w.worker_name.empty()
            ? w.username : w.username + "." + w.worker_name;
        Agg& a = by_worker[key];
        a.silent = a.silent && lv.silent;
        a.has_shared = a.has_shared || lv.has_shared;
        a.hashing_elsewhere = a.hashing_elsewhere && lv.hashing_elsewhere;
        ++a.connections;
        if (lv.silent_seconds < a.silent_seconds) {
            a.silent_seconds = lv.silent_seconds;
            a.threshold_seconds = lv.threshold_seconds;
        }
    }

    std::vector<std::pair<std::string, Agg>> silent;
    for (const auto& [key, a] : by_worker)
        if (a.silent) silent.emplace_back(key, a);
    std::stable_sort(silent.begin(), silent.end(), [](const auto& x, const auto& y) {
        return x.second.silent_seconds > y.second.silent_seconds;
    });

    nlohmann::json out = nlohmann::json::array();
    for (const auto& [key, a] : silent) {
        out.push_back({
            {"worker", key},
            {"silent_seconds", a.silent_seconds},
            {"threshold_seconds", a.threshold_seconds},
            {"has_shared", a.has_shared},
            {"state", a.has_shared && !a.hashing_elsewhere ? "stalled" : "standby"},
            {"hashing_elsewhere", a.hashing_elsewhere},
            {"connections", a.connections}
        });
    }
    return out;
}

// ──────────── /web/ sub-endpoints (share chain inspection) ───────────────

nlohmann::json MiningInterface::rest_web_heads()
{
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        if (sc.contains("heads"))
            return sc["heads"];
    }
    return nlohmann::json::array();
}

nlohmann::json MiningInterface::rest_web_verified_heads()
{
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        if (sc.contains("verified_heads"))
            return sc["verified_heads"];
    }
    return nlohmann::json::array();
}

nlohmann::json MiningInterface::rest_web_tails()
{
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        if (sc.contains("tails"))
            return sc["tails"];
    }
    return nlohmann::json::array();
}

nlohmann::json MiningInterface::rest_web_verified_tails()
{
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        if (sc.contains("verified_tails"))
            return sc["verified_tails"];
    }
    return nlohmann::json::array();
}

nlohmann::json MiningInterface::rest_web_my_share_hashes()
{
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        if (sc.contains("my_share_hashes"))
            return sc["my_share_hashes"];
    }
    return nlohmann::json::array();
}

nlohmann::json MiningInterface::rest_web_my_share_hashes50()
{
    auto all = rest_web_my_share_hashes();
    if (all.is_array() && all.size() > 50) {
        nlohmann::json trimmed = nlohmann::json::array();
        for (size_t i = 0; i < 50; ++i)
            trimmed.push_back(all[i]);
        return trimmed;
    }
    return all;
}

nlohmann::json MiningInterface::rest_web_share(const std::string& hash)
{
    // Use dedicated share lookup if wired
    bool busy = false;
    if (m_share_lookup_fn) {
        auto result = m_share_lookup_fn(hash);
        if (!result.is_null() && !result.contains("error"))
            return result;
        // The tracker was locked for an update: say so, so share.html asks
        // again instead of showing a held share as not found.
        busy = result.is_object() && result["error"].is_string()
               && result["error"].get<std::string>() == "tracker busy";
    }
    nlohmann::json result = nlohmann::json::object();
    result["error"] = busy ? "tracker busy" : "share not found";
    result["hash"] = hash;
    return result;
}

nlohmann::json MiningInterface::rest_web_payout_address(const std::string& hash)
{
    auto share = rest_web_share(hash);
    if (share.contains("share_data") && share["share_data"].contains("payout_address"))
        return share["share_data"]["payout_address"];
    return "";
}

nlohmann::json MiningInterface::rest_web_log_json()
{
    std::lock_guard<std::mutex> lock(m_stat_log_mutex);
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& entry : m_stat_log) {
        arr.push_back({
            {"time", entry.time},
            {"pool_hash_rate", entry.pool_hash_rate},
            {"pool_stale_prop", entry.pool_stale_prop},
            {"local_hash_rates", entry.local_hash_rates},
            {"shares", entry.shares},
            {"stale_shares", entry.stale_shares},
            {"current_payout", entry.current_payout},
            {"peers", entry.peers},
            {"attempts_to_share", entry.attempts_to_share},
            {"attempts_to_block", entry.attempts_to_block},
            {"block_value", entry.block_value}
        });
    }
    return arr;
}

namespace {
// The "pool_rates" graph series from one stat-log sample, as p2pool's
// get_stale_counts(rates=True) defines them: "good" is the work rate of the
// shares that made the chain -- which IS the pool estimator's reading
// (get_pool_attempts_per_second sums exactly those shares) -- and "orphan" is
// the stale work on top of it, so good + orphan is the gross pool rate
// (/global_stats pool_hash_rate). "good" was the estimator's reading times
// (1 - stale_prop): the non-stale rate discounted for stales a second time.
// Returns (good, orphan).
std::pair<double, double> pool_rates_split(double nonstale_rate, double stale_prop)
{
    if (!(nonstale_rate > 0.0))
        return {0.0, 0.0};
    return {nonstale_rate, core::luck::gross_rate(nonstale_rate, stale_prop) - nonstale_rate};
}
} // namespace

nlohmann::json MiningInterface::rest_web_graph_data(const std::string& source, const std::string& view)
{
    // p2pool-compatible graph data: array of [timestamp, value, width, default] 4-tuples.
    // dict sources: [ts, {key: val} or null, width, 0]
    // scalar sources: [ts, value, width, 0]
    // data_to_lines() in graphs.html parses this format.
    nlohmann::json result = nlohmann::json::array();

    // G4 dispatch: the long horizons (week/month/year) answer from the binned
    // history DB when it is ready, dropping the payload from thousands of flat
    // samples to ~300 bin points. last_hour/last_day stay on the flat path
    // below unchanged. If the binned view is not ready yet (still seeding) or is
    // empty, fall through to the flat path — never worse than today.
    if ((view == "last_week" || view == "last_month" || view == "last_year")
        && m_views_ready.load(std::memory_order_acquire)) {
        nlohmann::json binned = graph_view_data(source, view);
        if (binned.is_array() && !binned.empty())
            return binned;
        // else: fall through to the flat path (honest-absent / not-yet-filled)
    }

    std::lock_guard<std::mutex> lock(m_stat_log_mutex);
    auto now = std::time(nullptr);
    double window = 3600.0;
    if (view == "last_day") window = 86400.0;
    else if (view == "last_week") window = 604800.0;
    else if (view == "last_month") window = 2592000.0;
    else if (view == "last_year") window = 31536000.0;

    // Compute bin width from stat_log interval (~300s) or use view-dependent default
    double bin_width = 300.0;

    for (const auto& entry : m_stat_log) {
        if (entry.time < (now - static_cast<time_t>(window)))
            continue;

        if (source == "pool_rates") {
            nlohmann::json val = nlohmann::json::object();
            const auto rates = pool_rates_split(entry.pool_hash_rate, entry.pool_stale_prop);
            val["good"] = rates.first;
            val["orphan"] = rates.second;
            val["dead"] = 0.0;
            result.push_back({entry.time, val, bin_width, 0});
        }
        else if (source == "pool_hash_rate" || source == "pool_rate") {
            // "pool_rate" (singular) is an alias of the "pool_hash_rate" scalar.
            // Both emit entry.pool_hash_rate, which the periodic sampler
            // (update_stat_log :7212) fills from m_pool_hashrate_fn -- on DASH
            // the #1349 estimator that anchors on dash::select_pool_rate_head,
            // so this series is NON-ZERO on a live node with 0 local miners
            // (peers-filled raw sharechain). Without this branch the singular
            // name fell through to the catch-all and fabricated a flat-zero
            // line on ANY node in ANY state (instrument-lied), masquerading as
            // a dead graph regardless of real pool hashrate.
            result.push_back({entry.time, entry.pool_hash_rate, bin_width, 0});
        }
        else if (source == "pool_stale_prop") {
            result.push_back({entry.time, entry.pool_stale_prop, bin_width, 0});
        }
        else if (source == "local_hash_rate") {
            double total = 0.0;
            if (entry.local_hash_rates.is_object())
                for (auto& [k, v] : entry.local_hash_rates.items())
                    if (v.is_number()) total += v.get<double>();
            result.push_back({entry.time, total, bin_width, 0});
        }
        else if (source == "local_dead_hash_rate") {
            double total = 0.0;
            if (entry.local_dead_hash_rates.is_object())
                for (auto& [k, v] : entry.local_dead_hash_rates.items())
                    if (v.is_number()) total += v.get<double>();
            result.push_back({entry.time, total, bin_width, 0});
        }
        else if (source == "local_share_hash_rates") {
            result.push_back({entry.time, entry.local_share_hash_rates, bin_width, 0});
        }
        else if (source == "miner_hash_rates") {
            result.push_back({entry.time, entry.local_hash_rates, bin_width, 0});
        }
        else if (source == "miner_dead_hash_rates") {
            result.push_back({entry.time, entry.local_dead_hash_rates, bin_width, 0});
        }
        else if (source == "current_payout") {
            result.push_back({entry.time, entry.current_payout, bin_width, 0});
        }
        else if (source == "current_payouts") {
            result.push_back({entry.time, entry.current_payouts, bin_width, 0});
        }
        else if (source == "merged_current_payouts") {
            result.push_back({entry.time, entry.merged_current_payouts, bin_width, 0});
        }
        else if (source == "peers") {
            result.push_back({entry.time, entry.peers, bin_width, 0});
        }
        else if (source == "desired_version_rates") {
            result.push_back({entry.time, entry.desired_versions, bin_width, 0});
        }
        else if (source == "worker_count") {
            result.push_back({entry.time, entry.worker_count, bin_width, 0});
        }
        else if (source == "unique_miner_count") {
            result.push_back({entry.time, entry.miner_count, bin_width, 0});
        }
        else if (source == "connected_miners") {
            result.push_back({entry.time, entry.connected_count, bin_width, 0});
        }
        else if (source == "traffic_rate") {
            result.push_back({entry.time, entry.traffic, bin_width, 0});
        }
        else if (source == "getwork_latency") {
            result.push_back({entry.time, entry.work_latency, bin_width, 0});
        }
        else if (source == "memory_usage") {
            result.push_back({entry.time, entry.memory_usage, bin_width, 0});
        }
        else if (source == "network_difficulty") {
            // Per-entry historical snapshot (fixes the flat-line bug where every
            // point back-filled the current atomic). 0 = honest-absent.
            result.push_back({entry.time, entry.network_difficulty, bin_width, 0});
        }
        else if (source == "share_difficulty") {
            // Real share (vardiff) difficulty trend; honest-absent 0.
            result.push_back({entry.time, entry.share_difficulty, bin_width, 0});
        }
        else {
            // Honest-absent: an UNKNOWN source name emits NOTHING rather than a
            // fabricated zero bucket. The old `push_back({time, 0.0, ...})` made
            // every unrecognised series (e.g. a mistyped "pool_rate" before the
            // alias above) return one all-zero point per stat_log entry, which
            // reads identically to a genuinely dead graph on a healthy node --
            // an instrument that cannot be distinguished from the failure it is
            // meant to detect. Skipping yields an empty array the frontend
            // renders as "no data" instead of a false flat-zero trend.
            continue;
        }
    }
    return result;
}

// ──────────── Difficulty tracking and stat log helpers ────────────────────

// #922: restart the round-level best-share tracker at a block-found boundary.
// all_time.* and session.* are deliberately preserved -- only the round leg is
// cleared and its start timestamp advanced. Shared-core by necessity: the round
// counters live on the core MiningInterface (m_best_difficulty) and are fed by
// the core record_share_difficulty path, so the reset must fire from the same
// core record_found_block that every coin already calls -- there is no per-coin
// surface that could do it without duplicating the logic in each main_<coin>.
void MiningInterface::reset_best_difficulty_round(uint64_t ts)
{
    if (ts == 0) ts = static_cast<uint64_t>(std::time(nullptr));
    std::lock_guard<std::mutex> lock(m_best_diff_mutex);
    // Primary-chain round leg.
    m_best_difficulty.round = 0.0;
    m_best_difficulty.miner.clear();
    m_best_difficulty.hash.clear();
    m_best_difficulty.timestamp = 0;
    m_best_difficulty.round_net_diff = 0.0;
    m_best_difficulty.round_start = ts;
    // Merged (aux) round leg shares the same sharechain -> same boundary. A
    // node without merged mining leaves these at 0, so this is a no-op there.
    m_best_difficulty.merged_round = 0.0;
    m_best_difficulty.merged_round_miner.clear();
    m_best_difficulty.merged_round_ts = 0;
    m_best_difficulty.merged_round_net_diff = 0.0;
    m_best_difficulty.merged_round_start = ts;
}

void MiningInterface::record_share_difficulty(double difficulty, const std::string& miner,
                                              const std::string& share_hash,
                                              bool update_best,
                                              double net_diff_at_share)
{
    // Feed the rolling-hashrate ring. Independent of the best-diff
    // tracking below; the ring has its own internal lock.
    m_hashrate_ring.record(miner, difficulty,
        static_cast<int64_t>(std::time(nullptr)));

    // #159 (G8): count accepted local shares for the per-interval 'shares'
    // series that update_stat_log diffs into the /web/log graph. This is the
    // per-accepted-share choke point (it already feeds the ring + best-diff);
    // display/telemetry only, touches no share/consensus/reward path.
    m_stat_shares_cum.fetch_add(1, std::memory_order_relaxed);

    // Snapshot the latest real share difficulty for the share-difficulty trend
    // line (fallback for coins whose sharechain stats omit min_difficulty).
    // This is the true vardiff target, not an approximation.
    if (difficulty > 0)
        m_recent_share_difficulty.store(difficulty, std::memory_order_relaxed);

    // Primary legs only: the caller that feeds the card through here (the
    // DASH stratum feed) has no merged legs. Share tracker hooks pass
    // update_best=false.
    if (update_best)
        update_best_difficulty(difficulty, miner, share_hash, /*update_merged=*/false,
                               net_diff_at_share);
}

void MiningInterface::update_best_difficulty(double difficulty, const std::string& miner,
                                             const std::string& pow_hash_hex,
                                             bool update_merged,
                                             double net_diff_at_share)
{
    if (!(difficulty > 0.0)) return;
    // The network difficulty each raised leg is measured against: the job's
    // block bits when the caller has them, else the node's difficulty now.
    // Both read before the lock (the merged manager takes its own).
    const double net_diff = (net_diff_at_share > 0.0)
        ? net_diff_at_share
        : m_network_difficulty.load(std::memory_order_relaxed);
    const double merged_net_diff = update_merged ? merged_network_difficulty_now() : 0.0;
    std::lock_guard<std::mutex> lock(m_best_diff_mutex);
    auto now_ts = static_cast<uint64_t>(std::time(nullptr));
    if (difficulty > m_best_difficulty.all_time) {
        m_best_difficulty.all_time = difficulty;
        m_best_difficulty.all_time_miner = miner;
        m_best_difficulty.all_time_hash = pow_hash_hex;
        m_best_difficulty.all_time_ts = now_ts;
        m_best_difficulty.all_time_net_diff = net_diff;
    }
    if (difficulty > m_best_difficulty.session) {
        m_best_difficulty.session = difficulty;
        m_best_difficulty.session_miner = miner;
        m_best_difficulty.session_hash = pow_hash_hex;
        m_best_difficulty.session_ts = now_ts;
        m_best_difficulty.session_net_diff = net_diff;
    }
    if (difficulty > m_best_difficulty.round) {
        m_best_difficulty.round = difficulty;
        m_best_difficulty.miner = miner;
        m_best_difficulty.hash = pow_hash_hex;
        m_best_difficulty.timestamp = now_ts;
        m_best_difficulty.round_net_diff = net_diff;
    }
    if (!update_merged) return;
    // Merged (aux) chain: the same scrypt pow-hash, read against the aux
    // network difficulty by rest_best_share (work.py merged_best_difficulty).
    if (difficulty > m_best_difficulty.merged_all_time) {
        m_best_difficulty.merged_all_time = difficulty;
        m_best_difficulty.merged_all_time_miner = miner;
        m_best_difficulty.merged_all_time_ts = now_ts;
        m_best_difficulty.merged_all_time_net_diff = merged_net_diff;
    }
    if (difficulty > m_best_difficulty.merged_round) {
        m_best_difficulty.merged_round = difficulty;
        m_best_difficulty.merged_round_miner = miner;
        m_best_difficulty.merged_round_ts = now_ts;
        m_best_difficulty.merged_round_net_diff = merged_net_diff;
    }
}

/*static*/
double MiningInterface::bits_hex_to_difficulty(const std::string& nbits_hex)
{
    if (nbits_hex.size() != 8) return 0.0;
    uint32_t bits = 0;
    for (const char c : nbits_hex) {
        uint32_t v;
        if (c >= '0' && c <= '9') v = static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') v = static_cast<uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = static_cast<uint32_t>(c - 'A' + 10);
        else return 0.0;
        bits = (bits << 4) | v;
    }
    // A negative or oversized compact value is not a target.
    if ((bits & 0x00800000u) != 0 || (bits >> 24) > 32) return 0.0;
    const double d = chain::target_to_difficulty(chain::bits_to_target(bits));
    return (std::isfinite(d) && d > 0.0) ? d : 0.0;
}

bool MiningInterface::beats_best_difficulty(double difficulty, bool update_merged) const
{
    if (!(difficulty > 0.0)) return false;
    std::lock_guard<std::mutex> lock(m_best_diff_mutex);
    const auto& b = m_best_difficulty;
    if (difficulty > b.all_time || difficulty > b.session || difficulty > b.round)
        return true;
    return update_merged && (difficulty > b.merged_all_time || difficulty > b.merged_round);
}

void MiningInterface::record_merged_share_difficulty(double difficulty, const std::string& miner)
{
    const double merged_net_diff = merged_network_difficulty_now();
    std::lock_guard<std::mutex> lock(m_best_diff_mutex);
    auto now_ts = static_cast<uint64_t>(std::time(nullptr));
    if (difficulty > m_best_difficulty.merged_all_time) {
        m_best_difficulty.merged_all_time = difficulty;
        m_best_difficulty.merged_all_time_miner = miner;
        m_best_difficulty.merged_all_time_ts = now_ts;
        m_best_difficulty.merged_all_time_net_diff = merged_net_diff;
    }
    if (difficulty > m_best_difficulty.merged_round) {
        m_best_difficulty.merged_round = difficulty;
        m_best_difficulty.merged_round_miner = miner;
        m_best_difficulty.merged_round_ts = now_ts;
        m_best_difficulty.merged_round_net_diff = merged_net_diff;
    }
}

void MiningInterface::record_best_pseudoshare(
    double share_difficulty, const std::string& miner,
    const std::string& coinb1, const std::string& coinb2,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    uint32_t version, const std::string& prevhash_hex,
    const std::string& nbits_hex,
    const std::vector<std::string>& merkle_branches)
{
    // Cheap gate: almost every pseudoshare is below every leg, so skip the
    // second scrypt pass unless this share can set some record.
    if (!beats_best_difficulty(share_difficulty, /*update_merged=*/true))
        return;
    // The exact pow-hash for the card's hash field: the same header bytes the
    // vardiff gate hashed (calculate_share_difficulty). Empty on bad input.
    std::string pow_hex;
    const uint256 merkle_root =
        reconstruct_merkle_root(coinb1 + extranonce1 + extranonce2 + coinb2, merkle_branches);
    const auto header =
        build_header_bytes(version, prevhash_hex, merkle_root, ntime, nbits_hex, nonce);
    if (header.size() == 80) {
        char out[32];
        scrypt_header(header.data(), out);
        uint256 pow_hash;
        memcpy(pow_hash.begin(), out, 32);
        pow_hex = pow_hash.GetHex();
    }
    // The job's block bits: the parent target this hash was checked against.
    update_best_difficulty(share_difficulty, miner, pow_hex, /*update_merged=*/true,
                           bits_hex_to_difficulty(nbits_hex));
}

/*static*/
double MiningInterface::median_share_difficulty(std::vector<double> diffs)
{
    const size_t n = diffs.size();
    if (n == 0) return 0.0;
    std::sort(diffs.begin(), diffs.end());
    return (n % 2 == 1) ? diffs[n / 2] : (diffs[n / 2 - 1] + diffs[n / 2]) / 2.0;
}

bool MiningInterface::observe_share_chain_live(int64_t now_steady_s)
{
    if (!m_best_share_hash_fn)
        return true;
    uint256 tip;
    try { tip = m_best_share_hash_fn(); } catch (...) { return false; }
    std::lock_guard<std::mutex> lock(m_tip_live_mutex);
    if (!tip.IsNull()) {
        if (!m_tip_live_seen) {
            m_tip_live_seen = true;
            m_tip_live_hash = tip;
        } else if (tip != m_tip_live_hash) {
            m_tip_live_hash = tip;
            m_tip_live_changed_s = now_steady_s;
        }
    }
    return m_tip_live_changed_s > 0
        && now_steady_s - m_tip_live_changed_s <= kShareChainLiveWindowS;
}

void MiningInterface::update_stat_log()
{
    StatLogEntry entry;
    entry.time = static_cast<double>(std::time(nullptr));

    // Share-chain liveness sample for the no-local-miners banner.
    observe_share_chain_live(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());

    // Pool hash rate — use p2pool-correct callback (safe, runs on ioc thread)
    entry.pool_hash_rate = m_pool_hashrate_fn ? m_pool_hashrate_fn() : 0.0;

    // ── Frozen-estimator ingest guard (see header) ───────────────────────────
    // Runs BEFORE desired_versions is derived below (dv[ver] = phr * pct), so
    // zeroing a frozen sample here keeps the derived series clean too. The
    // frozen 48.96 TH/s rectangle in a stored graph was exactly this: a
    // stuck estimator value recorded verbatim for 15 h and persisted, still
    // rendering after the estimator itself was fixed.
    {
        const double raw_phr = entry.pool_hash_rate;
        if (raw_phr != 0.0 && raw_phr == m_phr_freeze_last) {
            ++m_phr_freeze_run;
        } else {
            m_phr_freeze_last = raw_phr;
            m_phr_freeze_run = 1;
            m_phr_freeze_logged = false;
        }
        if (raw_phr != 0.0 && m_phr_freeze_run > kMaxIdenticalPoolRateRun) {
            if (!m_phr_freeze_logged) {
                LOG_WARNING << "[StatLog] pool_hash_rate frozen at " << raw_phr
                            << " for " << m_phr_freeze_run
                            << " consecutive samples — recording honest-absent 0"
                               " until it moves (frozen-estimator guard)";
                m_phr_freeze_logged = true;
            }
            entry.pool_hash_rate = 0.0;
        }
    }

    // Periodic network difficulty sample for graph
    double cur_diff = m_network_difficulty.load(std::memory_order_relaxed);
    if (cur_diff > 0)
        add_netdiff_sample(cur_diff, "periodic");

    // Pool stale proportion from sharechain orphan+dead counts
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        // #1482: prefer the provider's anchored get_average_stale_prop
        // (stales/(lookbehind+stales) over min(height, 3600/SHARE_PERIOD)) when
        // present, so the persisted graph series stops flapping with the tallest
        // raw fork. Coin-generic: fall back to the whole-window count for lanes
        // that don't publish the field.
        if (sc.contains("pool_stale_prop") && sc["pool_stale_prop"].is_number()) {
            entry.pool_stale_prop = sc["pool_stale_prop"].get<double>();
        } else {
            int ts = sc.value("total_shares", 0);
            int os = sc.value("orphan_shares", 0);
            int ds = sc.value("dead_shares", 0);
            int st = os + ds;
            entry.pool_stale_prop = (ts > 0) ? static_cast<double>(st) / ts : 0.0;
        }
    } else {
        entry.pool_stale_prop = 0.0;
    }

    // Local hash rates by address — from stratum worker registry
    // Matches p2pool: worker_count = unique address.worker combos,
    // unique_miner_count = unique base addresses,
    // connected_miners = raw stratum TCP connections.
    entry.local_hash_rates = nlohmann::json::object();
    entry.local_dead_hash_rates = nlohmann::json::object();
    uint64_t cur_stale_cum = 0;  // #159 (G8): cumulative per-worker stale count
    {
        auto workers = effective_stratum_workers();
        entry.connected_count = static_cast<int>(workers.size());  // raw TCP connections
        std::set<std::string> worker_combos;
        for (const auto& [sid, w] : workers) {
            std::string combo = w.username;
            if (!w.worker_name.empty()) combo += "." + w.worker_name;
            worker_combos.insert(combo);
            cur_stale_cum += w.stale;  // sum the same per-worker counters getstats sums
        }
        // Hash-rate series: source from the RateMonitor (windowed, p2pool-correct
        // get_local_rates), NOT the per-session WorkerInfo.hashrate estimate. The
        // per-session field is updated only on pseudoshare-accept and always
        // carries dead=0, which rendered the local-hashrate history graph flat/zero
        // on live prod. Fall back to the per-session sum only if the seam is unset.
        if (m_local_rates_fn) {
            auto [rates, dead_rates] = m_local_rates_fn();
            for (const auto& [user, hr] : rates)
                entry.local_hash_rates[user] = hr;
            for (const auto& [user, dhr] : dead_rates)
                entry.local_dead_hash_rates[user] = dhr;
        } else {
            // Same rule as /local_stats: only sessions that are currently submitting.
            const auto liveness = observe_worker_liveness(workers, std::chrono::steady_clock::now());
            for (const auto& [sid, w] : workers) {
                const auto lv = liveness.find(sid);
                if (lv == liveness.end() || !is_submitting(lv->second)) continue;
                double existing = entry.local_hash_rates.value(w.username, 0.0);
                entry.local_hash_rates[w.username] = existing + w.hashrate;
                double existing_dead = entry.local_dead_hash_rates.value(w.username, 0.0);
                entry.local_dead_hash_rates[w.username] = existing_dead + w.dead_hashrate;
            }
        }
        entry.miner_count = static_cast<int>(entry.local_hash_rates.size());
        entry.worker_count = static_cast<int>(worker_combos.size());

        // Share-derived local hash rate — the REAL local_share_hash_rates
        // series (formerly an alias of the measured-hashrate tracker). For each
        // stratum session, diff its cumulative accepted-share counter since the
        // previous tick and convert to hash-work: d_shares * vardiff * 2^32 / dt.
        // Aggregated by payout address, from the SAME accepted+difficulty the
        // getstats path reports, so it never fabricates: the first tick (no
        // baseline) and any dt<=0 emit honest-absent (no entry), and a session
        // whose counter dropped on reconnect contributes 0, not a negative spike.
        entry.local_share_hash_rates = nlohmann::json::object();
        {
            const double now_t = entry.time;
            const double dt = now_t - m_share_sample_prev_time;
            std::map<std::string, uint64_t> cur_accepted;
            for (const auto& [sid, w] : workers) cur_accepted[sid] = w.accepted;
            if (m_share_sample_prev_time > 0.0 && dt > 0.0) {
                for (const auto& [sid, w] : workers) {
                    auto it = m_share_accepted_prev.find(sid);
                    if (it == m_share_accepted_prev.end()) continue;  // new session, no baseline
                    if (w.accepted <= it->second) continue;           // reset/reconnect -> 0, no spike
                    uint64_t d_shares = w.accepted - it->second;
                    double rate = static_cast<double>(d_shares) * w.difficulty
                                  * 4294967296.0 / dt;  // 2^32
                    double existing = entry.local_share_hash_rates.value(w.username, 0.0);
                    entry.local_share_hash_rates[w.username] = existing + rate;
                }
            }
            m_share_accepted_prev.swap(cur_accepted);
            m_share_sample_prev_time = now_t;
        }
    }

    // unique_miner_count fallback for the daemonless relay: with 0 local stratum
    // workers the local registry is empty, but the pool still has miners — the
    // distinct sharechain payout addresses. Use the SAME count /global_stats
    // reports as unique_miners (shares_by_miner.size()) so the graph matches the
    // live card. Only when the local registry is genuinely empty; a production node
    // with local rigs keeps its byte-identical local count. connected_miners /
    // worker_count / local_hash_rate stay local-scoped (0 is the truth there).
    if (entry.miner_count == 0 && m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        if (sc.contains("shares_by_miner") && sc["shares_by_miner"].is_object())
            entry.miner_count = static_cast<int>(sc["shares_by_miner"].size());
    }

    // #159 (G8): real per-interval share / stale-share counters (were hardcoded
    // to 0, persisting 31 days of a dead series). 'shares' diffs the cumulative
    // accepted-share counter; 'stale_shares' diffs the summed per-worker stale
    // counter. Both clamp to 0 because the cumulative sources can DROP between
    // ticks (worker stale counts vanish when a stratum session unregisters).
    // Deviation from p2pool (documented): p2pool's /web/log stores cumulative
    // get_stale_counts values; c2pool's own frontend is the only consumer, so a
    // per-interval delta is the more useful series here.
    {
        uint64_t cur_shares_cum = m_stat_shares_cum.load(std::memory_order_relaxed);
        entry.shares = (cur_shares_cum >= m_stat_shares_prev)
                           ? (cur_shares_cum - m_stat_shares_prev) : 0;
        entry.stale_shares = (cur_stale_cum >= m_stat_stale_prev)
                                 ? (cur_stale_cum - m_stat_stale_prev) : 0;
        m_stat_shares_prev = cur_shares_cum;
        m_stat_stale_prev = cur_stale_cum;
    }

    // Current payout
    entry.current_payout = 0.0;
    auto* pm = m_payout_manager_ptr ? m_payout_manager_ptr : m_payout_manager.get();
    if (pm && pm->has_pplns_data() && !m_payout_address.empty()) {
        uint64_t subsidy = 0;
        {
            std::lock_guard<std::mutex> lock(m_work_mutex);
            if (!m_cached_template.is_null())
                subsidy = m_cached_template.value("coinbasevalue", uint64_t(0));
        }
        if (subsidy > 0) {
            auto outputs = pm->calculate_pplns_outputs(subsidy);
            auto script = address_to_script(m_payout_address);
            if (!script.empty()) {
                for (const auto& [scr, amt] : outputs) {
                    if (scr == script) {
                        entry.current_payout = static_cast<double>(amt) / 1e8;
                        break;
                    }
                }
            }
        }
    }

    // Peers — use P2P peer info callback for accurate counts
    int incoming = 0, outgoing = 0;
    if (m_peer_info_fn) {
        auto pi = m_peer_info_fn();
        if (pi.is_array()) {
            for (const auto& p : pi) {
                if (p.value("incoming", false)) ++incoming;
                else ++outgoing;
            }
        }
    } else if (m_node) {
        outgoing = static_cast<int>(m_node->get_connected_peers_count());
    }
    entry.peers = {{"incoming", incoming}, {"outgoing", outgoing}};

    // Current payouts per address
    entry.current_payouts = nlohmann::json::object();
    {
        auto cached = get_cached_pplns_outputs();
        // Chain-aware address encoding. The legacy is_ltc bool overload
        // only covers LTC/BTC version bytes; Dash needs 76/16 mainnet,
        // 140/19 testnet. Pick the right pair per blockchain so graph_db
        // samples carry human-readable addresses (not Bitcoin fallback
        // encodings). Parity-audit D-tier followup shipped alongside C2.
        auto [p2pkh_ver, p2sh_ver, hrp] = [&]()
            -> std::tuple<uint8_t, uint8_t, std::string>
        {
            switch (m_blockchain) {
            case Blockchain::LITECOIN:
                return m_testnet ? std::make_tuple<uint8_t, uint8_t, std::string>(0x6f, 0xc4, "tltc")
                                 : std::make_tuple<uint8_t, uint8_t, std::string>(0x30, 0x32, "ltc");
            case Blockchain::DASH:
                return m_testnet ? std::make_tuple<uint8_t, uint8_t, std::string>(140, 19, "")
                                 : std::make_tuple<uint8_t, uint8_t, std::string>(76, 16, "");
            case Blockchain::DOGECOIN:
                // Dogecoin mainnet version bytes (address_validator.cpp:163):
                // D addresses p2pkh=30, 9/A p2sh=22, no bech32 HRP. Without
                // this a primary-DOGE node fell to the Bitcoin default and
                // surfaced payout addresses with the wrong (BTC) version bytes.
                return std::make_tuple<uint8_t, uint8_t, std::string>(30, 22, "");
            case Blockchain::BITCOIN:
            default:
                return m_testnet ? std::make_tuple<uint8_t, uint8_t, std::string>(0x6f, 0xc4, "tb")
                                 : std::make_tuple<uint8_t, uint8_t, std::string>(0x00, 0x05, "bc");
            }
        }();
        for (const auto& [script_hex, amount] : cached) {
            auto script_bytes = ParseHex(script_hex);
            std::string addr = core::script_to_address(script_bytes, hrp, p2pkh_ver, p2sh_ver);
            if (addr.empty()) addr = script_hex;
            double coin_amt = static_cast<double>(amount) / 1e8;
            if (entry.current_payouts.contains(addr))
                coin_amt += entry.current_payouts[addr].get<double>();
            entry.current_payouts[addr] = coin_amt;
        }
    }
    // A coin whose payout split lives outside the coinbase-builder cache wires
    // set_current_payouts_fn instead (DASH, BTC, BIP-110: #939). /current_payouts
    // reads it, but this sampler only read the cache, so the "Predicted Payout
    // History" series of those coins stayed empty. Same source, same shape
    // (address -> coins), only when the cache gave nothing. This runs on the
    // io thread every 60 s: m_current_payouts_fn must not block (the wired
    // ones read the tracker through a try-lock and return {} when it is busy).
    if (entry.current_payouts.empty() && m_current_payouts_fn) {
        const auto direct = m_current_payouts_fn();
        if (direct.is_object()) {
            for (auto it = direct.begin(); it != direct.end(); ++it)
                if (it.value().is_number())
                    entry.current_payouts[it.key()] = it.value().get<double>();
        }
    }

    // Merged current payouts per miner (DOGE amounts keyed by LTC address)
    // Consistent with current_payouts: every miner in the LTC PPLNS gets a
    // proportional share of the DOGE subsidy.  This mirrors the LTC payout
    // distribution so both graphs always show data for the same addresses.
    entry.merged_current_payouts = nlohmann::json::object();
    if (m_mm_manager && !entry.current_payouts.empty()) {
        auto chain_infos = m_mm_manager->get_chain_infos();
        for (const auto& ci : chain_infos) {
            if (ci.coinbase_value == 0) continue;
            double doge_subsidy = static_cast<double>(ci.coinbase_value) / 1e8;
            // Sum total LTC payouts to compute each miner's fraction
            double total_ltc = 0;
            for (auto& [addr, val] : entry.current_payouts.items())
                if (val.is_number()) total_ltc += val.get<double>();
            if (total_ltc <= 0) continue;
            for (auto& [addr, val] : entry.current_payouts.items()) {
                if (!val.is_number()) continue;
                double ltc_amt = val.get<double>();
                if (ltc_amt <= 0) continue;
                double doge_amt = doge_subsidy * (ltc_amt / total_ltc);
                double existing = entry.merged_current_payouts.value(addr, 0.0);
                entry.merged_current_payouts[addr] = existing + doge_amt;
            }
        }
    }

    // Desired version rates — p2pool: {version_str: hashrate}
    // Uses desired_version (what miners signal they want) not share version (what's in the chain)
    entry.desired_versions = nlohmann::json::object();
    if (m_sharechain_stats_fn) {
        auto sc = m_sharechain_stats_fn();
        if (sc.contains("shares_by_desired_version") && sc["shares_by_desired_version"].is_object()) {
            int total = sc.value("total_shares", 1);
            for (auto& [ver, count] : sc["shares_by_desired_version"].items()) {
                double pct = (total > 0) ? count.get<double>() / total : 0.0;
                entry.desired_versions[ver] = entry.pool_hash_rate * pct;
            }
        }
    }

    double share_diff = m_network_difficulty.load(std::memory_order_relaxed) / 65536.0; // approx
    entry.attempts_to_share = share_diff * 4294967296.0;
    double net_diff = m_network_difficulty.load(std::memory_order_relaxed);
    entry.attempts_to_block = net_diff * 4294967296.0;

    // Historize the chain difficulty at THIS sample time so the graph plots a
    // real trend instead of back-filling the current atomic across every point
    // (the flat-line bug). 0 until the first work update populates it.
    entry.network_difficulty = net_diff;

    // Real share (vardiff) difficulty for the share-vs-network trend line.
    // Priority: the sharechain published min_difficulty (the p2pool share
    // target that vardiff retargets), then the last recorded real share diff,
    // else honest-absent 0. Never the net/65536 approximation.
    double real_share_diff = 0.0;
    if (m_sharechain_stats_fn) {
        auto scd = m_sharechain_stats_fn();
        if (scd.contains("min_difficulty") && scd["min_difficulty"].is_number()
            && scd["min_difficulty"].get<double>() > 0.0)
            real_share_diff = scd["min_difficulty"].get<double>();
    }
    if (real_share_diff <= 0.0)
        real_share_diff = m_recent_share_difficulty.load(std::memory_order_relaxed);
    entry.share_difficulty = real_share_diff;

    // Block value
    entry.block_value = 0.0;
    {
        std::lock_guard<std::mutex> lock(m_work_mutex);
        if (!m_cached_template.is_null())
            entry.block_value = m_cached_template.value("coinbasevalue", uint64_t(0)) / 1e8;
    }

    // Memory usage (RSS)
    entry.memory_usage = 0;
#ifdef _WIN32
    // Windows: use GetProcessMemoryInfo if needed (optional, skip for now)
#else
    {
        std::ifstream statm("/proc/self/statm");
        if (statm) {
            long pages = 0;
            statm >> pages; // first field is total, second is RSS
            statm >> pages;
            entry.memory_usage = static_cast<double>(pages) * sysconf(_SC_PAGESIZE);
        }
    }
#endif

    // Work latency (template build time in seconds, matching p2pool getwork_latency)
    entry.work_latency = m_last_work_latency.load(std::memory_order_relaxed) / 1000.0;

    // Traffic rate (B/s) — diff global byte counters since last sample
    {
        static uint64_t prev_recv = 0, prev_sent = 0;
        static double prev_time = 0;
        uint64_t cur_recv = core::Socket::g_bytes_recv.load(std::memory_order_relaxed);
        uint64_t cur_sent = core::Socket::g_bytes_sent.load(std::memory_order_relaxed);
        double dt = (prev_time > 0) ? (entry.time - prev_time) : 1.0;
        if (dt < 1.0) dt = 1.0;
        entry.traffic = {
            {"incoming", static_cast<double>(cur_recv - prev_recv) / dt},
            {"outgoing", static_cast<double>(cur_sent - prev_sent) / dt}
        };
        prev_recv = cur_recv;
        prev_sent = cur_sent;
        prev_time = entry.time;
    }

    {
        std::lock_guard<std::mutex> lock(m_stat_log_mutex);
        m_stat_log.push_back(entry);
        // Keep rolling 31-day window to support last_month graph view
        // (p2pool DataStream keeps up to last_year; we match last_month)
        double cutoff = entry.time - 2678400.0;  // 31 days
        while (!m_stat_log.empty() && m_stat_log.front().time < cutoff)
            m_stat_log.erase(m_stat_log.begin());
    }

    // G4: fan the fresh entry into the binned history DB (last_week/month/year).
    // Done AFTER releasing m_stat_log_mutex so the two locks never couple. The
    // history DB has its own mutex. One datum per 60s tick — no new timer.
    {
        std::lock_guard<std::mutex> hlock(m_history_mutex);
        feed_history_entry(entry);
        m_views_watermark = entry.time;
    }

    // The same sample feeds the rate history pool luck is integrated over
    // (its own leaf lock).
    add_luck_rate_sample(entry.time, entry.pool_hash_rate, entry.pool_stale_prop,
                         entry.network_difficulty);
}

// ════════════════════════════════════════════════════════════════════════════
// G4: year-scale binned graph history (p2pool util/graph.py port)
// ════════════════════════════════════════════════════════════════════════════

namespace {

// nlohmann {key: number} object -> std::map<string,double>, skipping non-numbers.
std::map<std::string, double> json_obj_to_map(const nlohmann::json& j)
{
    std::map<std::string, double> out;
    if (j.is_object())
        for (auto it = j.begin(); it != j.end(); ++it)
            if (it.value().is_number())
                out[it.key()] = it.value().get<double>();
    return out;
}

double json_obj_sum(const nlohmann::json& j)
{
    double s = 0.0;
    if (j.is_object())
        for (auto& [k, v] : j.items())
            if (v.is_number()) s += v.get<double>();
    return s;
}

}  // namespace

std::vector<std::pair<std::string, core::graph::DataStreamDescription>>
MiningInterface::graph_stream_descriptions()
{
    using core::graph::DataViewDescription;
    using core::graph::DataStreamDescription;

    // The five p2pool horizons. last_hour/last_day are maintained in the DB for
    // completeness but SERVED from the flat log; last_week/month/year are served
    // from these bins. last_year = 365.25d / 300 bins (p2pool-exact).
    const std::vector<std::pair<std::string, DataViewDescription>> views = {
        {"last_hour",  DataViewDescription(150, 60.0 * 60.0)},
        {"last_day",   DataViewDescription(300, 60.0 * 60.0 * 24.0)},
        {"last_week",  DataViewDescription(300, 60.0 * 60.0 * 24.0 * 7.0)},
        {"last_month", DataViewDescription(300, 60.0 * 60.0 * 24.0 * 30.0)},
        {"last_year",  DataViewDescription(300, 60.0 * 60.0 * 24.0 * 365.25)},
    };

    // Every c2pool stream is a GAUGE (deliberate deviation from p2pool — the
    // datums are pre-computed H/s rates sampled at 60s, so a bin holds their
    // MEAN, not total/bin_width). See graph_history.hpp.
    auto scalar = [&]() {
        DataStreamDescription d;
        d.dataview_descriptions = views;
        d.is_gauge = true;
        d.multivalues = false;
        return d;
    };
    // Per-address multivalue streams are capped (review #1): p2pool's
    // multivalues_keep=10000 makes month/year unbounded on a large pool. Cap at
    // 200 keys with an "other" squash key. The per-address YEAR payout story
    // (open question #14) is DEFERRED — it would reinflate exactly this bound.
    auto multi = [&](bool undefined0, bool capped) {
        DataStreamDescription d;
        d.dataview_descriptions = views;
        d.is_gauge = true;
        d.multivalues = true;
        d.multivalue_undefined_means_0 = undefined0;
        if (capped) {
            d.multivalues_keep = 200;
            d.has_squash_key = true;
            d.multivalues_squash_key = "other";
        } else {
            d.multivalues_keep = 20;  // fixed-key streams (peers, traffic): 2 keys
        }
        return d;
    };

    return {
        {"pool_rates",              multi(/*undefined0=*/true,  /*capped=*/false)},
        {"pool_hash_rate",          scalar()},
        {"pool_stale_prop",         scalar()},
        {"local_hash_rate",         scalar()},
        {"local_dead_hash_rate",    scalar()},
        {"local_share_hash_rates",  multi(true,  true)},
        {"miner_hash_rates",        multi(false, true)},
        {"miner_dead_hash_rates",   multi(false, true)},
        {"current_payout",          scalar()},
        {"current_payouts",         multi(false, true)},
        {"merged_current_payouts",  multi(false, true)},
        {"peers",                   multi(false, false)},
        {"desired_version_rates",   multi(true,  true)},
        {"worker_count",            scalar()},
        {"unique_miner_count",      scalar()},
        {"connected_miners",        scalar()},
        {"traffic_rate",            multi(false, false)},
        {"getwork_latency",         scalar()},
        {"memory_usage",            scalar()},
        {"network_difficulty",      scalar()},
        {"share_difficulty",        scalar()},
    };
}

void MiningInterface::feed_history_entry(const StatLogEntry& e)
{
    // Caller holds m_history_mutex.
    const double t = e.time;

    // pool_rates — SAME derivation the flat path uses at rest_web_graph_data
    // (pool_rates_split): good = the estimator's non-stale rate, orphan = the
    // stale work on top of it, dead = 0.
    const auto rates = pool_rates_split(e.pool_hash_rate, e.pool_stale_prop);
    m_history.add_multi("pool_rates", t, {
        {"good",   rates.first},
        {"orphan", rates.second},
        {"dead",   0.0},
    });

    m_history.add_scalar("pool_hash_rate",       t, e.pool_hash_rate);
    m_history.add_scalar("pool_stale_prop",      t, e.pool_stale_prop);
    m_history.add_scalar("local_hash_rate",      t, json_obj_sum(e.local_hash_rates));
    m_history.add_scalar("local_dead_hash_rate", t, json_obj_sum(e.local_dead_hash_rates));

    m_history.add_multi("local_share_hash_rates", t, json_obj_to_map(e.local_share_hash_rates));
    m_history.add_multi("miner_hash_rates",       t, json_obj_to_map(e.local_hash_rates));
    m_history.add_multi("miner_dead_hash_rates",  t, json_obj_to_map(e.local_dead_hash_rates));

    m_history.add_scalar("current_payout",        t, e.current_payout);
    m_history.add_multi("current_payouts",        t, json_obj_to_map(e.current_payouts));
    m_history.add_multi("merged_current_payouts", t, json_obj_to_map(e.merged_current_payouts));
    m_history.add_multi("peers",                  t, json_obj_to_map(e.peers));
    m_history.add_multi("desired_version_rates",  t, json_obj_to_map(e.desired_versions));

    m_history.add_scalar("worker_count",       t, static_cast<double>(e.worker_count));
    m_history.add_scalar("unique_miner_count", t, static_cast<double>(e.miner_count));
    m_history.add_scalar("connected_miners",   t, static_cast<double>(e.connected_count));
    m_history.add_multi ("traffic_rate",       t, json_obj_to_map(e.traffic));
    m_history.add_scalar("getwork_latency",    t, e.work_latency);
    m_history.add_scalar("memory_usage",       t, e.memory_usage);
    // FAIL-SAFE: network_difficulty is honest-absent (not 0) when no work source
    // has populated m_network_difficulty yet — e.g. a daemonless relay before the
    // header follower publishes its first tip. Persisting a literal 0 here painted
    // ~6 days of false zeros on the daemonless canary's netdiff graph. Skip the
    // sample entirely on absence: no datum in the bin, never a fabricated 0. A
    // real feed (LTC, or DASH once the follower is live) always has nd>0 here.
    if (e.network_difficulty > 0.0)
        m_history.add_scalar("network_difficulty", t, e.network_difficulty);
    m_history.add_scalar("share_difficulty",   t, e.share_difficulty);
}

nlohmann::json MiningInterface::graph_view_data(const std::string& source,
                                                const std::string& view)
{
    // "pool_rate" (singular) is an alias of the "pool_hash_rate" scalar, kept
    // for wire compatibility exactly as the flat path does.
    const std::string src = (source == "pool_rate") ? "pool_hash_rate" : source;
    std::lock_guard<std::mutex> hlock(m_history_mutex);
    const auto* stream = m_history.stream(src);
    if (!stream) return nlohmann::json::array();  // honest-absent unknown source
    const auto* dv = stream->view(view);
    if (!dv) return nlohmann::json::array();
    return dv->get_data(stream->desc, static_cast<double>(std::time(nullptr)));
}

void MiningInterface::save_graph_views()
{
    const std::string path = graph_views_path();
    if (path.empty()) return;
    try {
        nlohmann::json out;
        {
            std::lock_guard<std::mutex> hlock(m_history_mutex);
            // Only persist once the views carry data — a half-seeded DB would
            // store a watermark ahead of its bins and mislead the next replay.
            if (!m_views_ready.load(std::memory_order_acquire)) return;
            out["version"] = 1;
            out["watermark"] = m_views_watermark;
            out["data"] = m_history.to_obj();
        }
        const std::string tmp = path + ".new";
        { std::ofstream f(tmp, std::ios::trunc); f << out.dump(); }
        std::filesystem::rename(tmp, path);
    } catch (const std::exception& ex) {
        LOG_WARNING << "[GraphViews] Save failed: " << ex.what();
    }
}

void MiningInterface::seed_graph_views_from_flat()
{
    // Replay the WHOLE flat log into empty views (the upgrade / corrupt-recovery
    // path). Runs on a background thread so a live money node never blocks
    // startup on the ~44k-entry x ~21-stream replay; week/month/year answer from
    // the flat fallback until this completes. Any throw leaves the views empty
    // (m_views_ready stays false) → permanent flat fallback, which is safe.
    try {
        std::vector<StatLogEntry> snapshot;
        {
            std::lock_guard<std::mutex> lock(m_stat_log_mutex);
            snapshot = m_stat_log;   // chronological (append order)
        }
        double last_t = 0.0;
        for (const auto& e : snapshot) {
            if (m_views_seed_stop.load(std::memory_order_relaxed)) return;
            std::lock_guard<std::mutex> hlock(m_history_mutex);
            feed_history_entry(e);
            last_t = e.time;
        }
        {
            std::lock_guard<std::mutex> hlock(m_history_mutex);
            if (last_t > m_views_watermark) m_views_watermark = last_t;
        }
        m_views_ready.store(true, std::memory_order_release);
        LOG_INFO << "[GraphViews] Seeded binned views from " << snapshot.size()
                 << " flat entries";
    } catch (const std::exception& ex) {
        LOG_WARNING << "[GraphViews] Seed failed (serving long views from flat "
                       "fallback): " << ex.what();
    }
}

void MiningInterface::load_graph_views()
{
    // Fully guarded (review #4): ANY failure — missing / parse error / version
    // mismatch / geometry mismatch — degrades to seed-from-flat, and if seeding
    // itself throws the views stay empty and week/month/year serve from the flat
    // fallback. Never aborts load_stat_log, never crashes startup.
    const std::string path = graph_views_path();
    if (path.empty()) return;

    // Always (re)build the schema so the compiled geometry is authoritative.
    const auto descs = graph_stream_descriptions();

    bool do_full_seed = true;   // default: no usable sidecar → seed from flat
    if (m_flat_sanitized_on_load) {
        // The flat log was purged of frozen-plateau runs on load; the sidecar
        // bins were folded from the POLLUTED flat log and still carry the
        // plateau, so adopting them would resurrect it on the long horizons.
        // Discard the sidecar and re-seed everything from the clean flat log.
        LOG_INFO << "[GraphViews] Flat log sanitized on load — discarding "
                    "sidecar bins and re-seeding from the clean flat log";
    } else try {
        std::ifstream f(path);
        if (f) {
            std::string content((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
            if (!content.empty()) {
                auto obj = nlohmann::json::parse(content);  // throws on corrupt
                int version = obj.is_object() ? obj.value("version", 0) : 0;
                if (version == 1 && obj.contains("data")) {
                    bool needs_reseed = false;
                    auto db = core::graph::HistoryDatabase::from_obj(
                        descs, obj["data"], needs_reseed);
                    if (!needs_reseed) {
                        // Clean load: adopt the bins, then incrementally replay
                        // the flat tail strictly newer than the stored watermark
                        // (covers a crash between the flat and .views saves).
                        double watermark = obj.value("watermark", 0.0);
                        std::vector<StatLogEntry> tail;
                        {
                            std::lock_guard<std::mutex> lock(m_stat_log_mutex);
                            for (const auto& e : m_stat_log)
                                if (e.time > watermark) tail.push_back(e);
                        }
                        {
                            std::lock_guard<std::mutex> hlock(m_history_mutex);
                            m_history = std::move(db);
                            m_views_watermark = watermark;
                            for (const auto& e : tail) {
                                feed_history_entry(e);
                                if (e.time > m_views_watermark)
                                    m_views_watermark = e.time;
                            }
                        }
                        m_views_ready.store(true, std::memory_order_release);
                        do_full_seed = false;
                        LOG_INFO << "[GraphViews] Loaded bins (watermark "
                                 << static_cast<long long>(watermark) << ", replayed "
                                 << tail.size() << " tail entries)";
                    }
                    // needs_reseed (missing view / wrong geometry) falls through
                    // to the full seed below with fresh, correctly-shaped views.
                }
            }
        }
    } catch (const std::exception& ex) {
        LOG_WARNING << "[GraphViews] Sidecar load failed, seeding from flat: "
                    << ex.what();
        do_full_seed = true;
    }

    // #159 (G6): record whether the binned DB was seeded fresh this boot. When
    // a healthy .views sidecar was adopted (do_full_seed == false), the
    // found-block network_difficulty fold must be skipped so persisted gauge
    // bins are never double-counted across restarts.
    m_views_freshly_seeded.store(do_full_seed, std::memory_order_release);

    if (do_full_seed) {
        // Fresh, correctly-shaped empty views; seed on a background thread.
        {
            std::lock_guard<std::mutex> hlock(m_history_mutex);
            m_history = core::graph::HistoryDatabase::create(descs);
            m_views_watermark = 0.0;
        }
        m_views_ready.store(false, std::memory_order_release);
        if (m_views_seed_thread.joinable()) m_views_seed_thread.join();
        m_views_seed_stop.store(false, std::memory_order_relaxed);
        m_views_seed_thread = std::thread([this]() { seed_graph_views_from_flat(); });
    }
}

void MiningInterface::save_stat_log()
{
    if (m_stat_log_path.empty()) return;
    // Piggyback on the existing 100 s stat-log cadence (plus the clean-
    // shutdown save): the all-time best share rides to disk with it.
    save_best_share_all_time();
    try {
        // Snapshot under brief lock — copies a compact std::vector of structs.
        // The expensive part is the JSON expansion + serialization, which we
        // do entry-by-entry below WITHOUT the lock so HTTP endpoints reading
        // m_stat_log don't block on disk I/O. Previously this function held
        // the lock while building a giant in-memory nlohmann::json array of
        // every entry, then dumped it — heaptrack identified that
        // path as a top peak consumer (60+ MB transient per 100s save call,
        // contributing to heap fragmentation and observed RSS growth).
        std::vector<StatLogEntry> snapshot;
        {
            std::lock_guard<std::mutex> lock(m_stat_log_mutex);
            snapshot = m_stat_log;
        }
        // Stream-dump: peak transient memory is one entry's JSON, not all of them.
        std::string tmp = m_stat_log_path + ".new";
        {
            std::ofstream f(tmp, std::ios::trunc);
            f << '[';
            bool first = true;
            for (const auto& e : snapshot) {
                if (!first) f << ',';
                first = false;
                nlohmann::json one = {
                    {"t", e.time}, {"phr", e.pool_hash_rate}, {"psp", e.pool_stale_prop},
                    {"lhr", e.local_hash_rates}, {"ldhr", e.local_dead_hash_rates},
                    {"lshr", e.local_share_hash_rates},
                    {"wc", e.worker_count}, {"mc", e.miner_count}, {"cc", e.connected_count},
                    {"sh", e.shares}, {"st", e.stale_shares},
                    {"cp", e.current_payout}, {"cps", e.current_payouts},
                    {"mcp", e.merged_current_payouts},
                    {"pe", e.peers}, {"dv", e.desired_versions},
                    {"as", e.attempts_to_share}, {"ab", e.attempts_to_block},
                    {"bv", e.block_value}, {"mu", e.memory_usage},
                    {"wl", e.work_latency}, {"tr", e.traffic},
                    {"nd", e.network_difficulty}, {"sd", e.share_difficulty}
                };
                f << one.dump();
            }
            f << ']';
            f.flush();
        }
        std::filesystem::rename(tmp, m_stat_log_path);
        LOG_INFO << "[StatLog] Saved " << snapshot.size() << " entries to " << m_stat_log_path;
    } catch (const std::exception& ex) {
        LOG_WARNING << "[StatLog] Save failed: " << ex.what();
    }

    // G4: persist the binned views AFTER the flat file (review-mandated order).
    // The stored watermark can then never exceed the flat file's newest entry,
    // so the strict t>watermark replay on load is provably double-count-free and
    // the crash window is bounded to flat-newer-than-views (absorbed by replay).
    save_graph_views();
}

std::size_t MiningInterface::sanitize_frozen_pool_rate_runs()
{
    // Caller holds m_stat_log_mutex. Zero pool_hash_rate across any run of
    // MORE THAN kMaxIdenticalPoolRateRun consecutive bit-identical nonzero
    // samples — the ingest guard caps new runs at exactly the threshold, so a
    // longer persisted run can only be pre-guard frozen-estimator pollution
    // (live data's legitimate identical-run ceiling is 4 at the 60 s cadence).
    // desired_versions is derived from the frozen value (dv[ver] = phr * pct),
    // so every numeric dv in a sanitized entry is fabricated too — zero it.
    std::size_t changed = 0;
    const std::size_t n = m_stat_log.size();
    std::size_t i = 0;
    while (i < n) {
        const double v = m_stat_log[i].pool_hash_rate;
        std::size_t j = i + 1;
        if (v != 0.0) {
            while (j < n && m_stat_log[j].pool_hash_rate == v) ++j;
            if (j - i > static_cast<std::size_t>(kMaxIdenticalPoolRateRun)) {
                for (std::size_t k = i; k < j; ++k) {
                    auto& e = m_stat_log[k];
                    e.pool_hash_rate = 0.0;
                    if (e.desired_versions.is_object())
                        for (auto& kv : e.desired_versions.items())
                            if (kv.value().is_number())
                                kv.value() = 0.0;
                    ++changed;
                }
            }
        }
        i = j;
    }
    return changed;
}

void MiningInterface::load_stat_log()
{
    if (m_stat_log_path.empty()) return;
    // Flat-log load is wrapped in an IIFE so its early returns (missing/empty/
    // malformed file) skip ONLY the flat parse — load_best_share_all_time and
    // load_graph_views below must always run, including on a first boot where no
    // flat file exists yet (that is exactly when the views seed themselves).
    [&]() {
      try {
        std::ifstream f(m_stat_log_path);
        if (!f) return;
        std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (content.empty()) return;
        auto arr = nlohmann::json::parse(content);
        if (!arr.is_array()) return;

        auto now = std::time(nullptr);
        double cutoff = static_cast<double>(now) - 2678400.0;  // keep 31 days

        std::lock_guard<std::mutex> lock(m_stat_log_mutex);
        for (const auto& j : arr) {
            StatLogEntry e;
            e.time = j.value("t", 0.0);
            if (e.time < cutoff) continue;  // discard stale entries
            e.pool_hash_rate = j.value("phr", 0.0);
            e.pool_stale_prop = j.value("psp", 0.0);
            e.local_hash_rates = j.value("lhr", nlohmann::json::object());
            e.local_share_hash_rates = j.value("lshr", nlohmann::json::object());
            e.local_dead_hash_rates = j.value("ldhr", nlohmann::json::object());
            e.worker_count = j.value("wc", 0);
            e.miner_count = j.value("mc", 0);
            e.connected_count = j.value("cc", 0);
            e.shares = j.value("sh", uint64_t(0));
            e.stale_shares = j.value("st", uint64_t(0));
            e.current_payout = j.value("cp", 0.0);
            e.current_payouts = j.value("cps", nlohmann::json::object());
            e.merged_current_payouts = j.value("mcp", nlohmann::json::object());
            e.peers = j.value("pe", nlohmann::json::object());
            e.desired_versions = j.value("dv", nlohmann::json::object());
            e.attempts_to_share = j.value("as", 0.0);
            e.attempts_to_block = j.value("ab", 0.0);
            e.block_value = j.value("bv", 0.0);
            e.memory_usage = j.value("mu", 0.0);
            e.work_latency = j.value("wl", 0.0);
            e.traffic = j.value("tr", nlohmann::json::object());
            e.network_difficulty = j.value("nd", 0.0);
            e.share_difficulty = j.value("sd", 0.0);
            m_stat_log.push_back(std::move(e));
        }
        // ── Load-time frozen-run sanitizer (see header) ──────────────────────
        // Self-heals stores polluted before the ingest guard existed: the guard
        // caps NEW identical runs at exactly kMaxIdenticalPoolRateRun, so any
        // longer persisted run can only be pre-guard pollution.
        const std::size_t sanitized = sanitize_frozen_pool_rate_runs();
        if (sanitized > 0) {
            m_flat_sanitized_on_load = true;
            LOG_WARNING << "[StatLog] Sanitized " << sanitized
                        << " frozen pool_hash_rate samples on load "
                           "(frozen-estimator plateau purge)";
        }
        LOG_INFO << "[StatLog] Loaded " << m_stat_log.size() << " entries from " << m_stat_log_path;
      } catch (const std::exception& ex) {
        LOG_WARNING << "[StatLog] Load failed: " << ex.what();
      }
    }();

    // #159 (G7): rehydrate the per-miner HashrateRing from the restored stat_log
    // lhr (per-address H/s, 60s cadence) so the per-miner sparkline is not blank
    // for ~1h after a restart. The ring stores raw shares; the aggregate rate it
    // reports is sum(difficulty)*2^32/elapsed, so a 60s sample at rate `hps`
    // reconstructs to a synthetic difficulty of hps*dt/2^32 — restoring both the
    // aggregate number and the bucketed shape. Display-only; fully crash-safe
    // (any parse issue on a single field is skipped, never throws out).
    try {
        std::vector<StatLogEntry> recent;
        {
            std::lock_guard<std::mutex> lock(m_stat_log_mutex);
            const double cutoff =
                static_cast<double>(std::time(nullptr)) - HashrateRing::kWindowSec;
            for (const auto& e : m_stat_log)          // chronological (append order)
                if (e.time > cutoff) recent.push_back(e);
        }
        double prev_t = 0.0;
        for (const auto& e : recent) {
            // dt to the previous sample, clamped to [1,300]s; default 60 for the
            // first sample in the window (matches the update_stat_log cadence).
            double dt = (prev_t > 0.0) ? (e.time - prev_t) : 60.0;
            if (dt < 1.0) dt = 1.0;
            if (dt > 300.0) dt = 300.0;
            prev_t = e.time;
            if (!e.local_hash_rates.is_object()) continue;
            for (auto it = e.local_hash_rates.begin();
                 it != e.local_hash_rates.end(); ++it) {
                if (!it.value().is_number()) continue;
                const double hps = it.value().get<double>();
                if (!(hps > 0.0)) continue;
                const double diff =
                    hps * dt / HashrateRing::kHashesPerDifficultyShare;
                if (diff > 0.0)
                    m_hashrate_ring.record(it.key(), diff,
                                           static_cast<int64_t>(e.time));
            }
        }
    } catch (const std::exception& ex) {
        LOG_WARNING << "[StatLog] Ring rehydrate failed: " << ex.what();
    }

    load_best_share_all_time();

    // G4: load (or seed) the binned graph views. Runs AFTER the flat log is in
    // memory so the seed/replay migration can read m_stat_log. Fully guarded:
    // any failure degrades to serving week/month/year from the flat fallback and
    // never aborts load_stat_log or crashes startup.
    load_graph_views();

    // The rate history pool luck is integrated over, from what was just
    // loaded; found blocks restored earlier are re-derived against it.
    try { rebuild_luck_history(); }
    catch (const std::exception& ex) {
        LOG_WARNING << "[Luck] rate history rebuild failed: " << ex.what();
    }
}

// ── ALL-TIME best share: survives restarts ──────────────────────────────
// Measured (primary node, 2026-08-05, uptime 36 min): /local_stats
// best_share reported all_time == session == round because the all-time leg
// lived only in memory — every restart re-founded "all time", and the card
// silently redefined the word. Only the all-time legs (primary + merged) are persisted: session
// and round are honestly per-process / per-round and must reset.
//
// Sidecar "v": 2 comes from the build whose LTC card is fed by local achieved
// hashes (record_best_pseudoshare). A v1 file (no "v") on LTC holds a share
// TARGET: its only feed was the sharechain verify hook, which reported every
// pool miner's share target, and the stratum's achieved difficulty never
// reached it. Field (2026-11): a peer's target 21631 was the "all time" record
// on two unrelated nodes, and the raise-only load would keep it until a local
// hash beat it (hours to days for a small miner). On LTC a v1 primary leg is
// dropped (a v1 file has no merged leg). Other coins' feeds did not change at
// v2, so their v1 files load as before.
//
// "v": 3 adds network_difficulty_at_share to each all-time leg: the network
// difficulty pct_of_block is measured against. An older file loads with it
// unknown (0), and /best_share then measures that leg against the live
// difficulty and says so (pct_basis "current").
//
// v3 is also the first version written after the DASH and bip110 share
// tracker hooks stopped feeding the Best Share legs (every verified share of
// any member, with its share target). On DASH, and on a binary that calls
// set_best_share_tracker_fed_before_v3 (bip110, served as BITCOIN), a v1/v2
// primary leg is dropped. The merged leg is loaded as before.
namespace {
constexpr int kBestShareSidecarVersion = 3;
// The first version whose LTC primary leg is a hash this node found.
constexpr int kBestShareAchievedVersion = 2;
// The first version whose DASH / bip110 primary leg is a hash this node found.
constexpr int kBestShareTrackerFreeVersion = 3;
// The first version that stores network_difficulty_at_share.
constexpr int kBestShareAtShareVersion = 3;

// A stored at-share difficulty: a positive finite number, else 0 (unknown).
double sidecar_at_share(const nlohmann::json& leg, int v)
{
    if (v < kBestShareAtShareVersion) return 0.0;
    const auto it = leg.find("network_difficulty_at_share");
    if (it == leg.end() || !it->is_number()) return 0.0;
    const double d = it->get<double>();
    return (std::isfinite(d) && d > 0.0) ? d : 0.0;
}
}  // namespace

void MiningInterface::save_best_share_all_time()
{
    const std::string path = best_share_db_path();
    if (path.empty()) return;
    nlohmann::json j;
    {
        std::lock_guard<std::mutex> lock(m_best_diff_mutex);
        if (m_best_difficulty.all_time <= 0.0
            && m_best_difficulty.merged_all_time <= 0.0) return;   // nothing measured
        j = {{"v", kBestShareSidecarVersion},
             {"difficulty", m_best_difficulty.all_time},
             {"miner", m_best_difficulty.all_time_miner},
             {"hash", m_best_difficulty.all_time_hash},
             {"ts", m_best_difficulty.all_time_ts},
             {"network_difficulty_at_share", m_best_difficulty.all_time_net_diff}};
        // Merged (aux) all-time leg rides in the same sidecar.
        if (m_best_difficulty.merged_all_time > 0.0)
            j["merged"] = {{"difficulty", m_best_difficulty.merged_all_time},
                           {"miner", m_best_difficulty.merged_all_time_miner},
                           {"ts", m_best_difficulty.merged_all_time_ts},
                           {"network_difficulty_at_share",
                            m_best_difficulty.merged_all_time_net_diff}};
    }
    try {
        const std::string tmp = path + ".new";
        { std::ofstream f(tmp, std::ios::trunc); f << j.dump(); }
        std::rename(tmp.c_str(), path.c_str());
    } catch (const std::exception& ex) {
        LOG_WARNING << "[BestShare] Save failed: " << ex.what();
    }
}

void MiningInterface::load_best_share_all_time()
{
    const std::string path = best_share_db_path();
    if (path.empty()) return;
    try {
        std::ifstream f(path);
        if (!f) return;
        auto j = nlohmann::json::parse(std::string(
            (std::istreambuf_iterator<char>(f)),
            std::istreambuf_iterator<char>()));
        if (!j.is_object()) return;
        const int v = j.value("v", 1);
        if (v < kBestShareAchievedVersion && m_blockchain == Blockchain::LITECOIN) {
            LOG_INFO << "[BestShare] v" << v << " sidecar " << path
                     << " dropped: its all-time difficulty="
                     << j.value("difficulty", 0.0)
                     << " is a sharechain share target, not a hash this node found";
            return;
        }
        const bool tracker_fed = m_blockchain == Blockchain::DASH
                              || m_best_share_tracker_fed_before_v3;
        const bool drop_primary = tracker_fed && v < kBestShareTrackerFreeVersion;
        if (drop_primary)
            LOG_INFO << "[BestShare] v" << v << " sidecar " << path
                     << ": all-time difficulty=" << j.value("difficulty", 0.0)
                     << " dropped (fed by the share tracker hook: a share target,"
                        " not a hash this node found)";
        const double d = drop_primary ? 0.0 : j.value("difficulty", 0.0);
        std::lock_guard<std::mutex> lock(m_best_diff_mutex);
        if (j.contains("merged") && j["merged"].is_object()) {
            const auto& m = j["merged"];
            const double md = m.value("difficulty", 0.0);
            // Same raise-only rule as the primary leg below.
            if (md > m_best_difficulty.merged_all_time) {
                m_best_difficulty.merged_all_time          = md;
                m_best_difficulty.merged_all_time_miner    = m.value("miner", std::string());
                m_best_difficulty.merged_all_time_ts       = m.value("ts", uint64_t(0));
                m_best_difficulty.merged_all_time_net_diff = sidecar_at_share(m, v);
            }
        }
        if (d <= 0.0) return;
        // Only ever RAISE: a persisted record must never overwrite a better
        // share found before the load ran.
        if (d > m_best_difficulty.all_time) {
            m_best_difficulty.all_time       = d;
            m_best_difficulty.all_time_miner = j.value("miner", std::string());
            m_best_difficulty.all_time_hash  = j.value("hash", std::string());
            m_best_difficulty.all_time_ts    = j.value("ts", uint64_t(0));
            m_best_difficulty.all_time_net_diff = sidecar_at_share(j, v);
            LOG_INFO << "[BestShare] all-time best RESTORED: difficulty=" << d
                     << " miner=" << m_best_difficulty.all_time_miner
                     << " — the card's 'all time' now actually spans restarts";
        }
    } catch (const std::exception& ex) {
        LOG_WARNING << "[BestShare] Load failed: " << ex.what();
    }
}

void MiningInterface::set_pool_fee_percent(double fee_percent)
{
    m_pool_fee_percent = fee_percent;
}

void MiningInterface::set_author_fee_percent(double pct)
{
    m_author_fee_u16.store(core::donation_percent_to_u16(pct), std::memory_order_relaxed);
}

void MiningInterface::set_author_fee_percent_fn(std::function<double()> fn)
{
    std::lock_guard<std::mutex> lk(m_author_fee_fn_mutex);
    m_author_fee_percent_fn = std::move(fn);
}

// Extract hash160 from any address type and return the address category.

// address_to_hash160, hash160_to_merged_script, is_address_for_chain,
// address_to_script moved to address_utils.cpp

void MiningInterface::set_node_fee_from_address(double percent, const std::string& address)
{
    auto script = address_to_script(address);
    if (script.empty()) {
        LOG_WARNING << "set_node_fee_from_address: invalid address " << address;
        return;
    }
    set_node_fee(percent, script);
    m_node_fee_address = address;
}

void MiningInterface::set_donation_script_from_address(const std::string& address)
{
    auto script = address_to_script(address);
    if (script.empty()) return;
    set_donation_script(script);
}

nlohmann::json MiningInterface::mining_subscribe(const std::string& user_agent, const std::string& request_id)
{
    LOG_INFO << "Stratum mining.subscribe from: " << core::log_text(user_agent);
    
    // Return stratum subscription response
    return nlohmann::json::array({
        nlohmann::json::array({"mining.notify", "subscription_id_1"}),
        "extranonce1",
        0 // extranonce2_size = 0 (p2pool per-connection coinbase)
    });
}

nlohmann::json MiningInterface::mining_authorize(const std::string& username, const std::string& password, const std::string& request_id)
{
    LOG_INFO << "Stratum mining.authorize for user: " << core::log_text(username);
    
    // Validate the username as a payout address for the configured blockchain/network
    if (!is_valid_address(username)) {
        std::string blockchain_name = m_address_validator.get_blockchain_name(m_blockchain);
        LOG_WARNING << "Authorization failed: Invalid address for " 
                   << blockchain_name << " " 
                   << (m_testnet ? "testnet" : "mainnet") << ": " << core::log_text(username);
        
        nlohmann::json error_response;
        error_response["result"] = false;
        error_response["error"] = {
            {"code", -1},
            {"message", "Invalid payout address for " + blockchain_name + 
                       " " + (m_testnet ? "testnet" : "mainnet")}
        };
        return error_response;
    }
    
    LOG_INFO << "Authorization successful for address: " << core::log_text(username);
    return true;
}

namespace {
// The primary address of a stratum login: PRIMARY_ADDR[,MERGED_ADDR...][.WORKER_NAME].
std::string stratum_primary_address(const std::string& username)
{
    std::string primary_addr = username;
    auto dot_pos = primary_addr.rfind('.');
    if (dot_pos != std::string::npos && dot_pos > 20)
        primary_addr = primary_addr.substr(0, dot_pos);
    auto comma_pos = primary_addr.find(',');
    if (comma_pos != std::string::npos)
        primary_addr = primary_addr.substr(0, comma_pos);
    return primary_addr;
}
} // namespace

std::string MiningInterface::submit_miner(const std::string& username) const
{
    if (m_solo_mode)
        return m_solo_address.empty() ? username : m_solo_address;
    return stratum_primary_address(username);
}

double MiningInterface::merged_check_difficulty() const
{
    return m_mm_manager ? m_mm_manager->check_difficulty() : 0.0;
}

void MiningInterface::check_merged_submission(const std::string& username,
                                              const std::string& extranonce1,
                                              const std::string& extranonce2,
                                              const std::string& ntime,
                                              const std::string& nonce,
                                              const JobSnapshot* job)
{
    if (!m_mm_manager || extranonce1.empty()) return;
    const std::string header_hex = derive_block_header_hex(extranonce1, extranonce2, ntime, nonce, job);
    if (header_hex.empty()) return;
    const auto header_bytes = ParseHex(header_hex);
    const core::stratum::SharePow header_pow =
        submission_pow(header_bytes, job ? &job->gate_pow : nullptr);
    check_merged_mining(header_hex, extranonce1, extranonce2, job,
                        submit_miner(username), uint256(), {}, &header_pow);
}

nlohmann::json MiningInterface::mining_submit(const std::string& username, const std::string& job_id, const std::string& extranonce1, const std::string& extranonce2, const std::string& ntime, const std::string& nonce, const std::string& request_id,
    const std::map<uint32_t, std::vector<unsigned char>>& merged_addresses,
    const JobSnapshot* job)
{
    LOG_TRACE << "[Stratum] mining.submit " << core::log_text(username)
              << " job=" << core::log_text(job_id)
              << " nonce=" << core::log_text(nonce) << " en2=" << core::log_text(extranonce2);
    
    // Basic share validation
    bool share_valid = true;
    
    // Validate hex parameters
    if (extranonce2.empty() || ntime.empty() || nonce.empty()) {
        LOG_WARNING << "Invalid share parameters from " << core::log_text(username);
        return false;
    }
    
    // Validate nonce format (should be 8 hex chars)
    if (nonce.length() != 8) {
        LOG_WARNING << "Invalid nonce length from " << core::log_text(username) << ": "
                    << core::log_text(nonce);
        return false;
    }
    
    // Validate extranonce2 format
    if (extranonce2.length() != 8) {
        LOG_WARNING << "Invalid extranonce2 length from " << core::log_text(username) << ": "
                    << core::log_text(extranonce2);
        return false;
    }
    
    // Validate timestamp format (should be 8 hex chars)
    if (ntime.length() != 8) {
        LOG_WARNING << "Invalid ntime length from " << core::log_text(username) << ": "
                    << core::log_text(ntime);
        return false;
    }
    
    // Calculate share difficulty
    double share_difficulty = calculate_share_difficulty(job_id, extranonce1, extranonce2, ntime, nonce);
    
    if (m_solo_mode) {
        // Solo mining mode - work directly with blockchain
        LOG_INFO << "Solo mining share from " << core::log_text(username)
                 << " (difficulty: " << share_difficulty << ")";
        
        // In solo mode, check if share meets network difficulty for block submission
        std::string payout_address = submit_miner(username);
        
        // Calculate payout allocation if we have a payout manager
        if (m_payout_manager_ptr) {
            // Simulate block reward for calculation (25 LTC = 2500000000 satoshis)
            uint64_t block_reward = 2500000000; // 25 LTC in satoshis
            auto allocation = m_payout_manager_ptr->calculate_payout(block_reward);
            
            if (allocation.is_valid()) {
                LOG_INFO << "Solo mining payout allocation:";
                LOG_INFO << "  Miner (" << payout_address << "): " << allocation.miner_percent << "% = " << allocation.miner_amount << " satoshis";
                LOG_INFO << "  Developer: " << allocation.developer_percent << "% = " << allocation.developer_amount << " satoshis (" << allocation.developer_address << ")";
                if (allocation.node_owner_amount > 0) {
                    LOG_INFO << "  Node owner: " << allocation.node_owner_percent << "% = " << allocation.node_owner_amount << " satoshis (" << allocation.node_owner_address << ")";
                }
                
                // Allocation is already baked into coinbase parts by refresh_work() →
                // build_coinbase_parts(). When a valid block is found below, it carries
                // the correct developer and node-owner fee outputs.
            }
        }
        
        LOG_INFO << "Solo mining share accepted - primary payout address: " << payout_address;
        
        // Check if share meets network difficulty and attempt block submission
        if (m_coin_node && !extranonce1.empty()) {
            // Header first: the merged-mining check needs only the header, the
            // coinbase parts and the branches, so every share reaches it even
            // when the block body is refused (MWEB shape check).
            std::string header_hex = derive_block_header_hex(extranonce1, extranonce2, ntime, nonce, job);
            if (!header_hex.empty()) {
                // One scrypt of the header serves the merged check and the
                // block check; none when the vardiff gate hashed these bytes.
                auto block_bytes = ParseHex(header_hex);
                const core::stratum::SharePow header_pow =
                    submission_pow(block_bytes, job ? &job->gate_pow : nullptr);

                // Check merged mining targets for every share (aux targets are lower)
                bool solo_merged_found = check_merged_mining(header_hex, extranonce1, extranonce2, job,
                                                             payout_address, uint256(), {}, &header_pow);

                // Check PoW hash against the blockchain target before submitting
                if (block_bytes.size() == 80) {
                    uint256 pow_hash;
                    memcpy(pow_hash.begin(), header_pow.digest.data(), 32);

                    // Read nBits directly from the block header (offset 72, LE uint32).
                    // Using the header's own bits guarantees the same target litecoind
                    // will verify, avoiding races when GBT difficulty changes between
                    // job creation and share submission.
                    uint32_t header_bits = block_bytes[72] | (block_bytes[73] << 8) |
                                           (block_bytes[74] << 16) | (block_bytes[75] << 24);
                    uint256 block_target = chain::bits_to_target(header_bits);

                    // Assemble the body only for a block-target hit ("" = refused, logged).
                    std::string block_hex;
                    if (!block_target.IsNull() && pow_hash <= block_target)
                        block_hex = assemble_block_for_header(header_hex, extranonce1, extranonce2,
                                                              ntime, nonce, job);
                    if (!block_hex.empty()) {
                        // The job-less fallback may have rebuilt the block under
                        // a newer header: dedup and log the block as assembled.
                        block_bytes = ParseHex(block_hex.substr(0, 160));
                        // Validate merkle root before submitting
                        uint256 header_merkle;
                        std::memcpy(header_merkle.data(), block_bytes.data() + 36, 32);

                        std::string coinbase_hex;
                        uint256 expected_merkle;
                        {
                            const std::string& cb1 = job ? job->coinb1 : m_cached_coinb1;
                            const std::string& cb2 = job ? job->coinb2 : m_cached_coinb2;
                            const auto& branches = job ? job->merkle_branches : m_cached_merkle_branches;
                            coinbase_hex = cb1 + extranonce1 + extranonce2 + cb2;
                            expected_merkle = reconstruct_merkle_root(coinbase_hex, branches);
                        }

                        // #886 BUG 2: the merkle self-check is ADVISORY ONLY,
                        // never a refusal. expected_merkle is rebuilt from
                        // job/cache; a template roll between job freeze and submit
                        // yields a benign FALSE mismatch. Log loudly, then SUBMIT
                        // ANYWAY and let the daemon be the authority (mirrors BTC
                        // work_source.cpp:802). INVARIANT: never REFUSE a block the
                        // daemon might accept — a false refusal is a guaranteed loss.
                        if (header_merkle != expected_merkle) {
                            LOG_WARNING << "Block merkle self-check DIVERGENCE"
                                        << " header=" << header_merkle.GetHex()
                                        << " expected=" << expected_merkle.GetHex()
                                        << " — submitting anyway (daemon is authority; template roll or leaf-set bug)";
                        }
                        // #886 BUG 1: dedup on the BLOCK HASH (not prev-hash — many
                        // distinct valid blocks share one prev), recorded ONLY on a
                        // SUCCESSFUL submit so a failed submit (stale template,
                        // transient RPC, -1 verdict) stays resubmittable. Bounded +
                        // thread-safe (see already_submitted_block).
                        {
                            uint256 block_hash = Hash(std::span<const unsigned char>(block_bytes.data(), block_bytes.size()));
                            if (!already_submitted_block(block_hash)) {
                                LOG_INFO << "[BLOCK] Parent block found by " << core::log_text(username)
                                         << " hash=" << block_hash.GetHex().substr(0,16);
                                auto submit_res = submitblock(block_hex, "", block_hex.substr(0, 160));
                                if (!submit_res.contains("error")) {
                                    mark_block_submitted(block_hash);
                                }
                            }
                        }
                    }
                }
            }
        }

        return nlohmann::json{{"result", true}};
    } else {
        // Standard pool mode - track shares for sharechain and payouts

        // Extract primary address from multiaddress username format.
        // Format: PRIMARY_ADDR[,MERGED_ADDR...][.WORKER_NAME]
        std::string primary_addr = submit_miner(username);
        // The share's payout and merged addresses. A stratum job carries the
        // ones its ref_hash committed to (decide_job_payout, at job time: the
        // node fee draw and the redistribution of an empty login happen there,
        // as in p2pool's get_work); the share must carry exactly those.
        std::string share_address;
        uint8_t share_addr_type = 0; // 0=P2PKH, 1=P2WPKH, 2=P2SH
        std::map<uint32_t, std::vector<unsigned char>> share_merged = merged_addresses;
        // The share's donation: the job's (a split job), else the node's own.
        std::optional<uint16_t> share_donation;
        if (job && job->has_payout) {
            share_donation = job->share_donation;
            share_address = script_hash160_hex(job->payout_script, share_addr_type);
            if (share_address.size() != 40)
                LOG_WARNING << "mining_submit: job payout of '" << primary_addr
                            << "' is not a P2PKH/P2SH/P2WPKH script — share will carry zero-hash payout";
        } else {
            // No frozen job payout (callers without a stratum job): decided now.
            std::string addr_type_str;
            share_address = address_to_hash160(primary_addr, addr_type_str);
            if (share_address.size() == 40) {
                if (addr_type_str == "p2wpkh") share_addr_type = 1;
                else if (addr_type_str == "p2sh") share_addr_type = 2;
            }
            std::vector<unsigned char> payout = share_address.size() == 40
                ? hash160_hex_script(share_address, share_addr_type) : std::vector<unsigned char>{};
            std::vector<std::pair<uint32_t, std::vector<unsigned char>>> merged(merged_addresses.begin(),
                                                                                merged_addresses.end());
            share_donation = decide_job_payout(payout, merged);
            share_address = script_hash160_hex(payout, share_addr_type);
            share_merged = std::map<uint32_t, std::vector<unsigned char>>(merged.begin(), merged.end());
            if (share_address.size() != 40)
                LOG_WARNING << "mining_submit: cannot resolve share address for '"
                            << primary_addr << "' — share will carry zero-hash payout";
        }

        // Track mining_share submission for statistics
        if (m_node) {
            m_node->track_mining_share_submission(username, share_difficulty);
        }

        // Record share contribution for payout calculation (pool mode only)
        if (m_payout_manager) {
            m_payout_manager->record_share_contribution(share_address, share_difficulty);
            LOG_DEBUG_POOL << "Share contribution recorded: " << share_address << " (difficulty: " << share_difficulty << ")";
        }

        // Create a proper V36 share in the tracker with all block template data.
        // The payout_script is built from share_address (which may have been
        // probabilistically replaced with the node operator's address for the
        // node fee); the merged addresses are share_merged (above).
        uint256 created_share;  // #946: named on an own-find DOGE row
        // What a found-block record needs and the header cannot give -- the
        // minted share's payout script, coinbase scriptSig (BIP34 height),
        // committed coinbase value and target: the same facts every peer
        // reads off the gossiped share. Kept raw (moved out of the share
        // params once the share is minted); the context is composed only
        // for a block-target hit, never per pseudoshare.
        std::vector<unsigned char> found_payout_script;
        std::vector<unsigned char> found_script_sig;
        uint64_t found_subsidy = 0;
        uint32_t found_share_bits = 0;
        if (m_create_share_fn) {
            ShareCreationParams params;
            // Miner display name: PRIMARY_ADDR.WORKER (strip merged addrs, keep worker)
            {
                std::string display = username;
                // Remove merged addresses (after first comma) but keep worker name (after last dot)
                auto comma_pos = display.find(',');
                std::string worker;
                if (comma_pos != std::string::npos) {
                    // Check for worker name after the merged addresses
                    auto dot_pos = display.rfind('.');
                    if (dot_pos != std::string::npos && dot_pos > comma_pos)
                        worker = display.substr(dot_pos);
                    display = display.substr(0, comma_pos) + worker;
                }
                params.miner_address = display;
            }

            // Build scriptPubKey from share_address (40-char hex hash160) + type
            if (share_address.size() == 40) {
                std::vector<unsigned char> hash160_bytes;
                hash160_bytes.reserve(20);
                for (size_t i = 0; i < share_address.size(); i += 2)
                    hash160_bytes.push_back(static_cast<unsigned char>(
                        std::stoul(share_address.substr(i, 2), nullptr, 16)));

                if (share_addr_type == 1) {
                    // P2WPKH: 00 14 <20-byte witness program>
                    params.payout_script = {0x00, 0x14};
                    params.payout_script.insert(params.payout_script.end(),
                        hash160_bytes.begin(), hash160_bytes.end());
                } else if (share_addr_type == 2) {
                    // P2SH: a9 14 <20-byte hash> 87
                    params.payout_script = {0xa9, 0x14};
                    params.payout_script.insert(params.payout_script.end(),
                        hash160_bytes.begin(), hash160_bytes.end());
                    params.payout_script.push_back(0x87);
                } else {
                    // P2PKH: 76 a9 14 <20-byte hash> 88 ac
                    params.payout_script = {0x76, 0xa9, 0x14};
                    params.payout_script.insert(params.payout_script.end(),
                        hash160_bytes.begin(), hash160_bytes.end());
                    params.payout_script.push_back(0x88);
                    params.payout_script.push_back(0xac);
                }
            }

            params.merged_addresses = share_merged;
            params.share_donation = share_donation;
            params.nonce = static_cast<uint32_t>(std::stoul(nonce, nullptr, 16));
            params.timestamp = static_cast<uint32_t>(std::stoul(ntime, nullptr, 16));

            // Extract block template fields — prefer job snapshot over live template.
            // CRITICAL: share.m_bits (share chain target) and min_header.m_bits
            // (block difficulty in the 80-byte header) are DIFFERENT values.
            // - params.bits = share chain target from compute_share_target()
            // - params.block_bits = GBT block difficulty (what the miner puts in the header)
            // Confusing these causes p2pool to reject shares as "PoW invalid".
            {
                std::lock_guard<std::mutex> lock(m_work_mutex);
                if (job) {
                    params.block_version = job->version;
                    params.prev_block_hash.SetHex(job->gbt_prevhash);
                    // Share chain difficulty
                    params.bits = job->share_bits ? job->share_bits
                        : static_cast<uint32_t>(std::stoul(job->nbits, nullptr, 16));
                    // Block difficulty (GBT bits) — goes into the 80-byte header
                    params.block_bits = static_cast<uint32_t>(
                        std::stoul(job->block_nbits.empty() ? job->nbits : job->block_nbits, nullptr, 16));
                    params.subsidy = job->subsidy;
                } else if (m_work_valid) {
                    params.block_version = m_cached_template.value("version", 536870912U);
                    if (m_cached_template.contains("previousblockhash")) {
                        params.prev_block_hash.SetHex(
                            m_cached_template["previousblockhash"].get<std::string>());
                    }
                    // Share chain difficulty
                    uint32_t sb = m_share_bits.load();
                    if (sb != 0) {
                        params.bits = sb;
                    } else if (m_cached_template.contains("bits")) {
                        params.bits = static_cast<uint32_t>(std::stoul(
                            m_cached_template["bits"].get<std::string>(), nullptr, 16));
                    }
                    // Block difficulty from GBT
                    if (m_cached_template.contains("bits")) {
                        params.block_bits = static_cast<uint32_t>(std::stoul(
                            m_cached_template["bits"].get<std::string>(), nullptr, 16));
                    }
                    params.subsidy = m_cached_template.value("coinbasevalue", uint64_t(0));
                }

                // Build the actual mined coinbase: coinb1 + en1 + en2 + coinb2
                // In the new split, en1+en2 fill the last_txout_nonce (in OP_RETURN),
                // not the scriptSig.  So the scriptSig is the same in all coinbases.
                std::string full_coinbase_hex;
                {
                    const std::string& cb1 = job ? job->coinb1 : m_cached_coinb1;
                    const std::string& cb2 = job ? job->coinb2 : m_cached_coinb2;
                    full_coinbase_hex = cb1 + extranonce1 + extranonce2 + cb2;
                }

                // Extract scriptSig from the coinbase (scriptSig is fixed, no en1/en2).
                // Layout: version(4) + vin_count(1) + prev_hash(32) + prev_idx(4) + script_len(1+)
                auto cb_bytes = ParseHex(full_coinbase_hex);
                if (cb_bytes.size() > 41) {
                    size_t pos = 41;
                    uint64_t scriptsig_len = cb_bytes[pos++];
                    if (scriptsig_len < 0xfd && pos + scriptsig_len <= cb_bytes.size()) {
                        params.coinbase_scriptSig.assign(
                            cb_bytes.begin() + pos,
                            cb_bytes.begin() + pos + scriptsig_len);
                    }
                    LOG_INFO << "[scriptSig-extract] cb_total=" << cb_bytes.size()
                             << " scriptsig_varint=0x" << std::hex << scriptsig_len << std::dec
                             << " scriptsig_len=" << scriptsig_len
                             << " extracted=" << params.coinbase_scriptSig.size()
                             << " cb1_src=" << (job ? "job" : "cached");
                }

                // Convert string merkle branches to uint256 (internal byte order)
                const auto& branches = job ? job->merkle_branches : m_cached_merkle_branches;
                params.merkle_branches.reserve(branches.size());
                for (const auto& branch_hex : branches) {
                    uint256 h;
                    auto branch_bytes = ParseHex(branch_hex);
                    if (branch_bytes.size() == 32)
                        memcpy(h.begin(), branch_bytes.data(), 32);
                    params.merkle_branches.push_back(h);
                }

                // Segwit fields for SegwitData on the share
                params.segwit_active = job ? job->segwit_active : m_segwit_active;
                if (params.segwit_active) {
                    if (job && !job->witness_commitment_hex.empty()) {
                        params.witness_commitment_hex = job->witness_commitment_hex;
                        params.witness_root = job->witness_root;
                    } else {
                        // Fallback: use cached values from refresh_work
                        params.witness_commitment_hex = m_cached_witness_commitment;
                        params.witness_root = m_cached_witness_root;
                    }
                    // The zero witness_root (0x00..00) is VALID — it's the correct
                    // root when a block has only a coinbase transaction.  Don't treat
                    // IsNull() as "not set".  The witness_commitment_hex being non-empty
                    // means the root was computed and should be used as-is.
                    // Only recompute when witness_commitment is empty but segwit active.
                    if (params.witness_commitment_hex.empty() && params.segwit_active) {
                        const std::vector<std::string> txd = (job && job->tx_data) ? *job->tx_data : std::vector<std::string>{};
                        if (!txd.empty()) {
                            std::vector<uint256> wtxids;
                            wtxids.push_back(uint256());  // coinbase wtxid = 0
                            for (const auto& tx_hex : txd) {
                                auto tx_bytes = ParseHex(tx_hex);
                                if (!tx_bytes.empty())
                                    wtxids.push_back(Hash(tx_bytes));
                            }
                            params.witness_root = compute_witness_merkle_root(std::move(wtxids));
                            params.witness_commitment_hex =
                                compute_p2pool_witness_commitment_hex(params.witness_root);
                            LOG_INFO << "[WC-FIX] witness data computed from "
                                     << txd.size() << " txs";
                        }
                    }
                }

                // Pass the actual mined coinbase TX bytes for hash_link computation.
                if (!full_coinbase_hex.empty())
                    params.full_coinbase_bytes = ParseHex(full_coinbase_hex);

                // Optional operator-provided authority message blob (V36 message_data).
                params.message_data = get_operator_message_blob();

                // Use the share chain tip and frozen fields from work-generation time.
                // These match what was used to compute the ref_hash in the coinbase.
                if (job) {
                    params.prev_share_hash = job->prev_share_hash;
                    params.frozen_absheight = job->frozen_ref.absheight;
                    params.frozen_abswork = job->frozen_ref.abswork;
                    params.frozen_far_share_hash = job->frozen_ref.far_share_hash;
                    params.frozen_max_bits = job->frozen_ref.max_bits;
                    params.frozen_bits = job->frozen_ref.bits;
                    params.frozen_timestamp = job->frozen_ref.timestamp;
                    params.frozen_merged_payout_hash = job->frozen_ref.merged_payout_hash;
                    params.frozen_merkle_branches = job->frozen_ref.frozen_merkle_branches;
                    params.frozen_witness_root = job->frozen_ref.frozen_witness_root;
                    // If frozen_witness_root was never set (commitment empty at ref_hash
                    // time), propagate the current witness_root for consistency.
                    // Note: zero root IS valid (coinbase-only block) — don't use IsNull().
                    if (params.frozen_witness_root.IsNull() &&
                        !params.witness_commitment_hex.empty())
                        params.frozen_witness_root = params.witness_root;
                    params.frozen_merged_coinbase_info = job->frozen_ref.frozen_merged_coinbase_info;
                    // has_frozen = true when ref_hash_fn produced valid frozen data.
                    // Cannot use absheight > 0: absheight IS 0 for the genesis share,
                    // but frozen data is still valid. Use bits != 0 as the indicator:
                    // bits is always non-zero when ref_hash_fn ran (share target > 0).
                    params.has_frozen_fields = (job->frozen_ref.bits != 0);
                    params.share_version = job->frozen_ref.share_version;
                    params.desired_version = job->frozen_ref.desired_version;
                    params.stale_info = job->stale_info;
                }
            }

            // Bootstrap: when chain depth < TARGET_LOOKBEHIND, share_bits is 0
            // to signal "not ready for share creation yet". Skip share creation
            // and only mine pseudoshares until difficulty stabilizes.
            // Exception: genesis mode (no peers) uses max_target fallback.
            if (params.bits == 0) {
                params.bits = m_share_max_bits.load();
                // Only use genesis fallback if no peers have connected yet
                // (m_share_max_bits is 0 when compute_share_target returns {0,0})
            }
            if (!params.payout_script.empty() && params.bits != 0) {
                created_share = m_create_share_fn(params);
            }
            // The share params are done with: keep what a found block needs.
            // The miner is the share's payout script rendered for the coin --
            // what peers render from the gossiped share (after any node-fee
            // draw the share pays whom its script names, not the login) --
            // on the LTC lane only; elsewhere the login stays.
            if (m_blockchain == Blockchain::LITECOIN)
                found_payout_script = std::move(params.payout_script);
            found_script_sig = std::move(params.coinbase_scriptSig);
            found_subsidy = params.subsidy;
            found_share_bits = params.has_frozen_fields ? params.frozen_bits : 0;
        }

        // Attempt block construction + submission only when PoW meets blockchain target.
        if (m_coin_node && !extranonce1.empty()) {
            // Header first: the merged-mining check needs only the header, the
            // coinbase parts and the branches, so every share reaches it even
            // when the block body is refused (MWEB shape check).
            std::string header_hex = derive_block_header_hex(extranonce1, extranonce2, ntime, nonce, job);
            if (!header_hex.empty()) {
                // One scrypt of the header serves the merged check and the
                // block check; none when the vardiff gate hashed these bytes.
                auto block_bytes = ParseHex(header_hex);
                const core::stratum::SharePow header_pow =
                    submission_pow(block_bytes, job ? &job->gate_pow : nullptr);

                // Check merged mining targets for every share (aux targets are lower)
                bool merged_found = check_merged_mining(header_hex, extranonce1, extranonce2, job,
                                                        primary_addr, created_share,
                                                        found_payout_script, &header_pow);

                if (block_bytes.size() == 80) {
                    uint256 pow_hash;
                    memcpy(pow_hash.begin(), header_pow.digest.data(), 32);

                    // Read nBits from the block header itself (offset 72, LE uint32)
                    // to match exactly what litecoind will verify.
                    uint32_t header_bits = block_bytes[72] | (block_bytes[73] << 8) |
                                           (block_bytes[74] << 16) | (block_bytes[75] << 24);
                    uint256 block_target = chain::bits_to_target(header_bits);

                    // Assemble the body only for a block-target hit ("" = refused, logged).
                    std::string block_hex;
                    if (!block_target.IsNull() && pow_hash <= block_target)
                        block_hex = assemble_block_for_header(header_hex, extranonce1, extranonce2,
                                                              ntime, nonce, job);
                    if (!block_hex.empty()) {
                        // The job-less fallback may have rebuilt the block under
                        // a newer header: dedup and log the block as assembled.
                        block_bytes = ParseHex(block_hex.substr(0, 160));
                        uint256 header_merkle;
                        std::memcpy(header_merkle.data(), block_bytes.data() + 36, 32);

                        std::string coinbase_hex;
                        uint256 expected_merkle;
                        {
                            const std::string& cb1 = job ? job->coinb1 : m_cached_coinb1;
                            const std::string& cb2 = job ? job->coinb2 : m_cached_coinb2;
                            const auto& branches = job ? job->merkle_branches : m_cached_merkle_branches;
                            coinbase_hex = cb1 + extranonce1 + extranonce2 + cb2;
                            expected_merkle = reconstruct_merkle_root(coinbase_hex, branches);
                        }

                        // #886 BUG 2: merkle self-check is ADVISORY ONLY (see
                        // solo path). A template roll yields a benign FALSE
                        // mismatch; log loudly then SUBMIT ANYWAY, daemon decides.
                        if (header_merkle != expected_merkle) {
                            LOG_WARNING << "Pool block merkle self-check DIVERGENCE"
                                        << " header=" << header_merkle.GetHex()
                                        << " expected=" << expected_merkle.GetHex()
                                        << " — submitting anyway (daemon is authority; template roll or leaf-set bug)";
                        }
                        // #886 BUG 1: dedup on BLOCK HASH, recorded only on success.
                        {
                            uint256 block_hash = Hash(std::span<const unsigned char>(block_bytes.data(), block_bytes.size()));
                            if (!already_submitted_block(block_hash)) {
                                LOG_INFO << "[BLOCK] " << (merged_found ? "Twin" : "Parent")
                                         << " block found by " << core::log_text(username)
                                         << " hash=" << block_hash.GetHex().substr(0,16);
                                // The block-submitted callback fires inside
                                // submitblock() on this thread and records the
                                // row from this context.
                                auto submit_ctx = core::make_found_block_submit_context(
                                    found_payout_script, /*is_litecoin=*/true, m_testnet,
                                    primary_addr, created_share, found_script_sig,
                                    found_subsidy, found_share_bits);
                                // The job-less fallback may have rebuilt the
                                // block under a newer header: then neither the
                                // minted share nor what came from its coinbase
                                // (height, value, target) describes this block.
                                // A share is named only when it IS the block.
                                if (ParseHex(header_hex) != block_bytes) {
                                    submit_ctx.share_hash.clear();
                                    submit_ctx.height = 0;
                                    submit_ctx.subsidy = 0;
                                    submit_ctx.share_difficulty = 0.0;
                                } else if (submit_ctx.share_hash != block_hash.GetHex()) {
                                    submit_ctx.share_hash.clear();
                                }
                                FoundBlockSubmitScope found_scope(std::move(submit_ctx));
                                auto submit_res = submitblock(block_hex, "", block_hex.substr(0, 160));
                                if (!submit_res.contains("error")) {
                                    mark_block_submitted(block_hash);
                                }
                            }
                        }
                    }
                }
            }
        }
        
        return nlohmann::json{{"result", true}};
    }
}

nlohmann::json MiningInterface::validate_address(const std::string& address)
{
    LOG_INFO << "Address validation request for: " << core::log_text(address);
    
    nlohmann::json result = nlohmann::json::object();
    
    try {
        if (m_payout_manager) {
            // Use the existing address validator from payout manager
            auto validation_result = m_payout_manager->get_address_validator()->validate_address(address);
            
            result["valid"] = validation_result.is_valid;
            result["address"] = address;
            result["type"] = static_cast<int>(validation_result.type);
            result["blockchain"] = static_cast<int>(validation_result.blockchain);
            result["network"] = static_cast<int>(validation_result.network);
            
            if (!validation_result.is_valid) {
                result["error"] = validation_result.error_message;
            }
            
            LOG_INFO << "Address validation result: " << (validation_result.is_valid ? "VALID" : "INVALID");
            
        } else {
            result["valid"] = false;
            result["error"] = "Payout manager not available";
        }
        
    } catch (const std::exception& e) {
        LOG_ERROR << "Address validation error: " << e.what();
        result["valid"] = false;
        result["error"] = std::string("Validation failed: ") + e.what();
    }
    
    return result;
}

nlohmann::json MiningInterface::build_coinbase(const nlohmann::json& params)
{
    LOG_INFO << "Coinbase construction request received";
    
    try {
        if (!m_payout_manager) {
            throw std::runtime_error("Payout manager not available");
        }
        
        // Extract parameters
        uint64_t block_reward = params.value("block_reward", 2500000000ULL); // Default 25 LTC
        std::string miner_address = params.value("miner_address", "");
        double dev_fee_percent = params.value("dev_fee_percent", 0.0);
        double node_fee_percent = params.value("node_fee_percent", 0.0);
        
        if (miner_address.empty()) {
            throw std::runtime_error("Miner address is required");
        }
        
        // Validate the miner address first
        auto addr_validation = m_payout_manager->get_address_validator()->validate_address(miner_address);
        if (!addr_validation.is_valid) {
            throw std::runtime_error("Invalid miner address: " + addr_validation.error_message);
        }
        
        // Build detailed coinbase
        auto result = m_payout_manager->build_coinbase_detailed(block_reward, miner_address, 
                                                               dev_fee_percent, node_fee_percent);
        
        LOG_INFO << "Coinbase construction successful for " << miner_address;
        return result;
        
    } catch (const std::exception& e) {
        LOG_ERROR << "Coinbase construction error: " << e.what();
        return nlohmann::json{
            {"error", std::string("Coinbase construction failed: ") + e.what()}
        };
    }
}

nlohmann::json MiningInterface::validate_coinbase(const std::string& coinbase_hex)
{
    LOG_INFO << "Coinbase validation request - hex length: " << coinbase_hex.length();
    
    nlohmann::json result = nlohmann::json::object();
    
    try {
        if (!m_payout_manager) {
            throw std::runtime_error("Payout manager not available");
        }
        
        bool is_valid = m_payout_manager->validate_coinbase_transaction(coinbase_hex);
        
        result["valid"] = is_valid;
        result["coinbase_hex"] = coinbase_hex;
        result["hex_length"] = coinbase_hex.length();
        result["byte_length"] = coinbase_hex.length() / 2;
        
        if (!is_valid) {
            result["error"] = "Coinbase transaction validation failed";
        }
        
        LOG_INFO << "Coinbase validation result: " << (is_valid ? "VALID" : "INVALID");
        
    } catch (const std::exception& e) {
        LOG_ERROR << "Coinbase validation error: " << e.what();
        result["valid"] = false;
        result["error"] = std::string("Validation failed: ") + e.what();
    }
    
    return result;
}

nlohmann::json MiningInterface::getblockcandidate(const nlohmann::json& params)
{
    LOG_INFO << "Block candidate request received";
    
    try {
        // Get base block template (this would normally come from the coin node)
        auto base_template = getblocktemplate(nlohmann::json::array());
        
        // Enhance with coinbase construction if payout manager available
        if (m_payout_manager && params.contains("miner_address")) {
            std::string miner_address = params["miner_address"];
            uint64_t coinbase_value = base_template.value("coinbasevalue", 2500000000ULL);
            
            // Build coinbase with payout distribution
            auto coinbase_result = m_payout_manager->build_coinbase_detailed(coinbase_value, miner_address);
            
            // Add coinbase info to block template
            base_template["coinbase_outputs"] = coinbase_result["outputs"];
            base_template["coinbase_hex"] = coinbase_result["coinbase_hex"];
            base_template["payout_distribution"] = true;
            
            LOG_INFO << "Block candidate with payout distribution generated";
        } else {
            base_template["payout_distribution"] = false;
            LOG_INFO << "Basic block candidate generated (no payout distribution)";
        }
        
        // Add validation info
        base_template["candidate_valid"] = true;
        base_template["generation_time"] = static_cast<uint64_t>(std::time(nullptr));
        
        return base_template;
        
    } catch (const std::exception& e) {
        LOG_ERROR << "Block candidate generation error: " << e.what();
        return nlohmann::json{
            {"error", std::string("Block candidate generation failed: ") + e.what()},
            {"candidate_valid", false}
        };
    }
}

/// WebServer Implementation
WebServer::WebServer(net::io_context& ioc, const std::string& address, uint16_t port, bool testnet)
    : ioc_(ioc)
    , acceptor_(http_ioc_)
    , bind_address_(address)
    , port_(port)
    , stratum_port_(port + 10)  // Default stratum port is +10 from main port
    , running_(false)
    , testnet_(testnet)
    , blockchain_(Blockchain::LITECOIN)
    , solo_mode_(false)
{
    mining_interface_ = std::make_shared<MiningInterface>(testnet);
    LOG_INFO << "core::WebServer constructed on " << bind_address_ << ":" << port_ << " (MiningInterface " << (mining_interface_ ? "alive" : "NULL") << ", blockchain=" << static_cast<int>(blockchain_) << ")";
}

WebServer::WebServer(net::io_context& ioc, const std::string& address, uint16_t port, bool testnet, std::shared_ptr<IMiningNode> node)
    : ioc_(ioc)
    , acceptor_(http_ioc_)
    , bind_address_(address)
    , port_(port)
    , stratum_port_(port + 10)
    , running_(false)
    , testnet_(testnet)
    , blockchain_(Blockchain::LITECOIN)
    , solo_mode_(false)
{
    mining_interface_ = std::make_shared<MiningInterface>(testnet, node);
    LOG_INFO << "core::WebServer constructed on " << bind_address_ << ":" << port_ << " (MiningInterface " << (mining_interface_ ? "alive" : "NULL") << ", blockchain=" << static_cast<int>(blockchain_) << ")";
}

WebServer::WebServer(net::io_context& ioc, const std::string& address, uint16_t port, bool testnet, std::shared_ptr<IMiningNode> node, Blockchain blockchain)
    : ioc_(ioc)
    , acceptor_(http_ioc_)
    , bind_address_(address)
    , port_(port)
    , stratum_port_(port + 10)
    , running_(false)
    , testnet_(testnet)
    , blockchain_(blockchain)
    , solo_mode_(false)
{
    mining_interface_ = std::make_shared<MiningInterface>(testnet, node, blockchain);
    LOG_INFO << "core::WebServer constructed on " << bind_address_ << ":" << port_ << " (MiningInterface " << (mining_interface_ ? "alive" : "NULL") << ", blockchain=" << static_cast<int>(blockchain_) << ")";
}

WebServer::~WebServer()
{
    m_tip_caches.reset();   // a tip-cache pass still queued or waiting runs nothing
    stop();
    // A stratum server's handler declines from here on.
    std::lock_guard<std::mutex> lk(stratum_http_gate_->mutex);
    stratum_http_gate_->web = nullptr;
}

std::size_t rewrite_payout_scheme_label(std::string& text, const std::string& label,
                                        const std::string& ident)
{
    static const std::string kWord = "PPLNS";
    auto is_ident = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '$';
    };
    std::string out;
    out.reserve(text.size());
    std::size_t n = 0, pos = 0;
    for (;;) {
        const std::size_t hit = text.find(kWord, pos);
        if (hit == std::string::npos) break;
        const bool glued = (hit > 0 && is_ident(text[hit - 1])) ||
                           (hit + kWord.size() < text.size() && is_ident(text[hit + kWord.size()]));
        out.append(text, pos, hit - pos);
        out += glued ? ident : label;
        pos = hit + kWord.size();
        ++n;
    }
    if (n == 0) return 0;
    out.append(text, pos, std::string::npos);
    text.swap(out);
    return n;
}

bool WebServer::start()
{
    if (running_) return true;  // Already started (early start for loading page)
    running_ = true;

    try {
        // Bind and listen on the HTTP port (runs on dedicated http_ioc_)
        auto const address = net::ip::make_address(bind_address_);
        tcp::endpoint endpoint{address, port_};

        acceptor_.open(endpoint.protocol());
        acceptor_.set_option(net::socket_base::reuse_address(true));
        acceptor_.bind(endpoint);
        acceptor_.listen(net::socket_base::max_listen_connections);

        LOG_INFO << "WebServer started on " << bind_address_ << ":" << port_ << " (dedicated HTTP thread)";

        // Start accepting HTTP connections (on http_ioc_)
        accept_connections();

        // Launch dedicated thread for HTTP event loop — decouples dashboard
        // latency from think()/verification work on the main ioc_.
        http_thread_ = std::thread([this]() {
            LOG_INFO << "[HTTP-thread] started";
            auto work_guard = net::make_work_guard(http_ioc_);
            while (running_ || !http_ioc_.stopped()) {
                try {
                    http_ioc_.run();
                    break;  // run() returned normally (ioc stopped)
                } catch (const std::exception& e) {
                    LOG_ERROR << "[HTTP-thread] exception: " << e.what();
                }
            }
            LOG_INFO << "[HTTP-thread] exiting";
        });

        // The HTTP thread serves from here on: a stratum port may hand it
        // HTTP connections (configure_stratum_http).
        {
            std::lock_guard<std::mutex> lk(stratum_http_gate_->mutex);
            stratum_http_gate_->web = this;
        }
        http_serving_ = true;

        // Start stratum server if configured (stays on main ioc_)
        if (stratum_port_ > 0) {
            start_stratum_server();
        }

        // The coin daemon's template refresh (RPC); also armed by
        // set_coin_node() when the node is attached after start().
        arm_rpc_template_refresh();

        // Schedule stat_log timer (every 60 seconds for graph data)
        {
            auto stat_timer = std::make_shared<net::steady_timer>(ioc_);
            auto stat_fn = std::make_shared<std::function<void(beast::error_code)>>();
            *stat_fn = [this, stat_timer, stat_fn](beast::error_code ec) {
                if (ec || !running_) return;
                stat_timer->expires_after(std::chrono::seconds(60));
                stat_timer->async_wait(*stat_fn);
                try { mining_interface_->update_stat_log(); }
                catch (const std::exception& e) {
                    LOG_WARNING << "Stat log update failed: " << e.what();
                }
            };
            stat_timer->expires_after(std::chrono::seconds(10)); // first sample after 10s
            stat_timer->async_wait(*stat_fn);
            LOG_INFO << "Stat-log timer scheduled (every 60 s)";
        }

        running_ = true;
        return true;

    } catch (const std::exception& e) {
        LOG_ERROR << "Failed to start WebServer: " << e.what();
        return false;
    }
}

void WebServer::set_on_block_submitted(std::function<void(const std::string&, int)> fn)
{
    mining_interface_->set_on_block_submitted(std::move(fn));
}

void WebServer::set_on_block_relay(std::function<void(const std::string&)> fn)
{
    mining_interface_->set_on_block_relay(std::move(fn));
}

std::map<std::array<uint8_t, 20>, double> WebServer::get_local_addr_rates() const
{
    // Forward to StratumServer. Converts unordered_map → sorted map.
    // p2pool ref: work.py:1975-1990
    std::map<std::array<uint8_t, 20>, double> result;
    if (stratum_server_) {
        auto rates = stratum_server_->get_local_addr_rates();
        for (auto& [k, v] : rates)
            result[k] = v;
    }
    return result;
}

std::map<std::string, double> WebServer::get_local_user_rates() const
{
    std::map<std::string, double> result;
    if (stratum_server_) {
        auto rates = stratum_server_->get_local_rates().first;
        for (auto& [user, rate] : rates)
            result[user] = rate;
    }
    return result;
}

void WebServer::trigger_work_refresh(core::RefreshCause cause)
{
    using namespace std::chrono;
    // The mempool changes this rebuild reads (the tx-triggered pacing skips
    // a rebuild for changes an earlier one already covered).
    uint64_t changes_at_start = 0;
    {
        std::lock_guard<std::mutex> lk(m_tx_refresh_mutex);
        changes_at_start = m_tx_refresh.changes();
    }
    const auto t0 = steady_clock::now();
    const uint64_t content_before = mining_interface_->get_template_content_seq();
    // Update local hashrate from stratum sessions (p2pool: get_local_addr_rates)
    if (stratum_server_)
        mining_interface_->set_local_hashrate(stratum_server_->get_total_hashrate());
    mining_interface_->refresh_work();
    // Push new work to all miners immediately (p2pool: new_work_event).
    // Old jobs stay valid — miner submits by job_id, which maps to frozen data.
    // Stale shares only occur when MAX_ACTIVE_JOBS (256) is exceeded.
    // A rebuild for new transactions on the same block does not force
    // clean_jobs (as a VARDIFF push does not): it can come once a second.
    // And it notifies nobody when the template it installed commits to the
    // same content (a HOLD, the empty template on the tip, no tx priced in
    // the end): a new job id per tick for the same work only fills the
    // sessions' job stores.
    const bool unchanged_tx = cause == core::RefreshCause::tx
        && mining_interface_->get_template_content_seq() == content_before;
    if (unchanged_tx)
        m_tx_refresh_unchanged.fetch_add(1, std::memory_order_relaxed);
    if (stratum_server_ && !unchanged_tx)
        stratum_server_->notify_all(/*force_clean=*/cause != core::RefreshCause::tx);
    const auto took = duration_cast<milliseconds>(steady_clock::now() - t0);
    uint64_t tx_changes = 0, interval_ms = 0;
    {
        std::lock_guard<std::mutex> lk(m_tx_refresh_mutex);
        m_tx_refresh.on_rebuild(t0, took, changes_at_start);
        tx_changes = m_tx_refresh.changes();
        interval_ms = static_cast<uint64_t>(m_tx_refresh.interval().count());
    }
    mining_interface_->note_template_refresh(cause, static_cast<uint64_t>(took.count()),
                                             tx_changes, interval_ms,
                                             m_tx_refresh_unchanged.load(std::memory_order_relaxed));
}

void WebServer::trigger_work_refresh_mempool()
{
    core::TxRefreshPacer::Plan plan;
    {
        std::lock_guard<std::mutex> lk(m_tx_refresh_mutex);
        plan = m_tx_refresh.on_change(core::TxRefreshPacer::clock::now());
    }
    if (plan.rebuild)
        trigger_work_refresh(core::RefreshCause::tx);
    else if (plan.schedule)
        arm_tx_refresh_timer(plan.at);
}

void WebServer::arm_tx_refresh_timer(core::TxRefreshPacer::clock::time_point at)
{
    if (!m_tx_refresh_timer)
        m_tx_refresh_timer = std::make_shared<net::steady_timer>(ioc_);
    m_tx_refresh_timer->expires_at(at);
    m_tx_refresh_timer->async_wait([this](beast::error_code ec) {
        // Cancelled only when the timer goes away with the server.
        if (ec)
            return;
        core::TxRefreshPacer::Plan plan;
        {
            std::lock_guard<std::mutex> lk(m_tx_refresh_mutex);
            plan = m_tx_refresh.on_timer(core::TxRefreshPacer::clock::now());
        }
        if (!running_)
            return;
        if (plan.rebuild)
            trigger_work_refresh(core::RefreshCause::tx);
        else if (plan.schedule)
            arm_tx_refresh_timer(plan.at);
    });
}

void WebServer::execute_debounced_work_refresh(core::RefreshCause cause)
{
    // Capture previous tip hash BEFORE refresh updates it — needed for delta precompute.
    // Absent tip (fresh bootstrap, no shares yet) → empty prev_tip_hash, precompute_delta
    // treats that as "no prior baseline" and the SSE consumers reconcile at first emission.
    auto prev_tip = mining_interface_->get_sharechain_tip();
    std::string prev_tip_hash = prev_tip ? prev_tip->hash : std::string{};

    // Mark MM PPLNS dirty so the DOGE block gets rebuilt with fresh payouts.
    // refresh_work() → rebuild_cached_blocks() will clear the flag and rebuild.
    if (auto* mm = mining_interface_->get_mm_manager())
        mm->mark_pplns_dirty();

    // The miners first: refresh_work() + notify_all().
    trigger_work_refresh(cause);

    // Record execution for the debounce window + trailing-edge event gate.
    m_last_work_refresh = std::chrono::steady_clock::now();
    auto refreshed_tip = mining_interface_->get_sharechain_tip();
    m_last_refresh_tip_hash = refreshed_tip ? refreshed_tip->hash : std::string{};

    // The tip caches of this event run as their own handler, queued on the
    // main ioc_ behind the one running now. The caller (a node's IO phase on
    // a best-share change) then returns at once: what is already queued on
    // the main loop (stratum submits, the next share batch) is not held
    // behind seconds of dashboard work. Nothing here feeds a job: the oracle
    // keeps no such work on its new-work path (p2pool work.py:1099,
    // stratum.py:463). Until the pass runs, the HTTP readers see the previous
    // complete state of each cache (each is swapped under its own mutex).
    post_tip_caches(std::move(prev_tip_hash));
}

void WebServer::post_tip_caches(std::string prev_tip_hash)
{
    if (!m_tip_caches)
        return;   // the server is being destroyed
    // One pass, for the latest event (core/latest_event_pass.hpp). The pass
    // snapshots the PPLNS of the LIVE tip: the handler of an event that a
    // later one followed before it ran would compute the later tip's snapshot
    // a second time and push a tip the miners have already left. It runs
    // nothing; the later event's handler, queued behind it, does the pass.
    m_tip_caches->schedule([this, prev_tip_hash = std::move(prev_tip_hash)]() {
        return run_tip_caches(prev_tip_hash);
    });
}

bool WebServer::run_tip_caches(const std::string& prev_tip_hash)
{
    // The feeds read the tracker through a try-lock, and a think() cycle
    // holds the lock exclusively: the tip feed then answers without a hash
    // and the other feeds answer {}. Only a best-share change calls the
    // refresh where the lock is free (a node's IO phase), and its handler
    // here runs after that phase; the header, aux-work and UTXO callers and
    // the trailing debounce timer run at any point of a cycle. A busy answer
    // is not a cache refresh: on a busy probe nothing runs, no cache is
    // dropped, nothing is pushed, and the pass runs again
    // LatestEventPass::kRetryInterval later. The probe reads the feed past
    // the HTTP tip cache (MiningInterface::tip_feed_busy).
    if (mining_interface_->tip_feed_busy())
        return false;

    // Cache PPLNS snapshot for this tip (each share gets unique PPLNS)
    mining_interface_->cache_pplns_at_tip();

    // Invalidate sharechain window cache (new share changed the tip). After
    // the PPLNS snapshot: an HTTP read may rebuild the window for the new tip
    // at any moment after the refresh (the body is keyed by the live tip), and
    // a body built before this tip's PPLNS was cached would carry no overlay
    // for its newest shares. Dropping it here, with the PPLNS in, makes the
    // next read rebuild with it.
    mining_interface_->invalidate_window_cache();

    // Pre-compute delta from previous tip so SSE clients get instant response.
    // All clients request delta(prev_tip) simultaneously after receiving the SSE
    // tip notification — this single-entry cache gives ~100% hit rate.
    mining_interface_->precompute_delta(prev_tip_hash);

    // Busy at the probe after the pass: a think() cycle took the lock inside
    // it and some of the answers above may be a busy feed's. The pass runs
    // again; the push waits for that run. The two probes are the whole test:
    // a cycle that takes and releases the lock between them is not seen, and
    // the {} it left in a cache stays until the next pass.
    const auto tip = mining_interface_->sharechain_tip_uncached();
    if (MiningInterface::tip_is_busy(tip))
        return false;

    // The pass is complete. /sharechain/tip gets the live tip: a tip read made
    // while a think() cycle held the lock stored a hashless one there (the
    // refresh's on a busy sharechain, or the PPLNS snapshot's when the cycle
    // ended before the probe above).
    (void)mining_interface_->get_sharechain_tip();

    // Push SSE event to RealTime subscribers, one push per completed pass:
    // the tip read by the probe above, never the one read at refresh time (a
    // refresh on a busy sharechain reads a hashless tip).
    if (mining_interface_->sse_subscriber_count() > 0)
        mining_interface_->sse_push(to_json(tip).dump());
    return true;
}

void WebServer::trigger_work_refresh_debounced(core::RefreshCause cause)
{
    // ── Notify debounce (interim hardening fix #3) ──
    // Share-arrival storms used to fan out into one full refresh_work() +
    // notify_all() per share (the old body here was a no-op stub that called
    // refresh immediately). Semantics now:
    //   * Leading edge: a call outside the debounce window refreshes
    //     IMMEDIATELY (first share after quiet keeps p2pool-grade latency).
    //   * Trailing coalesce: calls inside the window collapse into ONE
    //     deferred refresh ~300 ms after the leading edge, event-gated on a
    //     REAL work change (sharechain tip differs from the last executed
    //     refresh) so a redundant burst costs nothing.
    // The new-block path is untouched: trigger_work_refresh() stays immediate.
    // Timing/coalescing only — the bytes of any notify that IS sent are
    // unchanged. Single-threaded: callers + timer run on the main ioc_.
    using namespace std::chrono;
    static constexpr auto DEBOUNCE_WINDOW = milliseconds(300);

    const auto now = steady_clock::now();
    const bool in_window = (m_last_work_refresh.time_since_epoch().count() != 0)
                           && (now - m_last_work_refresh < DEBOUNCE_WINDOW);

    if (!in_window && !m_work_refresh_pending) {
        execute_debounced_work_refresh(cause);  // leading edge — immediate
        return;
    }

    if (m_work_refresh_pending)
        return;  // trailing refresh already scheduled — this call coalesces

    m_work_refresh_pending = true;
    m_work_refresh_pending_cause = cause;
    if (!m_work_refresh_timer)
        m_work_refresh_timer = std::make_shared<net::steady_timer>(ioc_);
    // Fire at the end of the window that opened with the leading-edge refresh.
    const auto remaining = DEBOUNCE_WINDOW - duration_cast<milliseconds>(now - m_last_work_refresh);
    m_work_refresh_timer->expires_after(remaining > milliseconds(1) ? remaining : milliseconds(1));
    m_work_refresh_timer->async_wait([this](beast::error_code ec) {
        m_work_refresh_pending = false;
        if (ec || !running_) return;
        // Event gate: only refresh on a real work change. If the sharechain
        // tip is still what the last executed refresh saw, the coalesced
        // calls were redundant (already covered by the leading edge). A
        // hashless tip (busy sharechain) is an unknown tip, not an unchanged
        // one: it differs from a recorded hash and the miners are refreshed.
        auto tip = mining_interface_->get_sharechain_tip();
        std::string tip_hash = tip ? tip->hash : std::string{};
        if (tip_hash == m_last_refresh_tip_hash)
            return;
        execute_debounced_work_refresh(m_work_refresh_pending_cause);
    });
}

void WebServer::set_coin_node(core::coin::ICoinNode* node)
{
    m_coin_node_ = node;
    mining_interface_->set_coin_node(node);
    LOG_INFO << "WebServer: coin node " << (node ? "attached" : "detached");
    // Attached after start() (c2pool-ltc starts the web server early, before
    // its coin node exists): start() armed no template refresh, and a
    // --no-embedded-ltc pool never fetched a template ("Waiting for block
    // template"). Embedded mode refreshes on its header sync, as before.
    if (running_ && node && node->has_rpc() && !node->is_embedded())
        arm_rpc_template_refresh();
}

void WebServer::refresh_on_parent_block(const uint256& block_hash)
{
    if (block_hash.IsNull() || block_hash == last_parent_block_)
        return;
    last_parent_block_ = block_hash;
    trigger_work_refresh(core::RefreshCause::block);
}

void WebServer::arm_rpc_template_refresh()
{
    if (rpc_refresh_armed_ || !running_ || !m_coin_node_)
        return;
    rpc_refresh_armed_ = true;
    // One-shot initial template fetch: populate the cache before any events fire.
    // After this, all template updates are event-driven (bestblock, best_share_changed).
    // p2pool has no recurring refresh timer — Twisted reactor events handle everything.
    if (m_coin_node_ && m_coin_node_->has_rpc()) {
        auto timer = std::make_shared<net::steady_timer>(ioc_);
        timer->expires_after(std::chrono::milliseconds(500));
        timer->async_wait([this, timer](beast::error_code ec) {
            if (ec || !running_) return;
            try { mining_interface_->refresh_work(); }
            catch (const std::exception& e) { LOG_WARNING << "initial refresh_work failed: " << e.what(); }
            catch (...) { LOG_WARNING << "initial refresh_work failed: unknown error"; }
            LOG_INFO << "Initial block template fetched";
        });
    }

    // ── No-embedded RPC mode: recurring getblocktemplate poll ─────────────
    // The one-shot fetch above is the ONLY template refresh in --no-embedded
    // mode: there is no embedded header-sync on_new_headers callback and no
    // ZMQ/longpoll subscription to fire "bestblock" events (embedded mode drives
    // refresh via on_new_headers → trigger_work_refresh). If the daemon was still
    // in IBD at the 500ms one-shot, m_work_valid stayed false and never recovered
    // because nothing polls again. Add a recurring poll that (a) bootstraps the
    // cache once the daemon leaves IBD and (b) re-notifies miners when the network
    // tip advances — replacing the event source embedded mode gets for free.
    if (m_coin_node_ && m_coin_node_->has_rpc() && !m_coin_node_->is_embedded()) {
        auto poll = std::make_shared<net::steady_timer>(ioc_);
        auto prev_hash = std::make_shared<std::string>();
        auto poll_fn = std::make_shared<std::function<void(beast::error_code)>>();
        *poll_fn = [this, poll, prev_hash, poll_fn](beast::error_code ec) {
            if (ec || !running_) return;
            poll->expires_after(std::chrono::seconds(2));
            poll->async_wait(*poll_fn);
            try {
                mining_interface_->refresh_work();
                std::string tip = mining_interface_->get_current_gbt_prevhash();
                if (!tip.empty() && tip != *prev_hash) {
                    bool first = prev_hash->empty();
                    *prev_hash = tip;
                    if (stratum_server_) stratum_server_->notify_all();
                    LOG_INFO << "[LTC] no-embed GBT poll: "
                             << (first ? "first template " : "new tip ")
                             << tip.substr(0, 16) << "... — miners notified";
                }
            } catch (const std::exception& e) {
                LOG_WARNING << "[LTC] no-embed GBT poll failed: " << e.what();
            }
        };
        poll->expires_after(std::chrono::seconds(2));
        poll->async_wait(*poll_fn);
        LOG_INFO << "[LTC] no-embedded RPC mode: recurring GBT poll scheduled (2s)";
    }
}


void WebServer::set_best_share_hash_fn(std::function<uint256()> fn)
{
    mining_interface_->set_best_share_hash_fn(std::move(fn));
}

void WebServer::set_pplns_fn(MiningInterface::pplns_fn_t fn)
{
    mining_interface_->set_pplns_fn(std::move(fn));
}

void WebServer::set_merged_mining_manager(c2pool::merged::MergedMiningManager* mgr)
{
    mining_interface_->set_merged_mining_manager(mgr);
}

void WebServer::set_local_auth(const WebLocalAuthSettings& settings, const std::filesystem::path& data_dir)
{
    WebLocalAuth auth;
    auth.mode = settings.mode;
    auth.hosts = settings.hosts;
    if (auth.mode == WebLocalAuthMode::Loopback) {
        LOG_WARNING << "web: --web-local-auth loopback: local-only routes answer loopback requests "
                       "without the token; removed in the next release";
    } else {
        auto file = load_or_create_web_admin_token(data_dir);
        auth.token = std::move(file.token);
        if (auth.token.empty())
            LOG_WARNING << "web: token file " << file.path << " refused (" << file.reason
                        << "); local-only routes answer 403";
        else
            LOG_INFO << "web: local-only routes need the token in " << file.path;
    }
    mining_interface_->set_web_local_auth(std::move(auth));
}

void WebServer::set_dashboard_dir(const std::string& dir)
{
    if (!dir.empty()) {
        std::error_code ec;
        bool exists = std::filesystem::is_directory(dir, ec);
        if (!exists) {
            LOG_ERROR << "Dashboard directory does NOT exist: " << dir
                      << " — dashboard will serve JSON only. "
                      << "Check --dashboard-dir path (spaces in path need quoting).";
            // Don't set the dir — keep it empty so the server knows it's broken
            return;
        }
        auto index = std::filesystem::path(dir) / "dashboard.html";
        if (!std::filesystem::exists(index, ec))
            LOG_WARNING << "Dashboard directory exists but dashboard.html not found in: " << dir;
    }
    mining_interface_->set_dashboard_dir(dir);
    if (!dir.empty())
        LOG_INFO << "Dashboard serving from: " << dir;
}

void WebServer::set_analytics_id(const std::string& id)
{
    // The mains validate the ID at parse time; an ID that is not a
    // measurement ID is never served (core/analytics_tag.hpp).
    if (!id.empty() && !core::is_valid_analytics_id(id)) {
        LOG_WARNING << "Analytics tag not enabled: '" << id
                    << "' is not a Google Analytics measurement ID";
        mining_interface_->set_analytics_id("");
        return;
    }
    mining_interface_->set_analytics_id(id);
    if (!id.empty())
        LOG_INFO << "Analytics tag enabled: " << id << " (consent default denied)";
}

void WebServer::set_explorer_enabled(bool enabled)
{
    mining_interface_->set_explorer_enabled(enabled);
    if (enabled)
        LOG_INFO << "[Explorer] API enabled (local-only)";
}

void WebServer::set_explorer_url(const std::string& url)
{
    mining_interface_->set_explorer_url(url);
    if (!url.empty())
        LOG_INFO << "[Explorer] Nav link URL: " << url;
}

void WebServer::set_explorer_local_only(bool local_only)
{
    mining_interface_->set_explorer_local_only(local_only);
}

bool WebServer::start_solo()
{
    solo_mode_ = true;
    
    try {
        // In solo mode, only start stratum server
        if (stratum_port_ > 0) {
            start_stratum_server();
            LOG_INFO << "WebServer started in solo mode on Stratum port " << stratum_port_;
            running_ = true;
            return true;
        } else {
            LOG_ERROR << "Solo mode requires Stratum port configuration";
            return false;
        }
        
    } catch (const std::exception& e) {
        LOG_ERROR << "Failed to start WebServer in solo mode: " << e.what();
        return false;
    }
}

void WebServer::stop()
{
    // Stratum-port HTTP hand-offs decline from here on (they answer 503).
    http_serving_ = false;
    {
        std::lock_guard<std::mutex> lk(stratum_http_gate_->mutex);
        stratum_http_gate_->web = nullptr;
    }
    if (running_) {
        try {
            running_ = false;
            // The UTXO scan first: an HTTP handler waiting for a pass returns
            // as soon as the pass sees the cancel, so the join below never
            // waits out a pass.
            if (mining_interface_) {
                mining_interface_->stop_utxo_scan();
                // A handler waiting for the node's io_context returns as well.
                mining_interface_->stop_producer_dispatch();
            }
            acceptor_.close();
            // Stop the dedicated HTTP event loop and join its thread
            http_ioc_.stop();
            if (http_thread_.joinable())
                http_thread_.join();
            // Stratum-port sessions still open: closed here, their slots
            // released (no thread runs the HTTP loop now).
            std::vector<std::shared_ptr<HttpSession>> open;
            {
                std::lock_guard<std::mutex> lk(stratum_http_sessions_mutex_);
                for (auto& w : stratum_http_sessions_)
                    if (auto sp = w.lock())
                        open.push_back(std::move(sp));
                stratum_http_sessions_.clear();
            }
            for (auto& sp : open)
                sp->abandon();
            stop_stratum_server();
            LOG_INFO << "WebServer stopped";
        } catch (const std::exception& e) {
            LOG_ERROR << "Error stopping WebServer: " << e.what();
        }
    }
}

bool WebServer::start_stratum_server()
{
    try {
        if (!stratum_server_) {
            stratum_server_ = std::make_unique<StratumServer>(ioc_, bind_address_, stratum_port_, mining_interface_);
        }
        bool started = stratum_server_->start();
        if (started) {
            LOG_INFO << "Stratum server started on port " << stratum_port_;
            // HTTP on the stratum port (--stratum-http): this server's own
            // stratum acceptor binds the web server's address.
            configure_stratum_http(*stratum_server_, this, stratum_http_mode_, stratum_http_limits_);
            // The TLS stratum listener (--stratum-tls), when set.
            configure_stratum_tls(stratum_server_.get(), stratum_tls_);
            // Wire stratum hashrate callback to MiningInterface
            auto* ss = stratum_server_.get();
            mining_interface_->set_stratum_hashrate_fn([ss]() -> double {
                return ss->get_total_hashrate();
            });
            mining_interface_->set_stratum_rate_stats_fn([ss]() -> MiningInterface::RateStats {
                auto s = ss->get_rate_stats();
                return {s.hashrate, s.effective_dt, s.total_datums, s.dead_datums};
            });
            // Feed the stat-log graph series from the RateMonitor per-user rates
            // (get_local_rates), so the local-hashrate history graph reflects live
            // windowed hashrate instead of the flat per-session estimate.
            mining_interface_->set_local_rates_fn([ss]() {
                return ss->get_local_rates();
            });
        } else {
            configure_stratum_tls(nullptr, stratum_tls_);   // logs "not started" when set
        }
        return started;
        
    } catch (const std::exception& e) {
        LOG_ERROR << "Failed to start Stratum server: " << e.what();
        return false;
    }
}

void WebServer::stop_stratum_server()
{
    if (stratum_server_) {
        stratum_server_->stop();
        stratum_server_.reset();
        LOG_INFO << "Stratum server stopped";
    }
}

void WebServer::set_stratum_port(uint16_t port)
{
    stratum_port_ = port;
}

void WebServer::accept_connections()
{
    acceptor_.async_accept(
        [this](beast::error_code ec, tcp::socket socket)
        {
            handle_accept(ec, std::move(socket));
        });
}

void WebServer::handle_accept(beast::error_code ec, tcp::socket socket)
{

    if (!ec) {
        if (const uint64_t n = accept_backoff_.on_accepted())
            LOG_INFO << "HTTP accepting again after " << n << " failed accept(s)";
        const size_t cap = max_http_connections_.load();
        if (cap > 0 && http_live_->load() >= cap) {
            // At the cap the node's fd plan gives HTTP: closed at once.
            LOG_WARNING << "HTTP connection refused: " << http_live_->load() << "/" << cap
                        << " sessions (the fd limit's HTTP share)";
            beast::error_code ignore;
            socket.shutdown(tcp::socket::shutdown_both, ignore);
            socket.close(ignore);
        } else {
            struct Slot {
                std::shared_ptr<std::atomic<size_t>> live;
                explicit Slot(std::shared_ptr<std::atomic<size_t>> l) : live(std::move(l)) { live->fetch_add(1); }
                Slot(const Slot&) = delete;
                Slot& operator=(const Slot&) = delete;
                ~Slot() { live->fetch_sub(1); }
            };
            auto slot = std::make_shared<Slot>(http_live_);
            // Create and run HTTP session
            std::make_shared<HttpSession>(std::move(socket), mining_interface_, std::move(slot),
                                          std::chrono::milliseconds(http_idle_timeout_ms_.load()),
                                          std::chrono::milliseconds(http_request_timeout_ms_.load()))
                ->run();
        }
    } else if (ec != net::error::operation_aborted) {
        // A failed accept is retried after a wait (100 ms doubling to 1 s) and
        // reported at most once a minute: out of descriptors (EMFILE), an
        // immediate retry fails again at once and the loop spins.
        // The retry is armed before the report: a log sink that throws must
        // not leave the listener deaf.
        const auto f = accept_backoff_.on_failed(core::AcceptBackoff::clock::now());
        if (running_) {
            if (!accept_retry_timer_)
                accept_retry_timer_ = std::make_unique<net::steady_timer>(http_ioc_);
            accept_retry_timer_->expires_after(f.delay);
            accept_retry_timer_->async_wait([this](beast::error_code wait_ec) {
                if (!wait_ec && running_)
                    accept_connections();
            });
        }
        if (f.report)
            LOG_ERROR << "HTTP accept error: " << ec.message()
                      << (f.unreported ? " (" + std::to_string(f.unreported) + " more since the last report)" : std::string())
                      << "; next accept in " << f.delay.count() << " ms";
        return;
    }
    
    // Continue accepting new connections
    if (running_) {
        accept_connections();
    }
}

StratumHttpHandler WebServer::stratum_http_handler()
{
    return [gate = stratum_http_gate_](StratumHttpRequest& req) -> bool {
        // Held for the hand-off only (a socket move and a post); stop() and
        // the destructor take it to clear the gate.
        std::lock_guard<std::mutex> lk(gate->mutex);
        if (!gate->web || !gate->web->is_http_serving())
            return false;
        return gate->web->adopt_stratum_http(req);
    };
}

bool WebServer::adopt_stratum_http(StratumHttpRequest& req)
{
    // The native socket moves from the stratum io_context to the HTTP
    // io_context: the session runs on the HTTP thread, as every web-port
    // session. Same kernel socket, same peer address; nothing is proxied.
    boost::system::error_code ec;
    const auto local = req.socket.local_endpoint(ec);
    if (ec)
        return false;
    const auto protocol = local.protocol();
    const auto stratum_executor = req.socket.get_executor();
    auto native = req.socket.release(ec);
    if (ec)
        return false;   // still owned by req.socket: the caller answers 503
    tcp::socket sock(http_ioc_);
    sock.assign(protocol, native, ec);
    if (ec) {
        LOG_WARNING << "[stratum-http] could not move a connection to the HTTP thread: "
                    << ec.message();
#ifdef _WIN32
        ::closesocket(native);
#else
        ::close(native);
#endif
        return true;   // handled: the connection is closed
    }

    // Stratum-port session:
    // - the read deadlines count from the hand-off;
    // - write_timeout = the web idle timeout (30 s default; 30 s when it is 0);
    // - deadline = the stratum handshake deadline (handshake_timeout_sec after
    //   the accept, 30 s on LTC), when set: no expiry the session arms is
    //   later than it;
    // - slot = the stratum slot (StratumServer::acquire_http_slot), never one
    //   under this server's HTTP cap;
    // - with a deadline: at the deadline a timer on the stratum io_context
    //   shuts the connection down (both directions); the slot is released when
    //   the session closes the socket.
    const auto web_idle = std::chrono::milliseconds(http_idle_timeout_ms_.load());
    const auto web_request = std::chrono::milliseconds(http_request_timeout_ms_.load());
    HttpSessionOptions opts;
    opts.stratum_port = true;
    opts.write_timeout = web_idle.count() > 0 ? web_idle : HttpSession::kIdleTimeout;
    opts.started = req.handed_off_at;
    opts.deadline = req.deadline;
    std::shared_ptr<StratumHttpDeadlineShutdown> deadline_shutdown;
    if (req.deadline)
        deadline_shutdown = std::make_shared<StratumHttpDeadlineShutdown>(native);
    opts.deadline_shutdown = deadline_shutdown;
    opts.on_response = std::move(req.on_response);
    opts.on_error = std::move(req.on_error);

    // Registered before it runs: stop() closes it either way.
    auto session = std::make_shared<HttpSession>(std::move(sock), mining_interface_,
                                                 std::move(req.slot), web_idle, web_request,
                                                 std::move(opts));
    {
        std::lock_guard<std::mutex> lk(stratum_http_sessions_mutex_);
        auto& v = stratum_http_sessions_;
        v.erase(std::remove_if(v.begin(), v.end(),
                               [](const std::weak_ptr<HttpSession>& w) { return w.expired(); }),
                v.end());
        v.push_back(session);
    }
    if (deadline_shutdown)
        arm_stratum_http_deadline_shutdown(stratum_executor, *req.deadline, deadline_shutdown);
    net::post(http_ioc_, [session, head = std::move(req.head)]() mutable {
        session->run(std::move(head));
    });
    return true;
}

void arm_stratum_http_deadline_shutdown(const net::any_io_executor& stratum_executor,
                                        std::chrono::steady_clock::time_point at,
                                        std::shared_ptr<StratumHttpDeadlineShutdown> shutdown)
{
    // The timer and its cancel run on one strand of the stratum io_context.
    // The stratum io_context outlives the web server (one lane io_context).
    auto strand = net::make_strand(stratum_executor);
    auto timer = std::make_shared<net::steady_timer>(strand, at);
    std::weak_ptr<net::steady_timer> weak = timer;
    shutdown->set_cancel([strand, weak] {
        net::post(strand, [weak] {
            if (auto t = weak.lock())
                t->cancel();
        });
    });
    timer->async_wait([timer, shutdown](beast::error_code ec) {
        if (!ec)
            shutdown->fire();
    });
}

StratumHttpDecision configure_stratum_http(StratumServer& stratum, WebServer* web,
                                           StratumHttpMode mode, StratumHttpLimits limits)
{
    const bool web_listening = web && web->is_http_serving();
    const auto decision = resolve_stratum_http(mode, web_listening,
                                               web ? web->get_bind_address() : std::string{},
                                               stratum.get_bind_address());
    stratum.set_http(decision.on,
                     decision.on && decision.web ? web->stratum_http_handler() : StratumHttpHandler{},
                     limits);
    std::string budget;
    if (decision.on && decision.web) {
        const auto b = stratum_http_budget(stratum.connection_cap(), limits.budget, limits.per_ip);
        budget = b.handoffs == 0
            ? "; every HTTP request answered 503 (--stratum-http-budget "
                  + std::to_string(limits.budget) + ", max_stratum_connections "
                  + std::to_string(stratum.connection_cap()) + ")"
            : "; at most " + std::to_string(b.handoffs) + " HTTP requests in progress, "
                  + std::to_string(b.per_key) + " per address (IPv6 /64), others answered 503";
    }
    LOG_INFO << "stratum HTTP: " << decision.summary << " [stratum port " << stratum.get_port()
             << (decision.on ? "; GET/HEAD of the web API, read-only" : "") << budget << "]";
    return decision;
}

bool WebServer::is_stratum_running() const
{
    return stratum_server_ && stratum_server_->is_running();
}

uint16_t WebServer::get_stratum_port() const
{
    return stratum_port_;
}


// StratumServer and StratumSession implementations moved to stratum_server.cpp

bool MiningInterface::is_valid_address(const std::string& address) const
{
    if (m_payout_manager) {
        auto validator = m_payout_manager->get_address_validator();
        if (validator) {
            auto result = validator->validate_address(address);
            return result.is_valid;
        }
    }
    
    // Basic validation - check length and format
    if (address.length() < 26 || address.length() > 62) {
        return false;
    }
    
    // Check for valid characters (alphanumeric + some special chars)
    for (char c : address) {
        if (!std::isalnum(c) && c != '1' && c != '2' && c != '3') {
            return false;
        }
    }
    
    return true;
}

double MiningInterface::calculate_share_difficulty(const std::string& job_id, const std::string& extranonce1,
                                                   const std::string& extranonce2,
                                                   const std::string& ntime, const std::string& nonce) const
{
    // Build the 80-byte block header, compute scrypt hash, and derive difficulty.
    std::lock_guard<std::mutex> lock(m_work_mutex);

    if (!m_work_valid || m_cached_template.is_null() || m_cached_coinb1.empty())
        return 0.0;

    // Reconstruct coinbase: coinb1 + extranonce1 + extranonce2 + coinb2
    std::string coinbase_hex = m_cached_coinb1 + extranonce1 + extranonce2 + m_cached_coinb2;
    uint256 merkle_root = reconstruct_merkle_root(coinbase_hex, m_cached_merkle_branches);

    // Build 80-byte header (little-endian fields)
    uint32_t version = m_cached_template.value("version", 536870912U);
    uint256 prev_hash;
    prev_hash.SetHex(m_cached_template.value("previousblockhash", std::string(64, '0')));

    std::vector<unsigned char> header;
    header.reserve(80);

    // version (4 bytes LE)
    header.push_back(static_cast<unsigned char>((version      ) & 0xff));
    header.push_back(static_cast<unsigned char>((version >>  8) & 0xff));
    header.push_back(static_cast<unsigned char>((version >> 16) & 0xff));
    header.push_back(static_cast<unsigned char>((version >> 24) & 0xff));

    // prev_hash (32 bytes, internal byte order)
    header.insert(header.end(), prev_hash.data(), prev_hash.data() + 32);

    // merkle_root (32 bytes)
    header.insert(header.end(), merkle_root.data(), merkle_root.data() + 32);

    // ntime (4 bytes LE — miner sends BE hex, reverse for header)
    auto ntime_bytes = ParseHex(ntime);
    std::reverse(ntime_bytes.begin(), ntime_bytes.end());
    header.insert(header.end(), ntime_bytes.begin(), ntime_bytes.end());

    // nbits (4 bytes LE — GBT gives BE hex, reverse for header)
    std::string bits_hex = m_cached_template.value("bits", std::string("1d00ffff"));
    auto bits_bytes = ParseHex(bits_hex);
    std::reverse(bits_bytes.begin(), bits_bytes.end());
    header.insert(header.end(), bits_bytes.begin(), bits_bytes.end());

    // nonce (4 bytes LE — miner sends BE hex, reverse for header)
    auto nonce_bytes = ParseHex(nonce);
    std::reverse(nonce_bytes.begin(), nonce_bytes.end());
    header.insert(header.end(), nonce_bytes.begin(), nonce_bytes.end());

    if (header.size() != 80)
        return 0.0;

    // Compute scrypt hash
    char pow_hash_bytes[32];
    scrypt_header(header.data(), pow_hash_bytes);

    uint256 pow_hash;
    memcpy(pow_hash.begin(), pow_hash_bytes, 32);

    // difficulty = truediffone / pow_hash_as_double
    // truediffone = 0x00000000FFFF0000... (Litecoin difficulty-1 target)
    // For a 256-bit hash, difficulty = 2^224 / pow_hash (approximate)
    static const double truediffone = 26959535291011309493156476344723991336010898738574164086137773096960.0; // 0xFFFF * 2^208
    if (pow_hash.IsNull())
        return 0.0;

    // Convert pow_hash to a double (most significant bytes)
    double hash_val = 0.0;
    for (int i = 31; i >= 0; --i)
        hash_val = hash_val * 256.0 + static_cast<double>(pow_hash.data()[i]);

    if (hash_val == 0.0)
        return 0.0;

    return truediffone / hash_val;
}

double MiningInterface::calculate_share_difficulty(const std::string& coinb1, const std::string& coinb2,
                                                   const std::string& extranonce1, const std::string& extranonce2,
                                                   const std::string& ntime, const std::string& nonce) const
{
    std::lock_guard<std::mutex> lock(m_work_mutex);

    if (!m_work_valid || m_cached_template.is_null())
        return 0.0;

    // Reconstruct coinbase from per-connection parts
    std::string coinbase_hex = coinb1 + extranonce1 + extranonce2 + coinb2;
    uint256 merkle_root = reconstruct_merkle_root(coinbase_hex, m_cached_merkle_branches);

    uint32_t version = m_cached_template.value("version", 536870912U);
    uint256 prev_hash;
    prev_hash.SetHex(m_cached_template.value("previousblockhash", std::string(64, '0')));

    std::vector<unsigned char> header;
    header.reserve(80);

    header.push_back(static_cast<unsigned char>((version      ) & 0xff));
    header.push_back(static_cast<unsigned char>((version >>  8) & 0xff));
    header.push_back(static_cast<unsigned char>((version >> 16) & 0xff));
    header.push_back(static_cast<unsigned char>((version >> 24) & 0xff));

    header.insert(header.end(), prev_hash.data(), prev_hash.data() + 32);
    header.insert(header.end(), merkle_root.data(), merkle_root.data() + 32);

    // ntime, nbits, nonce: miner/GBT sends as BE hex, header needs LE bytes
    auto ntime_bytes = ParseHex(ntime);
    std::reverse(ntime_bytes.begin(), ntime_bytes.end());
    header.insert(header.end(), ntime_bytes.begin(), ntime_bytes.end());

    std::string bits_hex = m_cached_template.value("bits", std::string("1d00ffff"));
    auto bits_bytes = ParseHex(bits_hex);
    std::reverse(bits_bytes.begin(), bits_bytes.end());
    header.insert(header.end(), bits_bytes.begin(), bits_bytes.end());

    auto nonce_bytes = ParseHex(nonce);
    std::reverse(nonce_bytes.begin(), nonce_bytes.end());
    header.insert(header.end(), nonce_bytes.begin(), nonce_bytes.end());

    if (header.size() != 80)
        return 0.0;

    char pow_hash_bytes[32];
    scrypt_header(header.data(), pow_hash_bytes);

    uint256 pow_hash;
    memcpy(pow_hash.begin(), pow_hash_bytes, 32);

    static const double truediffone = 26959535291011309493156476344723991336010898738574164086137773096960.0;
    if (pow_hash.IsNull())
        return 0.0;

    double hash_val = 0.0;
    for (int i = 31; i >= 0; --i)
        hash_val = hash_val * 256.0 + static_cast<double>(pow_hash.data()[i]);

    if (hash_val == 0.0)
        return 0.0;

    return truediffone / hash_val;
}

/*static*/
double MiningInterface::calculate_share_difficulty(
    const std::string& coinb1, const std::string& coinb2,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    uint32_t version, const std::string& prevhash_hex,
    const std::string& nbits_hex,
    const std::vector<std::string>& merkle_branches,
    core::stratum::SharePow* pow_out)
{
    // Reconstruct coinbase from per-connection parts
    std::string coinbase_hex = coinb1 + extranonce1 + extranonce2 + coinb2;
    uint256 merkle_root = reconstruct_merkle_root(coinbase_hex, merkle_branches);

    // Header: the same serializer block assembly uses, so the difficulty is
    // computed over exactly the bytes a found block would carry.
    std::vector<unsigned char> header =
        build_header_bytes(version, prevhash_hex, merkle_root, ntime, nbits_hex, nonce);
    if (header.size() != 80)
        return 0.0;

    // Diagnostic: dump header hex for byte-order debugging
    {
        static int dump_count = 0;
        if (dump_count < 5) {
            std::string hdr_hex;
            static const char* HX = "0123456789abcdef";
            for (auto b : header) { hdr_hex += HX[b>>4]; hdr_hex += HX[b&0xf]; }
            LOG_INFO << "[PoW-diag] header(80)=" << hdr_hex;
            LOG_INFO << "[PoW-diag] prevhash=" << prevhash_hex.substr(0,16) << "..."
                     << " ntime=" << core::log_text(ntime) << " nbits=" << nbits_hex
                     << " nonce=" << core::log_text(nonce);
            ++dump_count;
        }
    }

    char pow_hash_bytes[32];
    scrypt_header(header.data(), pow_hash_bytes);
    if (pow_out) {
        std::copy(header.begin(), header.end(), pow_out->header.begin());
        std::memcpy(pow_out->digest.data(), pow_hash_bytes, 32);
        pow_out->valid = true;
    }

    uint256 pow_hash;
    memcpy(pow_hash.begin(), pow_hash_bytes, 32);

    static const double truediffone = 26959535291011309493156476344723991336010898738574164086137773096960.0;
    if (pow_hash.IsNull())
        return 0.0;

    double hash_val = 0.0;
    for (int i = 31; i >= 0; --i)
        hash_val = hash_val * 256.0 + static_cast<double>(pow_hash.data()[i]);

    if (hash_val == 0.0)
        return 0.0;

    return truediffone / hash_val;
}
} // namespace core