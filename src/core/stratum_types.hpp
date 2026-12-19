// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Coin-agnostic data types crossing the stratum API boundary.
//
// These types were originally defined as nested structs inside
// `core::MiningInterface` (web_server.hpp), tightly coupled to LTC's
// concrete stratum implementation. They were hoisted here as part of
// the IWorkSource extraction (B4-stratum / 2026-05) so multiple coin
// modules — LTC (`core::MiningInterface`), BTC (`btc::stratum::
// BTCWorkSource`), and future BCH/DGB ports — can share a single
// `core::StratumServer` driven by the same `IWorkSource` interface.
//
// Shape neutrality: every field here is either a primitive, a
// `uint256`/`uint128`, or a stdlib container of those. No coin-specific
// types appear. Where defaults exist (e.g. `share_version=36`,
// `desired_version=36`) they are LTC's defaults; non-LTC implementors
// override at construction time. The `mweb` field on `JobSnapshot` /
// `WorkSnapshot` is empty for chains without MimbleWimble (BTC, DOGE,
// DGB) — present only so the same struct serializes through both LTC
// and non-LTC paths without divergence.

#include <core/uint256.hpp>
#include <memory>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <mutex>
#include <cctype>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace core::stratum {

/// Static config for the stratum server's vardiff + work loop.
/// Shared across all sessions. Values match p2pool defaults.
struct StratumConfig {
    double min_difficulty       = 0.0005;   // floor for per-connection vardiff
    double max_difficulty       = 65536.0;  // ceiling for per-connection vardiff
    // The first difficulty of a session whose miner names none (no "+N", no
    // password "d=N", no mining.suggest_difficulty, no work-source seed), in
    // internal units: max(min_difficulty, start_difficulty), at most
    // max_difficulty; with the hashrate vardiff a start of 1 or more is
    // rounded down to its power-of-two grid
    // (HashrateTracker::set_start_difficulty). The set_difficulty sent at
    // subscribe carries it, and a hint replaces it as before. Vardiff keeps
    // [min_difficulty, max_difficulty], so shares can take a session below
    // it. 0 (the default): the session starts at min_difficulty, unchanged.
    // DASH sets 1: firmware that reads set_difficulty as an integer reads
    // 0.0005 as 0 and never submits a share, so vardiff never moves.
    double start_difficulty     = 0.0;
    double target_time          = 3.0;      // seconds between pseudoshares (p2pool default: 3)
    bool   vardiff_enabled      = true;     // auto-adjust per-connection difficulty
    bool   use_hashrate_vardiff = false;    // stable-by-construction hashrate-based vardiff (DASH); off = legacy ratio feedback
    size_t max_coinbase_outputs = 4000;     // Python p2pool's [-4000:] cap; no consensus limit
    // Per-network mining.set_difficulty multiplier (p2pool net.DUMB_SCRYPT_DIFF):
    // 2^16 (65536) for scrypt nets (LTC/DOGE), 1 for SHA256d nets (bitcoin).
    // Default preserves the scrypt convention; SHA256d work sources override to 1.0.
    double set_difficulty_multiplier = 65536.0;
    // STRICT per-node miner cap (interim hardening fix): maximum number of
    // concurrent stratum TCP sessions this node accepts. When the cap is hit
    // the excess socket is closed cleanly, a WARN is logged, the
    // refused_connections counter increments, and the accept loop keeps
    // running. 0 = unlimited (legacy behavior). Wire-through:
    // max_stratum_connections (YAML) / --max-stratum-connections (CLI).
    // Admission control only — zero wire-byte change for admitted sessions.
    size_t max_stratum_connections = 100;
    // Per-source-IP share of that cap: at most this many live sessions from
    // one remote address, so one host cannot take every slot. A refused
    // connection is closed cleanly and counted apart from the node cap
    // (StratumServer::get_refused_per_ip). 0 = unlimited (the default, so
    // every coin is unchanged; a farm behind one NAT address shares it).
    size_t max_stratum_connections_per_ip = 0;
    // The refusal WARN lines of either cap: the first one after a quiet
    // window is logged at once, then at most one summary line per window per
    // cap (core/stratum_refusal_log.hpp). The refusal counters still count
    // every refusal. 0 = a line per refusal (the old behaviour). Log-volume
    // only.
    uint32_t refusal_log_interval_sec = 10;
    // Runtime coin tag for coin-agnostic core log lines (e.g. the "waiting
    // for block template" warning). Set by each coin's work source / main so
    // a DASH binary never logs "[LTC]" (issue #732 secondary defect). Empty
    // -> the core falls back to the neutral "[Stratum]" tag.
    std::string coin_symbol;
    // Coins whose coinbase validity is bound to the template height (DASH:
    // the masternode payee rotates EVERY block -> a coinbase built from one
    // template combined with the header of another is rejected bad-cb-payee)
    // set this true. The session then refuses to assemble a job unless
    // build_connection_coinbase() returned an atomic header+coinbase snapshot
    // (WorkSnapshot::has_header): no job is ever served from MIXED template
    // fetches, and the legacy stub-coinbase fallback is unreachable.
    // Default false: LTC/BTC/DGB behavior is byte-unchanged.
    bool require_job_snapshot{false};

    // ── Raw wire prevhash (BIP-110 BLAKE2b Sv1) ──────────────────────────────
    // BIP-110's mining.notify prevhash field is the Sia "prevblock_hidden"
    // (32 bytes, top-6 zeroed) that the BLAKE2b profile-0 buffer consumes
    // VERBATIM — it is NOT a Bitcoin block hash and MUST NOT be run through
    // gbt_to_stratum_prevhash (the BE-display -> internal-LE, per-4-byte-chunk
    // reversal). When set, the stratum server sends the work source's
    // WorkSnapshot::gbt_prevhash on the wire exactly as produced. Everything
    // else (extranonce strings, nonce strings, JobSnapshot) is unchanged.
    // Default false: every other coin's prevhash is byte-identical.
    bool raw_prevhash_wire{false};

    // ── Disable BIP310 version-rolling negotiation (BIP-110 BLAKE2b Sv1) ──────
    // BIP-110's header commits the block version INSIDE h1 (the frozen
    // pseudo-header), so a version-rolling miner that mutates the version bits
    // produces a header the pool never committed to — every such share is
    // 100%-rejected (fail-closed, no money loss, but wasted hashrate). When set,
    // mining.configure refuses the "version-rolling" extension (responds
    // version-rolling:false) so miners never roll a version this lane cannot use.
    // Default false: every other coin negotiates version-rolling as before.
    bool disable_version_rolling{false};

    // ── Pool side of the BIP310 version-rolling mask ──────────────────────────
    // The negotiated mask is this AND the miner's. The BIP320 default
    // 0x1fffe000 (bits 13..28) suits coins whose versionbits deployments sit
    // below bit 13. Dash Core v24 deploys on bits 13 (v24) and 14 (evo_shares),
    // so the DASH lane narrows it to keep those two under the template's
    // control. Default: every other coin byte-identical.
    uint32_t version_rolling_pool_mask{0x1fffe000};

    // A repeated mining.submit of the same (extranonce2, ntime, nonce,
    // version) on a job, among the submissions that pass the pseudoshare
    // (vardiff) gate, is refused with [22, "Duplicate share"]: not counted,
    // not dispatched (p2pool work.py received_header_hashes, filled only
    // after pow <= pseudoshare target). Off (default): every lane
    // byte-identical (a repeat is accepted and counted again).
    // With it on, a submission is also refused [20, "Invalid parameters"]
    // unless its fields have their one canonical spelling
    // (canonical_submit_fields), so one header has one key.
    bool reject_duplicate_submits{false};
    // At most this many submissions are remembered per job (bounded memory
    // on a public port); past it a job's new submissions are checked against
    // the ones remembered but not added.
    size_t duplicate_submit_keys_per_job{256};

    // ── Live-session hygiene (production ZOMBIE-SESSION LEAK fix) ──────────
    // A NAT-dropped miner's TCP connection is frequently never FIN/RST'd, so
    // StratumSession::is_connected() (socket_.is_open()) stays true FOREVER and
    // the session is never reaped -- every failed rig retry then mints an
    // immortal subscribed session that keeps drawing full per-notify job builds
    // (observed: 66 sockets for ~23 rigs). At the default cap these zombies also
    // lock real rigs out (admission control). These knobs bound that leak. ALL
    // default OFF/neutral; DASH, BTC and LTC opt in (impl/dash/stratum/
    // work_source.cpp, impl/btc/stratum/work_source.cpp,
    // impl/ltc/stratum_defaults.hpp). At the miner cap the same deadlines also
    // free a slot on the spot (StratumSession::reclaim_reason). Transport/
    // liveness only -- zero wire-byte change and consensus-neutral.
    //
    // (a) OS TCP keepalive: the kernel probes an idle peer and errors the
    //     pending async_read on a dead NAT path, which runs the normal
    //     disconnect+prune. THE root fix for the immortal-session class.
    bool     tcp_keepalive_enabled      = false;
    uint32_t tcp_keepalive_idle_sec     = 60;   // begin probing after 60 s idle
    uint32_t tcp_keepalive_interval_sec = 10;   // 10 s between probes
    uint32_t tcp_keepalive_count        = 3;    // drop after 3 failed probes
    //     Linux sends no keepalive probe while sent data is unacknowledged, and
    //     the idle keepalive-notify (e) keeps data in flight to an authorized
    //     rig: behind a dead NAT such a session would otherwise only fail on
    //     retransmission exhaustion (tcp_retries2, ~15 min), and the reaper
    //     skips it meanwhile. TCP_USER_TIMEOUT aborts the connection once
    //     sent data stays unacknowledged this long; while set, it also
    //     decides when failed keepalive probes end an idle connection
    //     (instead of tcp_keepalive_count). A dead peer then goes in ~2 min
    //     whether it was idle or being fed notifies. Linux only, set with
    //     keepalive; 0 = leave the kernel default.
    uint32_t tcp_user_timeout_sec       = 120;
    // (b) Handshake deadline: drop a session that has not completed
    //     mining.authorize within N s (a live rig authorizes in << 1 s). 0=off.
    uint32_t handshake_timeout_sec      = 0;
    // (c) Application idle reaper (belt-and-suspenders for keepalive): reap a
    //     session that has sent NO inbound line for N s. A live miner submits
    //     shares far inside this window; a half-open zombie sends nothing. 0=off.
    uint32_t session_idle_timeout_sec   = 0;
    // (d) Write-queue backlog cap: drop a session whose un-acked write backlog
    //     exceeds this many frames (a dead peer whose kernel send buffer filled
    //     accumulates unbounded). 0=unlimited (legacy).
    size_t   max_write_queue_depth      = 0;
    // (e) Idle keepalive-notify: re-send a mining.notify (a normal, non-
    //     clean_jobs refresh of the CURRENT job) to a connected+subscribed
    //     session that has received NO notify for ~this many seconds, driven by
    //     the per-session periodic work-push timer -- regardless of tip/work
    //     changes and regardless of whether the session is submitting. This
    //     feeds a CLIENT-SIDE no-notify watchdog (measured Antminer D9: drops a
    //     pool after 60.0 s without a notify) so an otherwise-idle BACKUP pool
    //     connection stays alive independent of slot/path/RPC-timeout settings.
    //     Set comfortably under the client watchdog (DASH: 25 s vs the 60 s D9
    //     watchdog). clean_jobs is NEVER forced on this refresh, so ASIC work is
    //     not reset. 0 = off (LTC/BTC/DGB unchanged: periodic push stays purely
    //     work-generation-gated).
    uint32_t keepalive_notify_sec       = 0;

    // Every job of a connection carries a later header time (ntime) than the
    // job before it (next_job_time). Two jobs over one template and one best
    // share are otherwise the same work under two job ids, and a miner that
    // starts each job's search from the beginning does that work twice; the
    // second result is counted in the local hash rate and can never be a new
    // share. Off (default): a job keeps its source's time.
    bool new_time_per_job{false};

    // A held job (CoinbaseResult::held: the sharechain was busy, no coinbase
    // its shares could verify) is retried every 500 ms, one pending retry per
    // session, for at most this many seconds since the hold began; past it the
    // session stops retrying (the miner keeps its last job) until the next
    // notify. Never the global coinbase.
    uint32_t job_hold_limit_sec         = 20;

    // ── Payout-address acceptance for the running coin (issue #961) ──────────
    // The Base58Check version bytes and bech32 HRPs (BARE, no trailing '1') this
    // coin accepts as its OWN payout addresses on the ACTIVE network. Populated
    // by the coin's main() from its registry (e.g. ltc::address_acceptance) so
    // the stratum payout money-path validates a miner's address against the
    // running coin BEFORE building a scriptPubKey: a foreign-coin address is
    // rejected loudly instead of being repurposed into a wrong-coin script that
    // MISDIRECTS the reward. Left EMPTY by lanes that validate at mining_submit
    // (BTC/BCH/DASH/DGB/BIP110 work sources) — an all-empty triple means "no
    // acceptance configured", and the core stratum server then preserves the
    // legacy chain-agnostic build (byte-identical) rather than rejecting every
    // address. The LTC/DOGE merged-mining server populates it so its per-job
    // coinbase payout is checked at the parse.
    std::vector<uint8_t>     payout_p2pkh_versions;
    std::vector<uint8_t>     payout_p2sh_versions;
    std::vector<std::string> payout_bech32_hrps;   // BARE HRPs, no trailing '1'
    // The parent coin's P2PKH/P2SH versions on EVERY network: never claimed
    // by a merged chain when a login address is identified
    // (core/merged_chain_addr.hpp).
    std::vector<uint8_t>     merged_parent_versions;
    // Merged chains are configured (--merged / embedded DOGE): logins wait
    // until the merged-mining manager is attached (IWorkSource::merged_ready).
    bool merged_chains_expected{false};
    // A login without a payout address a share can carry (empty, invalid,
    // another coin's) is accepted and its shares redistributed by the work
    // source (decide_job_payout), as p2pool does. Off: such logins are
    // refused (#961) — for work sources that do not redistribute.
    bool redistribute_unusable_logins{false};
    // A work source that pays an empty-login job itself (decide_job_payout,
    // with this off; DGB): an accepted empty login's job pays p2pool's case 4
    // parent, from a merged address this login named itself
    // (core::merged_addr::case4_parent over the session's login_given_), when
    // it names one, never one carried over from another login on the
    // connection. Off: the payout is the login's, as before.
    bool case4_from_login_given{false};
};

/// A --stratum-start-difficulty value (StratumConfig::start_difficulty): a
/// finite number of 0 or more, the whole text. false for anything else (out
/// is left unchanged).
inline bool parse_start_difficulty(const std::string& v, double& out)
{
    if (v.empty() || std::isspace(static_cast<unsigned char>(v.front())))
        return false;
    char* end = nullptr;
    const double d = std::strtod(v.c_str(), &end);
    if (end != v.c_str() + v.size() || !std::isfinite(d) || d < 0.0)
        return false;
    out = d;
    return true;
}

/// How far past the clock next_job_time may take a job's header time. The time
/// runs ahead only while a connection gets more than one job a second, so by
/// a few seconds at most in practice. A header is valid up to 2 h ahead of the
/// network's time.
inline constexpr uint32_t MAX_JOB_TIME_AHEAD = 60;

/// The header time of a connection's next job (StratumConfig::new_time_per_job):
/// `source_time`, the time its work source gave it, or one second after
/// `last_time`, the latest time this connection was sent, when that is later.
/// The source's time stays when the later one would be past `bits_hold_until`
/// (WorkSnapshot; 0 = no limit) or more than MAX_JOB_TIME_AHEAD past `now`:
/// repeated work is valid, a wrong header is not.
inline uint32_t next_job_time(uint32_t source_time, uint32_t last_time, uint32_t now,
                              uint32_t bits_hold_until)
{
    if (source_time > last_time) return source_time;
    const uint64_t next = static_cast<uint64_t>(last_time) + 1;
    if (bits_hold_until != 0 && next > bits_hold_until) return source_time;
    if (next > static_cast<uint64_t>(now) + MAX_JOB_TIME_AHEAD) return source_time;
    if (next > UINT32_MAX) return source_time;
    return static_cast<uint32_t>(next);
}

/// The 20-byte key of a payout: the hash160 (P2PKH, P2SH) or witness program
/// (P2WPKH) its script pays. The per-address hashrate map
/// (StratumServer::get_local_addr_rates, p2pool get_local_addr_rates) is keyed
/// by it.
using PayoutKey = std::array<uint8_t, 20>;

/// The key a P2PKH / P2SH / P2WPKH payout script pays; all zero for any
/// other script.
inline PayoutKey payout_script_key(const std::vector<unsigned char>& script)
{
    PayoutKey key{};
    if (script.size() == 25 && script[0] == 0x76)
        std::copy(script.begin() + 3, script.begin() + 23, key.begin());
    else if (script.size() == 23 && script[0] == 0xa9)
        std::copy(script.begin() + 2, script.begin() + 22, key.begin());
    else if (script.size() == 22 && script[0] == 0x00)
        std::copy(script.begin() + 2, script.begin() + 22, key.begin());
    return key;
}

/// The share bits a submission is judged by when deciding whether it makes a
/// share (StratumSession::handle_submit's pool-share gate): its job's own,
/// frozen when the job was built, the bits the share it makes carries (p2pool
/// got_response: pow_hash <= share_info['bits'].target, of that job).
/// `live_bits` (the work source's get_share_bits(): the bits of the last job
/// built for ANY connection) only for a job built without frozen bits. Judged
/// by the live bits, a job's share was dropped whenever the last job built
/// was a harder one (another miner's, or any job after a node-fee job sized
/// by the operator's key), and a harder job's submission went to share
/// creation, which refused its PoW, whenever the last job built was easier.
/// The work source's mining_submit gets the same bits (JobSnapshot::share_bits;
/// BTC/BCH classify the submission against them).
/// The submission fields in their one canonical spelling, as python p2pool's
/// stratum parses them (bitcoin/stratum.py rpc_submit: extranonce2 decoded
/// from hex and asserted to be COINBASE_NONCE_LENGTH-4 bytes, ntime and nonce
/// unpacked from exactly 4 bytes, version_bits at most 4 bytes): extranonce2
/// exactly 2*extranonce2_size hex digits, ntime and nonce exactly 8, and
/// version_bits empty or 1..8. Hex digits of either case.
inline bool canonical_submit_fields(const std::string& extranonce2, const std::string& ntime,
                                    const std::string& nonce, const std::string& version_bits,
                                    size_t extranonce2_size)
{
    auto hex = [](const std::string& v, size_t min, size_t max) {
        if (v.size() < min || v.size() > max)
            return false;
        for (unsigned char c : v)
            if (!std::isxdigit(c))
                return false;
        return true;
    };
    return hex(extranonce2, 2 * extranonce2_size, 2 * extranonce2_size) && hex(ntime, 8, 8)
        && hex(nonce, 8, 8) && (version_bits.empty() || hex(version_bits, 1, 8));
}

inline uint32_t pool_share_bits(uint32_t job_frozen_bits, uint32_t live_bits)
{
    return job_frozen_bits != 0 ? job_frozen_bits : live_bits;
}

/// Frozen share-construction fields returned by ref_hash_fn. These
/// capture the share-tracker state at the moment a job was assembled
/// so the resulting share matches even if the tip moved before submit.
struct RefHashResult {
    uint256  ref_hash;
    uint64_t last_txout_nonce{0};
    uint32_t absheight{0};
    uint128  abswork;
    uint256  far_share_hash;
    uint32_t max_bits{0};
    uint32_t bits{0};
    uint32_t timestamp{0};
    uint256  merged_payout_hash;
    int64_t  share_version{36};     // LTC default; BTC/etc. override at construction
    uint64_t desired_version{36};   // version vote (always target version)
    // Frozen mm_commitment — cached from rebuild_cached_blocks().
    // Empty if no merged mining (BTC: always empty in MVP).
    std::vector<uint8_t> frozen_mm_commitment;
    // Frozen segwit data — merkle branches and witness root change between
    // GBT updates, but the ref_hash was computed with the values at template time.
    std::vector<uint256> frozen_merkle_branches;
    uint256  frozen_witness_root;
    // V36 LTC: frozen merged coinbase info (pre-serialized vector<MergedCoinbaseEntry>)
    // Contains DOGE block header + merkle proof for consensus verification.
    // Empty for non-merged coins.
    std::vector<unsigned char> frozen_merged_coinbase_info;
    // The stale_info byte the ref_hash committed to (0 none, 253 orphan,
    // 254 doa): the node's own earlier orphan/DOA that the job's shares
    // announce, chosen at job time (p2pool work.py get_work). The share made
    // from the job carries this byte. 0 on lanes that do not report one.
    uint8_t  stale_info{0};
};

/// The PoW hash the vardiff gate computed for a submission: the 80-byte
/// header it hashed and the 32-byte digest (the hash function's raw output),
/// from IWorkSource::compute_share_difficulty_pow. The stratum session hands
/// it to mining_submit (JobSnapshot::gate_pow), which uses it in place of
/// hashing a header only when that header is byte-equal to `header`.
struct SharePow {
    bool valid{false};
    std::array<unsigned char, 80> header{};
    std::array<unsigned char, 32> digest{};

    // The digest of `hdr` if it is the header the gate hashed, else nullptr.
    const unsigned char* digest_for(const unsigned char* hdr, std::size_t len) const
    {
        if (!valid || len != header.size() || !std::equal(header.begin(), header.end(), hdr))
            return nullptr;
        return digest.data();
    }
};

/// All template data frozen at the time a mining job was sent, plus the
/// share-target bits the miner actually hashed against. Passed back into
/// IWorkSource::mining_submit() so the work source can validate without
/// re-fetching template state that may have rolled.
struct JobSnapshot {
    std::string coinb1, coinb2;
    std::string gbt_prevhash;      // BE display hex
    std::string nbits;             // BE hex e.g. "1e0fffff" (share target bits for header)
    uint32_t    version{0};
    std::vector<std::string> merkle_branches;
    std::shared_ptr<const std::vector<std::string>> tx_data;   // raw tx hex from GBT (a1: shared/lazy)
    std::string mweb;                    // empty for non-MWEB coins
    bool        mweb_active{false};      // template rules named MWEB (frozen with mweb)
    bool        degraded{false};         // built on a template ingress refused: never submit a block
    bool        segwit_active{false};
    uint256     prev_share_hash;  // share chain tip when this job was built
    uint64_t    subsidy{0};       // coinbasevalue frozen at job creation
    std::string witness_commitment_hex;  // P2Pool witness commitment frozen at job creation
    uint256     witness_root;            // raw wtxid merkle root frozen at job creation
    uint32_t    share_bits{0};    // share target bits from compute_share_target()
    uint32_t    share_max_bits{0}; // share max_bits from compute_share_target()
    std::string block_nbits;      // original GBT block bits (for block target check)
    RefHashResult frozen_ref;     // frozen share fields from template time
    int stale_info{0};            // the share's stale_info byte, frozen with the job (frozen_ref.stale_info): 0 none, 253 orphan, 254 doa
    // The payout the job committed to (IWorkSource::decide_job_payout); the
    // merged scripts it committed to are the map passed with the snapshot.
    bool has_payout{false};
    std::vector<unsigned char> payout_script;
    // The donation the job's shares carry when decide_job_payout set one (a
    // split job: work the node cannot attribute, core::kSplitShareDonation);
    // none: the node's own (--give-author). The job's ref_hash committed to it.
    std::optional<uint16_t> share_donation;
    // The vardiff gate's PoW hash of this submission (not valid when the work
    // source gives none, or for a caller without a gate).
    SharePow gate_pow;
};

/// Atomic snapshot of work-related fields under the work source's mutex.
/// Used by the connection-coinbase builder to freeze consistent state
/// matching the coinbase output it produces.
struct WorkSnapshot {
    bool segwit_active{false};
    std::string mweb;             // empty for non-MWEB coins
    bool mweb_active{false};      // template rules named MWEB (frozen with mweb)
    bool degraded{false};         // template ingress refused (served degraded)
    uint64_t subsidy{0};
    std::string witness_commitment_hex;
    uint256 witness_root;
    RefHashResult frozen_ref;
    // Block body data — captured atomically with witness_commitment to
    // prevent merkle root mismatch when refresh_work() updates the template.
    std::shared_ptr<const std::vector<std::string>> tx_data;          // raw tx hex from template (a1: shared/lazy)
    // Stratum merkle branches over the same template's transactions. When
    // has_header is set or tx_data is non-null they are the job's branches
    // as they are, an empty list included (a coinbase-only template).
    std::vector<std::string> merkle_branches;
    // ── Atomic header binding (stale-payee fix) ──────────────────────────
    // Header fields frozen from the SAME template snapshot the coinbase was
    // built over. When has_header is true the stratum session OVERRIDES the
    // header fields it fetched separately via get_current_work_template()
    // with these, so the issued job (prevhash/version/nbits/ntime + coinbase
    // + merkle branches + tx set) is ONE frozen unit from ONE template — a
    // job can never carry the new tip's header with the old height's
    // masternode payee (dashd bad-cb-payee, a lost block reward). Work
    // sources that leave has_header false (BTC/BCH) are byte-unchanged.
    bool        has_header{false};
    std::string gbt_prevhash;        // BE display hex (template previousblockhash)
    uint32_t    header_version{0};   // block header version
    std::string block_nbits_hex;     // 8-char BE hex GBT block bits
    uint32_t    curtime{0};          // the job's header time (0 = leave session value)
    // The latest header time block_nbits_hex is right for; 0 = no limit. Only
    // a network whose bits depend on the block's own time (testnet's
    // min-difficulty rules) has one. The session never sends a later time
    // than this of its own accord (next_job_time).
    uint32_t    bits_hold_until{0};
    uint32_t    height{0};           // template height (diagnostics/logging)
};

/// Result of build_connection_coinbase(): the two coinbase fragments
/// the miner needs (coinb1 + extranonce + coinb2 = full coinbase tx)
/// plus the work snapshot frozen at construction.
struct CoinbaseResult {
    std::string coinb1;
    std::string coinb2;
    WorkSnapshot snapshot;
    // No coinbase now: the work source could not build one its shares can
    // verify (the sharechain was busy). The session holds the job (the
    // miner keeps its last one) and retries; it never falls back to the
    // global coinbase.
    bool held{false};
    // Why it is held, for the session's log (empty: the sharechain was busy).
    std::string held_reason;
};

/// What the session logs for a held job: the work source's reason, or the
/// sharechain being busy when it gave none.
inline std::string held_log_reason(const CoinbaseResult& r)
{
    return r.held_reason.empty() ? std::string("the sharechain stayed busy") : r.held_reason;
}

/// Rolling record of one stratum connection's submit outcomes, for the
/// per-miner DOA display. WorkerInfo::stale is cumulative since connect, so a
/// burst of results a rig flushes right after a node restart (jobs the
/// previous process issued) kept the miner page reading a high DOA long after
/// the burst was over. This keeps the last kWindowSeconds in one-minute
/// buckets, and counts submits for a job id the connection never issued
/// (unknown job) apart from genuine stale ones (a job it issued that has
/// since expired).
///
/// The stratum session records into it on its io thread; the worker registry
/// holds the same object through WorkerInfo::submit_window and the web API
/// reads it, so every work source carries it without coin-specific code.
/// Accounting only: nothing here decides whether a submit is accepted.
class SubmitOutcomeWindow {
public:
    enum class Outcome { Accepted, Stale, UnknownJob };

    static constexpr int64_t kBucketSeconds = 60;
    static constexpr int64_t kBuckets       = 10;
    static constexpr int64_t kWindowSeconds = kBucketSeconds * kBuckets;

    struct Counts {
        uint64_t accepted{0};
        uint64_t stale{0};        // a job this connection issued, since expired
        uint64_t unknown_job{0};  // a job id this connection never issued
    };

    void record(Outcome o,
                std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now())
    {
        const int64_t slot = slot_of(now);
        std::lock_guard<std::mutex> lk(mutex_);
        if (o == Outcome::UnknownJob)
            ++unknown_job_total_;
        Bucket& b = buckets_[static_cast<size_t>(((slot % kBuckets) + kBuckets) % kBuckets)];
        if (b.used && b.slot > slot)
            return;  // older than what this bucket now holds: already out of the window
        if (!b.used || b.slot != slot)
            b = Bucket{slot, true, {}};
        switch (o) {
        case Outcome::Accepted:   ++b.counts.accepted;    break;
        case Outcome::Stale:      ++b.counts.stale;       break;
        case Outcome::UnknownJob: ++b.counts.unknown_job; break;
        }
    }

    /// Outcomes in the current minute and the kBuckets-1 minutes before it.
    Counts window(std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) const
    {
        const int64_t slot = slot_of(now);
        std::lock_guard<std::mutex> lk(mutex_);
        Counts c;
        for (const auto& b : buckets_) {
            if (!b.used || b.slot > slot || slot - b.slot >= kBuckets)
                continue;
            c.accepted    += b.counts.accepted;
            c.stale       += b.counts.stale;
            c.unknown_job += b.counts.unknown_job;
        }
        return c;
    }

    /// Unknown-job submits since connect (a subset of WorkerInfo::stale).
    uint64_t unknown_job_total() const
    {
        std::lock_guard<std::mutex> lk(mutex_);
        return unknown_job_total_;
    }

    /// Work of the accepted shares since connect: the sum of the difficulty
    /// each one is credited at (its job's issued difficulty, the value the
    /// session's hashrate tracker records); x 2^32 = hashes. The DASH alert
    /// relay measures a worker's hashrate from it.
    void add_accepted_work(double difficulty)
    {
        if (!(difficulty > 0.0)) return;
        std::lock_guard<std::mutex> lk(mutex_);
        accepted_work_total_ += difficulty;
    }

    double accepted_work_total() const
    {
        std::lock_guard<std::mutex> lk(mutex_);
        return accepted_work_total_;
    }

private:
    static int64_t slot_of(std::chrono::steady_clock::time_point t)
    {
        const int64_t s = std::chrono::duration_cast<std::chrono::seconds>(
            t.time_since_epoch()).count();
        return s >= 0 ? s / kBucketSeconds : -((kBucketSeconds - 1 - s) / kBucketSeconds);
    }

    struct Bucket {
        int64_t slot{0};
        bool    used{false};
        Counts  counts;
    };
    mutable std::mutex mutex_;
    std::array<Bucket, kBuckets> buckets_{};
    uint64_t unknown_job_total_{0};
    double accepted_work_total_{0.0};
};

/// Per-connection metadata maintained by the work source for dashboard
/// + stats display. Updated by the stratum session as shares accumulate.
struct WorkerInfo {
    std::string username;      // miner address (after parsing)
    std::string worker_name;   // worker suffix from "ADDRESS.worker" (e.g. "alpha")
    double hashrate{0.0};      // measured H/s from HashrateTracker
    double dead_hashrate{0.0}; // DOA H/s
    double difficulty{1.0};    // current vardiff difficulty
    uint64_t accepted{0};
    uint64_t rejected{0};
    uint64_t stale{0};
    std::chrono::steady_clock::time_point connected_at;
    std::string remote_endpoint;  // "ip:port"
    double rtt_ms{0.0};           // TCP round-trip latency in ms (Linux tcpi_rtt); 0 = unknown / non-Linux
    // When `accepted` last moved; default = no accepted share on this
    // connection (or a registry that does not stamp it).
    std::chrono::steady_clock::time_point last_accepted_at;
    // Rolling accepted / stale / unknown-job outcomes, shared with the stratum
    // session that records them (set at authorize). Null when the entry did
    // not come from a core stratum session.
    std::shared_ptr<SubmitOutcomeWindow> submit_window;
    // Set when the login's payout is not its own address
    // (e.g. "address invalid → redistributed").
    std::string payout_warning;
};

}  // namespace core::stratum