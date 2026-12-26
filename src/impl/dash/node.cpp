// SPDX-License-Identifier: AGPL-3.0-or-later
#include "node.hpp"
#include "share.hpp"
#include "mint_runloop.hpp"   // dash::mint::elect_best_share (election policy SSOT)
#include "known_txs_retention.hpp"  // dash::retain_template_txs / all_txs_backable (F1/F3)
#include "coin/transaction.hpp"  // coin::TX_WITH_WITNESS (remembered_tx_size, #950)
#include "think_gate.hpp"     // dash::think:: think-slot protocol + clean-cycle tip decision (#854)
#include "clean_drop_tails.hpp"  // dash::drop_tails (clean Step 3, per-pass cap)
#include "tx_wire_identity.hpp"  // dash::peer_keys_txs_by_instance_hash (v24 stable-txid unlocks)
#include "remembered_txs.hpp"    // dash::remembered_tx_size / PeerKnownTxs

#include <cassert>

#include <core/uint256.hpp>
#include <core/common.hpp>
#include <core/random.hpp>
#include <core/reloaded_block_flag.hpp>   // core::restore_block_flag (a reloaded share keeps its block flag)
#include <core/version_gate.hpp>   // core::version_gate::V36_ACTIVATION_VERSION (ratchet v36 guard)

#include <boost/asio/post.hpp>

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <vector>

// Dash p2pool sharechain pool-node — S8 pool-node reception, slice .4 (bodies).
//
// SLICE SCOPE (integrator-confirmed 2026-07-09, #656 a1444b4 branch-tip (awaiting merge tap)): the two
// link-deferred declarations from node.hpp — processing_shares() and
// handle_get_share() — get their REDUCED dash-native bodies here. "Reduced"
// means: the parallel X11 share_init_verify -> try_lock + m_tracker.add core,
// with think()/download/best-share/persist DEFERRED to their own later slices.
//
// This is a deliberate, non-1:1 port of src/impl/ltc/node.cpp. The DASH node is
// header-only and does NOT carry the ~8 LTC-only symbols the full ltc bodies
// touch (run_think/think, chain::PreparedList, m_raw_share_cache,
// m_best_share_hash, chain::get_reverse fork-logging, m_rejected_share_hashes,
// processing_shares_phase2 as a distinct TU method). Those are intentionally
// absent — force-fitting them would be scope creep. What remains is the minimal
// admit path that makes the Legacy/Actual dispatch (protocol_{legacy,actual}.cpp)
// actually reach the tracker: verify in parallel off the io_context, then insert
// under the non-blocking tracker lock on the io_context thread.

namespace dash
{

void NodeImpl::processing_shares(HandleSharesData& data_ref, NetService addr)
{
    // Take ownership immediately so the caller (the dispatch handler) can return
    // and free its local HandleSharesData.
    auto data = std::make_shared<HandleSharesData>(std::move(data_ref));
    size_t n = data->m_items.size();
    if (n == 0)
        return;

    // ── Phase 1 (m_verify_pool, parallel) ────────────────────────────────
    // Run share_init_verify() for each received share off the io_context thread.
    // DASH is X11 (~ms of CPU per share); the structural + PoW verify must NOT
    // block network I/O. Each share's hash computation is independent, so the
    // batch fully parallelises across the pool. A share that throws is left with
    // a null hash and skipped in phase 2.
    auto remaining = std::make_shared<std::atomic<int>>(static_cast<int>(n));
    for (size_t i = 0; i < n; i++)
    {
        boost::asio::post(m_verify_pool,
            [i, data, remaining, this, addr]()
            {
                auto& share = data->m_items[i];

                // The one wire type this chain admits (public: v16; private/
                // isolated v36 sharechain: the type it mints). A share of the
                // other type is dropped here: hash forced null, phase 2 frees it.
                bool admitted = true;
                try
                {
                    share.ACTION({
                        check_share_type_admitted(share_t::version, m_tracker.m_coin_params);
                    });
                }
                catch (const std::exception& e)
                {
                    admitted = false;
                    share.ACTION({ obj->m_hash.SetNull(); });
                    static std::atomic<uint64_t> s_rejected{0};
                    const uint64_t n_rej = ++s_rejected;
                    if (n_rej <= 3 || n_rej % 100 == 0)
                        LOG_WARNING << "[Pool] share from " << addr.to_string()
                                    << " rejected: " << e.what()
                                    << " (rejected_total=" << n_rej << ")";
                    // #1829: graded on the DASH v36 network only (note_misbehaviour
                    // filters by network). The scorer is IO-thread state.
                    boost::asio::post(*m_context, [this, addr]() {
                        note_misbehaviour(addr, misbehaviour::Offence::wrong_share_type);
                    });
                }

                if (admitted && share.hash().IsNull())
                {
                    try
                    {
                        share.ACTION({
                            obj->m_hash = share_init_verify(*obj, m_tracker.m_coin_params, true);
                        });
                    }
                    catch (const std::exception& e)
                    {
                        // Leave hash null: phase 2 skips this share. #1829:
                        // charge the sender by what failed (the one shared
                        // rule, misbehaviour::classify_verify_failure):
                        // invalid PoW / target and structural rejects on both
                        // networks, any other verify failure on the DASH v36
                        // network only, a future timestamp never. The scorer
                        // is IO-thread state, so the charge is posted there.
                        const auto offence = misbehaviour::classify_verify_failure(
                            e, SharechainConfig::share_profile().full_misbehaviour_grading);
                        if (offence)
                            boost::asio::post(*m_context, [this, addr, o = *offence]() {
                                note_misbehaviour(addr, o);
                            });
                    }
                }

                // Last verify done → hop back to the io_context thread for the
                // tracker insertion (writes stay single-threaded on io_context).
                if (--(*remaining) == 0)
                {
                    boost::asio::post(*m_context,
                        [data, this, addr]()
                        {
                            add_verified_shares(*data, addr);
                        });
                }
            });
    }
}

bool NodeImpl::precheck_raw_shares(std::vector<chain::RawShare>& shares,
                                   precheck::Kind kind, const NetService& addr)
{
    const auto r = precheck::precheck_raw_shares(shares, kind, SharechainConfig::share_profile());
    if (r.message_dropped)
        m_precheck_dropped_messages.fetch_add(1, std::memory_order_relaxed);
    if (r.shares_dropped)
    {
        m_precheck_dropped_shares.fetch_add(r.shares_dropped, std::memory_order_relaxed);
        static std::atomic<uint64_t> s_dropped{0};
        const uint64_t n = ++s_dropped;
        if (n <= 3 || n % 100 == 0)
            LOG_WARNING << "[Pool] " << precheck::kind_name(kind) << " from " << addr.to_string()
                        << ": dropped " << r.shares_dropped
                        << (r.message_dropped ? " shares (whole message): " : " shares: ")
                        << r.reason << " (drop_events_total=" << n << ")";
        // #1829: one charge per message, DASH v36 network only (the public
        // caps are the oracle's own receive rule, which only skips the frame).
        note_misbehaviour(addr, misbehaviour::Offence::precheck_drop);
    }
    return !r.message_dropped;
}

// #1829: charge one offence against `addr` (peer_misbehaviour.hpp has the
// policy and the oracle citations). IO thread, same discipline as m_ban_list.
//
// KEYED BY IP, BANNED BY IP (LTC #1601 parity, ltc/node.cpp note_invalid_pow_share):
// the score accumulates per source IP, so redialing from a new port does not
// reset it, and the ban goes to m_ip_ban_list, which is_banned() consults for
// any port: connected() refuses the inbound reconnect before the handshake and
// the dialer skips the address. Every open connection from that IP is closed.
// The run_think hard ban of think()'s bad_peer_addresses (IP:port) is separate
// and unchanged.
void NodeImpl::note_misbehaviour(const NetService& addr, misbehaviour::Offence offence)
{
    if (addr.port() == 0)          // db-load pseudo-peer, never a network peer
        return;
    if (is_whitelisted(addr))      // --addnode / --connect seeds are never scored
        return;
    if (!misbehaviour::applies(offence, SharechainConfig::share_profile().full_misbehaviour_grading))
        return;
    m_misbehaviour_notes[static_cast<std::size_t>(offence)].fetch_add(1, std::memory_order_relaxed);

    const std::string ip = addr.address();
    if (!m_misbehaviour.note(ip, misbehaviour::weight(offence), m_misbehaviour_now()))
        return;   // below the threshold: no action, the score keeps decaying

    using Scorer = misbehaviour::PeerMisbehaviourScorer<std::string>;
    LOG_WARNING << "[MISBEHAVIOR] peer IP " << ip
                << " crossed the misbehaviour threshold (" << Scorer::BAN_THRESHOLD
                << ", " << Scorer::HALFLIFE_SECONDS << "s half-life), last offence "
                << misbehaviour::name(offence) << " from " << addr.to_string()
                << " - IP-banning for " << m_ban_duration.count() << "s and disconnecting";
    m_ip_ban_list[ip] = std::chrono::steady_clock::now() + m_ban_duration;
    m_misbehaviour_bans.fetch_add(1, std::memory_order_relaxed);
    m_misbehaviour.clear(ip);
    disconnect_ip(ip);
}

void NodeImpl::prune_misbehaviour()
{
    m_misbehaviour.prune(m_misbehaviour_now());
}

void NodeImpl::disconnect_ip(const std::string& ip)
{
    std::vector<NetService> to_close;
    for (const auto& [service, peer] : m_connections)
        if (service.address() == ip)
            to_close.push_back(service);
    // error() logs the reason. Like close_connection() it drops the peer's
    // nonce entry from m_peers, so a reconnect after the ban expires is not
    // refused as a duplicate, and it cancels the peer's pending share requests.
    for (const auto& service : to_close)
        error("misbehaviour score crossed the ban threshold", service);
    for (auto it = m_pending_outbound.begin(); it != m_pending_outbound.end(); )
    {
        if (it->address() == ip) it = m_pending_outbound.erase(it);
        else ++it;
    }
}

void NodeImpl::add_verified_shares(HandleSharesData& data, NetService addr)
{
    // io_context thread. Non-blocking tracker lock (architectural rule,
    // node.hpp): the compute thread (a later slice's think()) takes the
    // exclusive lock; the IO thread must NEVER block on it. If think() holds the
    // lock, defer this batch onto m_pending_adds — the compute thread drains it
    // after releasing. Until the think() slice lands nothing takes the exclusive
    // lock, so try_to_lock always succeeds here.
    {
        std::unique_lock lock(m_tracker_mutex, std::try_to_lock);
        if (!lock.owns_lock())
        {
            if (m_pending_adds.size() < MAX_PENDING_ADDS)
            {
                LOG_INFO << "[ASYNC-DEFER] add_verified_shares: tracker busy, queuing "
                         << data.m_items.size() << " shares from " << addr.to_string()
                         << " (pending=" << m_pending_adds.size() + 1 << ")";
                m_pending_adds.push_back(PendingShareBatch{
                    std::make_unique<HandleSharesData>(std::move(data)), addr});
            }
            else
            {
                LOG_WARNING << "[ASYNC-DEFER] add_verified_shares: pending queue full ("
                            << MAX_PENDING_ADDS << ") — dropping batch from "
                            << addr.to_string();
                // None of the batch was adopted: free its shares
                // (unadopted_shares.hpp).
                m_unadopted_shares_freed.fetch_add(
                    free_unadopted_shares(data.m_items), std::memory_order_relaxed);
                data.m_raw_items.clear();
                data.m_txs.clear();
                // The request it answers ended without the share.
                if (data.m_ask)
                    m_share_gate.failed(*data.m_ask);
            }
            return;
        }
        // Lock held for the whole insertion below.

        int32_t new_count = 0;
        int32_t dup_count = 0;
        std::vector<c2pool::storage::SharechainStorage::ShareBatchEntry> db_batch;
        for (auto& share : data.m_items)
        {
            // Skip shares that failed phase-1 verification (hash still null).
            if (share.hash().IsNull())
            {
                // ShareVariants owns a heap Args* with no destructor; a share
                // that is never handed to m_tracker.add() must be freed here or
                // it leaks when HandleSharesData is destroyed.
                share.destroy();
                continue;
            }

            if (m_chain->contains(share.hash()))
            {
                ++dup_count;
                // Duplicate of a share the chain already owns: this incoming
                // copy is a distinct heap Args* that never reaches the tracker.
                share.destroy();
                continue;
            }

            m_tracker.add(share);
            ++new_count;

            // Collect for the atomic LevelDB batch persist (btc parity:
            // 8-byte version prefix + packed contents; committed after loop).
            if (m_storage && m_storage->is_available())
                collect_share_batch_entry(share, db_batch);
        }

        // Commit all shares atomically (one WriteBatch — crash-safe).
        if (!db_batch.empty() && m_storage && m_storage->is_available())
            m_storage->store_shares_batch(db_batch);

        // The share gate: what came in, and whether the share asked for did.
        m_share_gate.stored(addr, new_count > 0, data.m_ask, m_tracker.chain);

        if (new_count > 0)
        {
            auto as = addr.to_string();
            std::string source = (addr.port() == 0) ? as.substr(0, as.rfind(':')) : as;
            LOG_INFO << "Processing " << new_count << " shares from " << source
                     << "... (dup=" << dup_count
                     << " chain=" << m_tracker.chain.size() << ")";
        }

        // Lock released at scope exit; think() trigger below runs lock-free.
        if (new_count == 0)
            return;
    }

    // p2pool: set_best_share() after EVERY batch with new shares — think()
    // verifies, scores heads, and elects m_best_share_hash so minted shares
    // build on the live tip.
    run_think();
}

// Serialize one share into a LevelDB batch entry (btc node.cpp parity:
// [8B version LE][packed contents]; height slot carries absheight so the
// load path's height-ordered scan replays parents before children).
void NodeImpl::collect_share_batch_entry(
    ShareType& share,
    std::vector<c2pool::storage::SharechainStorage::ShareBatchEntry>& out)
{
    PackStream ps = pack(share);
    auto span = ps.get_span();
    uint64_t ver = share.version();
    std::vector<uint8_t> versioned;
    versioned.resize(8 + span.size());
    std::memcpy(versioned.data(), &ver, 8);
    std::memcpy(versioned.data() + 8,
                reinterpret_cast<const uint8_t*>(span.data()), span.size());

    share.invoke([&](auto* obj) {
        uint256 target = chain::bits_to_target(obj->m_bits);
        uint256 abswork_256;
        std::copy(obj->m_abswork.begin(), obj->m_abswork.end(), abswork_256.begin());
        c2pool::storage::SharechainStorage::ShareBatchEntry entry;
        entry.hash = obj->m_hash;
        entry.serialized_data = std::move(versioned);
        entry.prev_hash = obj->m_prev_hash;
        entry.height = obj->m_absheight;
        entry.timestamp = obj->m_timestamp;
        entry.work = abswork_256;
        entry.target = target;
        out.push_back(std::move(entry));
    });
}

std::vector<dash::ShareType>
NodeImpl::handle_get_share(std::vector<uint256> hashes, uint64_t parents,
                           std::vector<uint256> stops, NetService peer_addr)
{
    // try_to_lock per the architectural rule (node.hpp): the IO thread MUST
    // never block on m_tracker_mutex. An empty reply does not disconnect the
    // requesting peer — p2pool's downloader retries against another random peer,
    // so a busy-skip just shifts the request one iteration.
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock())
    {
        static int defer_log = 0;
        if (defer_log++ % 50 == 0)
            LOG_INFO << "[handle_get_share] tracker busy — returning empty to "
                     << peer_addr.to_string()
                     << " (peer will retry against another peer)";
        return {};
    }

    // ENTRY observability (#1039 "name every decline" pattern): one
    // rate-limited log proves the serve handler was actually REACHED for an
    // incoming sharereq. Without it, "never entered" (a parse-drop in
    // handle_message that returns before ever calling this) is field-
    // indistinguishable from "entered but produced no shares" (decode skew /
    // empty hashes / all-misses) — the single missing datum when a fresh peer
    // cannot download an established chain.
    static uint64_t serve_entry_log = 0;
    if (serve_entry_log++ % 50 == 0)
        LOG_INFO << "[handle_get_share] serving req from " << peer_addr.to_string()
                 << " hashes=" << hashes.size() << " parents=" << parents;

    if (hashes.empty())
    {
        LOG_WARNING << "[handle_get_share] EMPTY hashes from " << peer_addr.to_string()
                    << " (decode skew or malformed sharereq)";
        return {};
    }

    parents = std::min(parents, (uint64_t)1000 / hashes.size());

    // DPI-latch mitigation (DASH lane only). A stateful ISP-side per-flow DPI
    // blackhole (TSPU-class CGN on the private host uplink) silently drops ALL packets
    // both directions once a single outbound-initiated TCP flow to the foreign
    // hoster accumulates ~13-16 KB of payload that does not classify as a known
    // protocol. c2pool's binary p2p sharereply is emitted as ONE async_write,
    // so a large backfill (e.g. 109 shares ~= 103 KB) wedges at ~12 KB and no
    // shares are ever parsed -> sync never advances. Capping parents at 8 keeps
    // every message_sharereply at <= ~9 shares (~8.6 KB), safely under the
    // latch budget, so even an un-updated requester peer receives a reply that
    // fits. Per-coin isolation: this clamp is DASH-local; ltc/doge/btc/dgb/bch
    // are untouched.
    parents = std::min<uint64_t>(parents, pool::download::DASH_PARENTS_SERVE_CAP);

    std::vector<dash::ShareType> shares;
    for (const auto& handle_hash : hashes)
    {
        if (!m_chain->contains(handle_hash))
        {
            static int miss_log = 0;
            if (miss_log++ < 5)
                LOG_WARNING << "[handle_get_share] hash NOT in chain: "
                            << handle_hash.ToString().substr(0, 16)
                            << " chain_size=" << m_chain->size();
            continue;
        }
        uint64_t n = std::min(parents + 1, (uint64_t)m_chain->get_height(handle_hash));
        for (auto [hash, data] : m_chain->get_chain(handle_hash, n))
        {
            if (std::find(stops.begin(), stops.end(), hash) != stops.end())
                break;
            shares.push_back(data.share);
        }
    }

    if (!shares.empty())
        LOG_INFO << "[Pool] Sending " << shares.size() << " shares to " << peer_addr.to_string();

    // #1130: hand back OWNED copies. Until here `shares` aliased raw
    // pointers the sharechain owns and frees under m_tracker_mutex; the
    // sharereq handler (protocol_actual/legacy) serializes them AFTER this
    // lock is released, so a concurrent think()/prune would free the share
    // mid-pack — a use-after-free / double-free. clone() gives the caller
    // independent memory it destroy()s. Same borrow-vs-own rule as #1131/#1163.
    for (auto& s : shares) s = s.clone();
    return shares;
}

// ════════════════════════════════════════════════════════════════════════════
// Run-loop mint slice (3/3) bodies — ports of the btc::NodeImpl prod
// reference (src/impl/btc/node.cpp), reconciled to the DASH pool-node.
// ════════════════════════════════════════════════════════════════════════════

void NodeImpl::init_storage(const std::string& net_name)
{
    if (m_storage)
        return;   // idempotent — run-loop calls once

    m_storage = std::make_unique<c2pool::storage::SharechainStorage>(net_name);

    // p2pool known_verified pattern: newly verified hashes buffer, flushed in
    // batches (and at shutdown).
    m_tracker.m_on_share_verified = [this](const uint256& hash) {
        m_verified_flush_buf.push_back(hash);
        if (m_verified_flush_buf.size() >= 50)
            flush_verified_to_leveldb();
    };

    // Pruned shares → batched LevelDB deletion (flushed at shutdown; unflushed
    // leftovers get pruned by the next startup's load_persisted_shares).
    m_tracker.chain.on_removed([this](const uint256& hash) {
        m_removal_flush_buf.push_back(hash);
        if (m_removal_flush_buf.size() >= 200 && m_storage && m_storage->is_available()) {
            m_storage->remove_shares_batch(m_removal_flush_buf);
            m_removal_flush_buf.clear();
        }
    });

    load_persisted_shares();
}

void NodeImpl::load_persisted_shares()
{
    if (!m_storage || !m_storage->is_available())
        return;

    auto all_hashes = m_storage->get_shares_by_height_range(0, UINT64_MAX);
    if (all_hashes.empty()) {
        LOG_INFO << "[Pool] No persisted DASH shares found in LevelDB";
        return;
    }

    // Only the newest window is loaded (LevelDB accumulates forever).
    const size_t keep = static_cast<size_t>(SharechainConfig::chain_length()) * 2 + 10;
    const size_t total_in_db = all_hashes.size();

    // One store holds one share type: a private/isolated identity's subdir is
    // keyed on the share version it mints (SharechainConfig::data_subdir,
    // "dash_<id>_v36"), so the newest `keep` rows are all rows of the type the
    // chain speaks — the window of master, unchanged. The per-row type check
    // below stays as a cheap invariant.
    size_t skip = (total_in_db > keep) ? (total_in_db - keep) : 0;

    int loaded = 0, skipped = 0;
    std::vector<uint256> verified_hashes;
    for (size_t i = skip; i < total_in_db; ++i)
    {
        const auto& hash = all_hashes[i];
        std::vector<uint8_t> data;
        core::ShareMetadata meta;
        if (!m_storage->load_share(hash, data, meta) || data.size() < 8) {
            ++skipped;
            continue;
        }
        try {
            uint64_t ver;
            std::memcpy(&ver, data.data(), 8);
            chain::RawShare rshare(ver, PackStream(
                std::vector<unsigned char>(data.begin() + 8, data.end())));
            auto share = dash::load_share(rshare, dash::restored_share_origin());
            // A row of a type this chain does not admit is skipped, never
            // inserted (invariant; the version-keyed subdir already keeps
            // other-type rows out of this store).
            try {
                check_share_type_admitted(share.version(), m_tracker.m_coin_params);
            } catch (const std::exception& e) {
                share.destroy();
                ++skipped;
                LOG_WARNING << "[Pool] skipped persisted share "
                            << hash.GetHex().substr(0, 16) << ": " << e.what();
                continue;
            }
            // m_hash is not serialized — restore from the LevelDB key.
            share.ACTION({ obj->m_hash = hash; });
            if (m_chain->contains(share.hash())) {
                ++skipped;
                continue;
            }
            m_tracker.add(share);
            ++loaded;
            if (auto* idx = m_tracker.chain.get_index(hash)) {
                // The X11 pow_hash: cached in the store, else the share hash
                // itself (on DASH the share hash IS X11 of the block header,
                // share_check.hpp; attempt_verify caches the same value).
                idx->pow_hash = meta.pow_hash.IsNull() ? hash : meta.pow_hash;
                // A share reloaded as verified is not verified again: its
                // block flag from its PoW hash and header bits, with no
                // found-block event (the block was recorded when the share
                // was first verified; the found-block store survives).
                if (meta.is_verified)
                    m_tracker.chain.get_share(hash).invoke([&](auto* obj) {
                        core::restore_block_flag(*idx, *obj, idx->pow_hash);
                    });
            }
            if (meta.is_verified)
                verified_hashes.push_back(hash);
        } catch (const std::exception& e) {
            LOG_WARNING << "[Pool] failed to load persisted share "
                        << hash.GetHex().substr(0, 16) << ": " << e.what();
        }
    }

    // Pre-populate the verified subset (p2pool node.py known_verified); the
    // height-ordered scan guarantees parent-before-child.
    int pre_verified = 0;
    for (const auto& vh : verified_hashes) {
        if (m_tracker.chain.contains(vh) && !m_tracker.verified.contains(vh)) {
            try {
                m_tracker.verified.add(m_tracker.chain.get_share(vh));
                ++pre_verified;
            } catch (...) {}
        }
    }

    LOG_INFO << "[Pool] Loaded " << loaded << " persisted DASH shares from LevelDB"
             << " (db_total=" << total_in_db << " window=" << keep
             << " pre_verified=" << pre_verified << " skipped=" << skipped << ")";

    // Prune everything older than the loaded window.
    if (skip > 0) {
        std::vector<uint256> prune(all_hashes.begin(),
                                   all_hashes.begin() + static_cast<long>(skip));
        m_storage->remove_shares_batch(prune);
        LOG_INFO << "[Pool] Pruned " << prune.size() << " old shares from LevelDB";
    }

    // Seed the best-share election + snapshot BEFORE the compute thread starts
    // (still single-threaded here — called once from the run loop pre-serving).
    // Without this, m_best_share_hash and TrackerSnapshot.best_share are null
    // until the FIRST think() finishes, and the first think()'s bootstrap
    // mass-verify holds the exclusive lock for seconds; over that window
    // best_share_hash()'s busy-fallback serves null → miners reconnecting at
    // restart get dead time (fail-closed — no bad payout — but avoidable). One
    // synchronous election over the just-loaded verified chain gives the tip
    // immediately. has_peers=false: no peers exist yet at load time, so the
    // election bootstraps off the verified/raw chain rather than refusing.
    m_best_share_hash =
        dash::mint::elect_best_share(m_tracker, m_best_share_hash, /*has_peers=*/false);
    publish_snapshot();
    m_share_gate.loaded(m_tracker.chain, m_tracker.verified.size());
    if (!m_best_share_hash.IsNull())
        LOG_INFO << "[Pool] Seeded best share from persisted chain: "
                 << m_best_share_hash.GetHex().substr(0, 16);
}

void NodeImpl::flush_verified_to_leveldb()
{
    if (m_verified_flush_buf.empty() || !m_storage || !m_storage->is_available())
        return;
    std::vector<std::pair<uint256, uint256>> hash_pow_pairs;
    hash_pow_pairs.reserve(m_verified_flush_buf.size());
    for (const auto& hash : m_verified_flush_buf) {
        uint256 pow;
        if (auto* idx = m_tracker.chain.get_index(hash))
            pow = idx->pow_hash;
        hash_pow_pairs.emplace_back(hash, pow);
    }
    m_storage->mark_shares_verified_with_pow(hash_pow_pairs);
    m_verified_flush_buf.clear();
}

void NodeImpl::shutdown_persistence()
{
    // Teardown runs on the MAIN thread after ioc.run() returns, but a think()
    // cycle may still be in flight on the compute thread, mutating
    // m_verified_flush_buf / the chain under the exclusive lock (TSAN-captured
    // during the join-burst repro: flush_verified_to_leveldb() here racing
    // attempt_verify's m_on_share_verified push_back). Blocking here is fine —
    // the IO loop is already stopped, so the IO-never-blocks rule does not
    // apply; we just wait out the tail end of the last think() cycle.
    std::unique_lock lock(m_tracker_mutex);
    flush_verified_to_leveldb();
    if (!m_removal_flush_buf.empty() && m_storage && m_storage->is_available()) {
        m_storage->remove_shares_batch(m_removal_flush_buf);
        m_removal_flush_buf.clear();
    }
}

void NodeImpl::apply_min_protocol_ratchet()
{
    // Runtime wiring of the v36 accept-floor ratchet (auto_ratchet.hpp pure fns).
    // Structural mirror of dgb::NodeImpl::apply_min_protocol_ratchet (src/impl/dgb/
    // node.cpp:815), called at the same best-share-advance sites. Runs only on a
    // best share of share type >= 36; then lifts the inbound P2P
    // accept-floor 1700 -> 3600 once the best share's DESIRED version holds >= 95%
    // of the work-weighted desired-version tally over the [9/10..10/10] window
    // behind the best share's parent (version_negotiation.hpp negotiation_window).
    // MUST run under the exclusive m_tracker_mutex.
    const uint32_t target  = SharechainConfig::NEW_MINIMUM_PROTOCOL_VERSION;  // 3600
    const uint32_t current =
        m_runtime_min_protocol_version.load(std::memory_order_relaxed);
    // Every return before the #920 origin check below ends a blocked-by=single-origin
    // episode (m_ratchet_origin_blocked_logged = false), so the line logs again when
    // the block recurs.
    //
    // Already ratcheted -> latched, no-op. On the private/isolated DASH v36
    // sharechain the floor is SEEDED at ISOLATED_V36_PROTOCOL_VERSION (3601,
    // node.hpp, share_profile().ratchet_floor_protocol_version), above this
    // target, so this returns on the first call there and never lowers it.
    if (current >= target) {
        m_ratchet_origin_blocked_logged = false;
        return;
    }
    if (m_best_share_hash.IsNull() || !m_tracker.chain.contains(m_best_share_hash)) {
        m_ratchet_origin_blocked_logged = false;
        return;
    }

    // Share-type rule: the ratchet runs only on a best share of share type
    // >= 36. On a best share of type < 36 the floor is not changed (1700).
    // The isolated v36 chain is latched at 3601 (the return above).
    int64_t best_type = 0;
    int64_t best_desired = 0;
    uint256 prev_hash;
    m_tracker.chain.get_share(m_best_share_hash).invoke([&](auto* obj) {
        best_type    = std::remove_pointer_t<decltype(obj)>::version;
        best_desired = static_cast<int64_t>(obj->m_desired_version);
        prev_hash    = obj->m_prev_hash;
    });
    if (best_type < static_cast<int64_t>(
            core::version_gate::V36_ACTIVATION_VERSION)) {             // type < 36
        m_ratchet_origin_blocked_logged = false;
        return;
    }

    // The tally is keyed on the best share's desired_version
    // (weights[best_desired]). A best share with desired_version < 36 does not
    // change the floor.
    if (best_desired < static_cast<int64_t>(
            core::version_gate::V36_ACTIVATION_VERSION)) {             // < 36
        m_ratchet_origin_blocked_logged = false;
        return;
    }

    if (prev_hash.IsNull() || !m_tracker.chain.contains(prev_hash)) {
        m_ratchet_origin_blocked_logged = false;
        return;
    }

    const int32_t CL = static_cast<int32_t>(SharechainConfig::chain_length());
    const int32_t parent_height = m_tracker.chain.get_height(prev_hash);

    // Sample the [9/10..10/10] window (version_negotiation.hpp
    // negotiation_window): anchor = nth_parent(parent, CHAIN_LENGTH*9/10),
    // size = CHAIN_LENGTH/10.
    const uint32_t window_start = (static_cast<uint32_t>(CL) * 9) / 10;
    const uint32_t window_size  =  static_cast<uint32_t>(CL) / 10;
    const uint256 anchor = m_tracker.chain.get_nth_parent_key(
        prev_hash, static_cast<int32_t>(window_start));
    auto weights = dash::version_negotiation::get_desired_version_weights(
        m_tracker.chain, anchor, window_size);

    // #920 distinct-origin precondition: reception origins of the YES-votes over the
    // SAME shares the weighted tally just summed (one shared walk: same anchor,
    // min(size, height) clamp and live-share filter).
    const int distinct_origins = dash::count_distinct_yes_origins(
        dash::version_negotiation::get_desired_version_origins(
            m_tracker.chain, anchor, window_size),
        best_desired);

    // apply_min_protocol_ratchet_decision applies the full-window guard (parent_height
    // >= CHAIN_LENGTH) the pure ratchet omits, then the #920 distinct-origin guard,
    // then delegates to the floor-divided 95% work-weighted gate.
    const uint32_t lifted = dash::apply_min_protocol_ratchet_decision(
        parent_height, CL, weights, best_desired, current, target, distinct_origins);

    // Name the blocker once per episode: the weight gate alone WOULD lift, but the
    // supermajority traces to a single origin (#920).
    const bool origin_blocked = lifted == current && parent_height >= CL
        && distinct_origins < dash::MIN_DISTINCT_ORIGINS
        && dash::ratchet_min_protocol_version(weights, best_desired, current, target) != current;
    if (origin_blocked && !m_ratchet_origin_blocked_logged) {
        LOG_WARNING << "[min-proto-ratchet] blocked-by=single-origin: >=95% window work"
                    << " desires v" << best_desired << " but distinct_origins="
                    << distinct_origins << " (need " << dash::MIN_DISTINCT_ORIGINS
                    << ") -- floor stays " << current;
    }
    m_ratchet_origin_blocked_logged = origin_blocked;

    if (lifted != current) {
        // Publish via the ATOMIC only. The IO-thread handshake (handle_version)
        // reads m_runtime_min_protocol_version.load() and composes it with the
        // operator knob (m_min_protocol_gate) via max(), so the ratcheted floor is
        // enforced immediately with NO data race on the plain-uint32 gate member
        // (which stays IO-thread-owned / operator-set).
        m_runtime_min_protocol_version.store(lifted, std::memory_order_relaxed);
        LOG_INFO << "[min-proto-ratchet] MINIMUM_PROTOCOL_VERSION " << current
                 << " -> " << lifted << " (>=95% window work desires v"
                 << best_desired << ", best="
                 << m_best_share_hash.GetHex().substr(0, 16) << ")";
    }
}

dash::SupersedeHint NodeImpl::gate_supersede_convergence(dash::SupersedeHint hint)
{
    // Compute-thread only; caller holds the exclusive tracker lock.
    const auto now = std::chrono::steady_clock::now();

    // Expire old denylist entries so a segment whose parent later becomes
    // obtainable can be retried.
    for (auto it = m_supersede_denylist.begin(); it != m_supersede_denylist.end(); )
    {
        if (now - it->second >= SUPERSEDE_DENYLIST_TTL)
            it = m_supersede_denylist.erase(it);
        else
            ++it;
    }

    if (!hint.active)
        return hint;

    const uint256 seg = hint.target_segment_last;

    // Already proven unconvergeable and not yet expired — keep it suppressed so
    // the elevated-verify treadmill stays off and GC can reclaim the segment.
    if (m_supersede_denylist.count(seg))
    {
        static int dl_log = 0;
        if (dl_log++ % 20 == 0)
            LOG_INFO << "[SUPERSEDE] challenger segment " << seg.GetHex().substr(0, 16)
                     << " denylisted as unconvergeable (parent unobtainable) — hint"
                        " suppressed; normal argmax + GC continue";
        return dash::SupersedeHint{};
    }

    // Forward-progress metric: the challenger's verified accumulated height. On a
    // genuinely converging fork this climbs every cycle as the elevated budget
    // verifies deeper; on an unrooted/unobtainable-parent fork it stays pinned.
    int32_t acc = 0;
    try { acc = m_tracker.verified.get_acc_height(hint.target_head); }
    catch (...) { acc = 0; }

    auto& prog = m_supersede_progress[seg];
    if (acc > prog.last_acc_height)
    {
        prog.last_acc_height = acc;
        prog.stall_cycles = 0;
    }
    else
    {
        ++prog.stall_cycles;
    }

    if (prog.stall_cycles >= SUPERSEDE_STALL_LIMIT)
    {
        LOG_WARNING << "[SUPERSEDE] challenger segment " << seg.GetHex().substr(0, 16)
                    << " made no verified-height progress in " << prog.stall_cycles
                    << " cycles (verified_acc_height stuck at " << acc
                    << "; missing parent unobtainable from all peers) — denylisting for "
                    << SUPERSEDE_DENYLIST_TTL.count()
                    << "m to break the elevated-verify treadmill and re-enable GC";
        m_supersede_denylist[seg] = now;
        m_supersede_progress.erase(seg);
        return dash::SupersedeHint{};
    }
    return hint;
}

void NodeImpl::run_think()
{
    // THREAD-CONFINEMENT (asserted in debug builds, not assumed —
    // register_template_txs precedent; the assert compiles out in Release):
    // the think-slot flags (m_think_running / m_rethink_pending) are
    // IO-thread-only. Every caller is on the single ioc.run() thread: the
    // mint hook (add_local_share), the reception path (add_verified_shares,
    // which posts itself back to m_context after the verify pool), the 2 s
    // advert drain, and both cycles' IO-phase epilogues. The compute thread
    // NEVER touches them — it only runs the tracker under the exclusive lock.
    // A compute-thread caller would break the "release then re-post" handshake
    // below (it would re-enter the slot it still owns), so trip loudly in
    // debug builds rather than let it be discovered in production.
    assert(!is_compute_thread() &&
           "run_think must not be called from the compute thread — the think "
           "slot (m_think_running/m_rethink_pending) is IO-thread-confined");

    // Serialize: only one think() in flight (compute pool has 1 thread).
    // #854: a skipped request is no longer DROPPED — acquire_think_slot()
    // records it in m_rethink_pending and the cycle that owns the slot
    // re-posts run_think() when it releases. Without that, a local mint or a
    // peer best-advert landing during a think/clean IO-phase (tracker lock
    // already released, flag still true) silently loses its re-election, so
    // the tip change never reaches the rigs until the 25 s keepalive.
    if (!dash::think::acquire_think_slot(m_think_running, m_rethink_pending)) {
        static int skip_log = 0;
        if (skip_log++ % 20 == 0)
            LOG_INFO << "[ASYNC-THINK] skipped — compute thread busy (re-think queued)";
        return;
    }
    // #857: from here every exit releases the slot unless commit() hands it
    // to the posted cycle — a throwing post() can no longer leak it.
    dash::think::ThinkSlotGuard slot(m_think_running, m_rethink_pending);
    if (!m_context) {
        // Rig-free (KAT/standalone) node: no IO context to hop back to, so
        // there is nowhere to post a queued re-think either — the guard
        // releases and drops it.
        return;
    }

    auto block_rel_height = m_block_rel_height_fn
        ? m_block_rel_height_fn
        : std::function<int32_t(uint256)>([](uint256) -> int32_t { return 0; });

    boost::asio::post(m_think_pool, [this, block_rel_height]() {
        m_compute_thread_id.store(std::this_thread::get_id(), std::memory_order_relaxed);

        TrackerThinkResult result;
        bool best_changed = false;
        bool needs_continue = false;
        int64_t think_ms = 0;

        try {
            std::unique_lock lock(m_tracker_mutex);   // exclusive — IO defers

            // Bootstrap: no verified chain yet → verify everything in one
            // pass (p2pool think() runs synchronously during initial sync).
            const bool bootstrap = m_tracker.verified.size() == 0;

            // Restart-reorg: detect a genuine higher-work fork the warm-loaded
            // node is stuck away from (see SupersedeHint). Skipped during
            // bootstrap (empty start already downloads to 2*CL+10 under the
            // unlimited budget). No-op on a healthy node whose persisted head
            // already carries the most work. gate_supersede_convergence clears
            // the hint if the challenger never converges (parent unobtainable).
            constexpr int SUPERSEDE_VERIFY_BUDGET = 400;  // bounded elevated per-tick verify
            dash::SupersedeHint supersede = bootstrap
                ? dash::SupersedeHint{}
                : gate_supersede_convergence(
                      m_tracker.compute_supersede_hint(m_best_share_hash, SUPERSEDE_VERIFY_BUDGET));
            m_supersede_hint = supersede;
            uint256 prev_best_for_flip = m_best_share_hash;
            if (supersede.active) {
                LOG_WARNING << "[SUPERSEDE] restart-reorg trigger: incumbent="
                            << m_best_share_hash.GetHex().substr(0,16)
                            << " challenger=" << supersede.target_head.GetHex().substr(0,16)
                            << " challenger_verified_h="
                            << m_tracker.verified.get_acc_height(supersede.target_head)
                            << " — challenger received work STRICTLY > incumbent verified work;"
                            << " granting bounded elevated verify budget + 2*CL+10 backfill";
            }

            auto t0 = std::chrono::steady_clock::now();
            result = m_tracker.think(block_rel_height,
                                     /*previous_block=*/uint256(),
                                     /*bits=*/0, bootstrap, supersede);
            think_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();

            m_last_top5_heads = std::move(result.top5_heads);
            if (!result.best.IsNull()) {
                best_changed = (m_best_share_hash != result.best);
                m_best_share_hash = result.best;
                apply_min_protocol_ratchet();  // v36 accept-floor ratchet (dgb node.cpp:1526 parallel)
            }
            // Restart-reorg: log the actual head flip once it happens, so the
            // warm-restart soak can be verified from logs. The flip is driven
            // ENTIRELY by the existing Phase-3 TailScore argmax — this records it.
            if (best_changed && supersede.active && !result.best.IsNull()) {
                bool onto_challenger = false;
                try {
                    onto_challenger =
                        (m_tracker.chain.get_last(result.best) == supersede.target_segment_last);
                } catch (...) {}
                if (onto_challenger)
                    LOG_WARNING << "[SUPERSEDE] head FLIPPED to challenger chain: prev_best="
                                << prev_best_for_flip.GetHex().substr(0,16)
                                << " new_best=" << result.best.GetHex().substr(0,16)
                                << " — converged onto the network highest-work chain";
            }
            publish_snapshot();

            needs_continue = m_tracker.m_think_needs_continue
                          || m_tracker.m_think_walk_needs_continue;
            m_share_gate.examined(result.desired, /*complete=*/!needs_continue, m_tracker.chain);

            flush_verified_to_leveldb();
        } catch (const std::exception& e) {
            LOG_ERROR << "run_think() failed on compute thread: " << e.what();
        } catch (...) {
            LOG_ERROR << "run_think() failed on compute thread: unknown error";
        }
        // ── exclusive lock released ──

        LOG_INFO << "[ASYNC-THINK] compute done in " << think_ms << "ms"
                 << " best_changed=" << best_changed
                 << " needs_continue=" << needs_continue
                 << " bads=" << result.bad_peer_addresses.size()
                 << " desired=" << result.desired.size();

        boost::asio::post(*m_context, [this, result = std::move(result),
                                       best_changed, needs_continue]() {
          // #755 guard (ltc IO-phase parity, node.cpp:1580/1670): an exception
          // escaping this handler would propagate out of ioc.run() and
          // TERMINATE the node (Exit 134) — e.g. a chain-walk throw over a
          // fragmented/unrooted restart chain. Catch, log, and keep serving.
          //
          // #857: this handler owns the slot the prologue committed to the
          // cycle. The guard releases it exactly once — in the try below, in a
          // catch, or on scope exit — so a throw anywhere here, including from
          // the re-post after a successful release, cannot leak it or release
          // it twice.
          dash::think::ThinkSlotGuard io_slot(m_think_running, m_rethink_pending);
          try {
            // Ban peers that provided invalid/unverifiable shares (btc
            // node.cpp:1585-1603 port). Whitelisted bootstrap seeds are
            // immune (is_banned bypass); port-0 entries are database-loaded
            // addresses, not connectable peers.
            {
                const auto now = std::chrono::steady_clock::now();
                for (const auto& bad_addr : result.bad_peer_addresses) {
                    if (bad_addr.port() == 0)
                        continue;
                    LOG_WARNING << "run_think: banning peer " << bad_addr.to_string()
                                << " for unverifiable shares";
                    m_ban_list[bad_addr] = now + m_ban_duration;
                }
                // Expire old bans.
                for (auto it = m_ban_list.begin(); it != m_ban_list.end(); ) {
                    if (it->second <= now) it = m_ban_list.erase(it);
                    else ++it;
                }
                for (auto it = m_ip_ban_list.begin(); it != m_ip_ban_list.end(); ) {
                    if (it->second <= now) it = m_ip_ban_list.erase(it);
                    else ++it;
                }
                // #1716 part B: forget self-nonce counts whose window passed.
                prune_self_nonce_attempts();
            }
            // #1829: forget misbehaviour scores that decayed to ~0.
            prune_misbehaviour();

            // #754 share-download leg (p2pool node.py download loop; ltc
            // node.cpp:1600-1618 port): reset the per-cycle gate — p2pool
            // re-adds desired hashes from scratch every cycle with sleep(1)
            // backoff; permanent blacklisting stalls bootstrap — then request
            // each desired missing parent from a RANDOM peer.
            m_download_gate.new_cycle();
            drain_peer_best_adverts();
            if (!result.desired.empty() && !m_peers.empty()) {
                for (const auto& [peer_addr, hash] : result.desired) {
                    // Prefer the peer that REPORTED this hash (think()'s paired
                    // peer_addr — oracle node.py download_shares carries the
                    // (peer_addr, share_hash) pair). Discarding it and asking a
                    // RANDOM peer is p2pool-faithful for a large mesh, but in a
                    // small/hub topology it scatters sharereqs at chain-empty
                    // peers; with per-target MAX_EMPTY_RETRIES abandonment that
                    // starves the pull of the one node that actually holds the
                    // chain (the fresh-sharechain no-sync symptom). Resolve the
                    // reporter to its live connection; download_shares() falls
                    // back to a random peer when it is absent/disconnected, so
                    // liveness is preserved. Mirrors the advert-driven path
                    // (drain_peer_best_adverts), which already targets the
                    // advertiser.
                    peer_ptr target;
                    auto conn_it = m_connections.find(peer_addr);
                    if (conn_it != m_connections.end())
                        target = conn_it->second;
                    download_shares(target, hash);
                }
            }

            if (best_changed) {
                LOG_INFO << "[ASYNC-THINK] best=" << m_best_share_hash.GetHex().substr(0, 16)
                         << " — refreshing work + re-advertising";
                if (m_on_best_share_changed)
                    m_on_best_share_changed();
                // Re-announce our head so peers pull it (btc ROOT-2 parity).
                broadcast_share(m_best_share_hash);
            }

            // Deferred mints first (the miners' solves are older than the peer
            // shares deferred below), then deferred peer adds. The slot is
            // still held, so the drained mints' think is queued and served by
            // the release below: one think for the whole batch.
            run_deferred_mint_drain();
            drain_pending_adds();

            // #854: the release reports whether a run_think() request was
            // dropped while this cycle held the slot — e.g. the mint that
            // drain_pending_adds()/add_local_share() just landed. Serve it, or
            // that share's election (and the miner notify it drives) is lost
            // until the next timer tick.
            const bool rethink_owed = io_slot.release();

            if (needs_continue || rethink_owed)
                boost::asio::post(*m_context, [this]() { run_think(); });
          } catch (const std::exception& e) {
            LOG_ERROR << "run_think() IO phase failed: " << e.what();
            if (io_slot.release())   // no-op if the try already released
                boost::asio::post(*m_context, [this]() { run_think(); });
          } catch (...) {
            LOG_ERROR << "run_think() IO phase failed: unknown error";
            if (io_slot.release())
                boost::asio::post(*m_context, [this]() { run_think(); });
          }
        });
    });
    slot.commit();   // the cycle's IO-phase now owns the slot
}

void NodeImpl::run_deferred_mint_drain()
{
    if (!m_deferred_mint_drain)
        return;
    try {
        m_deferred_mint_drain();
    } catch (const std::exception& e) {
        LOG_ERROR << "[MINT-DEFER] drain failed: " << e.what();
    } catch (...) {
        LOG_ERROR << "[MINT-DEFER] drain failed: unknown error";
    }
}

void NodeImpl::drain_pending_adds()
{
    if (m_pending_adds.empty())
        return;
    auto pending = std::move(m_pending_adds);
    m_pending_adds.clear();
    LOG_INFO << "[ASYNC-THINK] draining " << pending.size() << " deferred share batch(es)";
    for (auto& batch : pending)
        add_verified_shares(*batch.data, batch.addr);
}

// ════════════════════════════════════════════════════════════════════════════
// #754 share-download leg — faithful port of the PROVEN ltc downloader
// (src/impl/ltc/node.cpp:968-1105 download_shares, :1289-1327
// start_outbound_connections), coin-agnostic planning/gating shared via
// pool/share_download.hpp. This is what lets an EMPTY c2pool-dash node JOIN an
// established p2pool-dash sharechain: request the missing ancestors, insert
// them through the SAME processing_shares pipeline reception uses, and let
// think() root + verify the previously-orphaned live-pushed shares.
// ════════════════════════════════════════════════════════════════════════════

bool NodeImpl::download_shares(peer_ptr peer, const uint256& target_hash)
{
    // C++ implementation of the p2pool share-download loop (ltc parity):
    //   1. de-dup + per-cycle fail gate (no re-request while in flight);
    //   2. RANDOM parent count 0..499 (oracle: random.randrange(500));
    //   3. STOPS list: known heads + their 10th parents (bounds the reply);
    //   4. on reply: feed processing_shares, then continue from the oldest
    //      received share's parent until the chain roots.
    if (target_hash.IsNull())
        return true;
    if (!m_download_gate.try_begin(target_hash))
        return true;  // already in flight, or failed out this think() cycle

    // p2pool: if len(self.peers) == 0: sleep(1); continue
    if (m_peers.empty()) {
        m_download_gate.abort(target_hash);
        return true;
    }

    // Ask the supplied peer when it is still connected (the handshake-advert
    // path asks the ADVERTISING peer, oracle p2p.py handle_version →
    // handle_share_hashes); fall back to a random peer (oracle download loop:
    // peer = random.choice(self.peers.values()); ltc:1002-1007).
    if (!peer || !m_connections.contains(peer->addr())) {
        auto peer_it = m_peers.begin();
        if (m_peers.size() > 1)
            std::advance(peer_it,
                core::random::random_uint256().GetLow64() % m_peers.size());
        peer = peer_it->second;
    }

    // p2pool: parents=random.randrange(500). DASH lane uses a SMALL range
    // (DASH_PARENTS_RANGE=12) instead of the shared PARENTS_RANGE=500 so every
    // ask stays under the ISP DPI-latch budget (see share_download.hpp). This
    // is DASH-local — ltc/doge/btc/dgb keep PARENTS_RANGE (per-coin isolation).
    const uint64_t parents =
        core::random::random_uint256().GetLow64() % pool::download::DASH_PARENTS_RANGE;

    // stops need a tracker read — try_to_lock per the architectural rule (the
    // IO thread NEVER blocks on m_tracker_mutex). Busy: nothing is sent and
    // the caller sees false. A best share named by a peer, and a backfill
    // step, are parked by request_or_park and asked for again at the next
    // drain; a parent from think()'s desired set returns with the next cycle.
    std::vector<uint256> stops;
    {
        std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
        if (!lock.owns_lock()) {
            m_download_gate.abort(target_hash);
            return false;
        }
        stops = pool::download::build_stops(m_tracker.chain);
    }

    const uint256 req_id = core::random::random_uint256();
    std::vector<uint256> hashes = { target_hash };

    // Track req_id → peer for selective cancellation on disconnect.
    m_pending_share_reqs[req_id] = peer->addr();

    LOG_INFO << "[Pool] Requesting parent share "
             << target_hash.ToString().substr(0, 16)
             << " from " << peer->addr().to_string()
             << " (parents=" << parents << " stops=" << stops.size() << ")";

    // weak_ptr prevents use-after-free if the peer disconnects before reply.
    std::weak_ptr<peer_t> weak_peer = peer;
    const auto peer_addr_for_log = peer->addr();

    request_shares(req_id, peer, hashes, parents, stops,
        [this, weak_peer, target_hash, peer_addr_for_log, req_id,
         ask = m_share_gate.open(peer_addr_for_log, target_hash)]
        (dash::ShareReplyData reply)
        {
            m_pending_share_reqs.erase(req_id);

            if (reply.m_items.empty())
            {
                // Empty reply = timeout, cancel, or peer had no match.
                m_share_gate.failed(*ask);
                const int fails = m_download_gate.on_empty(target_hash);
                LOG_INFO << "[Pool] Share request empty for "
                         << target_hash.ToString().substr(0, 16)
                         << " from " << peer_addr_for_log.to_string()
                         << " (fail " << fails << "/"
                         << pool::download::MAX_EMPTY_RETRIES << ")";
                return;
            }

            m_download_gate.on_success(target_hash);
            LOG_INFO << "[Pool] Received " << reply.m_items.size()
                     << " share(s) for download request "
                     << target_hash.ToString().substr(0, 16);

            // Feed the SAME reception pipeline live pushes ride: parallel
            // X11 verify → tracker insert → run_think (verify/root + next
            // desired set).
            HandleSharesData data;
            data.m_ask = ask;
            for (size_t idx = 0; idx < reply.m_items.size(); ++idx)
            {
                if (idx < reply.m_raw_items.size())
                    data.add(reply.m_items[idx], {}, reply.m_raw_items[idx]);
                else
                    data.add(reply.m_items[idx], {});
            }
            processing_shares(data, peer_addr_for_log);

            // Backfill continuation: oldest received share's parent still
            // unknown → keep pulling (ltc:1093-1102). This drives the full
            // history download without waiting one think() cycle per chunk.
            //
            // contains() reads the chain map — reader discipline: shared
            // lock (try_to_lock, IO thread never blocks). During the join
            // burst think() holds the exclusive lock most of the time, and
            // this callback fires on EVERY sharereply — the hottest of the
            // formerly-unlocked walks. Busy ⇒ park the continuation in the
            // best-share queue; the 2s advert timer / think()-IO-phase drain
            // re-checks under its own lock and resumes the backfill.
            const uint256 next = pool::download::oldest_parent(reply.m_items);
            if (!next.IsNull())
            {
                bool known = false;
                {
                    std::shared_lock<std::shared_mutex> lk(m_tracker_mutex,
                                                           std::try_to_lock);
                    if (!lk.owns_lock()) {
                        note_advert_busy();
                        park_best_advert(next, weak_peer);
                        return;
                    }
                    known = m_chain->contains(next);
                }
                if (!known)
                    request_or_park(weak_peer, next);
            }
        });
    return true;
}

core::share_gate::Inputs NodeImpl::share_gate_inputs()
{
    return m_share_gate.inputs(m_peer_count.load(std::memory_order_relaxed),
                               [this] { return best_share_hash(); });
}

core::share_gate::Inputs NodeImpl::share_gate_inputs(const TrackerReadGuard& held)
{
    return m_share_gate.inputs(m_peer_count.load(std::memory_order_relaxed),
                               [this, &held] { return best_share_hash(held); });
}

void NodeImpl::ask_waited_shares()
{
    m_share_gate.ask_again([this](const std::optional<NetService>& named_by, const uint256& hash) {
        peer_ptr peer;
        if (named_by) {
            const auto it = m_connections.find(*named_by);
            if (it == m_connections.end())
                return;
            peer = it->second;
        }
        // The gate counts its own failures; the cycle's fail gate is for
        // think()'s requests.
        m_download_gate.fail_count.erase(hash);
        download_shares(peer, hash);
    });
}

void NodeImpl::note_advert_busy()
{
    if (++m_advert_busy_deferrals % 100 == 1)
        LOG_INFO << "[Pool] best-share check parked (tracker busy): busy="
                 << m_advert_busy_deferrals << " queued=" << m_peer_best_adverts.size()
                 << " dropped=" << m_advert_cap_dropped
                 << " peer_gone=" << m_advert_peer_gone;
}

void NodeImpl::request_or_park(std::weak_ptr<peer_t> weak_peer, const uint256& hash, uint64_t seq)
{
    auto peer = weak_peer.lock();
    if (!peer) {
        ++m_advert_peer_gone;
        return;
    }
    // False: the stops build found the tracker busy and nothing was sent.
    if (!download_shares(peer, hash)) {
        note_advert_busy();
        park_best_advert(hash, std::move(weak_peer), seq);
    }
}

void NodeImpl::drain_peer_best_adverts()
{
    for (auto it = m_peer_best_adverts.begin(); it != m_peer_best_adverts.end(); ) {
        if (it->second.peer.expired()) {
            it = m_peer_best_adverts.erase(it);
            ++m_advert_peer_gone;
        } else {
            ++it;
        }
    }
    // No peers: keep the queue (p2pool: no peers, sleep and retry).
    if (m_peer_best_adverts.empty() || m_peers.empty())
        return;
    // contains() below reads the chain map — reader discipline: shared lock
    // (try_to_lock, IO thread never blocks), one for every entry, released
    // before any request or think(): download_shares() and run_think() take
    // their own locks. Busy ⇒ counted, every entry kept for the next drain.
    struct Retry {
        uint256 hash;
        std::weak_ptr<peer_t> peer;
        uint64_t seq;
    };
    std::vector<Retry> to_download;
    bool rethink = false;
    {
        std::shared_lock<std::shared_mutex> lk(m_tracker_mutex, std::try_to_lock);
        if (!lk.owns_lock()) {
            note_advert_busy();
            return;
        }
        for (const auto& [hash, parked] : m_peer_best_adverts)
        {
            if (m_chain->contains(hash))
            {
                // Known share: re-run think() to re-evaluate the best chain
                // with the peer's perspective (ltc node.cpp:328-334 —
                // critical after restart, when LevelDB-loaded shares carry a
                // stale election).
                rethink = true;
                continue;
            }
            to_download.push_back({hash, parked.peer, parked.seq});
        }
    }
    m_peer_best_adverts.clear();
    // The requests go first: a think() started below takes the tracker on
    // the compute thread, and their stops builds would find it busy.
    // A re-park (the stops build found the tracker busy) keeps its age.
    for (auto& r : to_download)
        request_or_park(std::move(r.peer), r.hash, r.seq);
    // #854 (was a TODO here): when drain_peer_best_adverts runs FROM the
    // think() IO-phase, m_think_running is still true, so this run_think()
    // cannot start a cycle. It is no longer a no-op — acquire_think_slot()
    // records the request in m_rethink_pending and the owning cycle re-posts
    // run_think() when it releases, so the re-election is guaranteed rather
    // than left to the next 2 s advert-timer tick.
    if (rethink)
        run_think();
}

void NodeImpl::start_outbound_connections()
{
    if (!m_context)
        return;  // rig-free (KAT/standalone) node

    // ── have_tx / losing_tx delta sweep ──────────────────────────────────
    // Started before the outbound-dialing early-return below: a node with
    // outbound dialing disabled still accepts inbound peers and must still
    // advertise its tx pool to them. Advert-only, no consensus state.
    m_tx_advert_timer = std::make_unique<core::Timer>(m_context, true);
    m_tx_advert_timer->start(core::TX_ADVERT_INTERVAL_SECONDS,
                             [this]() { advertise_known_txs(); });

    // ── canonical addr-discovery sweep (p2p.py:794-799) ──────────────────
    // Also started before the dialing early-return: an inbound-only node needs to
    // learn addresses. Self-limiting — getaddrs_sweep() is a no-op once the
    // AddrStore reaches PREFERRED_ADDR_STORAGE (1000) or while we have no peers.
    m_getaddrs_timer = std::make_unique<core::Timer>(m_context, true);
    m_getaddrs_timer->start(20, [this]() { getaddrs_sweep(); });

    // Advert-drain pump: handle_version (inline, link-free for the KAT
    // targets) only QUEUES a peer's advertised best share; this timer is the
    // node.cpp-side consumer that turns the queue into sharereq dispatches.
    // 2s bounds the join latency; the check is O(1) when the queue is empty.
    m_advert_timer = std::make_unique<core::Timer>(m_context, true);
    m_advert_timer->start(2, [this]() {
        drain_peer_best_adverts();
        // Deferred-mint backstop: a solve deferred while the tracker was held
        // by something with no IO epilogue (a shared reader on another thread),
        // or left behind by an epilogue that threw.
        run_deferred_mint_drain();
        // IO thread: keep the display peer-info snapshot's uptimes fresh
        // (peer add/remove refresh it on membership change; this ticks it so
        // the dashboard card's uptime advances between events). Cheap — a few
        // peers — and it is the reader-safe alternative to the HTTP thread
        // ever touching m_peers directly.
        publish_peer_info_snapshot();
    });

    if (m_target_outbound_peers == 0)
    {
        LOG_INFO << "[Pool] Outbound peer dialing disabled (target=0)";
        return;
    }

    try_connect_peers();  // initial burst (--addnode/--connect seeds)
    // An empty share store waits for the first of these peers (pool::StartHold):
    // a dial takes the connect timeout at most, a silent link the handshake
    // timeout.
    m_share_gate.first_round(m_pending_outbound,
                             core::DIAL_CONNECT_TIMEOUT + std::chrono::seconds(NEW_PEER_TIMEOUT_TIME));

    // Periodic maintenance — top up outbound peers every 30 seconds.
    m_connect_timer = std::make_unique<core::Timer>(m_context, true);
    m_connect_timer->start(30, [this]() { try_connect_peers(); });
}

// One outbound dial-maintenance pass (btc/ltc node.cpp:1289-1327 port). Runs
// on the IO thread: once from start_outbound_connections() and then on every
// 30 s m_connect_timer tick. An address stays in m_pending_outbound from the
// dial until the dial resolves: connected() on success, error() /
// close_connection() once a socket existed, connect_failed() when it never did
// (#1835: without that last one a refused dial was never retried). A member
// (not a lambda) so the dial pass can be driven directly by a KAT.
void NodeImpl::try_connect_peers()
{
    const size_t outbound = m_outbound_addrs.size();
    if (outbound >= m_target_outbound_peers || m_connections.size() >= m_max_peers)
        return;

    // --connect: dial the configured set and nothing else. Without this branch
    // the pass below drew from the whole AddrStore, which addr gossip fills, so
    // a "connect-only" node dialed every peer its one peer told it about.
    if (!m_connect_only.empty())
    {
        for (const auto& addr : m_connect_only)
        {
            if (m_connections.size() >= m_max_peers)
                break;
            if (m_connections.contains(addr) || m_pending_outbound.contains(addr)
                || is_banned(addr))
                continue;
            LOG_INFO << "[Pool] Dialing outbound peer " << addr.to_string() << " (--connect)";
            m_pending_outbound.insert(addr);
            core::Client::connect(addr);
        }
        return;
    }

    size_t needed = m_target_outbound_peers - outbound;
    // Ask for a few extra in case some are already connected.
    for (auto& ap : get_good_peers(needed + 4))
    {
        if (needed == 0)
            break;
        // Skip if already connected, already dialing, or banned.
        if (m_connections.contains(ap.addr) || m_pending_outbound.contains(ap.addr)
            || is_banned(ap.addr))
            continue;
        LOG_INFO << "[Pool] Dialing outbound peer " << ap.addr.to_string();
        m_pending_outbound.insert(ap.addr);
        core::Client::connect(ap.addr);
        --needed;
    }
}

// ════════════════════════════════════════════════════════════════════════════
// clean_tracker — btc node.cpp:1878-2173 port (p2pool node.py:355-402:
// stale-head eating + tail dropping). Runs think + prune on the compute
// thread under the exclusive lock — chain modifications MUST NOT happen
// concurrently with think() or IO-thread reads. Scheduled by the run loop's
// periodic tick; without it the raw chain grows unbounded past
// 2*CHAIN_LENGTH+10.
// ════════════════════════════════════════════════════════════════════════════

void NodeImpl::clean_tracker()
{
    // Prevent concurrent clean_tracker (timer re-entry safety).
    if (m_clean_running.exchange(true))
        return;

    if (!m_context) {
        m_clean_running.store(false);
        return;   // rig-free (KAT/standalone) node
    }

    // Take the think slot, which also blocks run_think() re-entry for the
    // duration of the clean. #854: acquire_clean_slot() is a compare_exchange,
    // closing the load()-then-store() check-then-act window this prologue used
    // to carry as a TODO — the guard is now symmetric with the m_clean_running
    // exchange() above. A failure records NO pending re-think: the think cycle
    // that won the slot performs the same election clean's Step 1 would, and
    // the periodic timer retries the prune shortly.
    if (!dash::think::acquire_clean_slot(m_think_running)) {
        m_clean_running.store(false);
        return;
    }
    // #857: a throwing post() below releases both the slot and
    // m_clean_running instead of denying every later think and clean.
    dash::think::ThinkSlotGuard slot(m_think_running, m_rethink_pending,
                                     &m_clean_running);

    // Post the entire body to the compute thread: chain modifications happen
    // under the exclusive lock, never concurrent with think() or IO reads.
    boost::asio::post(m_think_pool, [this]() {
      m_compute_thread_id.store(std::this_thread::get_id(), std::memory_order_relaxed);

      bool clean_best_changed = false;
      bool bootstrap = false;
      try {
        std::unique_lock lock(m_tracker_mutex);  // exclusive

        // #854: the tip AS THE CLEAN CYCLE FOUND IT. clean_best_changed is
        // decided against this, not against the value Step 1 has already
        // written — otherwise an election absorbed by Step 1 (the case a mint
        // landing during a think IO-phase produces) makes Step 4's comparison
        // trivially false and no work is pushed to the rigs. Read under the
        // exclusive lock, on the compute thread, before either think() runs.
        const uint256 best_at_entry = m_best_share_hash;

        auto block_rel_height = m_block_rel_height_fn
            ? m_block_rel_height_fn
            : std::function<int32_t(uint256)>([](uint256) -> int32_t { return 0; });

        // Step 1: run think() inline (already holds the lock).
        {
            bootstrap = m_tracker.verified.size() == 0;
            // Restart-reorg hint (same detector as run_think). Recomputed here so
            // the Step-2/Step-3 GC exemptions below act on a current view, and so
            // Step-1 think() also advances the converging challenger.
            constexpr int SUPERSEDE_VERIFY_BUDGET = 400;
            m_supersede_hint = bootstrap
                ? dash::SupersedeHint{}
                : gate_supersede_convergence(
                      m_tracker.compute_supersede_hint(m_best_share_hash, SUPERSEDE_VERIFY_BUDGET));
            auto result = m_tracker.think(block_rel_height,
                                          /*previous_block=*/uint256(),
                                          /*bits=*/0, bootstrap, m_supersede_hint);
            m_last_top5_heads = std::move(result.top5_heads);
            if (!result.best.IsNull()) {
                m_best_share_hash = result.best;
                apply_min_protocol_ratchet();  // v36 accept-floor ratchet (dgb node.cpp:1905 parallel)
            }
            flush_verified_to_leveldb();
        }

        const auto now_sec = static_cast<int64_t>(std::time(nullptr));
        const auto CL = static_cast<int32_t>(SharechainConfig::chain_length());

        // Step 2: eat stale heads (p2pool node.py:358-378). Three guards
        // protect useful heads: top-5 scored, seen <300s ago, unverified
        // heads whose tail has recent (<120s) child activity.
        if (!m_last_top5_heads.empty())  // p2pool node.py:359: if decorated_heads:
        {
            std::set<uint256> top5_set(m_last_top5_heads.begin(), m_last_top5_heads.end());

            for (int iter = 0; iter < 1000; ++iter)
            {
                std::vector<uint256> to_remove;
                auto heads_copy = m_tracker.chain.get_heads();
                for (auto& [head_hash, tail_hash] : heads_copy)
                {
                    if (!m_tracker.chain.contains(head_hash)) continue;
                    if (top5_set.count(head_hash)) continue;             // guard 1
                    // Guard 1b (restart-reorg): keep the converging challenger
                    // segment. Its verified height is below CHAIN_LENGTH so it is
                    // never in the top-5; without this exemption its partial
                    // verification would be eaten every clean and restarted forever
                    // — the stuck-on-persisted-head latch in a different guise.
                    // Matched by segment id (the shared missing-parent).
                    if (m_supersede_hint.active) {
                        try {
                            if (m_tracker.chain.contains(head_hash) &&
                                m_tracker.chain.get_last(head_hash) == m_supersede_hint.target_segment_last)
                                continue;
                        } catch (...) {}
                    }
                    auto* idx = m_tracker.chain.get_index(head_hash);
                    if (!idx || idx->time_seen > now_sec - 300) continue; // guard 2
                    if (!m_tracker.verified.contains(head_hash))          // guard 3
                    {
                        auto& rev = m_tracker.chain.get_reverse();
                        auto rev_it = rev.find(tail_hash);
                        if (rev_it != rev.end() && !rev_it->second.empty())
                        {
                            int64_t max_child_ts = 0;
                            for (const auto& child : rev_it->second)
                            {
                                auto* cidx = m_tracker.chain.get_index(child);
                                if (cidx && cidx->time_seen > max_child_ts)
                                    max_child_ts = cidx->time_seen;
                            }
                            if (max_child_ts > now_sec - 120) continue;
                        }
                    }
                    to_remove.push_back(head_hash);
                }

                if (to_remove.empty()) break;

                for (const auto& h : to_remove)
                {
                    try {
                        if (m_tracker.verified.contains(h))
                            m_tracker.verified.remove(h, /*owns_data=*/false);
                        if (m_tracker.chain.contains(h))
                            m_tracker.chain.remove(h);
                    } catch (...) {}
                }
            }
        }

        // Step 3: drop tails — remove ALL children of tails whose every head
        // is at least 2*CHAIN_LENGTH+10 high (p2pool node.py:382-398; only
        // shares far beyond the PPLNS window are removed). At most
        // clean_drop_tails_effective_cap() per pass: a removal costs milliseconds on a
        // full tracker and this runs under the exclusive lock, so a large
        // backlog (hundreds of shares after a supersede flip) drains over the
        // next clean ticks instead of in one multi-second hold
        // (clean_drop_tails.hpp).
        {
            // Restart-reorg: never drop the tail of the converging challenger
            // segment while the supersede hint is active. The exemption lifts
            // once the hint deactivates. Matched by segment id: the tail key
            // is the segment's missing parent (supersede_exempts_tail).
            auto exempt_tail = [this](const uint256& tail_hash) -> bool {
                return dash::supersede_exempts_tail(m_supersede_hint, tail_hash);
            };
            // 512 per pass while the head-height cache is on, 32 once the
            // safety net has switched it off (clean_drop_tails_effective_cap).
            const int cap = dash::clean_drop_tails_effective_cap();
            const bool cache_on = !dash::drop_tails_height_cache_disabled().load();
            const auto dt = dash::drop_tails(m_tracker, 2 * CL + 10, cap, exempt_tail);
            if (dt.cache_mismatch)
                LOG_ERROR << "[clean-drop-tails] HEAD-HEIGHT CACHE MISMATCH after dropping "
                          << dt.dropped << " shares — the tails/heads invariant drop_tails relies on"
                             " is broken; height caching is now OFF for this process (please report)";
            if (dt.dropped > 0)
                LOG_INFO << "[clean-drop-tails] dropped " << dt.dropped << " shares"
                         << (dt.capped ? " (per-pass cap reached; any rest next tick)" : "")
                         << " cap=" << cap << " height_cache=" << (cache_on ? "on" : "off")
                         << " chain_size=" << m_tracker.chain.size()
                         << " heads=" << m_tracker.chain.get_heads().size();
        }

        // Step 4: re-score after pruning (inline, still holding the lock).
        {
            // Restart-reorg: re-detect after pruning and pass the hint so the
            // re-score also advances/flips onto the challenger.
            constexpr int SUPERSEDE_VERIFY_BUDGET = 400;
            m_supersede_hint = bootstrap
                ? dash::SupersedeHint{}
                : gate_supersede_convergence(
                      m_tracker.compute_supersede_hint(m_best_share_hash, SUPERSEDE_VERIFY_BUDGET));
            auto result = m_tracker.think(block_rel_height,
                                          /*previous_block=*/uint256(),
                                          /*bits=*/0, bootstrap, m_supersede_hint);
            m_last_top5_heads = std::move(result.top5_heads);
            if (!result.best.IsNull()) {
                m_best_share_hash = result.best;
                apply_min_protocol_ratchet();  // v36 accept-floor ratchet (dgb node.cpp:2077 parallel)
            }
            // #854: decide across BOTH thinks — entry tip vs exit tip. Placed
            // outside the IsNull() guard on purpose: if Step 1 elected a new
            // tip and Step 4's think returns nothing (e.g. everything it would
            // have scored was just pruned), m_best_share_hash still carries
            // Step 1's election and that IS a tip change the rigs must see.
            clean_best_changed =
                dash::think::clean_cycle_best_changed(best_at_entry, m_best_share_hash);
            publish_snapshot();
            m_share_gate.examined(result.desired,
                                  /*complete=*/!m_tracker.m_think_needs_continue
                                      && !m_tracker.m_think_walk_needs_continue,
                                  m_tracker.chain);
            flush_verified_to_leveldb();
        }

        // Step 5: flush pruned shares from LevelDB (p2pool main.py:269-270).
        if (!m_removal_flush_buf.empty() && m_storage && m_storage->is_available())
        {
            auto count = m_removal_flush_buf.size();
            if (m_storage->remove_shares_batch(m_removal_flush_buf))
                LOG_INFO << "[clean-leveldb] removed " << count << " pruned shares from LevelDB";
            else
                LOG_WARNING << "[clean-leveldb] batch remove failed, count=" << count;
            m_removal_flush_buf.clear();
        }
      } catch (const std::exception& e) {
        LOG_ERROR << "[CLEAN] failed on compute thread: " << e.what();
      } catch (...) {
        LOG_ERROR << "[CLEAN] failed on compute thread: unknown error";
      }
      // Lock released — IO-phase: work refresh + drain, no lock held.
      boost::asio::post(*m_context, [this, clean_best_changed]() {
        // #857: owns the committed slot and m_clean_running; released once,
        // below or on scope exit.
        dash::think::ThinkSlotGuard io_slot(m_think_running, m_rethink_pending,
                                            &m_clean_running);
        try {
            if (clean_best_changed) {
                LOG_INFO << "[CLEAN] IO-phase: work refresh (best changed)";
                // Same single fan-out every other tip-change leg uses: the
                // binding in main_dash.cpp calls dash::stratum::
                // fire_share_tip_refresh (bump -> notify_all -> dashboard).
                // No second notify call-site with its own logic.
                if (m_on_best_share_changed)
                    m_on_best_share_changed();
                broadcast_share(m_best_share_hash);  // re-announce new head
            }
            run_deferred_mint_drain();   // same order and slot rule as run_think's epilogue
            drain_pending_adds();
            // #1948: peer-learned known txs past their byte budget that no
            // peer or template holds any more leave here too, not only on
            // the next remember_tx. IO thread, like every m_known_txs writer.
            shrink_peer_known_txs();
        } catch (const std::exception& e) {
            LOG_ERROR << "[CLEAN] IO phase failed: " << e.what();
        } catch (...) {
            LOG_ERROR << "[CLEAN] IO phase failed: unknown error";
        }
        // #854: the clean cycle holds the think slot too, so run_think()
        // requests that arrived during it (a mint, a peer best-advert) were
        // queued rather than dropped — serve them now.
        const bool rethink_owed = io_slot.release();   // slot, then m_clean_running
        if (rethink_owed)
            boost::asio::post(*m_context, [this]() { run_think(); });
      });
    });
    slot.commit();   // the clean cycle's IO-phase now owns the slot
}

uint256 NodeImpl::best_share_hash()
{
    // The election walks verified.get_heads()/get_work() — chain-container
    // reads the compute thread's think() mutates (verified.add during the
    // bootstrap verify, chain.remove of bads) under the exclusive lock.
    // Callers here are the IO thread (work refresh, mint) AND the WebServer
    // HTTP thread (set_best_share_hash_fn / pool-hashrate fn), so an unlocked
    // walk races the rehash → the join-burst GP fault. Reader discipline
    // (m_tracker_mutex contract, node.hpp): shared_lock(try_to_lock), never
    // block; busy ⇒ the last published election (lock-free snapshot) — the
    // stable tip current jobs are already built on.
    // has_peers via the atomic mirror — m_peers itself is IO-thread-owned
    // and NOT covered by m_tracker_mutex, so touching the map here (HTTP /
    // compute thread) would race handle_version's insert (TSAN-captured).
    const bool has_peers = m_peer_count.load(std::memory_order_relaxed) > 0;
    if (is_compute_thread())    // exclusive lock already held
        return dash::mint::elect_best_share(m_tracker, m_best_share_hash,
                                            has_peers);
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock())
        return published_work_share(has_peers);
    return dash::mint::elect_best_share(m_tracker, m_best_share_hash, has_peers);
}

uint256 NodeImpl::verified_best_locked()
{
    return dash::mint::elect_best_share(m_tracker, m_best_share_hash, /*has_peers=*/true);
}

uint256 NodeImpl::best_share_hash(const TrackerReadGuard& held)
{
    // The caller's guard covers the walk: no lock is taken here.
    assert(!is_compute_thread() &&
           "best_share_hash(guard) is for IO-side guards; the compute thread "
           "reads the tracker directly");
    const bool has_peers = m_peer_count.load(std::memory_order_relaxed) > 0;
    if (!held)
        return published_work_share(has_peers);
    return dash::mint::elect_best_share(m_tracker, m_best_share_hash, has_peers);
}

void NodeImpl::broadcast_share(const uint256& share_hash)
{
    if (share_hash.IsNull())
        return;
    // try_to_lock: never block the IO thread on the compute thread's exclusive
    // lock — a deferred broadcast is picked up by the next think cycle.
    std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        static int defer_log = 0;
        if (defer_log++ % 50 == 0)
            LOG_INFO << "[broadcast_share] tracker busy — deferring "
                     << share_hash.GetHex().substr(0, 16);
        return;
    }

    if (!m_chain->contains(share_hash))
        return;

    // Walk back up to 5 shares, collecting the not-yet-broadcast ones. code
    // review F2: do NOT mark them shared here — the tx-completeness gate in
    // send_shares can skip a share for ALL peers (unbacked now, or zero peers),
    // and marking before the send would leave a skipped chain TIP permanently
    // "already shared" and never re-pushed → silent PPLNS-credit loss. We mark
    // only what actually reached >= 1 peer, below.
    std::vector<uint256> to_send;
    int32_t height = m_chain->get_height(share_hash);
    int32_t walk = std::min(height, 5);
    for (auto [hash, data] : m_chain->get_chain(share_hash, walk)) {
        if (m_shared_share_hashes.count(hash))
            break;
        to_send.push_back(hash);
    }
    if (to_send.empty())
        return;

    std::set<uint256> actually_sent;
    for (auto& [nonce, peer] : m_peers) {
        auto sent = send_shares(peer, to_send);
        actually_sent.insert(sent.begin(), sent.end());
    }
    // Mark ONLY shares that reached a peer; anything skipped for every peer (or
    // with no peers connected) stays un-marked and is retried on the next
    // broadcast — once its txs are retained or a peer appears.
    for (const auto& h : actually_sent)
        m_shared_share_hashes.insert(h);
}

// #950: canonical's per-entry remembered-tx charge, 100 + packed_size(tx)
// (sender p2p.py:259/:261/:267/:379, receiver :469/:485) is
// dash::remembered_tx_size (remembered_txs.hpp). The standing set, the
// send_shares bracket and the remember_tx receivers all use it, so both ends
// of a link bill exactly the same bytes.

std::vector<uint256> NodeImpl::send_shares(peer_ptr peer,
                                           const std::vector<uint256>& share_hashes)
{
    // Caller (broadcast_share) already holds a shared tracker lock; this
    // method only READS chain + m_known_txs and writes to the peer socket.
    // Returns the hashes of the shares actually SENT to this peer (F2): the
    // caller marks only those as broadcast, so a share skipped for all peers is
    // retried rather than silently withheld.
    std::vector<ShareType> shares;
    for (const auto& hash : share_hashes) {
        if (!m_chain->contains(hash))
            continue;
        for (auto [h, data] : m_chain->get_chain(hash, 1)) {
            shares.push_back(data.share);
            break;
        }
    }
    if (shares.empty())
        return {};

    // ── Tx-completeness gate (canonical p2pool p2p.py:404 parity) ───────────
    // A v13+ share references its new transactions by hash
    // (new_transaction_hashes); a canonical peer that cannot resolve those txs
    // DISCONNECTS us with "referenced unknown transaction" (p2p.py:403-404,
    // handle_shares / handle_remember_tx). We re-announce the best chain's head
    // and up to 5 ancestors (ROOT-2 re-announce, broadcast_share), and shares
    // pulled via sharereply arrive WITHOUT their txs (the reply carries no tx
    // bytes), so their tx bytes are absent from m_known_txs. Sending such a
    // share unbacked is exactly what makes the public canonical seeds drop the
    // connection ~300ms after handshake — the isolation root cause.
    //
    // So only broadcast a share when we HOLD the bytes of EVERY referenced new
    // tx (m_known_txs), so remember_tx below can always forward them. code
    // review F3: gating on m_remote_txs (the peer's have_tx advert) alone is
    // weaker than canonical — that advert can be stale (the peer may have dropped
    // the tx), and sending hash-only for a tx the peer no longer holds is exactly
    // the disconnect. Requiring the bytes is the canonical invariant
    // (sendShares broadcasts only txs in known_txs); m_remote_txs is used ONLY
    // below to choose hash-vs-bytes encoding. Skipping the rest costs no
    // propagation — a downloaded share is by definition already on the network we
    // fetched it from, and our own minted shares are backable by construction
    // (add_local_share declines a solve whose txs are not retained).
    {
        std::vector<ShareType> sendable;
        sendable.reserve(shares.size());
        size_t skipped_incomplete = 0;
        for (auto& share : shares) {
            bool backable = true;
            share.invoke([&](auto* obj) {
                backable = dash::all_txs_backable(obj->m_new_transaction_hashes,
                                                  m_known_txs);
            });
            if (backable)
                sendable.push_back(std::move(share));
            else
                ++skipped_incomplete;
        }
        if (skipped_incomplete > 0) {
            static int skip_log = 0;
            if (skip_log++ % 20 == 0)
                LOG_INFO << "[send_shares] skipped " << skipped_incomplete
                         << " share(s) whose new-tx bytes we do not hold "
                            "(downloaded via sharereply / template-evicted) to "
                         << peer->addr().to_string()
                         << " — avoids canonical 'unknown transaction' disconnect";
        }
        if (sendable.empty())
            return {};
        shares.swap(sendable);
    }

    // ── Peer-identity gate (Dash Core v24 version 2 asset unlocks) ──────────
    // A share whose new-transaction list names a version 2 asset unlock by its
    // stable txid is not pushed to a peer whose subversion does not start with
    // "c2pool"; that peer fetches it by sharereq. c2pool peers get every
    // share. See tx_wire_identity.hpp.
    if (dash::peer_keys_txs_by_instance_hash(peer->m_other_subversion)) {
        std::vector<ShareType> resolvable;
        resolvable.reserve(shares.size());
        size_t withheld = 0;
        for (auto& share : shares) {
            bool ok = true;
            share.invoke([&](auto* obj) {
                ok = dash::instance_keyed_peer_resolves_all(obj->m_new_transaction_hashes,
                                                            m_known_txs);
            });
            if (ok)
                resolvable.push_back(std::move(share));
            else
                ++withheld;
        }
        if (withheld > 0) {
            static int withhold_log = 0;
            if (withhold_log++ % 20 == 0)
                LOG_INFO << "[send_shares] withheld " << withheld
                         << " share(s) listing a version 2 asset unlock by its "
                            "stable txid from " << peer->addr().to_string()
                         << " (that peer keys txs by instance hash; it pulls "
                            "the share by sharereq)";
        }
        if (resolvable.empty())
            return {};
        shares.swap(resolvable);
    }

    // Forward the txs the peer needs BEFORE the shares (p2pool remember_tx
    // protocol) — a share referencing unknown txs makes the receiving oracle
    // node drop the connection. A tx already in this peer's STANDING set is
    // left out, as canonical leaves out mining_txs (p2p.py:377): the peer
    // holds it already, a second remember disconnects us (p2p.py:474-477) and
    // the closing forget_tx would erase the seed (#950).
    std::set<uint256> needed_txs;
    for (auto& share : shares) {
        share.invoke([&](auto* obj) {
            for (const auto& th : obj->m_new_transaction_hashes) {
                if (!peer->m_remote_txs.count(th) && !peer->m_remembered_txs.count(th)
                    && !peer->m_standing_remembered.count(th))
                    needed_txs.insert(th);
            }
        });
    }
    // #950 F1: resolve the bracket and bill it as the peer will (canonical
    // hashes_to_send, p2p.py:377: only txs we hold). `bracketed` is exactly what
    // remember_tx carries, so the closing forget_tx can never name a hash the
    // peer does not hold (KeyError, p2p.py:495).
    std::vector<uint256> known_hashes;
    std::vector<coin::MutableTransaction> full_txs;
    std::vector<uint256> bracketed;
    std::size_t bracket_size = 0;
    {
        size_t missing = 0;
        for (const auto& th : needed_txs) {
            auto it = m_known_txs.find(th);
            if (it == m_known_txs.end()) {
                ++missing;
                continue;
            }
            bracket_size += remembered_tx_size(it->second);
            bracketed.push_back(th);
            if (peer->m_remote_txs.count(th))
                known_hashes.push_back(th);
            else
                full_txs.emplace_back(it->second);
        }
        if (missing > 0)
            LOG_WARNING << "[send_shares] " << missing << " referenced tx(s) not in "
                           "m_known_txs — peer may drop these shares "
                           "(register_template_txs gap?)";
    }

    // #950 F1: remote cap. The peer already counts its standing set for us
    // (m_remote_remembered_size); the bracket rides on top of it. The standing
    // set stays below MAX_STANDING_REMEMBERED_SIZE, so a bracket of up to
    // STANDING_BRACKET_HEADROOM bytes always passes this check. Canonical
    // sendShares refuses the whole batch when the sum would pass the cap
    // (p2p.py:379-381, `>`), but its receiver raises at `>=` (p2p.py:488), so a
    // bracket landing EXACTLY on the cap is refused here too. Refused means
    // nothing reaches this peer and no share is reported sent, so the caller
    // leaves it un-marked. No running total is kept for the bracket: it is
    // opened and closed in this one call (remember -> shares -> forget, in
    // order on one write queue), so the peer is back at m_remote_remembered_size
    // before any other writer runs; only its peak can trip the cap.
    if (bracket_size > 0 &&
        peer->m_remote_remembered_size + bracket_size >= MAX_REMEMBERED_TXS_SIZE) {
        static int cap_log = 0;
        if (cap_log++ % 20 == 0)
            LOG_WARNING << "[send_shares] refused " << shares.size() << " share(s) to "
                        << peer->addr().to_string() << ": bracket of " << bracketed.size()
                        << " tx(s) / " << bracket_size << " B on top of the peer's "
                        << peer->m_remote_remembered_size << " B standing would reach its "
                        << MAX_REMEMBERED_TXS_SIZE << " B cap (canonical p2p.py:380/:488)";
        return {};
    }

    if (!known_hashes.empty() || !full_txs.empty()) {
        auto rtx_msg = message_remember_tx::make_raw(known_hashes, full_txs);
        peer->write(std::move(rtx_msg));
    }

    // Pack and send via the message_shares wire codec (round-trip pinned by
    // the mint-runloop KATs, so a re-serialized share is byte-identical).
    std::vector<chain::RawShare> rshares;
    rshares.reserve(shares.size());
    for (auto& share : shares)
        rshares.emplace_back(share.version(), pack(share));
    auto shares_msg = message_shares::make_raw(rshares);
    peer->write(std::move(shares_msg));

    if (!bracketed.empty()) {
        auto ftx_msg = message_forget_tx::make_raw(bracketed);
        peer->write(std::move(ftx_msg));
    }

    LOG_INFO << "[Pool] Sent " << shares.size() << " share(s) (+"
             << bracketed.size() << " tx refs) to " << peer->addr().to_string();

    // F2: report exactly which shares reached this peer so the caller marks only
    // those broadcast (a share skipped for all peers stays un-marked → retried).
    std::vector<uint256> sent;
    sent.reserve(shares.size());
    for (auto& share : shares)
        sent.push_back(share.hash());
    return sent;
}

uint256 NodeImpl::add_local_share(ShareType share, bool block_winning)
{
    const auto r = add_local_share_ex(share, block_winning, /*think_after=*/true);
    if (r.status == LocalAddStatus::busy) {
        if (block_winning)
            record_block_share_forfeit(share.hash());
        else
            LOG_WARNING << "[MINT] tracker busy — local share "
                        << share.hash().GetHex().substr(0, 16) << " declined (retry on next solve)";
    }
    return r.hash;
}

void NodeImpl::record_block_share_forfeit(const uint256& hash, const char* queue_reason)
{
    // LOUD + COUNTED. A silent drop is precisely the defect; this is the only
    // remaining way a won block can go unseen, and it must be impossible to
    // miss in a log or a dashboard.
    m_block_share_lock_forfeits.fetch_add(1, std::memory_order_relaxed);
    if (queue_reason) {
        LOG_ERROR << "[MINT-BLOCK] FORFEIT — BLOCK-WINNING share "
                  << hash.GetHex().substr(0, 16)
                  << " lost from the deferred-mint queue (" << queue_reason
                  << "). The block itself was already submitted, but no p2pool "
                     "peer will see it and its PPLNS weight is lost. forfeits="
                  << m_block_share_lock_forfeits.load(std::memory_order_relaxed);
        return;
    }
    LOG_ERROR << "[MINT-BLOCK] FORFEIT — tracker still busy after "
              << tracker_acquire::BLOCK_SHARE_LOCK_BUDGET.count()
              << "ms; BLOCK-WINNING share "
              << hash.GetHex().substr(0, 16)
              << " NOT minted. The block itself was already "
                 "submitted, but no p2pool peer will see it and its "
                 "PPLNS weight is lost. forfeits="
              << m_block_share_lock_forfeits.load(std::memory_order_relaxed);
}

NodeImpl::LocalAddResult NodeImpl::add_local_share_ex(ShareType share, bool block_winning,
                                                      bool think_after)
{
    const uint256 hash = share.hash();
    if (hash.IsNull())
        return {uint256::ZERO, LocalAddStatus::null_hash};

    {
        // Exclusive tracker lock.
        //
        // ORDINARY SHARE (block_winning == false) — UNCHANGED. Non-blocking
        // (architectural rule, node.hpp): if the compute thread is mid-think,
        // DECLINE the mint (fail-closed) — the miner keeps the pseudoshare
        // credit, the next solve mints. That trade is correct and stays exactly
        // as it was; tracker_acquire::exclusive() with Urgency::Opportunistic is
        // literally the same single `try_to_lock`.
        //
        // BLOCK-WINNING SHARE (#889) — BOUNDED WAIT. There is no next solve: the
        // block is found once, so a decline here permanently forfeits the
        // highest-work share this node will ever produce. Worse, it is not only
        // OUR share weight. p2pool nodes detect a pool block by watching for a
        // SHARE with pow_hash <= header bits target (p2pool/node.py:145-147), so
        // a block-winning share that never enters the sharechain is a block NO
        // peer — not even our own oracle — can ever record. A momentarily busy
        // tracker must not be allowed to do that.
        //
        // ⚠️ THE BLOCK IS ALREADY SUBMITTED BEFORE WE GET HERE. The won-block
        // arm in stratum/work_source.cpp dispatches the block via
        // submit_block_fn_ and only THEN calls the mint seam (#887/#888
        // ordering, with an ordering-witness KAT pinning it). So whatever this
        // wait costs, it can never delay, gate or endanger the block submit.
        //
        // #878/#881 GUARD: the compute thread already owns this mutex
        // exclusively, so it must never wait on it. is_compute_thread() degrades
        // the bounded path to a single try there. The live block-winning caller
        // (main_dash.cpp's mint lambda, reached from the stratum handler via
        // process_message -> handle_submit -> mining_submit) holds zero locks.
        const auto urgency = block_winning
            ? tracker_acquire::Urgency::BlockWinning
            : tracker_acquire::Urgency::Opportunistic;
        auto lock = tracker_acquire::exclusive(m_tracker_mutex, urgency,
                                               is_compute_thread());
        if (!lock.owns_lock()) {
            // Logged (and, for a block-winning share, COUNTED as a forfeit) by
            // the caller: add_local_share() keeps today's lines exactly; the
            // deferred-mint binding queues the solve and records a forfeit
            // only if the queued share is finally lost.
            return {uint256::ZERO, LocalAddStatus::busy};
        }
        if (m_chain->contains(hash)) {
            LOG_WARNING << "[MINT] duplicate local share " << hash.GetHex().substr(0, 16);
            return {uint256::ZERO, LocalAddStatus::duplicate};
        }

        // F1-sub (by-construction backability): DECLINE a solve whose template
        // txs are no longer retained in m_known_txs, rather than mint a share
        // send_shares would then have to withhold. FrozenJobRegistry
        // (mint_runloop.hpp) keeps a job up to 420 s after its LAST put, and every
        // re-put refreshes it, so a solve can arrive from a job far older than any
        // retention window here — no finite retention window is a provable bound,
        // so the only by-construction guarantee is to
        // fail closed here: every share we add is fully forwardable. The miner
        // keeps the pseudoshare credit; the next solve on a fresh job mints. The
        // deduped rolling template window (register_template_txs) keeps declines
        // rare — this fires only for genuinely stale solves past the window.
        {
            bool backable = true;
            share.invoke([&](auto* obj) {
                backable = dash::all_txs_backable(obj->m_new_transaction_hashes,
                                                  m_known_txs);
            });
            if (!backable) {
                // #889 scope note: this decline is NOT the lock hazard and is
                // deliberately NOT bypassed for a block-winning share — minting
                // a share whose txs we cannot serve would produce a share
                // send_shares must withhold, i.e. the same invisibility by a
                // different route. It is escalated to LOG_ERROR on the block
                // path only so the loss is never quiet.
                if (block_winning) {
                    LOG_ERROR << "[MINT-BLOCK] BLOCK-WINNING share "
                              << hash.GetHex().substr(0, 16)
                              << " references template tx(s) no longer retained "
                                 "— NOT minted (stale job past the retention "
                                 "window). The block itself was already "
                                 "submitted; this is a separate, non-lock "
                                 "forfeit — see register_template_txs retention.";
                } else {
                    LOG_WARNING << "[MINT] local share " << hash.GetHex().substr(0, 16)
                                << " references template tx(s) no longer retained — "
                                   "declined (stale job past retention window; retry "
                                   "on next solve)";
                }
                return {uint256::ZERO, LocalAddStatus::not_backable};
            }
        }

        m_tracker.add(share);
        // Local share: verify inline (p2pool: set_best_share → think verifies;
        // the inline attempt keeps the just-mint tip usable immediately).
        m_tracker.attempt_verify(hash);
        // The first verified share of a chain is the best share at once, also
        // for a reader that finds the tracker busy with the next think().
        if (m_tracker.verified.size() == 1 && m_tracker.verified.contains(hash)) {
            std::lock_guard<std::mutex> snap(m_snapshot_mutex);
            m_snapshot.best_share = m_snapshot.verified_best = hash;
        }

        if (m_storage && m_storage->is_available()) {
            std::vector<c2pool::storage::SharechainStorage::ShareBatchEntry> db_batch;
            collect_share_batch_entry(share, db_batch);
            m_storage->store_shares_batch(db_batch);
        }
    }

    // Lock released — relay + rescore (both take their own locks / post).
    // #854: this run_think() is the ONLY thing that promotes the share we just
    // minted to the tip and thereby pushes fresh work to the rigs. It used to
    // be dropped outright whenever it landed during a think/clean IO-phase
    // (IO thread, tracker lock already released, m_think_running still true) —
    // the residual missed-notify path. acquire_think_slot() now queues it.
    broadcast_share(hash);
    if (think_after)
        run_think();
    return {hash, LocalAddStatus::added};
}

void NodeImpl::learn_peer_tx(const uint256& hash, const coin::Transaction& tx, std::size_t charge)
{
    if (m_known_txs.contains(hash))
        return;
    m_known_txs.emplace(hash, tx);
    m_peer_known_txs.note(hash, charge);
    shrink_peer_known_txs();
}

// #950: standing remembered-set seed (canonical p2p.py:267-269). Declared in
// node.hpp. IO-thread only. Reads m_current_template, which is IO-confined and
// not tracker state, so unlike the #1167 seed this takes no tracker try-lock: a
// lost try-lock used to leave the peer unseeded (txpool == 0, the #950 symptom)
// with nothing to retry it.
void NodeImpl::send_standing_remember(const peer_ptr& peer)
{
    // Canonical p2p.py:269 sends tx_hashes=[] (all as bodies): at handshake we do
    // not yet know the peer's remote_tx_hashes.
    sync_standing_remembered(peer, /*bodies_only=*/true);
}

void NodeImpl::sync_standing_remembered(const peer_ptr& peer, bool bodies_only)
{
    if (!peer)
        return;
    auto& standing = peer->m_standing_remembered;

    // Leavers first (canonical p2p.py:257-259): every standing hash that is no
    // longer in the current template, refunding exactly the charge it was billed.
    std::vector<uint256> leavers;
    for (auto it = standing.begin(); it != standing.end();) {
        if (m_current_template_set.count(it->first)) {
            ++it;
            continue;
        }
        leavers.push_back(it->first);
        peer->m_remote_remembered_size -= std::min(peer->m_remote_remembered_size, it->second);
        it = standing.erase(it);
    }
    if (!leavers.empty())
        peer->write(message_forget_tx::make_raw(leavers));

    // Then arrivals, in template order (p2p.py:260-263). Diffing against the
    // peer's standing set, not the previous template, is what retries an arrival
    // skipped earlier for lack of room. Canonical asserts the cap (:262); we skip
    // the entry instead and keep going, and stop STANDING_BRACKET_HEADROOM short
    // of the cap, so the peer never reaches it (:488) and a send_shares bracket
    // always has room on top.
    std::vector<uint256> by_hash;
    std::vector<coin::MutableTransaction> bodies;
    std::size_t skipped = 0;
    // The share relay rule of tx_wire_identity.hpp holds for the standing set
    // too: a peer that keys txs by instance hash cannot hold a version 2 asset
    // unlock under its stable txid. It would store the body under the instance
    // hash, so this set would bill, and later forget_tx, an id the peer never
    // stored. Such a tx is not made standing for that peer; a share listing it
    // is withheld from the push and served by sharereq (send_shares).
    const bool instance_keyed = dash::peer_keys_txs_by_instance_hash(peer->m_other_subversion);
    for (const auto& [h, tx] : m_current_template) {
        if (standing.count(h))
            continue;
        if (instance_keyed && !dash::instance_keyed_peer_finds(h, tx))
            continue;
        const std::size_t charge = remembered_tx_size(tx);
        if (peer->m_remote_remembered_size + charge >= MAX_STANDING_REMEMBERED_SIZE) {
            ++skipped;
            continue;
        }
        peer->m_remote_remembered_size += charge;
        standing.emplace(h, charge);
        if (!bodies_only && peer->m_remote_txs.count(h))
            by_hash.push_back(h);
        else
            bodies.emplace_back(tx);
    }
    if (!by_hash.empty() || !bodies.empty())
        peer->write(dash::message_remember_tx::make_raw(by_hash, bodies));

    if (skipped > 0) {
        static int skip_log = 0;
        if (skip_log++ % 20 == 0)
            LOG_INFO << "[standing_remember] " << skipped << " template tx(s) not remembered to "
                     << peer->addr().to_string() << ": the peer's count ("
                     << peer->m_remote_remembered_size << " B) would reach the "
                     << MAX_STANDING_REMEMBERED_SIZE << " B standing limit ("
                     << MAX_REMEMBERED_TXS_SIZE << " B cap, p2p.py:488, minus "
                     << STANDING_BRACKET_HEADROOM << " B bracket headroom); retried next template";
    }
}

void NodeImpl::register_template_txs(const std::vector<coin::Transaction>& txs,
                                     const std::vector<uint256>& hashes)
{
    // THREAD-CONFINEMENT (enforced, not assumed): every m_known_txs mutator in
    // this lane runs ON the IO thread — the two remember_tx ingests
    // (protocol_actual.cpp:263 / protocol_legacy.cpp:299) are IO-thread by
    // construction, and so is this one (producer-job cache miss on the stratum
    // path, which shares the node's io_context). advertise_known_txs() reads the
    // map from the IO thread on exactly that basis, and the standing-set sync
    // below walks m_peers and writes to each peer. Any other caller (the compute
    // thread, a worker pool) would turn those into data races, so trip loudly in
    // debug builds rather than let it be discovered in production.
    assert(is_io_thread() && !is_compute_thread() &&
           "register_template_txs must run on the IO thread — "
           "m_known_txs and m_peers are IO-thread-confined (see advertise_known_txs)");

    if (txs.size() != hashes.size()) {
        LOG_WARNING << "[register_template_txs] size mismatch txs=" << txs.size()
                    << " hashes=" << hashes.size() << " — skipped";
        return;
    }
    // Retain a rolling window of the last RETAINED_TEMPLATE_TX_SETS DISTINCT
    // templates; a tx leaves m_known_txs only once it has fallen out of EVERY
    // retained set — so a share minted on any recent job (the miner may solve a
    // job whose template has since rotated) and a ROOT-2 re-announce a few
    // rotations later can still forward the referenced tx bytes via remember_tx.
    //
    // code review F1: register_template_txs is called per producer-job cache
    // MISS = per (prev_share_hash, payout_script) (main_dash.cpp:1539, key
    // :1450), NOT per template rotation. A ~50-payout-script cluster re-registers
    // the SAME template ~50 times on one tip, so pushing each unconditionally
    // would collapse the window to a single template. retain_template_txs()
    // dedups by TEMPLATE IDENTITY (the tx-hash set): a set already retained just
    // refreshes recency and consumes no slot, so the window holds N DISTINCT
    // templates (≈ minutes of stale-solve coverage), not N re-registrations.
    dash::retain_template_txs(m_recent_template_tx_sets, m_known_txs,
                              hashes, txs, RETAINED_TEMPLATE_TX_SETS);

    // #950 F1: template transition (canonical mining_txs_var.transitioned,
    // p2p.py:254-264). Identity is the tx-hash SET, the same key
    // retain_template_txs dedups on: the ~50 per-payout-script re-registrations
    // of one template, in any order, change nothing and send nothing.
    std::set<uint256> new_set(hashes.begin(), hashes.end());
    if (new_set == m_current_template_set)
        return;
    m_current_template.clear();
    m_current_template.reserve(hashes.size());
    for (std::size_t i = 0; i < hashes.size(); ++i)
        m_current_template.emplace_back(hashes[i], txs[i]);
    m_current_template_set = std::move(new_set);

    // m_peers is IO-thread-owned (handle_version insert / error() erase), and so
    // is this call (assert above), so plain iteration is safe.
    for (auto& entry : m_peers)
        sync_standing_remembered(entry.second, /*bodies_only=*/false);
}

} // namespace dash