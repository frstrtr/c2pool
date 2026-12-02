// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <memory>
#include <cassert>      // dial-lifetime arm assertion (fail loud, not SEGV)
#include <limits>       // std::numeric_limits (found-block RPC-fallback sentinel)

#include <boost/asio.hpp>

#include <btclibs/util/strencodings.h>          // HexStr

#include "rpc.hpp"
#include "p2p_node.hpp"
#include "node_interface.hpp"
#include "block_broadcast.hpp"

namespace bip110
{

namespace coin
{

using p2p::NodeP2P; 

template <typename ConfigType>
class Node : public bip110::interfaces::Node
{
    using config_t = ConfigType;

    boost::asio::io_context* m_context;
    config_t* m_config;

    std::unique_ptr<NodeRPC> m_rpc;
    // ROBUST dial-teardown UAF fix (successor to e527abfe): the coin-P2P node is
    // the DOMINANT crasher — start_p2p() frees the prior NodeP2P on every redial
    // while its own in-flight async_resolve completion is still queued, and the
    // completion then runs make_socket()'s dynamic_cast on the freed vtable →
    // SEGV (amplified ~40x by the 7fdf06ba6 getaddr dial-storm). It MUST be
    // shared_ptr-owned so core::Client can pin it with a strong ref for the dial
    // duration (set_lifetime below); a unique_ptr node leaves the guard a no-op.
    std::shared_ptr<NodeP2P<config_t>> m_p2p;
    bool m_request_mempool_on_connect{false};  // BIP 35 pull on (re)connect

    // Knots peer-discovery seams. start_p2p() rebuilds m_p2p on every (re)dial, so
    // these are stored on the Node and RE-APPLIED to each fresh NodeP2P — otherwise
    // getaddr/addr-ingest/scorer-feedback would only cover the very first peer.
    using AddrCallback =
        std::function<void(const std::vector<NetService>&, const NetService& /*source*/)>;
    using PeerLifecycleCallback = std::function<void(const NetService&)>;
    AddrCallback m_addr_cb;
    PeerLifecycleCallback m_on_peer_connected_cb;
    PeerLifecycleCallback m_on_peer_disconnected_cb;
    PeerLifecycleCallback m_on_dial_failed_cb;
    bool m_getaddr_discovery{false};
    // Self-address advertisement seams (Knots net.cpp GetLocalAddress / SeenLocal /
    // MaybeSendAddr + self-connect nonce). Stored on the Node and re-applied to each
    // fresh NodeP2P so self-advertise survives a start_p2p() redial.
    std::shared_ptr<p2p::LocalAddrTable>    m_local_addr;
    std::shared_ptr<p2p::SelfNonceRegistry> m_self_nonce;
    using AddrRelaySink =
        std::function<void(const std::vector<p2p::btc_addr_record_t>&, const NetService& /*source*/)>;
    AddrRelaySink m_addr_relay_sink;

    /// Re-apply the stored discovery seams to a freshly-created NodeP2P.
    void apply_p2p_discovery_seams(NodeP2P<config_t>* p2p)
    {
        if (!p2p) return;
        if (m_addr_cb)                 p2p->set_addr_callback(m_addr_cb);
        if (m_on_peer_connected_cb)    p2p->set_on_peer_connected(m_on_peer_connected_cb);
        if (m_on_peer_disconnected_cb) p2p->set_on_peer_disconnected(m_on_peer_disconnected_cb);
        if (m_on_dial_failed_cb)       p2p->set_on_dial_failed(m_on_dial_failed_cb);
        if (m_getaddr_discovery)       p2p->enable_getaddr_discovery();
        if (m_local_addr)              p2p->set_local_addr_table(m_local_addr);
        if (m_self_nonce)              p2p->set_self_nonce_registry(m_self_nonce);
        if (m_addr_relay_sink)         p2p->set_addr_relay_sink(m_addr_relay_sink);
    }

    void init_p2p()
    {
        if (m_p2p) m_p2p->stop();   // a replaced driver never dials again
        m_p2p = std::make_shared<NodeP2P<config_t>>(m_context, this, m_config);
        // Register the OWNING control block with core::Client BEFORE connect() so
        // every async resolve/connect pins the node with a strong ref. Robust
        // regardless of enable_shared_from_this enrollment.
        m_p2p->set_lifetime(m_p2p);
        assert(m_p2p->lifetime_armed() && "coin-P2P dial lifetime failed to arm");
        apply_p2p_discovery_seams(m_p2p.get());
        m_p2p->connect(m_config->coin()->m_p2p.address);
    }

    void init_rpc()
    {
        // m_thread_rpc = std::thread
        // (
        //     [&]
        //     {
        //         auto* rpc_context = new boost::asio::io_context();
        //         m_rpc = std::make_unique<NodeRPC>(rpc_context, this, m_config->m_testnet);
        //         m_rpc->connect(m_config->m_rpc.address, m_config->m_rpc.userpass);
        //         // for test:
        //         boost::asio::post(*rpc_context, [&]{
        //             auto res = m_rpc->getwork();
        //             std::cout << res.m_data.dump() << std::endl;
        //         });
        //         rpc_context->run();
        //     }
        // );

        m_rpc = std::make_unique<NodeRPC>(m_context, this, m_config->m_testnet);
        m_rpc->connect(m_config->m_rpc.address, m_config->m_rpc.userpass);

        // work
        work.set(m_rpc->getwork());
        // work.set(m_rpc->getwork());
    }

public:
    
    Node(auto* context, auto* config) : m_context(context), m_config(config) 
    {
    }

    void run()
    {
        // RPC
        init_rpc();
    }

    /// Start P2P connection to coin daemon for fast block relay.
    /// Call after run() when P2P address is configured.
    void start_p2p(const NetService& addr)
    {
        // Reassigning m_p2p frees the PRIOR NodeP2P. Its core::Client base may
        // still have an async_resolve/async_connect completion queued on the
        // io_context; because that handler captured a STRONG ref to the old node
        // (set_lifetime + strong-ref capture in core::Client), the old node stays
        // alive until the handler runs — make_socket()'s dynamic_cast can NEVER
        // touch freed memory. This is the exact race the addrman dial-storm hit.
        // Stopped first: that pending completion keeps the old driver alive,
        // and it must not dial again meanwhile.
        if (m_p2p) m_p2p->stop();
        m_p2p = std::make_shared<NodeP2P<config_t>>(m_context, this, m_config);
        m_p2p->set_lifetime(m_p2p);
        assert(m_p2p->lifetime_armed() && "coin-P2P dial lifetime failed to arm");
        if (m_request_mempool_on_connect)
            m_p2p->enable_mempool_request();
        apply_p2p_discovery_seams(m_p2p.get());
        m_p2p->connect(addr);
        LOG_INFO << "Coin P2P broadcaster connecting to " << addr.to_string();
    }

    // ── Knots peer-discovery seams (stored + re-applied on every start_p2p) ────
    /// Fork-filtered addr ingest sink (NODE_BLAKE2B survivors + gossip source).
    void set_addr_callback(AddrCallback cb)
    {
        m_addr_cb = std::move(cb);
        if (m_p2p) m_p2p->set_addr_callback(m_addr_cb);
    }
    /// handshake-complete -> notify_connected (addrman Good -> tried).
    void set_on_peer_connected(PeerLifecycleCallback cb)
    {
        m_on_peer_connected_cb = std::move(cb);
        if (m_p2p) m_p2p->set_on_peer_connected(m_on_peer_connected_cb);
    }
    /// disconnect -> notify_disconnected.
    void set_on_peer_disconnected(PeerLifecycleCallback cb)
    {
        m_on_peer_disconnected_cb = std::move(cb);
        if (m_p2p) m_p2p->set_on_peer_disconnected(m_on_peer_disconnected_cb);
    }
    /// pre-socket dial failure -> notify_dial_failed (#940 leg).
    void set_on_dial_failed(PeerLifecycleCallback cb)
    {
        m_on_dial_failed_cb = std::move(cb);
        if (m_p2p) m_p2p->set_on_dial_failed(m_on_dial_failed_cb);
    }
    /// Enable Knots getaddr-on-connect peer crawl for the coin-P2P arm.
    /// Self-address advertisement seams (forwarded to the inner NodeP2P and
    /// re-applied across redials). Shared with the inbound + fan-out arms.
    void set_local_addr_table(std::shared_ptr<p2p::LocalAddrTable> t)
    {
        m_local_addr = std::move(t);
        if (m_p2p) m_p2p->set_local_addr_table(m_local_addr);
    }
    void set_self_nonce_registry(std::shared_ptr<p2p::SelfNonceRegistry> r)
    {
        m_self_nonce = std::move(r);
        if (m_p2p) m_p2p->set_self_nonce_registry(m_self_nonce);
    }
    void set_addr_relay_sink(AddrRelaySink cb)
    {
        m_addr_relay_sink = std::move(cb);
        if (m_p2p) m_p2p->set_addr_relay_sink(m_addr_relay_sink);
    }

    void enable_getaddr_discovery()
    {
        m_getaddr_discovery = true;
        if (m_p2p) m_p2p->enable_getaddr_discovery();
    }

    /// Opt into the BIP 35 `mempool` request on (re)connect. Without this the
    /// embedded mempool only learns txs announced via `inv` AFTER we connect,
    /// so any tx already resident in the peer mempool at connect time is never
    /// pulled -> coinbase-only templates. Mirrors main_dgb. Idempotent; applies
    /// to the current peer immediately and to any peer start_p2p creates later.
    /// NOTE: the peer must advertise NODE_BLOOM (regtest: -peerbloomfilters=1)
    /// or NodeP2P skips the request to avoid a disconnect.
    void enable_mempool_request()
    {
        m_request_mempool_on_connect = true;
        if (m_p2p)
            m_p2p->enable_mempool_request();
    }

    /// Arm the submitblock RPC BACKUP leg (ARM B of the dual-path broadcaster)
    /// WITHOUT the getwork side effect init_rpc() carries. connect() runs the
    /// read-only liveness/softfork probe check() (getblockheader + getblockchaininfo
    /// + getnetworkinfo, results discarded by c2pool's own template path) but
    /// never getwork, so an external bitcoind we drive purely for submitblock
    /// arms cleanly and the embedded/daemonless template path is unperturbed.
    /// OPT-IN: main_btc calls
    /// this only when bitcoin.conf creds resolve (rpcpassword stays off the
    /// process table); otherwise m_rpc stays null, has_rpc()==false, and
    /// submit_block_hex returns false LOUDLY -- byte-identical to the daemonless
    /// default. Mirrors main_dgb's NodeRPC arming (the #82 reference). The
    /// embedded P2P relay (ARM A) remains the always-primary daemonless path.
    void arm_submit_rpc(const NetService& addr, const std::string& userpass)
    {
        m_rpc = std::make_unique<NodeRPC>(m_context, this, m_config->coin()->m_testnet);
        m_rpc->connect(addr, userpass);
        LOG_INFO << "[BTC] submitblock RPC backup ARMED: NodeRPC -> "
                 << addr.to_string() << " (creds from bitcoin.conf)";
    }

    /// True once arm_submit_rpc has bound the submitblock backup leg.
    bool has_rpc() const { return m_rpc != nullptr; }

    /// Submit a block via P2P directly (faster propagation than RPC).
    void submit_block_p2p(BlockType& block)
    {
        if (m_p2p)
            m_p2p->submit_block(block);
    }

    /// Submit a pre-serialized block via P2P. Used by the stratum work
    /// source which already has the full block bytes assembled from
    /// (header || tx_count || coinbase || tx_data) and doesn't need to
    /// round-trip through BlockType deserialization.
    /// Returns true iff the block was relayed to a connected peer.
    bool submit_block_p2p_raw(const std::vector<unsigned char>& block_bytes)
    {
        if (m_p2p)
            return m_p2p->submit_block_raw(block_bytes);
        return false;
    }

    /// Submit a pre-serialized block to bitcoind via the submitblock RPC.
    /// This is the FALLBACK sink (P2P relay is primary). Returns true iff
    /// the daemon accepted the block. ignore_failure is set so a rejection
    /// is logged but does not throw out of the won-block path.
    bool submit_block_hex(const std::vector<unsigned char>& block_bytes)
    {
        if (!m_rpc)
            return false;
        // MSVC: disambiguate HexStr overload (std::vector<unsigned char> is viable
        // for all span overloads). Feed the exact byte span the uint8_t overload wants.
        return m_rpc->submit_block_hex(
            HexStr(Span<const uint8_t>(block_bytes.data(), block_bytes.size())),
            /*ignore_failure=*/true);
    }

    /// Submit a pre-HEX-ENCODED block to bitcoind via submitblock. The won-block
    /// reconstructor already produced the canonical block hex; feed it straight to
    /// the RPC (no bytes round-trip). Returns true iff the daemon accepted (or the
    /// block was a duplicate); false when the RPC leg is UNARMED (m_rpc null).
    bool submit_block_hex_str(const std::string& block_hex)
    {
        if (!m_rpc)
            return false;
        return m_rpc->submit_block_hex(block_hex, /*ignore_failure=*/true);
    }

    /// Found-block confirmation depth via the external bitcoind submitblock-RPC
    /// backup (getblockheader "confirmations"). Returns INT_MIN when no external
    /// RPC is live (embedded-only arm) so the caller falls through to the
    /// header-chain verdict. TELEMETRY ONLY -- the dashboard found-block
    /// verifier's fallback arm (#995/#1155 BTC arm); never a consensus or
    /// broadcast gate. Read-only (a getblockheader query issues no write op).
    int rpc_block_confirmations(const uint256& block_hash)
    {
        if (!m_rpc) return std::numeric_limits<int>::min();
        try {
            nlohmann::json j = m_rpc->getblockheader(block_hash, /*verbose=*/true);
            if (j.contains("confirmations") && j["confirmations"].is_number())
                return j["confirmations"].get<int>();
        } catch (...) { /* unreachable / unknown -> pending */ }
        return std::numeric_limits<int>::min();
    }

    /// Broadcast a WON block with FALLBACK semantics: P2P relay is primary,
    /// the submitblock RPC fires only if P2P is unavailable or the relay did
    /// not succeed (NOT always-both). Returns true iff the block reached at
    /// least one sink; a false return means it reached NEITHER and the caller
    /// MUST treat it as a lost subsidy.
    bool submit_block_with_fallback(const std::vector<unsigned char>& block_bytes)
    {
        return broadcast_block_with_fallback(
            [&]{ return submit_block_p2p_raw(block_bytes); },
            [&]{ return submit_block_hex(block_bytes); });
    }

    /// Broadcast a WON block for ACTUAL CONNECT (BTC lane). Unlike
    /// submit_block_with_fallback (P2P-primary, RPC only on relay-fail), the
    /// connect path fires the submitblock RPC UNCONDITIONALLY because a P2P
    /// cmpctblock announce-success does NOT guarantee the daemon connects the
    /// block (it requests the body via getblocktxn, which we do not serve).
    /// submitblock is connect-authoritative; P2P relay still fires for fast
    /// propagation. BTC-fenced - does not change the cross-coin fallback
    /// contract. Returns true iff the block reached at least one sink.
    bool submit_block_for_connect(const std::vector<unsigned char>& block_bytes)
    {
        return broadcast_block_for_connect(
            [&]{ return submit_block_p2p_raw(block_bytes); },
            [&]{ return submit_block_hex(block_bytes); });
    }

    bool has_p2p() const { return m_p2p != nullptr; }

    /// Expose the embedded P2P driver for DISPLAY-ONLY reads (dashboard
    /// header-sync provider: peer subver/startingheight/uptime). Mirrors the
    /// BCH node.hpp p2p() accessor. May be null when no P2P sink is armed.
    NodeP2P<config_t>* p2p() { return m_p2p.get(); }

    /// Send getheaders to drive header sync (BIP 31).
    /// Locator should be hashes from chain tip back to genesis (sparsely);
    /// for an empty chain pass {genesis_hash}. Stop = uint256::ZERO means
    /// "send up to 2000 headers from locator's first match forward".
    /// Per BTC protocol: the version field is the requester's protocol_version
    /// (we use 70016 to match B1's coin/p2p_node.hpp version handshake).
    void send_getheaders(uint32_t version,
                         const std::vector<uint256>& locator,
                         const uint256& stop)
    {
        if (m_p2p)
            m_p2p->send_getheaders(version, locator, stop);
    }

    /// True once the version+verack handshake completed with the peer.
    bool is_handshake_complete() const
    {
        return m_p2p && m_p2p->is_handshake_complete();
    }

    /// TIER-3 pricing: request parent txs via getdata(MSG_WITNESS_TX). No-op
    /// when no P2P peer is armed. Used by ParentTxResolver's getdata closure.
    void request_tx(const std::vector<uint256>& txids)
    {
        if (m_p2p)
            m_p2p->request_tx(txids);
    }
};
    
} // namespace coin


} // namespace coin