// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// bip110::coin::NodeP2PPoolPeer -- one CoinPeerPool connection over the BIP-110
// coin P2P driver (p2p::NodeP2P) with its own event sink: c2pool-btc's pooled
// connection (btc::coin::BasicNodeP2PPoolPeer,
// impl/btc/coin/basic_coin_peer_pool_p2p.hpp; its lifetime notes apply) bound
// to the BIP-110 driver and sink.
//
// Every pooled fork peer is the same driver as the primary connection it
// replaces, so each of them keeps the BIP-110 peer rules: a peer whose version
// lacks NODE_BLAKE2B (service bit 28) is dropped before verack (the pool then
// drops the slot as a failed dial), our version carries NODE_BLAKE2B and the
// branded user agent (BIP110_COIN_SUBVER), and gossiped addr records are kept
// only for NODE_BLAKE2B peers. make_pool_peer sets, before the dial, the
// BIP-110 block identity (bip110::coin::block_hash) as the hash the driver
// requests a BIP 130 announced block by, filters announcements by, and serves
// a relayed block and its compact-block transactions by; then the caller's
// setup (main_bip110: the peer crawl, the addr intake and self-advertisement,
// the BIP 35 opt-in).

#include "block.hpp"
#include "coin_peer_pool.hpp"
#include "header_chain.hpp"   // block_hash
#include "node_interface.hpp"
#include "p2p_node.hpp"

#include <impl/btc/coin/basic_coin_peer_pool_p2p.hpp>

#include <core/netaddress.hpp>

#include <functional>
#include <memory>
#include <string>
#include <utility>

#include <boost/asio.hpp>

namespace bip110::coin {

template <typename ConfigT>
using NodeP2PPoolPeer = btc::coin::BasicNodeP2PPoolPeer<Bip110PoolCoin, ConfigT, p2p::NodeP2P,
                                                        bip110::interfaces::Node>;

/// The setup of a pooled fork peer's driver: the BIP-110 block identity, then
/// `more` (optional).
template <typename ConfigT>
inline std::function<void(p2p::NodeP2P<ConfigT>&)>
pool_peer_setup(std::function<void(p2p::NodeP2P<ConfigT>&)> more = {})
{
    return [more = std::move(more)](p2p::NodeP2P<ConfigT>& driver) {
        driver.set_header_hash_fn([](const BlockHeaderType& h) { return block_hash(h); });
        if (more)
            more(driver);
    };
}

/// A pooled peer that stops its driver when the pool drops it: a dial still
/// pending keeps the driver alive, and it must not dial again
/// (p2p::NodeP2P::stop). Every call goes to the pooled connection.
template <typename ConfigT>
class StoppingPoolPeer final : public PoolPeer {
public:
    using Inner = NodeP2PPoolPeer<ConfigT>;
    StoppingPoolPeer(std::unique_ptr<Inner> inner, p2p::NodeP2P<ConfigT>* driver)
        : m_inner(std::move(inner)), m_driver(driver) {}
    ~StoppingPoolPeer() override
    {
        if (m_driver)
            m_driver->stop();
    }

    const Inner& inner() const { return *m_inner; }

    bool handshaked() const override { return m_inner->handshaked(); }
    std::string subver() const override { return m_inner->subver(); }
    uint32_t start_height() const override { return m_inner->start_height(); }
    void send_getheaders(const std::vector<uint256>& locator, const uint256& stop) override
    {
        m_inner->send_getheaders(locator, stop);
    }
    bool relay_block(const std::vector<unsigned char>& block_bytes) override
    {
        return m_inner->relay_block(block_bytes);
    }
    // The ping after a won block: without these the pool would read every
    // peer as settled (the PoolPeer defaults).
    bool won_block_waiting() const override { return m_inner->won_block_waiting(); }
    std::string won_block_wait_text() const override { return m_inner->won_block_wait_text(); }
    void request_block(const uint256& hash) override { m_inner->request_block(hash); }
    void request_tx(const uint256& txid) override { m_inner->request_tx(txid); }
    void request_txs(const std::vector<uint256>& txids) override { m_inner->request_txs(txids); }
    bool wtxidrelay() const override { return m_inner->wtxidrelay(); }
    void request_wtxs(const std::vector<uint256>& wtxids) override { m_inner->request_wtxs(wtxids); }
    bool witness() const override { return m_inner->witness(); }
    uint64_t services() const override { return m_inner->services(); }

private:
    std::unique_ptr<Inner> m_inner;
    p2p::NodeP2P<ConfigT>* m_driver;   // owned through m_inner (destroyed after it is stopped)
};

/// A pooled fork-peer connection to `addr`, reporting through `hooks`, with
/// pool_peer_setup(more) applied before it dials; its driver is stopped when
/// the pool drops it.
template <typename ConfigT>
inline std::unique_ptr<PoolPeer>
make_pool_peer(boost::asio::io_context* ioc, ConfigT* config, const NetService& addr,
               PoolPeerHooks hooks, std::function<void(p2p::NodeP2P<ConfigT>&)> more = {})
{
    p2p::NodeP2P<ConfigT>* driver = nullptr;
    auto inner = std::make_unique<NodeP2PPoolPeer<ConfigT>>(
        ioc, config, addr, std::move(hooks), std::string(),
        pool_peer_setup<ConfigT>([&driver, more = std::move(more)](p2p::NodeP2P<ConfigT>& d) {
            driver = &d;   // configure runs inside the constructor, before the dial
            if (more)
                more(d);
        }));
    return std::make_unique<StoppingPoolPeer<ConfigT>>(std::move(inner), driver);
}

} // namespace bip110::coin
