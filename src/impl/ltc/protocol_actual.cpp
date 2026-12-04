// SPDX-License-Identifier: AGPL-3.0-or-later
#include "node.hpp"
#include "share.hpp"

#include <core/uint256.hpp>
#include <core/random.hpp>
#include <core/common.hpp>

#include <cstring>

namespace ltc
{
    
void Actual::handle_message(std::unique_ptr<RawMessage> rmsg, peer_ptr peer)
{
    ltc::Handler::result_t result;
    try 
    {
        result = m_handler.parse(rmsg);
    } catch (const std::exception& ec)
    {
        LOG_WARNING << "Failed to parse message '" << rmsg->m_command << "' from "
                    << peer->addr().to_string() << ": " << ec.what();
        return;
    }

    try
    {
        std::visit([&](auto& msg){ handle(std::move(msg), peer); }, result);
    }
    catch (const std::exception& ec)
    {
        LOG_WARNING << "Handler error for '" << rmsg->m_command << "' from "
                    << peer->addr().to_string() << ": " << ec.what();
        return;
    }
}

void Actual::HANDLER(addrs) 
{
    for (auto& addr : msg->m_addrs)
    {
        addr.m_timestamp = std::min((uint64_t) core::timestamp(), addr.m_timestamp);
        got_addr(addr.m_endpoint, addr.m_services, addr.m_timestamp);

        if ((core::random::random_float(0, 1) < 0.8) && (!m_connections.empty()))
        {
            auto wpeer = core::random::random_choice(m_connections);
            auto rmsg = message_addrs::make_raw({addr});
            wpeer->write(std::move(rmsg));
        }
    }
}

void Actual::HANDLER(addrme)
{
    // The port a c2pool peer listens on (it sends its own addrme right after
    // the handshake): with its IP, where the dialer would reach it
    // (try_connect_peers skips that address). Only the FIRST addrme is the
    // peer's own; a later one is a forwarded advertisement of another node. A
    // python peer's first addrme is not reliably its own, and port 0 says
    // nothing: neither is taken.
    if (!peer->m_python && !peer->m_addrme_seen && msg->m_port != 0)
    {
        peer->m_listen_addr = listen_endpoint(peer->addr(), msg->m_port);
        peer->m_addrme_seen = true;
    }

    if (peer->addr().address() == "127.0.0.1")
    {
        if (!m_peers.empty() && (core::random::random_float(0, 1) < 0.8))
        {
            auto random_peer = core::random::random_choice(m_peers);
            auto rmsg = ltc::message_addrme::make_raw(msg->m_port);
            random_peer->write(std::move(rmsg));
        }
    } else
    {
        auto endpoint = NetService{peer->addr().address(), msg->m_port};
        got_addr(endpoint, peer->m_other_services, core::timestamp());
        if (!m_peers.empty() && (core::random::random_float(0, 1) < 0.8))
        {
            auto random_peer = core::random::random_choice(m_peers);
            auto rmsg = ltc::message_addrs::make_raw({addr_record_t{peer->m_other_services, endpoint, core::timestamp()} });
            random_peer->write(std::move(rmsg));
        }
    }
}

void Actual::HANDLER(ping)
{
}

void Actual::HANDLER(getaddrs)
{
    if (msg->m_count > 100)
        msg->m_count = 100;

    std::vector<addr_record_t> addrs;
    for (const auto& pair : get_good_peers(msg->m_count))
    {
        // #910: never advertise an address we cannot render on the wire. A
        // DNS-named seed that the outbound-connect resolver has not resolved
        // yet used to serialize as 127.0.0.1, pointing every peer that learned
        // it from us back at itself. Skip it; the next sweep re-offers it once
        // a dial has resolved the name.
        if (!pair.addr.is_wire_advertisable())
            continue;
        addrs.push_back({pair.value.m_service, pair.addr, pair.value.m_last_seen});
    }

    auto rmsg = message_addrs::make_raw({addrs});
    peer->write(std::move(rmsg));
}

void Actual::HANDLER(shares)
{
    ltc::HandleSharesData result;
    std::string misfit;   // a share whose type number does not fit its timestamp

    for (auto wrappedshare : msg->m_shares)
    {
        // Save a copy of the original raw bytes before deserialization consumes them
        chain::RawShare raw_copy(wrappedshare.type,
                                 BaseScript(wrappedshare.contents.m_data));

        ltc::ShareType share;
        try
        {
            share = ltc::load_share(wrappedshare, peer->addr());
        }
        catch(const std::exception& e)
        {
            LOG_WARNING << "Failed to load share (type=" << wrappedshare.type
                        << ") from " << peer->addr().to_string() << ": " << e.what();
            continue;
        }
        if (drop_misfit_share(share, misfit))
            continue;

        std::vector<coin::MutableTransaction> txs;
        share.ACTION
        ({
            if constexpr (share_t::version >= 13 && share_t::version < 34) 
            for (auto tx_hash : obj->m_tx_info.m_new_transaction_hashes)
            {
                auto it = m_known_txs.find(tx_hash);
                if (it != m_known_txs.end())
                {
                    txs.emplace_back(it->second);
                }
                else
                {
                    LOG_WARNING << "Peer referenced unknown transaction " << tx_hash.ToString();
                }
            }
        });

        result.add(share, txs, raw_copy);
    }

    processing_shares(result, peer->addr());
    drop_misfit_sender(peer, misfit);
}

void Actual::HANDLER(sharereq)
{
    bool busy = false;
    auto shares = handle_get_share(msg->m_hashes, msg->m_parents, msg->m_stops, peer->addr(), &busy);
    // think() holds the tracker: the request waits for it briefly, without
    // blocking the io thread, and is answered by retry_deferred_sharereqs.
    if (busy && defer_sharereq(peer, msg->m_id, msg->m_hashes, msg->m_parents, msg->m_stops))
        return;

    std::vector<chain::RawShare> rshares;

    try
    {
        for (auto& share : shares)
        {
            rshares.emplace_back(share.version(), pack(share));
        }
        auto reply_msg = message_sharereply::make_raw(msg->m_id, ltc::ShareReplyResult::good, rshares);
        peer->write(std::move(reply_msg));
    }
    catch (const std::invalid_argument &e)
    {
        auto reply_msg = message_sharereply::make_raw(msg->m_id, ltc::ShareReplyResult::too_long, {});
        peer->write(std::move(reply_msg));
    }

    // #1130: free the OWNED copies handle_get_share cloned for us. Both the
    // good and too_long paths fall through to here (no early return), and each
    // variant owns independent heap from clone(), so this destroy() frees our
    // copies WITHOUT ever touching the pointers the sharechain still owns.
    for (auto& share : shares) share.destroy();
}

void Actual::HANDLER(sharereply)
{
    // The payload is OWNED from the moment load_share() news it up. Before this,
    // every share deserialised here was orphaned heap unless the sharechain
    // adopted it: got_share_reply() swallows std::invalid_argument for a request
    // that already timed out (15 s) or was cancel()led on disconnect, and that
    // swallow discarded the whole reply with no free anywhere. A slow peer
    // therefore leaked every byte it eventually sent.
    ltc::ShareReplyData result;
    std::string misfit;   // a share whose type number does not fit its timestamp
    if (msg->m_result == ShareReplyResult::good)
    {
        auto& owned = result.owned();
        owned.m_items.reserve(msg->m_shares.size());
        owned.m_raw_items.reserve(msg->m_shares.size());
        for (auto& rshare : msg->m_shares)
        {
            try
            {
                auto share = ltc::load_share(rshare, peer->addr());
                if (drop_misfit_share(share, misfit))
                    continue;
                owned.m_items.push_back(share);
                owned.m_raw_items.push_back(rshare);
            }
            catch(const std::exception& e)
            {
                LOG_WARNING << "Failed to deserialize share (type=" << rshare.type
                            << ") from " << peer->addr().to_string() << ": " << e.what();
                continue;
            }
        }
    }
    got_share_reply(msg->m_id, result);
    drop_misfit_sender(peer, misfit);
}

void Actual::HANDLER(bestblock)
{
    auto header_hash = Hash(pack(msg->m_header).get_span());
    LOG_INFO << "[Pool] New best block from peer " << peer->addr().to_string()
             << ": " << header_hash.ToString();

    // p2pool does NOT relay bestblock — each node broadcasts only from its own
    // block source (bitcoind_work.changed → best_block_header.changed).
    // Relaying creates an amplification loop: A→B→C→A with alternating hashes.
    if (m_on_bestblock) m_on_bestblock(header_hash);
}

void Actual::HANDLER(have_tx)
{
    peer->m_remote_txs.insert(msg->m_tx_hashes.begin(), msg->m_tx_hashes.end());
    if (peer->m_remote_txs.size() > 10000)
    {
        peer->m_remote_txs.erase(peer->m_remote_txs.begin(), std::next(peer->m_remote_txs.begin(), peer->m_remote_txs.size() - 10000));
    }
}

void Actual::HANDLER(losing_tx)
{
    std::set<uint256> losing_txs;
    losing_txs.insert(msg->m_tx_hashes.begin(), msg->m_tx_hashes.end());

    std::set<uint256> diff_txs;
    std::set_difference(peer->m_remote_txs.begin(), peer->m_remote_txs.end(),
                        losing_txs.begin(), losing_txs.end(),
                        std::inserter(diff_txs, diff_txs.begin()));

    peer->m_remote_txs = diff_txs;
}

void Actual::HANDLER(remember_tx)
{
    // Phase 1: tx_hashes — peer tells us to remember these by hash (must be in known_txs)
    for (auto tx_hash : msg->m_tx_hashes)
    {
        if (peer->m_remembered_txs.contains(tx_hash))
        {
            LOG_WARNING << "Peer referenced transaction twice: " << tx_hash.ToString();
            continue;
        }

        auto it = m_known_txs.find(tx_hash);
        if (it != m_known_txs.end())
        {
            // p2pool parity: charge the packed size and drop the peer over cap.
            // Nothing but this peer's own forget_tx ever erased from the map, so
            // without the charge one peer could grow it without limit.
            peer->remember_tx(tx_hash, it->second,
                              static_cast<std::int64_t>(pack(coin::TX_WITH_WITNESS(it->second)).size()));
            if (peer->remembered_txs_over_cap())
            {
                LOG_WARNING << "[Pool] peer " << peer->addr().to_string()
                            << " exceeded remembered_txs cap ("
                            << peer->m_remembered_txs_size << " > "
                            << ltc::Peer::MAX_REMEMBERED_TXS_SIZE
                            << " bytes) — disconnecting";
                close_connection(peer->addr());
                return;
            }
        }
        else
        {
            LOG_WARNING << "Peer referenced unknown transaction " << tx_hash.ToString();
        }
    }

    // Phase 2: txs — peer sends full transactions (compute hash, store)
    for (auto& tx : msg->m_txs)
    {
        auto packed = pack(coin::TX_WITH_WITNESS(tx));
        auto tx_hash = Hash(packed.get_span());

        if (peer->m_remembered_txs.contains(tx_hash))
        {
            LOG_WARNING << "Peer sent duplicate transaction: " << tx_hash.ToString();
            continue;
        }

        coin::Transaction full_tx(tx);
        peer->remember_tx(tx_hash, full_tx, static_cast<std::int64_t>(packed.size()));
        if (peer->remembered_txs_over_cap())
        {
            LOG_WARNING << "[Pool] peer " << peer->addr().to_string()
                        << " exceeded remembered_txs cap ("
                        << peer->m_remembered_txs_size << " > "
                        << ltc::Peer::MAX_REMEMBERED_TXS_SIZE
                        << " bytes) — disconnecting";
            close_connection(peer->addr());
            return;
        }

        if (!m_known_txs.contains(tx_hash))
        {
            m_known_txs.emplace(tx_hash, std::move(full_tx));
            m_known_txs_order.push_back(tx_hash); // recency for bounded eviction
        }
    }
}

void Actual::HANDLER(forget_tx)
{
    for (auto tx_hash : msg->m_tx_hashes)
    {
        peer->forget_tx(tx_hash);
    }
}

} // namespace ltc