// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "block.hpp"

#include <core/log.hpp>
#include <core/uint256.hpp>
#include <core/socket.hpp>
#include <core/reply_matcher.hpp>

namespace ltc
{
    
namespace coin
{

namespace p2p
{
    
class Connection
{
    static constexpr int REQUEST_TIMEOUT_SEC = 15;
    using get_block_t = ReplyMatcher::ID<uint256>::RESPONSE<BlockType>::REQUEST<uint256>;
    using get_header_t = ReplyMatcher::ID<uint256>::RESPONSE<BlockHeaderType>::REQUEST<uint256>;
    
private:
    boost::asio::io_context* m_context{};
    std::shared_ptr<core::Socket> m_socket;

    get_block_t* m_get_block{};
    get_header_t* m_get_header{};

public:

    Connection(boost::asio::io_context* context, std::shared_ptr<core::Socket> socket) : m_context(context), m_socket(socket)
    {

    }

    ~Connection()
    {
        if (m_get_block)
            delete m_get_block;
        if (m_get_header)
            delete m_get_header;
        
        if (m_socket)
        {
            m_socket->cancel();
            m_socket->close();
            m_socket.reset();  // prevent use-after-close
        }
    }

    void init_requests(std::function<void(uint256)> block_req, std::function<void(uint256)> header_req)
    {
        m_get_block = new get_block_t(m_context, block_req, REQUEST_TIMEOUT_SEC);
        m_get_header = new get_header_t(m_context, header_req, REQUEST_TIMEOUT_SEC);
    }

    void request_block(uint256 id, uint256 hash, std::function<void(BlockType)> handler);
    void get_block(uint256 id, BlockType response);

    void request_header(uint256 id, uint256 hash, std::function<void(BlockHeaderType)> handler);
    void get_header(uint256 id, BlockHeaderType response);

    void write(std::unique_ptr<RawMessage>& rmsg)
    {
        if (!m_socket) return;  // peer disconnected or destroyed
        // Two threads may write here at once (a won block's send runs off
        // ioc; core::Socket::write takes its own lock), so m_socket is set
        // once and changes only in the destructor.
        try {
            m_socket->write(std::move(rmsg));
        } catch (const std::exception& e) {
            // Socket may be closed/broken — don't crash; the read side ends
            // the connection.
            LOG_WARNING << "coin P2P write failed: " << e.what();
        }
    }

    auto get_addr() const
    {
        if (m_socket)
            return m_socket->get_addr();
        else
            return NetService{};
    }
};

} // namespace p2p

} // namespace coin

} // namespace ltc